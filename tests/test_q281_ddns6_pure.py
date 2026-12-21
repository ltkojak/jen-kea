"""
tests/test_q281_ddns6_pure.py
─────────────────────────────
Q281 (lane N): DDNS for kea-dhcp6, the parts that need no database (`py -m pytest --noconftest tests/test_q281_ddns6_pure.py`): the engine's `set_ddns6`, the
reverse zone of an IPv6 prefix, the two-writers sentence and the Doctor's writers check for kea-dhcp6, Health's reading of who sends updates, the capabilities'
DDNS switch and the log line of a failed send. The routes are `tests/test_q281_ddns6.py`.
"""

import copy

import pytest

from jen.services import capabilities as caps
from jen.services import config_doctor as doctor
from jen.services import ddns_writers as writers
from jen.services import health
from jen.services import kea_config_edit as edit
from jen.services import kea_ddns as d2
from jen.services import kea_log_trace as klt

VALUES = {
    "enable-updates": True,
    "server-ip": "127.0.0.1",
    "server-port": 53001,
    "ncr-protocol": "UDP",
    "ncr-format": "JSON",
    "ddns-send-updates": True,
    "ddns-qualifying-suffix": "lan.example.com",
    "ddns-update-on-renew": True,
}
BOTH = {"Dhcp4": {"valid-lifetime": 3600}, "Dhcp6": {"preferred-lifetime": 3000}}


class TestSetDdns6:
    def test_it_writes_the_dhcp6_block_and_the_naming_keys_to_dhcp6_only(self):
        out, code = edit.set_ddns6(BOTH, VALUES)
        assert code == "ok"
        d6 = out["Dhcp6"]
        assert d6["dhcp-ddns"] == {
            "enable-updates": True,
            "server-ip": "127.0.0.1",
            "server-port": 53001,
            "ncr-protocol": "UDP",
            "ncr-format": "JSON",
        }
        assert d6["ddns-qualifying-suffix"] == "lan.example.com" and d6["ddns-update-on-renew"] is True
        assert d6["preferred-lifetime"] == 3000  # what was there stays
        assert out["Dhcp4"] == BOTH["Dhcp4"]  # kea-dhcp4's section is not touched

    def test_a_key_the_form_did_not_send_is_left_alone(self):
        cfg = {"Dhcp6": {"ddns-generated-prefix": "keep", "dhcp-ddns": {"server-ip": "::1", "enable-updates": False}}}
        out, _ = edit.set_ddns6(cfg, {"enable-updates": True})
        assert out["Dhcp6"]["ddns-generated-prefix"] == "keep"
        assert out["Dhcp6"]["dhcp-ddns"] == {"server-ip": "::1", "enable-updates": True}

    def test_a_config_with_no_dhcp6_section_gets_one(self):
        out, _ = edit.set_ddns6({}, {"ddns-qualifying-suffix": "x.test"})
        assert out == {"Dhcp6": {"ddns-qualifying-suffix": "x.test"}}

    def test_the_input_and_the_values_are_not_aliased_into_the_result(self):
        cfg = copy.deepcopy(BOTH)
        values = {"enable-updates": True, "ddns-conflict-resolution-mode": ["a"]}
        out, _ = edit.set_ddns6(cfg, values)
        assert cfg == BOTH
        out["Dhcp6"]["ddns-conflict-resolution-mode"].append("b")
        assert values["ddns-conflict-resolution-mode"] == ["a"]

    def test_the_ipv4_function_still_writes_dhcp4_only(self):
        out, _ = edit.set_ddns4(BOTH, VALUES)
        assert out["Dhcp4"]["ddns-qualifying-suffix"] == "lan.example.com"
        assert out["Dhcp6"] == BOTH["Dhcp6"]

    def test_both_families_take_the_same_keys(self):
        every = dict.fromkeys(edit.DDNS_NAMING_KEYS, "v")
        a, _ = edit.set_ddns4({}, every)
        b, _ = edit.set_ddns6({}, every)
        assert a["Dhcp4"] == b["Dhcp6"]


class TestReverseZoneOfAnIpv6Prefix:
    @pytest.mark.parametrize(
        "cidr, zone",
        [
            ("2001:db8::/32", "8.b.d.0.1.0.0.2.ip6.arpa."),
            ("2001:db8:1::/48", "1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."),
            ("2001:db8:1:ab00::/56", "b.a.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."),
            ("2001:db8:1:2::/64", "2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."),
            ("2001:db8:1:20::/60", "2.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."),
            ("::/0", "ip6.arpa."),
            ("2001:db8::1/128", "1." + "0." * 23 + "8.b.d.0.1.0.0.2.ip6.arpa."),
        ],
    )
    def test_a_nibble_boundary_has_its_ip6_arpa_zone(self, cidr, zone):
        assert d2.suggest_reverse_zone(cidr) == zone

    @pytest.mark.parametrize(
        "cidr", ["2001:db8::/63", "2001:db8::/33", "2001:db8::/1", "2001:db8::/127", "2001:db8::/58"]
    )
    def test_any_other_length_has_none(self, cidr):
        assert d2.suggest_reverse_zone(cidr) is None

    def test_host_bits_are_dropped_as_for_ipv4(self):
        assert d2.suggest_reverse_zone("2001:db8:1:2::55/64") == d2.suggest_reverse_zone("2001:db8:1:2::/64")

    def test_ipv4_is_as_it_was(self):
        assert d2.suggest_reverse_zone("192.168.1.0/24") == "1.168.192.in-addr.arpa."
        assert d2.suggest_reverse_zone("10.0.0.0/8") == "10.in-addr.arpa."
        assert d2.suggest_reverse_zone("192.168.1.0/25") is None
        assert d2.suggest_reverse_zone("not-a-cidr") is None


HOOK = {"library": "/usr/lib/kea/hooks/libdhcp_run_script.so"}


def _daemon(updates, hooks=()):
    return {"dhcp-ddns": {"enable-updates": updates}, "hooks-libraries": list(hooks)}


class TestTheWritersSentence:
    def test_dhcp4_alone_is_the_sentence_it_always_was(self):
        assert writers.two_writers_sentence(["dhcp4"]) == writers.TWO_WRITERS_SENTENCE

    def test_dhcp6_alone_names_dhcp6(self):
        s = writers.two_writers_sentence(["dhcp6"])
        assert s.startswith("dhcp6 sends updates to D2") and "dhcp4" not in s and s.endswith("turn one off.")

    def test_both_name_both(self):
        assert writers.two_writers_sentence(["dhcp4", "dhcp6"]).startswith("dhcp4 and dhcp6 send updates to D2")


class TestTheDoctorAsksKeaDhcp6Too:
    def _ids(self, d4, d6=None):
        return {f["id"]: f for f in doctor._check_ddns_writers(d4, d6)}

    def test_without_a_dhcp6_section_nothing_changes(self):
        assert self._ids(_daemon(True, [HOOK]))["ddns-two-writers"]["detail"] == writers.TWO_WRITERS_SENTENCE
        assert "ddns-hook-present" in self._ids(_daemon(False, [HOOK]))
        assert self._ids(_daemon(True)) == {}

    def test_updates_and_a_hook_on_dhcp6_is_the_warning_naming_dhcp6(self):
        found = self._ids(_daemon(False), _daemon(True, [HOOK]))
        assert found["ddns-two-writers"]["severity"] == "warn"
        assert found["ddns-two-writers"]["detail"].startswith("dhcp6 sends updates to D2")
        assert "dhcp6's enable-updates" in found["ddns-two-writers"]["why"]

    def test_the_hook_alone_on_dhcp6_is_information_naming_kea_dhcp6(self):
        found = self._ids(_daemon(False), _daemon(False, [HOOK]))
        assert found["ddns-hook-present"]["severity"] == "info"
        assert "loaded on kea-dhcp6;" in found["ddns-hook-present"]["detail"]

    def test_a_clean_dhcp6_beside_a_clean_dhcp4_is_nothing(self):
        assert self._ids(_daemon(True), _daemon(True)) == {}

    def test_diagnose_hands_the_dhcp6_section_to_the_check(self):
        cfg4 = {"valid-lifetime": 3600, "dhcp-ddns": {"enable-updates": False}}
        out = doctor.diagnose(cfg4, hosts=[], dhcp6_cfg=_daemon(True, [HOOK]))
        assert "ddns-two-writers" in {f["id"] for f in out}
        assert "ddns-two-writers" not in {f["id"] for f in doctor.diagnose(cfg4, hosts=[])}


class TestHealthReadsWhoSends:
    def _ctx(self, d4, **extra):
        return {"dhcp4_config": d4, **extra}

    def test_dhcp4_only_is_the_answer_it_always_was(self):
        assert health._ddns_senders(self._ctx(_daemon(True))) == ["kea-dhcp4"]
        assert health._ddns_updates_enabled(self._ctx(_daemon(False))) is False
        assert health._ddns_updates_enabled(self._ctx(None)) is False

    def test_only_kea_dhcp6_sending_counts_as_sending(self):
        ctx = self._ctx(_daemon(False), dhcp6_config=_daemon(True))
        assert health._ddns_senders(ctx) == ["kea-dhcp6"] and health._ddns_updates_enabled(ctx) is True

    def test_both_are_named_in_order(self):
        assert health._ddns_senders(self._ctx(_daemon(True), dhcp6_config=_daemon(True))) == ["kea-dhcp4", "kea-dhcp6"]

    def test_a_dhcp6_config_that_could_not_be_read_keeps_the_ipv4_answer(self):
        assert health._ddns_updates_enabled(self._ctx(_daemon(False), dhcp6_config=None)) is False
        assert health._ddns_updates_enabled(self._ctx(_daemon(True), dhcp6_config=None)) is True

    def test_the_off_phrase_names_dhcp6_only_when_its_config_is_in_the_context(self):
        assert health._ddns_off_phrase(self._ctx(_daemon(False))) == "dhcp4"
        assert health._ddns_off_phrase(self._ctx(_daemon(False), dhcp6_config=None)) == "dhcp4"
        assert health._ddns_off_phrase(self._ctx(_daemon(False), dhcp6_config={})) == "dhcp4 and dhcp6"


class TestCapabilitiesDdnsSwitch:
    def test_dhcp4_alone(self):
        assert caps._hooks_and_ddns(_daemon(True))[1] is True
        assert caps._hooks_and_ddns(_daemon(False))[1] is False
        assert caps._hooks_and_ddns(None) == (None, None)

    def test_dhcp6_sending_turns_the_switch_on(self):
        hooks, ddns = caps._hooks_and_ddns(_daemon(False, [HOOK]), _daemon(True))
        assert ddns is True and "libdhcp_run_script.so" in hooks  # the hooks stay dhcp4's own

    def test_a_dhcp6_section_alone_says_nothing(self):
        assert caps._hooks_and_ddns(None, _daemon(True)) == (None, None)


LINE6 = (
    "2026-12-21 10:00:00.123 ERROR [kea-dhcp6.ddns6-logger/1234.140] DHCP6_DDNS_REQUEST_SEND_FAILED "
    "failed sending a request to kea-dhcp-ddns, ncr: address: 2001:db8::5"
)


class TestTheLogLineOfAFailedSend:
    def test_the_id_is_listed_as_a_problem_like_its_ipv4_twin(self):
        assert klt.MESSAGES["DHCP6_DDNS_REQUEST_SEND_FAILED"] == klt.MESSAGES["DHCP4_DDNS_REQUEST_SEND_FAILED"]

    def test_the_line_is_parsed_and_summarized_as_its_twin_is(self):
        m = klt._LINE_RE.match(LINE6)
        assert m and m.group("id") == "DHCP6_DDNS_REQUEST_SEND_FAILED"
        assert klt._summarize(m.group("id"), m.group("rest")) == (
            klt._summarize("DHCP4_DDNS_REQUEST_SEND_FAILED", m.group("rest"))
        )
        assert klt._PROBLEM_KIND_OF_ID["DHCP6_DDNS_REQUEST_SEND_FAILED"] == "ddns-failed"

    def test_an_ipv4_line_still_matches_and_a_dhcp5_id_does_not(self):
        assert klt._LINE_RE.match(LINE6.replace("DHCP6_", "DHCP4_"))
        assert not klt._LINE_RE.match(LINE6.replace("DHCP6_", "DHCP5_"))


class TestTheFamilySwitchMacro:
    """`ip_family_control` of `templates/_ip_version_control.html`: the IPv4 / IPv6 links of a page that takes `family=v6`, drawn only while IPv6 is on."""

    @staticmethod
    def _render(family, **ctx):
        import pathlib

        from jinja2 import Environment, FileSystemLoader

        env = Environment(loader=FileSystemLoader(str(pathlib.Path("templates"))), autoescape=True)
        tpl = env.from_string(
            "{% from '_ip_version_control.html' import ip_family_control with context %}"
            "[{{ ip_family_control('/ddns?tab=naming') }}]"
        )
        return tpl.render(family=family, **ctx)

    def test_it_draws_nothing_while_ipv6_is_off(self):
        assert self._render("v4", ipv6_enabled=False) == "[]"
        assert self._render("v4") == "[]"

    def test_it_marks_the_current_family(self):
        v4, v6 = self._render("v4", ipv6_enabled=True), self._render("v6", ipv6_enabled=True)
        assert 'href="/ddns?tab=naming" class="btn btn-sm btn-primary">IPv4<' in v4
        assert 'href="/ddns?tab=naming&family=v6" class="btn btn-sm btn-secondary">IPv6<' in v4
        assert 'class="btn btn-sm btn-secondary">IPv4<' in v6 and 'class="btn btn-sm btn-primary">IPv6<' in v6


class TestWhatTheEngineNeverWritesFromTheForm:
    """FACTS part C, rows of C4 (`pass/q281/s/FACTS.md`): the keys the form does not offer are not written, so a value Kea accepts and should not hold cannot come from this page."""

    BLOCK_KEYS = {"max-queue-size": 0, "sender-ip": "::", "sender-port": 70000}
    TTLS = {"ddns-ttl": -1, "ddns-ttl-percent": 100, "ddns-ttl-min": 7200, "ddns-ttl-max": 600}

    def test_max_queue_size_zero_is_never_written(self):
        # FACTS C2 / C4 row 2: `-t` accepts 0 and the daemon then does not START
        out, _ = edit.set_ddns6(BOTH, {"enable-updates": True, **self.BLOCK_KEYS})
        assert "max-queue-size" not in out["Dhcp6"]["dhcp-ddns"]
        assert out["Dhcp6"]["dhcp-ddns"] == {"enable-updates": True}

    def test_a_max_queue_size_the_file_has_is_kept_as_it_is(self):
        cfg = {"Dhcp6": {"dhcp-ddns": {"enable-updates": False, "max-queue-size": 2048, "sender-port": 53002}}}
        out, _ = edit.set_ddns6(cfg, {"enable-updates": True, **self.BLOCK_KEYS})
        assert out["Dhcp6"]["dhcp-ddns"] == {"enable-updates": True, "max-queue-size": 2048, "sender-port": 53002}

    def test_the_ttl_keys_are_not_written(self):
        # FACTS C3 / C4 row 6: Kea wraps an out-of-range ddns-ttl* silently and differently per level
        out, _ = edit.set_ddns6(BOTH, {"ddns-qualifying-suffix": "x.test", **self.TTLS})
        assert not any(k.startswith("ddns-ttl") for k in out["Dhcp6"])

    def test_the_older_conflict_key_is_removed_when_the_mode_is_written(self):
        # FACTS C3: a file with both spellings is REFUSED by Kea ("duplicate ddns-conflict-resolution-mode entries")
        cfg = {"Dhcp6": {"ddns-use-conflict-resolution": False}}
        out, _ = edit.set_ddns6(cfg, {"ddns-conflict-resolution-mode": "no-check-with-dhcid"})
        assert out["Dhcp6"] == {"ddns-conflict-resolution-mode": "no-check-with-dhcid"}

    def test_the_older_key_stays_when_no_mode_is_written_and_for_ipv4(self):
        cfg = {"Dhcp6": {"ddns-use-conflict-resolution": True}, "Dhcp4": {"ddns-use-conflict-resolution": True}}
        assert (
            edit.set_ddns6(cfg, {"ddns-qualifying-suffix": "x.test"})[0]["Dhcp6"]["ddns-use-conflict-resolution"]
            is True
        )
        assert (
            edit.set_ddns4(cfg, {"ddns-conflict-resolution-mode": "check-with-dhcid"})[0]["Dhcp4"][
                "ddns-use-conflict-resolution"
            ]
            is True
        )  # IPv4's behavior is as it was


def _good():
    return {
        "ncr-protocol": "UDP",
        "ncr-format": "JSON",
        "ddns-conflict-resolution-mode": "check-with-dhcid",
        "hostname-char-set": "[^A-Za-z0-9.-]",
        "hostname-char-replacement": "x",
        "ddns-qualifying-suffix": "lan.example.com",
        "ddns-generated-prefix": "myhost",
    }


class TestWhatTheIpv6FormRefuses:
    """`jen.routes.ddns._naming_refusal6`, each row from `pass/q281/s/FACTS.md` part C."""

    @staticmethod
    def _refusal(**over):
        from jen.routes import ddns as route

        return route._naming_refusal6({**_good(), **over})

    def test_the_good_form_is_let_through(self):
        assert self._refusal() == ""
        assert self._refusal(**{"hostname-char-replacement": "", "ddns-qualifying-suffix": ""}) == ""

    @pytest.mark.parametrize(
        "mode", ["check-with-dhcid", "no-check-with-dhcid", "check-exists-with-dhcid", "no-check-without-dhcid"]
    )
    def test_the_four_modes_all_versions_hold_are_let_through(self, mode):  # FACTS C3
        assert self._refusal(**{"ddns-conflict-resolution-mode": mode}) == ""

    @pytest.mark.parametrize("mode", ["bogus", "true", "", "Check-With-Dhcid"])
    def test_any_other_mode_is_refused(self, mode):  # FACTS C3: `bogus`, `true` and `` are Kea's syntax errors
        assert "conflict resolution mode" in self._refusal(**{"ddns-conflict-resolution-mode": mode})

    @pytest.mark.parametrize("proto", ["TCP", "SCTP", ""])
    def test_a_protocol_other_than_udp_is_refused(
        self, proto
    ):  # FACTS C2 / C4 row 4: "NCR Protocol: TCP is not supported."
        assert "UDP only" in self._refusal(**{"ncr-protocol": proto})

    @pytest.mark.parametrize("fmt", ["XML", ""])
    def test_a_format_other_than_json_is_refused(self, fmt):  # FACTS C2 / C4 row 4
        assert "JSON only" in self._refusal(**{"ncr-format": fmt})

    @pytest.mark.parametrize("pattern", ["[", "(a", "*x", "a{2,1}"])
    def test_a_character_set_that_does_not_compile_is_refused(
        self, pattern
    ):  # FACTS C3 / C4 row 7: Kea holds `[` and `(a` at global level
        assert "regular expression" in self._refusal(**{"hostname-char-set": pattern})

    def test_a_character_set_that_compiles_is_let_through(self):  # FACTS C3: `[^A-Za-z0-9.-]`, `[^a-z]+`, ``
        for pattern in ("[^A-Za-z0-9.-]", "[^a-z]+", ""):
            assert self._refusal(**{"hostname-char-set": pattern}) == ""

    def test_a_replacement_of_more_than_one_character_is_refused(self):  # FACTS C3 / C4 row 7: Kea keeps `xy`
        assert "one character" in self._refusal(**{"hostname-char-replacement": "xy"})

    @pytest.mark.parametrize("suffix", ["bad name", ".example.com", "a b.example.com"])
    def test_a_suffix_with_a_space_or_a_leading_dot_is_refused(self, suffix):  # FACTS C3 / C4 row 9
        assert "qualifying suffix" in self._refusal(**{"ddns-qualifying-suffix": suffix})

    def test_a_suffix_with_a_trailing_dot_is_let_through(self):  # FACTS C3: `example.com.` is a fully qualified name
        assert self._refusal(**{"ddns-qualifying-suffix": "example.com."}) == ""

    def test_a_prefix_with_a_space_is_refused(self):  # FACTS C3 / C4 row 9: Kea keeps `my host`
        assert "prefix" in self._refusal(**{"ddns-generated-prefix": "my host"})

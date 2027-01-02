# ruff: noqa: F811 - the fixtures are imported from the API and change set tests and asked for by name
"""Q288, join j2 (CFG-017): a value Kea does not report over its API is never sent over it, written over its file, or shown as empty without saying so.

The shapes below are what `config-get` answered on kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 (the same on the three): an option that holds sub-options and was written as
bytes comes back as `data` "" (43, 82, 122; DHCPv6 45, 56, 66, 94, 95, 96), `config-write` puts that "" into the file, and a `config-set` of it is accepted - the client is then sent
an empty option. With a `binary` definition 43 comes back as written; Kea refuses a definition for each of the others. A sub-option setup answers the same empty holder BESIDE its
sub-options and loses nothing. Kea answers a custom option's hex in capitals.

The daemon is the stateful fake of `tests/e2e/_fake_kea_server.py` holding those shapes. Each test names its control. Runs under `--noconftest`.
"""

import copy

import pytest

from jen.services import dhcp_options as opts
from jen.services import kea_api_config as api
from jen.services import kea_changeset as cs
from jen.services import kea_transport_switch as switch
from tests.test_kea_api_config import (  # noqa: F401  (fixtures)
    fake,
    file_proof_follows_the_read,
    probes,
    refusal,
    server,
    store,
)

DEF43 = {
    "array": False,
    "code": 43,
    "encapsulate": "",
    "name": "vendor-encapsulated-options",
    "record-types": "",
    "space": "dhcp4",
    "type": "binary",
}
#: the answer for `{"code": 43, "csv-format": false, "data": "01040A000001"}` with no definition
ECHO43 = {
    "always-send": False,
    "code": 43,
    "csv-format": False,
    "data": "",
    "name": "vendor-encapsulated-options",
    "never-send": False,
    "space": "dhcp4",
}
KEPT43 = dict(ECHO43, data="01040A000001")
SUB43 = {
    "code": 1,
    "csv-format": True,
    "data": "7",
    "name": "serial",
    "space": "vendor-encapsulated-options-space",
}


def v4(*entries, defs=(), subnet=(), classes=()):
    section = {
        "option-data": list(copy.deepcopy(entries)),
        "option-def": list(copy.deepcopy(defs)),
        "client-classes": list(copy.deepcopy(classes)),
        "subnet4": [{"id": 1, "subnet": "10.0.0.0/24", "option-data": list(copy.deepcopy(subnet))}],
    }
    return section


def codes(running, candidate, family="v4"):
    return [(x.where, x.code) for x in opts.losses(running, candidate, family)]


class TestWhatWouldBeLost:
    def test_an_empty_holder_with_no_definition_and_no_sub_options(self):
        doc = v4(subnet=[ECHO43])
        assert codes(doc, doc) == [("subnet 1", 43)]

    def test_control_the_definition_makes_kea_report_it(self):
        doc = v4(subnet=[KEPT43], defs=[DEF43])
        assert codes(doc, doc) == []

    def test_control_a_sub_option_setup_answers_an_empty_holder_and_loses_nothing(self):
        """(Q291, RJ) Only while it is being written. Where the daemon already shows the option with no value there, its sub-options explain nothing: Kea serves bytes and sub-options together."""
        for doc in (v4(ECHO43, SUB43), v4(subnet=[ECHO43, SUB43])):
            assert codes(v4(), doc) == []
            assert len(codes(doc, doc)) == 1

    def test_global_sub_options_do_not_vouch_for_a_subnets_holder(self):
        """(Q289, NE) Kea sends the sub-options of the level the option is taken from: raw bytes at a subnet were lost beside global sub-options."""
        doc = v4(SUB43, subnet=[ECHO43])
        assert codes(doc, doc) == [("subnet 1", 43)]

    def test_sub_options_of_one_level_do_not_vouch_for_the_bytes_of_another(self):
        doc = v4(classes=[{"name": "ubnt", "option-data": [ECHO43]}], subnet=[ECHO43, SUB43])
        assert codes(doc, doc) == [("client class ubnt", 43), ("subnet 1", 43)]

    def test_a_definition_that_only_the_candidate_has_does_not_bring_the_bytes_back(self):
        running = v4(classes=[{"name": "ubnt", "option-data": [ECHO43]}], subnet=[ECHO43])
        candidate = v4(classes=[{"name": "ubnt", "option-data": [ECHO43]}], subnet=[KEPT43], defs=[DEF43])
        assert codes(running, candidate) == [("client class ubnt", 43)]

    def test_saving_or_deleting_the_one_entry_is_not_a_loss(self):
        running = v4(subnet=[ECHO43])
        assert codes(running, v4(subnet=[KEPT43], defs=[DEF43])) == []
        assert codes(running, v4()) == []

    def test_dhcpv6_bytes_of_a_holder_no_definition_is_taken_for(self):
        entry = {"code": 56, "csv-format": False, "data": "00010010" + "20010db8" * 4, "space": "dhcp6"}
        doc = {"option-data": [entry]}
        assert codes(doc, doc, "v6") == [("the global level", 56)]
        sub = {"code": 1, "data": "2001:db8::1", "space": "v6-ntp-server-suboptions"}
        kept = {"option-data": [dict(entry, data=""), sub]}
        assert codes({"option-data": []}, kept, "v6") == []
        assert codes(kept, kept, "v6") == [("the global level", 56)], "(Q291, RJ)"

    def test_control_an_option_that_holds_no_sub_options_is_left_alone(self):
        doc = v4({"code": 150, "csv-format": False, "data": "0A000001", "space": "dhcp4"})
        assert codes(doc, doc) == []


class TestTheWriters:
    def _holding(self, fake, doc):
        cfg = copy.deepcopy(fake.running)
        cfg.update({k: copy.deepcopy(val) for k, val in doc.items() if k in ("option-data", "option-def")})
        fake.set_running(cfg)

    def _apply(self, server):
        cfg, digest = api.read(server, "dhcp4", capture=False)
        candidate = copy.deepcopy(cfg)
        candidate["Dhcp4"]["valid-lifetime"] = 7200
        return api.apply(server, "dhcp4", candidate, digest, "a change", before_cfg=cfg)

    def test_apply_sends_nothing_and_says_which_value(self, fake, server):
        self._holding(fake, v4(ECHO43))
        res = self._apply(server)
        assert (res["ok"], res["code"]) == (False, "guard")
        assert "option 43 at the global level" in res["detail"] and "nothing was sent" in res["detail"]
        assert "config-set" not in fake.commands and "config-write" not in fake.commands

    def test_control_apply_goes_through_with_the_definition(self, fake, server):
        self._holding(fake, v4(KEPT43, defs=[DEF43]))
        assert self._apply(server)["ok"]
        assert "config-set" in fake.commands and "config-write" in fake.commands

    def test_the_change_set_refuses_at_its_plan(self, fake, server):
        self._holding(fake, v4(ECHO43))

        def mutate(cfg):
            out = copy.deepcopy(cfg)
            out["Dhcp4"]["valid-lifetime"] = 7200
            return out, "ok"

        result = cs.apply_change("dhcp4", mutate, "x", servers=[server])
        assert (result.status, result.last_code) == ("aborted", "guard")
        assert "nothing was written to any server" in " ".join(t for _k, t in result.lines)
        assert "config-test" not in fake.commands and "config-set" not in fake.commands


class TestCustomHexIsTheSameBytesInCapitals:
    MINE = {"Dhcp4": {"option-data": [{"code": 224, "csv-format": False, "data": "0a0b0c"}]}}
    KEAS = {"Dhcp4": {"option-data": [{"code": 224, "csv-format": False, "data": "0A0B0C"}]}}

    def test_the_walk_carries_it_in_both_directions(self):
        assert api.first_difference(self.KEAS, self.MINE) == ""
        assert api.first_difference(self.MINE, self.KEAS) == ""

    def test_control_text_is_still_compared_as_written(self):
        keas, mine = copy.deepcopy(self.KEAS), copy.deepcopy(self.MINE)
        keas["Dhcp4"]["option-data"][0]["csv-format"] = True
        mine["Dhcp4"]["option-data"][0]["csv-format"] = True
        assert api.first_difference(keas, mine) == "Dhcp4.option-data[0].data"

    def test_control_other_bytes_are_a_difference(self):
        other = {"Dhcp4": {"option-data": [{"code": 224, "csv-format": False, "data": "0A0B0D"}]}}
        assert api.first_difference(other, self.MINE) == "Dhcp4.option-data[0].data"


class TestACustomOptionsNameIsNotKept:
    MINE = {"Dhcp4": {"option-data": [{"code": 224, "name": "custom-224", "csv-format": False, "data": "0A"}]}}
    KEAS = {"Dhcp4": {"option-data": [{"code": 224, "csv-format": False, "data": "0A"}]}}

    def test_the_walk_carries_it(self):
        assert api.first_difference(self.KEAS, self.MINE) == ""

    def test_control_another_name_is_a_difference(self):
        named = {"Dhcp4": {"option-data": [dict(self.KEAS["Dhcp4"]["option-data"][0], name="x")]}}
        assert api.first_difference(named, self.MINE) == "Dhcp4.option-data[0].name"


class TestThePagesSayIt:
    @pytest.fixture
    def doc(self):
        return v4(subnet=[ECHO43])

    def test_the_options_page_row_and_the_subnet_card_row(self, doc):
        assert opts.options_at(doc, "subnet", 1)[0]["unreported"] is True
        assert opts.effective_options(doc, 1)[0]["unreported"] is True

    def test_control_a_reported_value_carries_no_mark(self):
        doc = v4(subnet=[KEPT43], defs=[DEF43])
        assert "unreported" not in opts.options_at(doc, "subnet", 1)[0]
        assert "unreported" not in opts.effective_options(doc, 1)[0]


class TestTheSwitchToLiveApi:
    @pytest.mark.parametrize("kept", [False, True], ids=["unreported", "control"])
    def test_it_writes_nothing_and_remembers_no_refusal(self, fake, server, monkeypatch, kept):
        from jen import config as jen_config

        monkeypatch.setattr(jen_config.app_config, "write_value", lambda *a, **k: None)
        monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal_for", lambda *a, **k: "")
        remembered = []
        monkeypatch.setattr(api, "remember_refusal", lambda *a, **k: remembered.append(a))
        cfg = copy.deepcopy(fake.running)
        cfg.update(v4(KEPT43, defs=[DEF43]) if kept else v4(ECHO43))
        cfg.pop("subnet4")
        cfg["subnet4"] = copy.deepcopy(fake.running["subnet4"])
        fake.set_running(cfg)
        res = switch.switch(
            dict(server, config_transport="off"),
            "api",
            consents={"consent_rendering", "consent_unauthenticated", "confirm_no_include"},
        )
        assert res["ok"] is kept, res
        assert ("config-write" in fake.commands) is kept and remembered == []
        if not kept:
            assert "option 43 at the global level" in res["line"] and ".;" not in res["line"], res["line"]

    def test_to_file_does_not_write_over_the_bytes_of_a_file_that_differs(self, fake, server, monkeypatch):
        """(Q289, D8) The switch goes through with the file as it is; 7.4.1 refused it, and that server had no way to File over SSH."""
        from jen import config as jen_config
        from jen.services import kea_host

        monkeypatch.setattr(jen_config.app_config, "write_value", lambda *a, **k: None)
        cfg = copy.deepcopy(fake.running)
        cfg["option-data"] = [copy.deepcopy(ECHO43)]
        fake.set_running(cfg)
        monkeypatch.setattr(
            kea_host, "read_config_versioned", lambda *a, **k: ({"Dhcp4": {"valid-lifetime": 1}}, "f" * 64)
        )
        monkeypatch.setattr(api, "file_proof", lambda *a, **k: {"ok": False, "how": "none", "why": "they differ"})
        res = switch.switch(dict(server, ssh_host="10.0.0.5"), "file", consents={"discard_file_edit"})
        assert res["ok"] and "option 43 at the global level" in res["line"], res
        assert "the file was taken as it is" in res["line"]
        assert "config-write" not in fake.commands

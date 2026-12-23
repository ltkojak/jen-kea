"""
tests/test_q283_trace6_pure.py
───────────────────────────────
Q283 (lane T) - jen.services.kea_log_trace6: Trace for a DHCPv6 client. Pure, no DB (`pytest --noconftest tests/test_q283_trace6_pure.py`).

The vectors are the MEASURED records of pass/q283/m6 (kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 on a veth pair in a private namespace), copied verbatim into
tests/vectors/q283_trace6/ (gzip): `<version>/level-<L>.log.gz` is the m6 excerpt of the exchanges of ten clients at each log level, `<version>/full-<L>.log.gz` the
daemon's whole log at INFO, 15, 45 and 55, and `<version>/steps-<L>.json.gz` the 67 packets the client sent with the reply each got. Nothing here is a hand-written
kea-dhcp6 line except where a test says so (a shared file, a cut tail).
"""

import gzip
import json
import re
from pathlib import Path

import pytest

from jen.services import kea_log_trace as klt4
from jen.services import kea_log_trace6 as t6

ROOT = Path(__file__).resolve().parent.parent
VEC = ROOT / "tests" / "vectors" / "q283_trace6"
VERSIONS = ("3.0.5", "3.2.1", "3.3.4")
LEVELS = ("INFO", "D00", "D15", "D30", "D45", "D55", "D99")
FULL_LEVELS = ("INFO", "D15", "D45", "D55")


def _lines(version, name):
    with gzip.open(VEC / version / f"{name}.log.gz", "rt", encoding="utf-8") as f:
        return f.read().split("\n")


def _steps(version, level):
    with gzip.open(VEC / version / f"steps-{level}.json.gz", "rt", encoding="utf-8") as f:
        return json.load(f)


def _kind(s):
    return s.replace("_", "-")


def _packets(lines):
    """{(duid hex, tid): [packet, ...]} of the kea-dhcp6 events that carry a label, as the trace groups them."""
    events = sorted((e for e in t6._read(lines) if e["labeled"]), key=lambda e: e["ts"])
    out = {}
    for g in t6.group_packets6(events):
        out.setdefault((g["duid"], g["tid"]), []).append(g)
    return out


class TestEveryMeasuredIdIsClassified:
    """The audit (D22): a new id in a future Kea fails here, loudly, instead of showing as a line this module never looked at."""

    @pytest.mark.parametrize("version", VERSIONS)
    @pytest.mark.parametrize("level", LEVELS)
    def test_no_labeled_dhcp6_or_alloc_engine_v6_line_is_left_unclassified(self, version, level):
        left = {}
        for e in t6._read(_lines(version, f"level-{level}")):
            if (e["id"].startswith(("DHCP6_", "ALLOC_ENGINE_V6_"))) and e["labeled"] and e["id"] not in t6.MESSAGES6:
                left[e["id"]] = e["raw"][:160]
        assert not left, f"kea-dhcp6 {version} at {level} logs ids that kea_log_trace6.MESSAGES6 does not list: {left}"

    @pytest.mark.parametrize("version", VERSIONS)
    @pytest.mark.parametrize("level", FULL_LEVELS)
    def test_the_whole_log_has_no_unclassified_client_line_either(self, version, level):
        left = {
            e["id"]
            for e in t6._read(_lines(version, f"full-{level}"))
            if e["id"].startswith(("DHCP6_", "ALLOC_ENGINE_V6_")) and e["labeled"] and e["id"] not in t6.MESSAGES6
        }
        assert not left, left

    def test_the_table_says_what_was_measured_for_every_id(self):
        """Severity, logger and the lowest level an id first appears at, over the three versions and the seven levels - the table is the record, not a guess."""
        seen = {}
        for version in VERSIONS:
            for level in LEVELS:
                rank = t6.LEVEL_RANK.get({"D00": "INFO", "D30": "D15", "D99": "D55"}.get(level, level))
                for e in t6._read(_lines(version, f"level-{level}")):
                    row = seen.setdefault(e["id"], {"sev": set(), "logger": set(), "rank": 9})
                    row["sev"].add(e["level"])
                    row["logger"].add(e["logger"])
                    row["rank"] = min(row["rank"], rank)
        for msg_id, (severity, _kind_tag, logger, first) in t6.MESSAGES6.items():
            if msg_id not in seen:
                continue  # produced by the DDNS cell, not by the exchange scenario (its sample is in ids6.json)
            assert seen[msg_id]["sev"] == {severity}, msg_id
            assert seen[msg_id]["logger"] == {logger}, msg_id
            assert seen[msg_id]["rank"] == t6.LEVEL_RANK[first], (msg_id, first)

    def test_ids6_json_agrees_with_the_table(self):
        doc = json.loads((VEC / "ids6.json").read_text(encoding="utf-8"))
        for entry in doc["ids"].values():
            for v6_id, measured in entry["measured"].items():
                if measured["first_level"] and any(measured["first_level"].values()):
                    row = t6.MESSAGES6[v6_id]
                    assert [row[0]] == measured["severity"], v6_id
                    assert [row[2]] == measured["logger"], v6_id
                else:
                    assert v6_id in t6.KNOWN_UNPARSED6 and v6_id not in t6.MESSAGES6, v6_id

    def test_three_fail_ids_are_info_in_kea_dhcp6(self):
        """F25: kea-dhcp4 has DEBUG and WARN here; kea-dhcp6 logs them at INFO."""
        for msg_id in (
            "DHCP6_RELEASE_NA_FAIL_WRONG_DUID",
            "DHCP6_DECLINE_FAIL_NO_LEASE",
            "DHCP6_DECLINE_FAIL_DUID_MISMATCH",
        ):
            assert t6.MESSAGES6[msg_id][0] == "INFO"

    def test_known_but_unproduced_ids_are_never_given_a_guessed_shape(self):
        line = "2026-12-22 17:00:00.000 DEBUG [kea-dhcp6.packets/1.2] DHCP6_PACKET_DROP_DUPLICATE duid=[00:03:00:01:02:83:06:00:00:01], [no hwaddr info], tid=0x1: a text nobody measured"
        (ev,) = t6.parse_lines6([line], duid="00030001028306000001")
        assert ev["kind"] == "unknown" and ev["summary"] == "a text nobody measured" and ev["ip"] == ""
        assert not set(t6.KNOWN_UNPARSED6) & set(t6.MESSAGES6)

    def test_there_is_no_nak_in_kea_dhcp6(self):
        """F18, F25: a refusal is a status code in a normal answer; no outcome of the table is the IPv4 `nak`."""
        assert "nak" not in {row[1] for row in t6.MESSAGES6.values()}
        assert not [i for i in t6.MESSAGES6 if "NAK" in i]


class TestEveryExchangeIsWhatWasSentAndAnswered:
    """The 67 packets of the scenario, each with the reply it got, against the packet Trace reconstructs from the daemon's whole log."""

    @pytest.mark.parametrize("version", VERSIONS)
    @pytest.mark.parametrize("level", FULL_LEVELS)
    def test_each_answered_packet_is_one_group_with_its_request_its_answer_and_its_leases(self, version, level):
        steps = _steps(version, level)
        assert len(steps) == 67
        packets = _packets(_lines(version, f"full-{level}"))
        checked = 0
        for s in steps:
            if s["reply"] is None:
                continue
            (g,) = packets[(t6.norm_duid(s["duid"]), s["tid"])]
            assert _kind(g["request"]) == s["sent"], (s["tid"], s["note"])
            assert _kind(g["reply"]) == s["reply"], (s["tid"], s["note"])
            assert g["answered"]
            if s["sent"] in ("SOLICIT", "REQUEST", "RENEW", "REBIND") and s["reply"] in ("ADVERTISE", "REPLY"):
                # a lease with a valid lifetime of 0 is Kea telling the client to stop using it, not a lease
                want = set()
                for ia in s["ias"]:
                    want |= {a["addr"] for a in ia["addrs"] if a["valid"]} | {
                        p["prefix"] for p in ia["prefixes"] if p["valid"]
                    }
                assert {a["ip"] for a in g["addresses"]} == want, (s["tid"], s["note"])
            checked += 1
        assert checked >= 50

    @pytest.mark.parametrize("version", VERSIONS)
    @pytest.mark.parametrize("level", FULL_LEVELS)
    def test_an_allocated_lease_says_the_lifetime_the_client_was_given(self, version, level):
        packets = _packets(_lines(version, f"full-{level}"))
        checked = 0
        for s in _steps(version, level):
            if s["reply"] != "REPLY" or s["sent"] not in ("REQUEST", "SOLICIT"):
                continue
            (g,) = packets[(t6.norm_duid(s["duid"]), s["tid"])]
            valid = {a["addr"]: a["valid"] for ia in s["ias"] for a in ia["addrs"]}
            valid.update({p["prefix"]: p["valid"] for ia in s["ias"] for p in ia["prefixes"]})
            for a in g["addresses"]:
                if a["what"] == "allocated":
                    assert a["lifetime"] == valid[a["ip"]], (s["tid"], a)
                    checked += 1
        assert checked >= 10

    @pytest.mark.parametrize("version", VERSIONS)
    @pytest.mark.parametrize("level", FULL_LEVELS)
    def test_a_packet_nobody_answered_has_no_answer_in_the_trace(self, version, level):
        packets = _packets(_lines(version, f"full-{level}"))
        for s in _steps(version, level):
            if s["reply"] is not None:
                continue
            for g in packets.get((t6.norm_duid(s["duid"]), s["tid"]), []):
                assert not g["answered"] and g["reply"] == "", (s["tid"], s["note"])

    @pytest.mark.parametrize("version", VERSIONS)
    def test_at_debuglevel_55_every_status_code_the_client_got_is_in_the_trace(self, version):
        packets = _packets(_lines(version, "full-D55"))
        seen = 0
        for s in _steps(version, "D55"):
            want = [ia["status"]["code"] for ia in s["ias"] if ia["status"]]
            if s["status"]:
                want.append(s["status"]["code"])
            if not want:
                continue
            (g,) = packets[(t6.norm_duid(s["duid"]), s["tid"])]
            assert sorted(x["code"] for x in g["status"]) == sorted(want), (s["tid"], s["note"])
            seen += 1
        assert seen >= 10

    @pytest.mark.parametrize("version", VERSIONS)
    def test_a_relayed_packet_names_its_relay_at_debuglevel_55(self, version):
        packets = _packets(_lines(version, "full-D55"))
        seen = 0
        for s in _steps(version, "D55"):
            if not s["relay"] or s["reply"] is None or "link" not in s["relay"]:
                continue
            (g,) = packets[(t6.norm_duid(s["duid"]), s["tid"])]
            assert g["relays"] and g["relays"][-1]["peer"] == s["relay"]["peer"], (s["tid"], s["note"])
            seen += 1
        assert seen >= 10

    @pytest.mark.parametrize("version", VERSIONS)
    def test_a_direct_packet_has_no_relay(self, version):
        packets = _packets(_lines(version, "full-D55"))
        for s in _steps(version, "D55"):
            if s["relay"] or s["reply"] is None:
                continue
            (g,) = packets[(t6.norm_duid(s["duid"]), s["tid"])]
            assert g["relays"] == [], (s["tid"], s["note"])


class TestARefusalIsNotShownAsACleanExchange:
    """F18, D24: at INFO nothing says why a client with no subnet got nothing. Trace says the level cannot show it."""

    def _group(self, version, level, client, sent):
        packets = _packets(_lines(version, f"full-{level}"))
        step = next(s for s in _steps(version, level) if s["client"] == client and s["sent"] == sent)
        (g,) = packets[(t6.norm_duid(step["duid"]), step["tid"])]
        return g

    @pytest.mark.parametrize("version", VERSIONS)
    @pytest.mark.parametrize("level", ("INFO", "D15", "D45"))
    def test_no_subnet_below_debuglevel_55_is_marked_as_a_level_that_cannot_show_it(self, version, level):
        g = self._group(version, level, "c9-no-subnet", "SOLICIT")
        assert g["answered"] and g["bare"] and g["outcome"] == "activity" and g["addresses"] == [] and g["status"] == []

    @pytest.mark.parametrize("version", VERSIONS)
    def test_no_subnet_at_debuglevel_55_is_a_refusal_with_its_status_code(self, version):
        g = self._group(version, "D55", "c9-no-subnet", "SOLICIT")
        assert not g["bare"] and g["outcome"] == "refused"
        assert [s["code"] for s in g["status"]] == [2]
        assert any(e["id"] == "DHCP6_SUBNET_SELECTION_FAILED" for e in g["events"])

    @pytest.mark.parametrize("version", VERSIONS)
    @pytest.mark.parametrize("level", FULL_LEVELS)
    def test_a_pool_with_nothing_free_is_a_refusal_already_at_info(self, version, level):
        g = self._group(version, level, "c8-exhausted", "SOLICIT")
        assert g["outcome"] == "refused" and not g["bare"]
        assert {e["id"] for e in g["events"]} >= {"ALLOC_ENGINE_V6_ALLOC_FAIL", "ALLOC_ENGINE_V6_ALLOC_FAIL_SUBNET"}
        assert all(e["level"] == "WARN" for e in g["events"] if e["id"].startswith("ALLOC_ENGINE_V6_ALLOC_FAIL"))

    def test_the_note_names_what_each_level_does_not_show(self):
        info = t6.visibility_note6([], 300)
        assert "INFO" in info and "debuglevel 45" in info and "55" in info and "no subnet" in info.lower()
        packets = _packets(_lines("3.3.4", "full-D45"))
        events45 = [e for g in sum(packets.values(), []) for e in g["events"]]
        assert "debuglevel 45 to 54" in t6.visibility_note6(
            events45, 300
        ) and "reason no subnet was found need debuglevel 55" in t6.visibility_note6(events45, 300)
        packets = _packets(_lines("3.3.4", "full-D55"))
        events55 = [e for g in sum(packets.values(), []) for e in g["events"]]
        assert "packet dump (debuglevel 55)" in t6.visibility_note6(events55, 300)


class TestTheClientIsKeyedByItsDuid:
    LLT = "00:01:00:01:2b:28:30:06:02:83:06:00:00:01"

    def test_the_lines_of_one_duid_and_nothing_else_are_the_trace(self):
        lines = _lines("3.0.5", "full-INFO")
        events = t6.parse_lines6(lines, duid=self.LLT)
        assert events and {e["duid"] for e in events} == {t6.norm_duid(self.LLT)}
        others = {e["duid"] for e in t6._read(lines) if e["labeled"] and e["duid"]} - {t6.norm_duid(self.LLT)}
        assert others, "the log holds other clients"

    @pytest.mark.parametrize(
        "spelling",
        (
            "00:01:00:01:2b:28:30:06:02:83:06:00:00:01",
            "00010001-2B28-3006-0283-060000 01".replace(" ", ""),
            "0001000 12b28300602830600000 1".replace(" ", ""),
        ),
    )
    def test_a_duid_is_compared_as_lowercase_hex_without_separators(self, spelling):
        assert t6.parse_lines6(_lines("3.0.5", "full-INFO"), duid=spelling) == t6.parse_lines6(
            _lines("3.0.5", "full-INFO"), duid=self.LLT
        )

    def test_the_mac_is_never_the_key(self):
        """F14: the label's MAC is on some lines of 3.3.4 and none of 3.0.5. A MAC alone finds nothing, on any version."""
        for version in VERSIONS:
            assert t6.parse_lines6(_lines(version, "full-D55"), mac="02:83:06:00:00:01") == []
            assert t6.parse_lines6(_lines(version, "full-D55")) == []

    @pytest.mark.parametrize("version", VERSIONS)
    def test_one_exchange_is_the_same_set_of_lines_whether_or_not_the_label_carries_a_mac(self, version):
        """On 3.3.4 the lines after the query is processed say `[hwtype=1 ...]` and the received/send lines say `[no hwaddr info]`: one packet, two label forms."""
        events = t6.parse_lines6(_lines(version, "full-D55"), duid=self.LLT)
        tids = {e["tid"] for e in events if e["id"] == "DHCP6_PACKET_RECEIVED"}
        grouped = t6.group_packets6(events)
        assert {g["tid"] for g in grouped if g["request"]} == tids
        for g in grouped:
            if g["request"]:
                assert {"DHCP6_PACKET_RECEIVED", "DHCP6_PACKET_SEND"} <= {e["id"] for e in g["events"]}, g["tid"]

    def test_an_ipv6_address_finds_the_duid_that_was_given_it(self):
        events = t6.parse_lines6(_lines("3.3.4", "full-INFO"), address="2001:db8:1::1000")
        assert t6.norm_duid(self.LLT) in {e["duid"] for e in events}
        assert any(e["id"] == "DHCP6_LEASE_ADVERT" and e["ip"] == "2001:db8:1::1000" for e in events)

    def test_a_delegated_prefix_is_found_by_an_address_inside_it(self):
        events = t6.parse_lines6(_lines("3.3.4", "full-INFO"), address="2001:db8:8000::1")
        assert any(e["id"] == "DHCP6_PD_LEASE_ADVERT" and e["ip"] == "2001:db8:8000::/56" for e in events)

    def test_the_address_a_packet_came_from_finds_a_client_with_no_lease(self):
        lines = _lines("3.3.4", "full-INFO")
        events = t6.parse_lines6(
            lines, address="fe80::83:6ff:fe00:10"
        )  # the stray client of the scenario, which declined an address it never had
        assert events and {e["id"] for e in events} >= {"DHCP6_PACKET_RECEIVED", "DHCP6_DECLINE_FAIL_NO_LEASE"}

    def test_nothing_asked_is_nothing_found(self):
        assert t6.parse_lines6(_lines("3.0.5", "full-INFO")) == []
        assert t6.parse_lines6(_lines("3.0.5", "full-INFO"), duid="not hex", address="not an address") == []

    def test_a_packet_that_did_not_parse_is_the_clients_only_when_the_address_names_it(self):
        lines = [x for x in _lines("3.3.4", "full-D15") if "DHCP6_PACKET_DROP_PARSE_FAIL" in x]
        assert lines and all("duid=[no info]" in x for x in lines)
        assert t6.parse_lines6(lines, duid=self.LLT) == []
        named = t6.parse_lines6(lines, address="fe80::83:6ff:fe00:d")
        assert (
            named
            and {e["id"] for e in named} == {"DHCP6_PACKET_DROP_PARSE_FAIL"}
            and all(e["duid"] == "" for e in named)
        )


class TestTheMultiLineMessages:
    def test_a_packet_dump_keeps_its_unindented_continuation_lines_and_reads_the_relays(self):
        lines = _lines("3.3.4", "full-D55")
        ev = next(e for e in t6._read(lines) if e["id"] == "DHCP6_QUERY_DATA" and e["tid"] == "0x283019")
        assert (
            "msg_type=SOLICIT (1), trans_id=0x283019," in ev["raw"]
            and "relay[0]: msg-type=12(RELAY_FORWARD)" in ev["raw"]
        )
        assert ev["relays"] == [{"link": "2001:db8:2::1", "peer": "fe80::283:6:5"}]
        assert "client link-local fe80::283:6:5" in ev["summary"]

    def test_a_direct_packet_dump_says_no_relay(self):
        ev = next(
            e for e in t6._read(_lines("3.3.4", "full-D55")) if e["id"] == "DHCP6_QUERY_DATA" and e["tid"] == "0x283003"
        )
        assert ev["relays"] == [] and "no relay" in ev["summary"]

    def test_the_line_after_a_dump_is_not_swallowed_by_it(self):
        events = t6._read(_lines("3.3.4", "full-D55"))
        for e in events:
            assert not any(_is_header(x) for x in e["body"]), e["id"]

    def test_the_label_that_does_not_open_the_text_is_still_read(self):
        """F15: `DHCP6_QUERY_LABEL received query: duid=...`, `ALLOC_ENGINE_V6_HR_ADDR_GRANTED reserved address X was assigned to client duid=...`."""
        events = t6._read(_lines("3.3.4", "full-INFO"))
        for msg_id in ("DHCP6_QUERY_LABEL", "ALLOC_ENGINE_V6_HR_ADDR_GRANTED", "DHCP6_DECLINE_LEASE"):
            ev = next(e for e in events if e["id"] == msg_id)
            assert ev["duid"] and ev["tid"].startswith("0x"), msg_id
        granted = next(e for e in events if e["id"] == "ALLOC_ENGINE_V6_HR_ADDR_GRANTED")
        assert granted["ip"] == "2001:db8:1::10" and granted["summary"] == "reservation granted: address 2001:db8:1::10"

    def test_a_tail_that_begins_inside_a_message_drops_the_stray_lines(self):
        lines = ["options:", "  type=00001, len=00010: 00:03:00:01:02:83:06:00:00:11"] + _lines("3.3.4", "full-INFO")[
            :8
        ]
        assert len(t6._read(lines)) == len([x for x in lines if t6._LINE_RE6.match(x)])

    def test_a_ddns_failure_has_no_label_and_is_attached_by_the_address_on_its_own_lines(self):
        failed = (VEC / "ddns_failed_3.0.5.log").read_text(encoding="utf-8").splitlines()
        lease = "2026-12-22 17:47:41.000 INFO  [kea-dhcp6.leases/1.2] DHCP6_LEASE_ALLOC duid=[00:03:00:01:02:83:06:00:00:0d], [no hwaddr info], tid=0x1: lease for address 2001:db8:1::1000 and iaid=1 has been allocated for 4000 seconds"
        mine = t6.parse_lines6([lease, *failed], duid="00030001028306 00000d".replace(" ", ""))
        assert [e["id"] for e in mine] == ["DHCP6_LEASE_ALLOC", "DHCP6_DDNS_REQUEST_SEND_FAILED"]
        assert (
            mine[1]["ip"] == "2001:db8:1::1000"
            and "q283m6-d1.example.org." in mine[1]["summary"]
            and mine[1]["level"] == "ERROR"
        )
        stranger = t6.parse_lines6(
            [lease.replace("2001:db8:1::1000", "2001:db8:1::2000"), *failed],
            duid="00030001028306 00000d".replace(" ", ""),
        )
        assert [e["id"] for e in stranger] == ["DHCP6_LEASE_ALLOC"], (
            "a failure for another client's address is not this client's"
        )


def _is_header(line):
    return bool(t6._ANY_HEADER_RE.match(line.strip()))


class TestTheTwoDaemonsShareOneFile:
    """F36, Q282 R6 and its twin: a kea-dhcp4 line is never an event of a DHCPv6 trace and a kea-dhcp6 line is never an event of an IPv4 trace."""

    DUID = "00:03:00:01:aa:bb:cc:dd:ee:01"
    MAC = "aa:bb:cc:dd:ee:01"
    L4 = f"2026-12-22 10:00:00.100 INFO  [kea-dhcp4.leases/9.1] DHCP4_LEASE_ALLOC [hwtype=1 {MAC}], cid=[01:{MAC}], tid=0x1a: lease 10.0.1.55 has been allocated for 3600 seconds"
    D4 = f"2026-12-22 10:00:00.200 DEBUG [kea-dhcp4.packets/9.1] DHCP4_QUERY_DATA [hwtype=1 {MAC}], cid=[01:{MAC}], tid=0x1a: packet details: local_address=10.0.1.1:67,"
    L6 = f"2026-12-22 10:00:00.300 INFO  [kea-dhcp6.leases/8.1] DHCP6_LEASE_ALLOC duid=[{DUID}], [no hwaddr info], tid=0x1b: lease for address 2001:db8::5 and iaid=1 has been allocated for 3600 seconds"
    D6 = f"2026-12-22 10:00:00.400 DEBUG [kea-dhcp6.packets/8.1] DHCP6_QUERY_DATA duid=[{DUID}], [no hwaddr info], tid=0x1b, packet details: local_address=[2001:db8::1]:0, remote_address=[2001:db8::5]:547,"

    def test_a_dhcp4_line_is_no_event_of_a_dhcpv6_trace(self):
        events = t6.parse_lines6([self.L4, self.D4, self.L6], duid=self.DUID)
        assert [e["id"] for e in events] == ["DHCP6_LEASE_ALLOC"]
        assert t6.count_lines6([self.L4, self.D4]) == 0
        assert t6.newest_ts6([self.L4]) is None

    def test_a_dhcp6_line_is_no_event_of_an_ipv4_trace_and_the_ipv4_reader_is_untouched(self):
        events = klt4.parse_lines([self.L4, self.L6, self.D6], self.MAC)
        assert [e["id"] for e in events] == ["DHCP4_LEASE_ALLOC"]
        assert not klt4._LINE_RE.match(self.L6) and not klt4._LINE_RE.match(self.D6)
        assert not t6._LINE_RE6.match(self.L4)

    def test_the_continuation_lines_of_the_other_daemons_message_are_not_this_ones(self):
        """A multi-line message is written whole (F36): the lines after a kea-dhcp4 header belong to it, never to the kea-dhcp6 message before it."""
        shared = [
            self.D6,
            "msg_type=SOLICIT (1), trans_id=0x1b,",
            "options:",
            self.D4,
            "msg_type=DISCOVER (1), op=1,",
            "options:",
            "  type=00001, len=00010: 00",
            self.L6,
        ]
        events = t6._read(shared)
        assert [e["id"] for e in events] == ["DHCP6_QUERY_DATA", "DHCP6_LEASE_ALLOC"]
        assert events[0]["body"] == ["msg_type=SOLICIT (1), trans_id=0x1b,", "options:"]

    def test_every_interleaving_of_two_daemons_gives_each_trace_only_its_own_lines(self):
        lines = _lines("3.0.5", "full-D55")
        v4 = [
            f"2026-12-22 17:27:{s:02d}.{s * 7 % 1000:03d} DEBUG [kea-dhcp4.packets/9.1] DHCP4_QUERY_DATA [hwtype=1 02:83:06:00:00:01], cid=[01:02:83:06:00:00:01], tid=0x{s:x}: packet details:\nmsg_type=DISCOVER (1), op=1,\noptions:\n  type=053, len=001: 1"
            for s in range(60)
        ]
        mixed = []
        for i, x in enumerate(lines):
            mixed.append(x)
            if i % 3 == 0 and v4:
                mixed.extend(v4.pop().split("\n"))
        mine = t6.parse_lines6(mixed, duid=TestTheClientIsKeyedByItsDuid.LLT)
        assert mine == t6.parse_lines6(lines, duid=TestTheClientIsKeyedByItsDuid.LLT)
        assert all(e["logger"].startswith("kea-dhcp6") and not e["id"].startswith("DHCP4_") for e in mine)
        assert klt4.parse_lines(mixed, "02:83:06:00:00:01")
        assert all(e["id"].startswith("DHCP4_") for e in klt4.parse_lines(mixed, "02:83:06:00:00:01"))

    def test_a_log_of_the_packaged_pattern_is_not_a_readable_log(self):
        """F11: stdout with `%-5p %m` has no timestamp and no bracket."""
        packaged = [
            "INFO  DHCP6_PACKET_RECEIVED duid=[00:03:00:01:aa:bb:cc:dd:ee:01], [no hwaddr info], tid=0x1: SOLICIT (type 1) received from fe80::1 to ff02::1:2 on interface eth0"
        ]
        assert t6.count_lines6(packaged) == 0 and t6.parse_lines6(packaged, duid=self.DUID) == []
        assert "no timestamp" in t6.unreadable_note6(1)


class TestWholeTree:
    def test_only_the_trace_module_and_explain_s_log_evidence_read_kea_dhcp6_message_ids(self):
        """Q283: the table of ids is `kea_log_trace6.MESSAGES6`. A second spelling of a kea-dhcp6 message id would be a second table (the definition-has-one-home rule): the whole tree
        under jen/ and plugins/ is searched, not a list of files. `kea_log_inputs.py` is lane X's Explain evidence and may read the same ids; it must then say so here."""
        pattern = re.compile(
            r"\b(?:ALLOC_ENGINE_V6_[A-Z_]+|DHCP6_(?:PACKET|LEASE|PD_|RELEASE|DECLINE|QUERY|RESPONSE|SUBNET|CLASS|PROCESS|ADD_|REQUIRED|UNKNOWN|RAPID)[A-Z_]*)\b"
        )
        allowed = {"jen/services/kea_log_trace6.py", "jen/services/kea_log_inputs.py"}
        found = {}
        for base in ("jen", "plugins"):
            for path in (ROOT / base).rglob("*.py"):
                hits = pattern.findall(path.read_text(encoding="utf-8", errors="replace"))
                if hits:
                    found[path.relative_to(ROOT).as_posix()] = len(hits)
        assert set(found) <= allowed, f"a second reader of kea-dhcp6 message ids: {sorted(set(found) - allowed)}"
        assert "jen/services/kea_log_trace6.py" in found

    def test_the_ipv4_line_regex_still_takes_dhcp4_only(self):
        assert "DHCP4_" in klt4._LINE_RE.pattern and "DHCP6_" not in klt4._LINE_RE.pattern

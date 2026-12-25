"""
tests/test_q283_problems6.py
─────────────────────────────
Q283 (D18, lane P) - the Problems inbox for DHCPv6: what kea-dhcp6's log names a client for (`kea_log_trace6.problem_events6`, on the
logs recorded from real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4: tests/vectors/q283_trace6/), the sweep's second pass per server and its two
lease kinds through the door, the rows' key (a DUID, never a MAC: migration 47), the alert, and - the part that matters - who sees a
DHCPv6 client's row: an account that may see its IPv6 subnet by the rule of Q280, never one whose IPv4 subnet has the same number.

The first classes are pure. In the others the log is a stand-in for `kea_host.tail_log` (the helper's tail needs a Kea host) and the alert
sender records; the tables, the settings, the SQL and the door's IPv6 readers (`lease6_page`, `reservations6`, on the test database's
own `lease6`, `hosts` and `ipv6_reservations`) are real.
"""

import ast
import gzip
import ipaddress
import pathlib
import re
from datetime import datetime, timedelta, timezone

import pytest

from jen import extensions
from jen.services import alerts, kea_host, kea_store
from jen.services import client_problems as cp
from jen.services import kea_log_trace as klt4
from jen.services import kea_log_trace6 as klt6

ROOT = pathlib.Path(__file__).resolve().parent.parent
VEC = ROOT / "tests" / "vectors" / "q283_trace6"
VERSIONS = ("3.0.5", "3.2.1", "3.3.4")

NOW = datetime(2026, 12, 22, 12, 0, 0)
D1 = "00030001028306000008"
D2 = "00030001028306000009"
D3 = "000100012b28300602830600000a"
LONGEST = "ab" * 130

SERVER_A = {"id": 1, "name": "kea-a", "ssh_host": "10.0.0.5"}
LOG4 = "/var/log/kea/kea-dhcp4.log"
LOG6 = "/var/log/kea/kea-dhcp6.log"

V4 = {1: {"name": "LAN-A", "cidr": "10.45.0.0/24"}, 2: {"name": "LAN-B", "cidr": "10.46.0.0/24"}}
# v6 10 is paired with v4 1; v6 2 has the NUMBER of v4 subnet 2 and is paired with v4 3, which nobody here has; v6 5 is unpaired
V6 = {
    10: {"name": "V6-TEN", "cidr": "2001:db8:a10::/64", "paired_subnet4_id": 1},
    2: {"name": "V6-TWO", "cidr": "2001:db8:a2::/64", "paired_subnet4_id": 3},
    5: {"name": "V6-FIVE", "cidr": "2001:db8:a5::/64", "paired_subnet4_id": None},
}


def colons(duid):
    return ":".join(duid[i : i + 2] for i in range(0, len(duid), 2))


def line6(second, msg_id, text, duid=D1, tid=None, level="INFO", logger="leases", minute=0, hour=11, lead=""):
    """One kea-dhcp6 line in the shape the recorded logs have: the label, then the message."""
    tid = tid or f"0x{minute:02x}{second:02x}"
    return (
        f"2026-12-22 {hour:02d}:{minute:02d}:{second:02d}.100 {level:<5} [kea-dhcp6.{logger}/316.126610751162048] {msg_id} "
        f"{lead}duid=[{colons(duid)}], [no hwaddr info], tid={tid}{text}"
    )


def refused(second, duid=D1, subnet="2001:db8:a10::/64", sid=10, **kw):
    return line6(
        second,
        "ALLOC_ENGINE_V6_ALLOC_FAIL_SUBNET",
        f": failed to allocate an IPv6 lease in the subnet {subnet}, subnet-id {sid}, shared network (none)",
        duid,
        level="WARN",
        logger="alloc-engine",
        **kw,
    )


def declined(second, ip="2001:db8:a10::1000", duid=D1, **kw):
    return line6(
        second,
        "DHCP6_DECLINE_LEASE",
        f" sent DECLINE for address {ip} and the server marked it as declined. The lease will be recovered in 86400 seconds.",
        duid,
        lead="Client ",
        **kw,
    )


def no_subnet(second, duid=D2, **kw):
    return line6(
        second,
        "DHCP6_SUBNET_SELECTION_FAILED",
        ": failed to select subnet for the client",
        duid,
        level="DEBUG",
        logger="packets",
        **kw,
    )


def allocated(second, ip, duid=D1, **kw):
    return line6(
        second,
        "DHCP6_LEASE_ALLOC",
        f": lease for address {ip} and iaid=17 has been allocated for 3600 seconds",
        duid,
        **kw,
    )


def nak4(second, mac="aa:bb:cc:dd:ee:83"):
    return (
        f"2026-12-22 11:00:{second:02d}.100 INFO  [kea-dhcp4.packets/1.1] DHCP4_PACKET_SEND [hwtype=1 {mac}], cid=[01:{mac}], "
        f"tid=0x{second:x}: trying to send packet DHCPNAK (type 6) from a:67 to b:67"
    )


def _recorded(version, level):
    with gzip.open(VEC / version / f"full-{level}.log.gz", "rt", encoding="utf-8") as f:
        return f.read().splitlines()


# ── what the log names a client for ─────────────────────────────────────────────────────────────────────────────────────────


class TestWhatKeaDhcp6sLogNamesAClientFor:
    @pytest.mark.parametrize("version", VERSIONS)
    def test_at_info_the_recorded_log_shows_the_declines_and_the_failed_allocations(self, version):
        events = klt6.problem_events6(_recorded(version, "INFO"))
        assert [(e["kind"], e["id"]) for e in events] == [
            ("decline", "DHCP6_DECLINE_LEASE"),
            ("refused", "ALLOC_ENGINE_V6_ALLOC_FAIL_SUBNET"),
            ("refused", "ALLOC_ENGINE_V6_ALLOC_FAIL_SUBNET"),
            ("decline", "DHCP6_DECLINE_FAIL_NO_LEASE"),
            ("decline", "DHCP6_DECLINE_FAIL_DUID_MISMATCH"),
        ]
        assert {e["kind"] for e in events} <= set(klt6.LOG_PROBLEM_KINDS6)

    @pytest.mark.parametrize("version", VERSIONS)
    def test_the_client_is_a_duid_in_lowercase_hex_and_the_address_is_the_lines_own(self, version):
        events = klt6.problem_events6(_recorded(version, "INFO"))
        first = events[0]
        assert first["duid"] == "000100012b28300602830600" + first["duid"][24:] and re.fullmatch(
            r"[0-9a-f]+", first["duid"]
        )
        assert first["ip"] == "2001:db8:1::1000" and "mac" not in first
        assert events[1]["duid"] == D1 and events[1]["ip"] == "" and events[1]["subnet_id"] == 3, (
            "the failed allocation names its subnet, an IPv6 subnet id, and no address"
        )

    @pytest.mark.parametrize("version", VERSIONS)
    def test_at_55_a_packet_is_one_event_whatever_number_of_lines_refuse_it(self, version):
        events = klt6.problem_events6(_recorded(version, "D55"))
        per_packet = {}
        for e in events:
            per_packet.setdefault((e["duid"], e["tid"]), []).append(e)
        for key, got in per_packet.items():
            # a client that SENDS the packet again (the same tid, seconds later: the recorded unicast Renew of 3.2.1 and 3.3.4) is told again; within one
            # packet there is one event and never two kinds
            assert len({e["kind"] for e in got}) == 1, (key, [e["id"] for e in got])
            stamps = [e["ts"] for e in got]
            assert all(
                (b - a).total_seconds() >= klt6.PACKET_GAP_SECONDS for a, b in zip(stamps, stamps[1:], strict=False)
            ), (
                key,
                stamps,
            )
        kinds = [e["kind"] for e in events]
        assert (
            kinds.count("subnet-selection-failed") == 5 and kinds.count("decline") == 3 and kinds.count("refused") == 5
        )
        assert "drop" in kinds

    @pytest.mark.parametrize("version", VERSIONS)
    def test_the_levels_only_add(self, version):
        """What INFO shows is still an event at every level above it: a server put at DEBUG does not lose a problem."""
        base = {(e["kind"], e["duid"], e["tid"]) for e in klt6.problem_events6(_recorded(version, "INFO"))}
        for level in ("D15", "D45", "D55"):
            seen = {(e["kind"], e["duid"], e["tid"]) for e in klt6.problem_events6(_recorded(version, level))}
            assert base <= seen, (level, base - seen)

    def test_a_refusal_that_is_several_lines_keeps_the_first_lines_words(self):
        lines = [
            refused(1, tid="0xa1"),
            line6(1, "DHCP6_LEASE_ADVERT_FAIL", ": failed to advertise a lease", tid="0xa1", level="DEBUG"),
            line6(
                1,
                "DHCP6_ADD_STATUS_CODE_FOR_IA",
                ': adding Status Code to IA with iaid=1: NoAddrsAvail(2) "Sorry, no address could be allocated."',
                tid="0xa1",
                level="DEBUG",
                logger="options",
            ),
        ]
        events = klt6.problem_events6(lines)
        assert len(events) == 1 and events[0]["kind"] == "refused" and events[0]["subnet_id"] == 10
        assert events[0]["detail"].startswith("no lease: nothing free in subnet 2001:db8:a10::/64")

    def test_a_status_code_of_success_is_not_a_problem(self):
        ok = line6(
            2,
            "DHCP6_ADD_GLOBAL_STATUS_CODE",
            ': adding Status Code to DHCPv6 packet: Success(0) "All addresses are on-link"',
            level="DEBUG",
            logger="options",
        )
        assert klt6.problem_events6([ok]) == []

    def test_a_packet_that_named_nobody_is_not_an_event(self):
        """`duid=[no info]` (a packet that did not parse, F15): there is no client to open a row for."""
        raw = (
            "2026-12-22 17:28:46.850 DEBUG [kea-dhcp6.bad-packets/316.126610751162048] DHCP6_PACKET_DROP_PARSE_FAIL duid=[no info], "
            "[no hwaddr info], tid=0x0: failed to parse packet from fe80::83:6ff:fe00:d to ff02::1:2, received over interface q283m6a"
        )
        assert klt6.problem_events6([raw]) == []

    def test_a_kea_dhcp4_line_is_never_an_event_here_and_a_kea_dhcp6_line_never_one_of_ipv4(self):
        both = [nak4(1), refused(2), declined(3)]
        assert [e["kind"] for e in klt6.problem_events6(both)] == ["refused", "decline"]
        assert [e["kind"] for e in klt4.problem_events(both)] == ["nak"]

    def test_a_failed_dns_update_goes_to_the_client_the_lines_before_it_gave_the_address(self):
        failure = (VEC / "ddns_failed_3.0.5.log").read_text(encoding="utf-8").splitlines()
        assert klt6.problem_events6(failure) == [], "no line before it gave the address to anybody: nobody to name"
        before = "2026-12-22 17:47:40.000 INFO  [kea-dhcp6.leases/447.1] DHCP6_LEASE_ALLOC " + (
            f"duid=[{colons(D3)}], [no hwaddr info], tid=0x1: lease for address 2001:db8:1::1000 and iaid=1 has been allocated for 1333 seconds"
        )
        events = klt6.problem_events6([before, *failure])
        assert [(e["kind"], e["duid"], e["ip"]) for e in events] == [("ddns-failed", D3, "2001:db8:1::1000")]
        assert "q283m6-d1.example.org." in events[0]["detail"]

    def test_the_subnet_kea_selected_for_the_packet_is_the_events_when_the_line_names_none(self):
        selected = line6(
            4,
            "DHCP6_SUBNET_SELECTED",
            ": the subnet with ID 10 was selected for client assignments",
            tid="0xb1",
            level="DEBUG",
            logger="packets",
        )
        events = klt6.problem_events6([selected, declined(4, tid="0xb1"), declined(9, tid="0xb2")])
        assert [e["subnet_id"] for e in events] == [10, None], "only for the very packet, never a later guess"

    def test_refused_stands_where_nak_does_and_the_rest_are_the_ipv4_kinds(self):
        assert "nak" not in klt6.LOG_PROBLEM_KINDS6 and "refused" not in klt4.LOG_PROBLEM_KINDS
        assert set(klt6.LOG_PROBLEM_KINDS6) - {"refused"} == set(klt4.LOG_PROBLEM_KINDS) - {"nak"}
        assert cp.KINDS6_ONLY == ("refused",)
        for kind in cp.kinds(True):
            assert cp.KIND_LABELS[kind] and cp.KIND_HELP[kind], kind
        assert cp.kinds(False) == cp.ALL_KINDS and "refused" not in cp.ALL_KINDS


# ── pure: the rows, the scope ────────────────────────────────────────────────────────────────────────────────────────────────


class TestThePureHalf:
    def test_collect_keys_a_dhcp6_event_by_its_duid(self):
        events = [
            {"ts": NOW, "kind": "refused", "duid": D1, "ip": "", "detail": "x", "subnet_id": 10},
            {"ts": NOW, "kind": "refused", "duid": D2, "ip": "", "detail": "y", "subnet_id": 10},
        ]
        groups, recent, _wm = cp.collect(events, None, now=NOW, client_of=lambda e: e["duid"])
        assert set(groups) == {("refused", D1, "", 10), ("refused", D2, "", 10)}
        assert recent == {("refused", D1, 10): 1, ("refused", D2, 10): 1}

    def test_a_declined_ipv6_lease_is_about_the_address_and_an_ended_one_is_not_a_problem(self):
        rows = [
            {"address": "2001:db8:a10::7", "state": 1, "expire": NOW + timedelta(hours=1), "subnet_id": 10},
            {"address": "2001:db8:a10::8", "state": 1, "expire": NOW - timedelta(seconds=1), "subnet_id": 10},
            {"address": "2001:db8:a10::9", "state": 0, "expire": NOW + timedelta(hours=1), "subnet_id": 10},
        ]
        got = cp.from_declined6(rows, NOW)
        assert [(p["kind"], p["duid"], p["ip"], p["subnet_id"]) for p in got] == [
            ("declined-lease", "", "2001:db8:a10::7", 10)
        ]

    def _reservation(self, duid=D1, subnet=10, entries=(("2001:db8:a10::50", 0, 128),), id_name="duid"):
        return {
            "id_name": id_name,
            "identifier_hex": duid.upper(),
            "subnet_id": subnet,
            "reservations": [{"address": a, "type": t, "prefix_len": n} for a, t, n in entries],
        }

    def _lease(self, address, duid, lease_type=0, expired=False, subnet=10):
        return {
            "address": address,
            "duid_hex": duid.upper(),
            "lease_type": lease_type,
            "expired": expired,
            "subnet_id": subnet,
        }

    def test_a_reservation_by_duid_whose_address_another_duid_holds_is_held(self):
        got = cp.from_held6([self._reservation()], [self._lease("2001:db8:a10::50", D2)])
        assert [(p["kind"], p["duid"], p["ip"], p["subnet_id"]) for p in got] == [
            ("reservation-held", D1, "2001:db8:a10::50", 10)
        ]
        assert f"DUID {D2}" in got[0]["detail"]

    def test_its_own_lease_an_ended_lease_and_a_prefix_of_the_same_address_are_not(self):
        r = self._reservation()
        assert cp.from_held6([r], [self._lease("2001:db8:a10::50", D1)]) == []
        assert cp.from_held6([r], [self._lease("2001:db8:a10::50", D2, expired=True)]) == []
        assert cp.from_held6([r], [self._lease("2001:db8:a10::50", D2, lease_type=2)]) == []

    def test_a_delegated_prefix_is_named_with_its_length_and_a_global_reservation_takes_the_leases_subnet(self):
        r = self._reservation(subnet=0, entries=(("2001:db8:d00::", 2, 56),))
        got = cp.from_held6([r], [self._lease("2001:db8:d00::", D2, lease_type=2, subnet=5)])
        assert [(p["ip"], p["subnet_id"]) for p in got] == [("2001:db8:d00::/56", 5)]

    def test_a_reservation_by_another_identifier_is_not_judged(self):
        r = self._reservation(id_name="hw-address", duid="aabbccddeeff")
        assert cp.from_held6([r], [self._lease("2001:db8:a10::50", D2)]) == []

    def test_who_a_row_is(self):
        assert cp.client_who("aa:bb:cc:dd:ee:01", None, "10.0.0.5") == "aa:bb:cc:dd:ee:01"
        assert cp.client_who("", D1, "2001:db8::1") == f"duid:{D1}"
        assert cp.client_who("", "", "2001:db8::1") == "2001:db8::1"
        assert cp.client_who("", None, "") == ""

    def test_a_dhcp6_client_is_one_entry_with_its_family_and_a_dhcp4_row_is_as_it_was(self):
        base = {"server_id": 1, "count": 1, "last_seen": NOW, "first_seen": NOW, "detail": "d"}
        rows = [
            {**base, "kind": "refused", "mac": "", "duid": D1, "ip": ""},
            {**base, "kind": "decline", "mac": "", "duid": D1, "ip": "2001:db8:a10::9"},
            {**base, "kind": "declined-lease", "mac": "", "duid": "", "ip": "2001:db8:a10::7", "server_id": 0},
            {**base, "kind": "nak", "mac": "aa:bb:cc:dd:ee:01", "duid": None, "ip": ""},
        ]
        by = {c["who"]: c for c in cp.group_by_client(rows)}
        assert set(by) == {f"duid:{D1}", "2001:db8:a10::7", "aa:bb:cc:dd:ee:01"}
        assert by[f"duid:{D1}"]["family"] == "v6" and by[f"duid:{D1}"]["duid"] == D1 and by[f"duid:{D1}"]["total"] == 2
        assert by[f"duid:{D1}"]["ip"] == "2001:db8:a10::9" and by[f"duid:{D1}"]["mac"] == ""
        assert by["2001:db8:a10::7"]["family"] == "v6" and by["2001:db8:a10::7"]["duid"] == ""
        assert by["aa:bb:cc:dd:ee:01"]["family"] == "v4" and by["aa:bb:cc:dd:ee:01"]["duid"] == ""

    def test_the_subnet_of_a_dhcp6_event_is_the_ipv6_subnet_its_address_is_in(self, monkeypatch):
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {**V6, 11: {"name": "inner", "cidr": "2001:db8:a10:0:8000::/65"}}
        )
        assert cp.event_subnet6("2001:db8:a10::1", None) == 10
        assert cp.event_subnet6("2001:db8:a10:0:8000::1", None) == 11, "the longer prefix"
        assert cp.event_subnet6("2001:db8:a5:0:100::/72", 10) == 5, "a delegated prefix, by its own address"
        assert cp.event_subnet6("2001:db8:ffff::1", 2) == 2, "in no subnet Jen knows: the one Kea selected"
        assert cp.event_subnet6("", None) is None and cp.event_subnet6("10.45.0.9", None) is None


class TestTheScopeClause:
    def test_with_ipv6_off_no_dhcp6_row_matches_for_anyone(self):
        assert cp.scope_clause(True, [], [10], False) == ("(p.duid IS NULL AND 1=1)", [])
        assert cp.scope_clause(False, [2, 1], [10], False) == ("(p.duid IS NULL AND p.subnet_id IN (%s,%s))", [1, 2])
        assert cp.scope_clause(False, [], [10], False) == ("(p.duid IS NULL AND 1=0)", [])

    def test_each_family_is_judged_on_its_own_numbering(self):
        clause, params = cp.scope_clause(False, [1, 2], [10], True)
        assert clause == (
            "((p.duid IS NULL AND p.subnet_id IN (%s,%s)) OR (p.duid IS NOT NULL AND p.subnet_id IN (%s)))"
        )
        assert params == [1, 2, 10]

    def test_an_account_with_no_ipv6_subnet_sees_no_dhcp6_row_and_one_with_every_subnet_sees_all(self):
        assert cp.scope_clause(False, [1], [], True) == (
            "((p.duid IS NULL AND p.subnet_id IN (%s)) OR (p.duid IS NOT NULL AND 1=0))",
            [1],
        )
        assert cp.scope_clause(True, [1], [], True) == (
            "((p.duid IS NULL AND 1=1) OR (p.duid IS NOT NULL AND 1=1))",
            [],
        )


# ── the whole tree: one way to read the table, one way to say who a row's client is ─────────────────────────────────────


def _calls(path, name):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and (
            (isinstance(n.func, ast.Attribute) and n.func.attr == name)
            or (isinstance(n.func, ast.Name) and n.func.id == name)
        )
    ]


class TestTheWholeTree:
    def test_every_reader_of_the_table_passes_the_scope_clause(self):
        """`fetch_open` is the only SELECT of rows for a reader (`tests/test_problems_generation_source.py` holds that nothing outside the module
        touches the table). Every function that calls it, anywhere under jen/ and plugins/, calls `scope_clause` too: a reader that built its own
        `p.subnet_id IN (...)` would compare an IPv6 subnet id with the caller's IPv4 subnets."""
        readers, unscoped = [], []
        for base in ("jen", "plugins"):
            for path in sorted((ROOT / base).rglob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for fn in ast.walk(tree):
                    if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    inside = {
                        (c.func.attr if isinstance(c.func, ast.Attribute) else getattr(c.func, "id", ""))
                        for c in ast.walk(fn)
                        if isinstance(c, ast.Call)
                    }
                    if "fetch_open" in inside:
                        where = f"{path.relative_to(ROOT).as_posix()}::{fn.name}"
                        readers.append(where)
                        if "scope_clause" not in inside:
                            unscoped.append(where)
        assert sorted(readers) == ["jen/routes/problems.py::problems_page", "jen/services/client_problems.py::widget"]
        assert unscoped == []

    def test_every_statement_that_names_a_client_names_both_of_its_columns(self):
        """A DHCPv6 row has `mac` '': a statement of the sweep that filtered by `mac=%s` alone would update every DHCPv6 client of the kind at once."""
        src = (ROOT / "jen" / "services" / "client_problems.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        texts = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
        by_mac = [t for t in texts if "client_problems" in t and "mac=%s" in t]
        assert len(by_mac) == 5, by_mac
        assert all("duid_key=%s" in t and "(duid IS NOT NULL) = %s" in t for t in by_mac)

    def test_the_inserts_write_the_duid_and_its_key_together(self):
        for sql in (cp._UPSERT_LOG, cp._UPSERT_LOG_BASELINE, cp._UPSERT_STATE):
            assert "mac, duid, duid_key, ip" in sql and "%s, COALESCE(%s, ''), %s" in sql

    def test_the_ipv6_leases_are_read_once_and_through_the_door(self):
        """One call of the door's `lease6_page` answers both lease kinds (`tests/test_q275.py` lists the function among the readers of the IPv6 tables,
        and its whole-tree test refuses SQL that names them outside the store)."""
        path = ROOT / "jen" / "services" / "client_problems.py"
        assert len(_calls(path, "lease6_page")) == 1 and len(_calls(path, "reservations6")) == 1
        assert not _calls(path, "kea6_db") and not _calls(path, "statements6")


# ── the sweep ────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _clean(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM client_problems")
        cur.execute(
            "DELETE FROM settings WHERE setting_key LIKE 'client\\_problems\\_%' AND setting_key NOT LIKE 'client\\_problem\\_threshold%'"
        )
        cur.execute("DELETE FROM lease6 WHERE subnet_id IN (10, 2, 5)")
        cur.execute("DELETE FROM ipv6_reservations")
        cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IS NOT NULL")
    db.commit()


def _set_ipv6(on):
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    set_global_setting("ipv6_enabled", "true" if on else "false")
    _invalidate_settings_cache()


@pytest.fixture
def stack(db, monkeypatch):
    """One SSH server whose two logs the test sets by path, a recorded alert sender, both subnet maps, IPv6 ON, clean tables."""
    from jen.services import log_tail

    logs = {LOG4: [], LOG6: []}
    calls = {"tail": [], "alerts": []}

    def fake_tail(server, path, lines=200, timeout=None, helper_only=False):
        calls["tail"].append((server["id"], path, lines, helper_only))
        value = logs[path]
        if isinstance(value, dict):
            return value
        return {"ok": True, "code": "ok", "lines": list(value), "via": "helper"}

    monkeypatch.setattr(kea_host, "tail_log", fake_tail)
    monkeypatch.setattr(
        log_tail, "path_for", lambda server, read=True, service="dhcp4": LOG6 if service == "dhcp6" else LOG4
    )
    monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(SERVER_A)])
    monkeypatch.setattr(extensions, "SUBNET_MAP", {k: dict(v) for k, v in V4.items()})
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
    monkeypatch.setattr(extensions, "CLIENT_PROBLEM_THRESHOLD", 3)
    monkeypatch.setattr(
        alerts,
        "send_alert",
        lambda alert_type, log_result=True, subnet_id=None, **kw: (
            calls["alerts"].append((alert_type, subnet_id, kw)) or [("telegram", True, "")]
        ),
    )
    _clean(db)
    _set_ipv6(True)
    yield logs, calls
    _set_ipv6(False)
    _clean(db)


def rows(db, where="1=1", params=()):
    with db.cursor() as cur:
        cur.execute(f"SELECT * FROM client_problems WHERE {where} ORDER BY kind, duid_key, mac, ip", params)  # nosec B608 - test helper
        return cur.fetchall()


def prime(logs):
    """A log's FIRST read sets its watermark and never alerts. Do that read with one ordinary line of each daemon."""
    logs[LOG4] = [nak4(1).replace("11:00", "10:00").replace("DHCPNAK (type 6)", "DHCPOFFER (type 2)")]
    logs[LOG6] = [allocated(1, "2001:db8:a10::1", duid=D3, hour=10)]
    cp.sweep(NOW - timedelta(minutes=10), servers=[SERVER_A])


class TestTheSweepReadsKeaDhcp6sLog:
    def test_a_dhcp6_client_has_one_row_per_kind_and_address_keyed_by_its_duid(self, db, stack):
        logs, calls = stack
        logs[LOG6] = [refused(1), refused(2), declined(3), declined(4, ip="2001:db8:a10::1001"), refused(5, duid=D2)]
        out = cp.sweep(NOW, servers=[SERVER_A])
        assert out["events"] == 5 and out["errors"] == [] and out["servers"] == 1
        got = {(r["kind"], r["mac"], r["duid"], r["duid_key"], r["ip"]): (r["count"], r["subnet_id"]) for r in rows(db)}
        assert got == {
            ("refused", "", D1, D1, ""): (2, 10),
            ("decline", "", D1, D1, "2001:db8:a10::1000"): (1, 10),
            ("decline", "", D1, D1, "2001:db8:a10::1001"): (1, 10),
            ("refused", "", D2, D2, ""): (1, 10),
        }
        assert calls["tail"] == [(1, LOG4, 1000, True), (1, LOG6, 1000, True)], (
            "each daemon's own file, the helper's bounded tail"
        )

    def test_two_clients_with_no_address_in_one_subnet_are_two_rows(self, db, stack):
        """The key before migration 47 was (server, generation, kind, mac, ip, subnet): two DUIDs, `mac` '' and no address, were ONE row."""
        logs, _c = stack
        logs[LOG6] = [no_subnet(1, duid=D1), no_subnet(2, duid=D2), no_subnet(3, duid=D3)]
        cp.sweep(NOW, servers=[SERVER_A])
        assert [(r["duid"], r["count"], r["subnet_id"]) for r in rows(db)] == sorted(
            [(D1, 1, None), (D2, 1, None), (D3, 1, None)]
        )

    def test_the_longest_duid_there_is_is_a_row_and_only_one(self, db, stack):
        logs, _c = stack
        logs[LOG6] = [refused(1, duid=LONGEST), refused(2, duid=LONGEST)]
        cp.sweep(NOW, servers=[SERVER_A])
        got = rows(db)
        assert len(got) == 1 and got[0]["duid"] == LONGEST and got[0]["count"] == 2

    def test_a_dhcp4_client_and_a_dhcp6_client_of_one_server_each_have_their_row(self, db, stack):
        logs, _c = stack
        logs[LOG4] = [nak4(1), nak4(2)]
        logs[LOG6] = [refused(1)]
        out = cp.sweep(NOW, servers=[SERVER_A])
        assert out["events"] == 3
        got = {(r["kind"], r["mac"], r["duid"]): r["count"] for r in rows(db)}
        assert got == {("nak", "aa:bb:cc:dd:ee:83", None): 2, ("refused", "", D1): 1}

    def test_one_file_that_holds_both_daemons_gives_each_family_its_own_rows(self, db, stack, monkeypatch):
        from jen.services import log_tail

        logs, _c = stack
        monkeypatch.setattr(log_tail, "path_for", lambda server, read=True, service="dhcp4": LOG4)
        logs[LOG4] = [nak4(1), refused(2), declined(3)]
        cp.sweep(NOW, servers=[SERVER_A])
        assert sorted((r["kind"], r["duid"] is None) for r in rows(db)) == [
            ("decline", False),
            ("nak", True),
            ("refused", False),
        ]

    def test_a_line_read_by_two_sweeps_is_one_event_and_each_log_has_its_own_mark(self, db, stack):
        logs, _c = stack
        logs[LOG4] = [nak4(50)]
        logs[LOG6] = [refused(1), refused(2)]
        cp.sweep(NOW, servers=[SERVER_A])
        logs[LOG6] = [refused(1), refused(2), refused(3)]
        out = cp.sweep(NOW + timedelta(minutes=5), servers=[SERVER_A])
        assert out["events"] == 1 and rows(db, "duid IS NOT NULL")[0]["count"] == 3
        assert cp._wm_get(1, True) == datetime(2026, 12, 22, 11, 0, 3, 100000)
        assert cp._wm_get(1) == datetime(2026, 12, 22, 11, 0, 50, 100000), "kea-dhcp4's mark is kea-dhcp4's newest line"
        assert rows(db, "duid IS NULL")[0]["count"] == 1

    def test_a_replaced_host_starts_the_kea_dhcp6_log_afresh_too(self, db, stack):
        logs, _c = stack
        logs[LOG6] = [refused(1)]
        cp.sweep(NOW, servers=[SERVER_A])
        assert cp._wm_get(1, True) is not None
        moved = {**SERVER_A, "ssh_host": "10.0.0.99"}
        assert cp._reset_if_endpoint_changed(moved, NOW) is True
        assert cp._wm_get(1, True) is None and cp._wm_get(1) is None
        assert rows(db)[0]["resolved_at"] == NOW, "and the old host's DHCPv6 rows are closed with the rest"

    def test_a_removed_servers_kea_dhcp6_mark_goes_with_the_rest(self, db, stack):
        with db.cursor() as cur:
            cp._wm_set_on(cur, 77, NOW, True)
            cp._wm_set_on(cur, 1, NOW, True)
        db.commit()
        assert cp._wm_get(77, True) == NOW
        cp._clear_orphan_server_keys()
        assert cp._wm_get(1, True) == NOW, "the mark of a server that is still there stays"
        assert cp._wm_get(77, True) is None and cp._SERVER_KEY_PREFIXES[-1] == "client_problems_ident:"

    def test_a_kea_dhcp6_that_logs_to_no_file_is_not_an_error_and_not_a_missed_read(self, db, stack):
        logs, _c = stack
        logs[LOG4] = [nak4(1)]
        logs[LOG6] = {"ok": False, "code": "missing"}
        out = cp.sweep(NOW, servers=[SERVER_A])
        assert out["errors"] == [] and out["servers"] == 1 and out["events"] == 1
        status = cp.read_status([SERVER_A])["servers"][0]
        assert status["misses"] == 0 and status["last_error"] == "" and status["last_path"] == LOG4

    def test_a_kea_dhcp6_log_that_cannot_be_read_is_said_and_kea_dhcp4s_status_is_untouched(self, db, stack):
        logs, _c = stack
        logs[LOG4] = [nak4(1)]
        logs[LOG6] = {"ok": False, "code": "denied"}
        out = cp.sweep(NOW, servers=[SERVER_A])
        assert out["errors"] == ["kea-a (kea-dhcp6): denied"] and out["servers"] == 1
        status = cp.read_status([SERVER_A])["servers"][0]
        assert status["misses"] == 0 and status["last_error"] == "" and status["last_path"] == LOG4
        assert [r["kind"] for r in rows(db)] == ["nak"]

    def test_a_dhcp4_log_that_cannot_be_read_does_not_stop_the_dhcp6_pass(self, db, stack):
        logs, _c = stack
        logs[LOG4] = {"ok": False, "code": "missing"}
        logs[LOG6] = [refused(1)]
        out = cp.sweep(NOW, servers=[SERVER_A])
        assert out["errors"] == ["kea-a: missing"] and [r["kind"] for r in rows(db)] == ["refused"]


class TestWithIpv6OffNothingOfItRuns:
    def test_the_kea_dhcp6_log_is_not_asked_for_and_no_ipv6_read_is_made(self, db, stack, monkeypatch):
        logs, calls = stack
        _set_ipv6(False)
        asked = []
        monkeypatch.setattr(kea_store, "lease6_page", lambda *a, **k: asked.append("lease6_page"))
        monkeypatch.setattr(kea_store, "reservations6", lambda *a, **k: asked.append("reservations6"))
        logs[LOG4] = [nak4(1)]
        logs[LOG6] = [refused(1)]
        out = cp.sweep(NOW, servers=[SERVER_A])
        assert calls["tail"] == [(1, LOG4, 1000, True)] and asked == []
        assert out["events"] == 1 and [r["duid"] for r in rows(db)] == [None]
        assert cp._wm_get(1, True) is None

    def test_a_dhcp4_row_is_written_as_it_always_was(self, db, stack):
        logs, _c = stack
        _set_ipv6(False)
        logs[LOG4] = [nak4(1)]
        cp.sweep(NOW, servers=[SERVER_A])
        r = rows(db)[0]
        assert (r["mac"], r["duid"], r["duid_key"], r["ip"], r["kind"]) == ("aa:bb:cc:dd:ee:83", None, "", "", "nak")


class TestTheAlertForADhcp6Client:
    def _three(self, logs, duid=D1, **kw):
        prime(logs)
        logs[LOG6] = [refused(1, duid=duid, **kw), refused(2, duid=duid, **kw), refused(3, duid=duid, **kw)]

    def test_it_names_the_duid_and_the_family_and_goes_by_the_paired_ipv4_subnet(self, db, stack):
        logs, calls = stack
        self._three(logs)
        out = cp.sweep(NOW, servers=[SERVER_A])
        assert out["alerts"] == 1 and len(calls["alerts"]) == 1
        alert_type, subnet_id, kw = calls["alerts"][0]
        assert alert_type == "client_problems" and subnet_id == 1, (
            "v6 subnet 10 is paired with v4 subnet 1: a channel's scope is IPv4 ids"
        )
        assert kw["mac"] == f"duid:{D1}" and kw["count"] == 3 and kw["investigate"] == f"/client?q=duid:{D1}"
        assert f"Client (DHCPv6): duid:{D1}" in kw["body"] and "kea-a (kea-dhcp6)" in kw["body"]
        assert "Request refused, 3 in the last hour" in kw["body"] and f"/client?q=duid:{D1}" in kw["body"]
        row = rows(db, "kind='refused'")[0]
        assert row["alerted_at"] == NOW and row["qualified_at"] is None

    def test_a_subnet_whose_number_is_an_ipv4_subnets_never_reaches_that_subnets_channel(self, db, stack):
        """v6 subnet 2 has the number of v4 subnet 2 and is paired with v4 subnet 3."""
        logs, calls = stack
        self._three(logs, subnet="2001:db8:a2::/64", sid=2)
        cp.sweep(NOW, servers=[SERVER_A])
        assert [a[1] for a in calls["alerts"]] == [3]

    def test_an_unpaired_subnet_is_for_a_channel_with_no_limit(self, db, stack):
        logs, calls = stack
        self._three(logs, subnet="2001:db8:a5::/64", sid=5)
        cp.sweep(NOW, servers=[SERVER_A])
        assert [a[1] for a in calls["alerts"]] == [None]

    def test_through_the_real_sender_a_scoped_channel_gets_only_its_paired_subnets_alert(self, db, stack, monkeypatch):
        """`send_alert` itself, with two channels: one limited to v4 subnet 2, one with no limit. Only the transport is a stand-in."""
        logs, _calls = stack
        monkeypatch.undo()
        sent = []
        monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(SERVER_A)])
        monkeypatch.setattr(extensions, "SUBNET_MAP", {k: dict(v) for k, v in V4.items()})
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
        monkeypatch.setattr(
            alerts,
            "get_active_channels",
            lambda: [
                {
                    "id": 1,
                    "channel_type": "webhook",
                    "alert_types": '["client_problems"]',
                    "subnet_scope": "[2]",
                    "config": "{}",
                },
                {
                    "id": 2,
                    "channel_type": "slack",
                    "alert_types": '["client_problems"]',
                    "subnet_scope": None,
                    "config": "{}",
                },
            ],
        )
        monkeypatch.setattr(alerts, "get_channel_config", lambda channel: {})
        monkeypatch.setattr(
            alerts,
            "_send_webhook_channel",
            lambda message, alert_type, config: sent.append(("scoped", message)) or True,
        )
        monkeypatch.setattr(
            alerts, "_send_slack_channel", lambda message, config: sent.append(("open", message)) or True
        )
        results = cp._send_alert(1, "refused", "", "", 2, 3, NOW, duid=D1)
        assert [r[0] for r in results] == ["slack"] and [who for who, _m in sent] == ["open"], (
            "the channel of v4 subnet 2 is not told about v6 subnet 2"
        )
        assert f"duid:{D1}" in sent[0][1] and "DHCPv6" in sent[0][1]
        sent.clear()
        results = cp._send_alert(1, "refused", "", "", 10, 3, NOW, duid=D1)
        assert [r[0] for r in results] == ["slack"], (
            "v6 10 is paired with v4 1, which is not the scoped channel's either"
        )


def _lease6(db, address, duid, subnet, state=0, lease_type=0, prefix_len=128, expire="2037-01-01 00:00:00"):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid, prefix_len, "
            "hostname, hwaddr, state) VALUES (%s, %s, 3600, %s, %s, 1800, %s, 1, %s, '', NULL, %s)",
            (
                ipaddress.IPv6Address(address).packed,
                bytes.fromhex(duid) if duid else b"\x00",
                expire,
                subnet,
                lease_type,
                prefix_len,
                state,
            ),
        )
    db.commit()


def _reservation6(db, subnet, duid, entries):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id, hostname) VALUES (%s, 1, %s, 'q283p')",
            (bytes.fromhex(duid), subnet),
        )
        host_id = cur.lastrowid
        for address, plen, kind in entries:
            cur.execute(
                "INSERT INTO ipv6_reservations (address, prefix_len, type, dhcp6_iaid, host_id) VALUES (%s, %s, %s, 1, %s)",
                (ipaddress.IPv6Address(address).packed, plen, kind, host_id),
            )
    db.commit()


class TestTheTwoLeaseKindsForIpv6:
    """Nothing of the door is stood in here: `lease6_page` and `reservations6` read the test database's own `lease6`, `hosts` and `ipv6_reservations`."""

    def _now(self):
        return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)

    def test_a_declined_ipv6_lease_is_a_row_about_the_address_and_is_resolved_when_it_is_gone(self, db, stack):
        _lease6(db, "2001:db8:a10::d1", "", 10, state=1)
        now = self._now()
        out = cp.sweep(now, servers=[])
        assert out["errors"] == [] and out["state_rows"] == 1
        r = rows(db)[0]
        assert (r["kind"], r["mac"], r["duid"], r["duid_key"], r["ip"], r["subnet_id"], r["server_id"]) == (
            "declined-lease", "", "", "", "2001:db8:a10::d1", 10, 0,
        )  # fmt: skip
        assert r["resolved_at"] is None
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease6 WHERE subnet_id=10")
        db.commit()
        later = now + timedelta(minutes=5)
        cp.sweep(later, servers=[])
        assert rows(db)[0]["resolved_at"] == later

    def test_a_reservation_whose_address_another_duid_holds_is_a_row_about_the_reserved_client(self, db, stack):
        _reservation6(db, 10, D1, [("2001:db8:a10::50", 128, 0)])
        _lease6(db, "2001:db8:a10::50", D2, 10)
        now = self._now()
        out = cp.sweep(now, servers=[])
        assert out["errors"] == [] and out["state_rows"] == 1
        r = rows(db)[0]
        assert (r["kind"], r["duid"], r["ip"], r["subnet_id"]) == ("reservation-held", D1, "2001:db8:a10::50", 10)
        assert f"DUID {D2}" in r["detail"]

    def test_the_reserved_clients_own_lease_is_no_problem(self, db, stack):
        _reservation6(db, 10, D1, [("2001:db8:a10::50", 128, 0)])
        _lease6(db, "2001:db8:a10::50", D1, 10)
        assert cp.sweep(self._now(), servers=[])["state_rows"] == 0 and not rows(db)

    def test_each_familys_pass_resolves_its_own_rows_only(self, db, stack):
        """An IPv4 declined-lease row that is gone is resolved by the IPv4 statement; the IPv6 row whose lease is still there stays open, and conversely."""
        now = self._now()
        _lease6(db, "2001:db8:a10::d1", "", 10, state=1)
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO client_problems (server_id, kind, mac, ip, subnet_id, scope_key, first_seen, last_seen) "
                "VALUES (0, 'declined-lease', '', '10.45.0.99', 1, 1, %s, %s)",
                (now - timedelta(minutes=5), now - timedelta(minutes=5)),
            )
        db.commit()
        cp.sweep(now, servers=[])
        by = {r["ip"]: r for r in rows(db)}
        assert by["10.45.0.99"]["resolved_at"] == now and by["2001:db8:a10::d1"]["resolved_at"] is None

    def test_a_lease_read_that_is_refused_opens_nothing_and_resolves_nothing(self, db, stack, monkeypatch):
        now = self._now()
        _lease6(db, "2001:db8:a10::d1", "", 10, state=1)
        cp.sweep(now, servers=[])

        def refuse(*a, **k):
            raise kea_store.StoreUnavailable("kea-dhcp6 did not answer")

        monkeypatch.setattr(kea_store, "lease6_page", refuse)
        out = cp.sweep(now + timedelta(minutes=5), servers=[])
        assert out["errors"] == ["IPv6 leases: StoreUnavailable"]
        assert rows(db)[0]["resolved_at"] is None, "not read is not gone"

    def test_reservations_that_could_not_be_read_leave_held_by_another_as_it_was(self, db, stack, monkeypatch):
        now = self._now()
        _reservation6(db, 10, D1, [("2001:db8:a10::50", 128, 0)])
        _lease6(db, "2001:db8:a10::50", D2, 10)
        _lease6(db, "2001:db8:a10::d1", "", 10, state=1)
        cp.sweep(now, servers=[])
        assert len(rows(db)) == 2

        def refuse(*a, **k):
            raise kea_store.StoreUnavailable("the file's reservations were not read")

        monkeypatch.setattr(kea_store, "reservations6", refuse)
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease6 WHERE subnet_id=10")
        db.commit()
        later = now + timedelta(minutes=5)
        out = cp.sweep(later, servers=[])
        assert out["errors"] == []
        by = {r["kind"]: r for r in rows(db)}
        assert by["declined-lease"]["resolved_at"] == later and by["reservation-held"]["resolved_at"] is None


# ── who sees a DHCPv6 client's row ──────────────────────────────────────────────────────────────────────────────────────────

D_TEN = "0003000102830600aa10"
D_TWO = "0003000102830600aa02"
D_FIVE = "0003000102830600aa05"
D_NONE = "0003000102830600aa00"
IP_TEN = "2001:db8:a10::77"
IP_TWO = "2001:db8:a2::77"
MAC_B = "aa:bb:cc:dd:ee:b2"


def _fresh():
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


@pytest.fixture
def inbox(db, monkeypatch):
    """A DHCPv6 row in v6 subnet 10 (paired with v4 1), one in v6 subnet 2 (the NUMBER of v4 subnet 2, paired with v4 3), one in the unpaired v6 5, one
    with no subnet, a declined IPv6 lease in v6 2, and a DHCPv4 row in v4 subnet 2."""
    monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(SERVER_A)])
    monkeypatch.setattr(extensions, "SUBNET_MAP", {k: dict(v) for k, v in V4.items()})
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
    now = _fresh()
    seen = now - timedelta(minutes=5)
    with db.cursor() as cur:
        cur.execute("DELETE FROM client_problems")
        for kind, mac, duid, ip, subnet, server in (
            ("refused", "", D_TEN, "", 10, 1),
            ("decline", "", D_TEN, IP_TEN, 10, 1),
            ("refused", "", D_TWO, "", 2, 1),
            ("refused", "", D_FIVE, "", 5, 1),
            ("subnet-selection-failed", "", D_NONE, "", None, 1),
            ("declined-lease", "", "", IP_TWO, 2, 0),
            ("nak", MAC_B, None, "", 2, 1),
        ):
            cur.execute(
                "INSERT INTO client_problems (server_id, kind, mac, duid, duid_key, ip, subnet_id, scope_key, first_seen, last_seen, `count`, detail) "
                "VALUES (%s, %s, %s, %s, COALESCE(%s, ''), %s, %s, COALESCE(%s, -1), %s, %s, 1, 'detail')",
                (server, kind, mac, duid, duid, ip, subnet, subnet, seen, seen),
            )
    db.commit()
    _set_ipv6(True)
    made = []
    yield made
    _set_ipv6(False)
    with db.cursor() as cur:
        cur.execute("DELETE FROM client_problems")
        for name in made:
            cur.execute("DELETE FROM users WHERE username=%s", (name,))
    db.commit()


def _sign_in(client, db, made, name, scope, own6=None, role="viewer"):
    import json

    from jen.models.user import hash_password

    name = f"_q283p_{name}"
    made.append(name)
    stored4 = json.dumps(scope)
    stored6 = None if own6 is None else json.dumps(own6)
    with db.cursor() as cur:
        cur.execute("DELETE FROM users WHERE username=%s", (name,))
        cur.execute(
            "INSERT INTO users (username, password, role, subnet_access, subnet6_access) VALUES (%s, %s, %s, %s, %s)",
            (name, hash_password("testpass123"), role, stored4, stored6),
        )
        uid = cur.lastrowid
    db.commit()
    with client.session_transaction() as sess:
        sess["_user_cache"] = {
            "id": uid,
            "username": name,
            "role": role,
            "session_timeout": None,
            "subnet_access": stored4,
            "subnet6_access": stored6,
        }
        sess["_user_id"] = str(uid)
        sess["_fresh"] = True
        stamp = datetime.now(timezone.utc).isoformat()
        sess["last_active"] = stamp
        sess["auth_at"] = stamp
    return client


def _page(client, query=""):
    r = client.get("/problems" + query)
    assert r.status_code == 200
    return r.data.decode()


def _widget(client):
    return client.get("/api/dashboard/catalog-data?widgets=problems").get_json()["problems"]


class TestThePageShowsADhcp6Client:
    def test_the_row_names_the_duid_and_the_address_and_carries_the_investigate_link(self, logged_in_client, inbox):
        body = _page(logged_in_client)
        assert f'<span class="muted">DUID</span> {D_TEN}' in body and IP_TEN in body
        # Q284 (T5): the rows of this inbox are clients with no lease and no reservation, so the row's own buttons are Trace and Explain by the DUID and
        # there is no Investigate link (tests/test_q284_trace_problems.py has the row WITH a lease, which keeps the macro's link)
        assert "/client?q=" not in body
        assert (
            f'href="/tools/trace?duid={D_TEN}&amp;server=1"' in body and f'href="/tools/explain?duid={D_TEN}"' in body
        )
        assert f'href="/tools/trace?duid={IP_TWO.replace(":", "%3A")}"' in body, (
            "a row about an address alone is its address"
        )
        assert "Request refused" in body and '<option value="refused"' in body
        assert "shown by its DUID" in body, "the page says how a DHCPv6 client is read"

    def test_an_account_with_every_subnet_sees_every_row_of_both_families(self, logged_in_client, inbox):
        body = _page(logged_in_client)
        for needle in (D_TEN, D_TWO, D_FIVE, D_NONE, IP_TWO, MAC_B):
            assert needle in body, needle
        assert _widget(logged_in_client)["total"] == 6

    def test_the_one_line_answer_is_offered_for_a_dhcp4_row_only(self, logged_in_client, inbox):
        body = _page(logged_in_client)
        assert (
            body.count('hx-get="/problems/answer?q=') == 1 and f"/problems/answer?q={MAC_B.replace(':', '%3A')}" in body
        )

    def test_the_kind_filter_takes_refused_and_lists_those_rows(self, logged_in_client, inbox):
        body = _page(logged_in_client, "?kind=refused")
        assert D_TEN in body and D_TWO in body and MAC_B not in body and D_NONE not in body


class TestWhoSeesADhcp6Row:
    """The restricted accounts. Both hold IPv4 subnets 1 and 2; IPv6 subnet 2 is NOT theirs (it is paired with IPv4 subnet 3)."""

    def test_a_restricted_account_sees_the_row_of_its_paired_ipv6_subnet_and_no_hidden_one(self, client, db, inbox):
        _sign_in(client, db, inbox, "a", [1, 2])
        body = _page(client)
        assert D_TEN in body and IP_TEN in body and MAC_B in body
        for hidden in (D_TWO, D_FIVE, D_NONE, IP_TWO, "V6-TWO", "V6-FIVE"):
            assert hidden not in body, f"{hidden}: a row in an IPv6 subnet the account cannot see, or in none"

    def test_the_hidden_rows_are_not_counted_either(self, client, db, inbox):
        _sign_in(client, db, inbox, "b", [1, 2])
        body = _page(client)
        assert "Request refused (1)" in body, "one client of this kind for this account, not three"
        assert "Declined lease (" not in body and "No subnet matched (" not in body
        out = _widget(client)
        assert out["total"] == 2 and sorted(t["who"] for t in out["top"]) == sorted([f"duid:{D_TEN}", MAC_B])
        assert out["counts"] == {"Request refused": 1, "Declined an address": 1, "NAK": 1}

    def test_the_kind_and_server_filters_do_not_widen_it(self, client, db, inbox):
        _sign_in(client, db, inbox, "c", [1, 2])
        for query in (
            "?kind=refused",
            "?server=1",
            "?server=0",
            "?kind=declined-lease",
            "?kind=subnet-selection-failed",
        ):
            body = _page(client, query)
            for hidden in (D_TWO, D_FIVE, D_NONE, IP_TWO):
                assert hidden not in body, (query, hidden)

    def test_an_ipv4_subnet_of_the_same_number_admits_no_ipv6_row(self, client, db, inbox):
        """IPv4 subnet 2 alone: before `scope_clause`, `p.subnet_id IN (2)` matched the rows of IPv6 subnet 2."""
        _sign_in(client, db, inbox, "d", [2])
        body = _page(client)
        assert MAC_B in body
        for hidden in (D_TWO, IP_TWO, D_TEN, D_FIVE, D_NONE):
            assert hidden not in body, hidden
        assert _widget(client)["total"] == 1

    def test_an_ipv6_subnet_given_by_its_own_id_is_seen(self, client, db, inbox):
        _sign_in(client, db, inbox, "e", [1], own6=[2, 5])
        body = _page(client)
        for shown in (D_TEN, D_TWO, D_FIVE, IP_TWO):
            assert shown in body, shown
        assert D_NONE not in body and MAC_B not in body, (
            "no subnet is for an account with every subnet; v4 subnet 2 is not this account's"
        )

    def test_an_account_with_no_subnet_sees_nothing(self, client, db, inbox):
        _sign_in(client, db, inbox, "f", [])
        body = _page(client)
        for hidden in (D_TEN, D_TWO, D_FIVE, D_NONE, IP_TWO, MAC_B):
            assert hidden not in body
        assert _widget(client) == {"hours": 1, "total": 0, "counts": {}, "top": []}


class TestWithIpv6OffNoDhcp6RowIsShown:
    def test_not_to_an_account_with_every_subnet_and_the_kind_is_not_offered(self, logged_in_client, inbox):
        _set_ipv6(False)
        body = _page(logged_in_client)
        assert MAC_B in body
        for hidden in (
            D_TEN,
            D_TWO,
            D_FIVE,
            D_NONE,
            IP_TWO,
            "Request refused",
            '<option value="refused"',
            "shown by its DUID",
        ):
            assert hidden not in body, hidden
        assert _page(logged_in_client, "?kind=refused").count(MAC_B) >= 1, "an unknown kind is no filter, as before"
        assert _widget(logged_in_client)["total"] == 1

    def test_nor_to_a_restricted_one(self, client, db, inbox):
        _set_ipv6(False)
        _sign_in(client, db, inbox, "g", [1, 2], own6=[2])
        body = _page(client)
        assert MAC_B in body and D_TEN not in body and D_TWO not in body

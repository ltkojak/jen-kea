"""
tests/test_q276_engine.py
─────────────────────────
Q276 (a step toward 7.4.0-beta.1) - Kea's IPv6 leases through the door, on both engines.

  TestTheStandInAnswersAsKeaDoes   the stand-in kea-dhcp6 these tests use answers what a real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 was recorded
                                   answering (`tests/vectors/lease6_replies.json`), and Jen reads every recorded lease
  TestWhichEngine                  `engine6()` is a function of `jen.config`
  TestTheDoor                      a scope is required, and what the door refuses before it reads
  TestFromKeaDhcp6                 the reads and the release of `api_engine6`, against the stand-in
  TestAReadThatCouldNotBeMade      every fault is an error with a sentence, never an empty answer
  TestOneModuleSendsLease6         whole tree: `lease6-` commands are written in `api_engine6.py` alone, and `lease6-get-all` nowhere
  TestBothEnginesAnswerTheSame     (database) one seeded `lease6` table read by the SQL engine and, through the stand-in, by `api_engine6`:
                                   the same answer for every query, scope, sort and page
  TestReleaseOnKeasDatabase        (database) the SQL engine's release
"""

import ast
import datetime
import ipaddress
import itertools
import json
import pathlib
import time

import pytest

from jen import extensions
from jen.services import kea as kea_svc
from jen.services import kea_store
from jen.services.kea_store import api_engine6, sql_engine
from jen.services.kea_store import lease6 as rows6
from jen.services.kea_store.model import INFINITE_LIFETIME, Lease6Query, NotOnThisStore, Scope, StoreUnavailable
from tests._kea_leases6_standin import Kea6InMemory, Kea6WithLeases, lease6

ROOT = pathlib.Path(__file__).resolve().parent.parent
RECORDED = json.loads((ROOT / "tests/vectors/lease6_replies.json").read_text(encoding="utf-8"))
NOW = int(time.time())
SERVER = {"id": 1, "name": "kea-one"}
OTHER = {"id": 2, "name": "kea-two"}
EVERY = Scope.ALL
ONE = Scope.of([1])
NONE = Scope.of([])

DUID_A = "00:03:00:01:02:76:00:00:00:0a"
DUID_B = "00:01:00:01:2b:00:00:00:02:76:00:00:00:0b"
DUID_C = "00:02:00:00:ab:11:02:76"

#: twelve leases over two subnets: addresses and prefixes, current, past their end, declined, never expiring, no hostname, one client in both
LEASES = [
    lease6("2001:db8:276::10", DUID_A, 1, "alpha.example.org", iaid=10, cltt=NOW - 100, valid_lft=7200),
    lease6("2001:db8:276::11", DUID_B, 1, "Bravo", iaid=11, cltt=NOW - 6400, valid_lft=86400),
    lease6(
        "2001:db8:276::12", DUID_C, 1, "printer_hall", iaid=12, cltt=NOW - 3000, valid_lft=3600
    ),  # ends within the hour
    lease6(
        "2001:db8:276::13", DUID_C, 1, "charlie", iaid=13, cltt=NOW - 4200, valid_lft=3600
    ),  # past its end, still state 0
    lease6("2001:db8:276::14", DUID_C, 1, "delta", iaid=14, state=1, cltt=NOW - 1000, valid_lft=86400),  # declined
    lease6("2001:db8:276::15", DUID_C, 1, "", iaid=15, cltt=NOW - 600, valid_lft=7200, mac="02:76:00:00:00:15"),
    lease6(
        "2001:db8:276:8100::",
        DUID_A,
        1,
        "alpha.example.org",
        kind="IA_PD",
        prefix_len=56,
        iaid=20,
        cltt=NOW - 50,
        valid_lft=7200,
    ),
    lease6(
        "2001:db8:276:8200::", DUID_B, 1, "", kind="IA_PD", prefix_len=56, iaid=21, cltt=NOW - 9000, valid_lft=3600
    ),  # past its end
    lease6("2001:db8:277::10", DUID_A, 2, "alpha.example.org", iaid=30, cltt=NOW - 200, valid_lft=7200),
    lease6(
        "2001:db8:277::11", DUID_C, 2, "bootp", iaid=31, cltt=NOW - 500000, valid_lft=INFINITE_LIFETIME
    ),  # never expires
    lease6("2001:db8:277::12", DUID_C, 2, "zulu", iaid=32, cltt=NOW - 3300, valid_lft=3600),  # ends within the hour
    lease6(
        "2001:db8:277:8100::", DUID_C, 2, "zulu", kind="IA_PD", prefix_len=60, iaid=33, cltt=NOW - 10, valid_lft=7200
    ),
]


def _on_kea(monkeypatch, found, servers=(SERVER,)):
    """IPv6 leases are read from kea-dhcp6: no database for IPv6, the stand-in in place of `kea_command`, a server to ask, a held clock."""
    monkeypatch.setattr(kea_svc, "kea_command", found)
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: servers[0])
    monkeypatch.setattr(extensions, "KEA_SERVERS", list(servers))
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
    monkeypatch.setattr(api_engine6, "_now", lambda: NOW + 1)
    api_engine6.SNAPSHOT6.drop()


@pytest.fixture
def kea(monkeypatch):
    found = Kea6InMemory(LEASES)
    _on_kea(monkeypatch, found)
    yield found
    api_engine6.SNAPSHOT6.drop()


def _addresses(page) -> list:
    return [row["address"] for row in page.rows]


class TestTheStandInAnswersAsKeaDoes:
    def _recorded(self, version, command, arguments=None):
        return [
            entry
            for entry in RECORDED
            if entry["kea"] == version
            and entry["command"] == command
            and (arguments is None or entry["arguments"] == arguments)
        ]

    @pytest.mark.parametrize("version", ["3.0.5", "3.2.1", "3.3.4"])
    def test_one_lease_by_address_with_and_without_its_type(self, version):
        every = next(e for e in self._recorded(version, "lease6-get-all") if e["reply"]["result"] == 0)
        stand_in = Kea6InMemory(every["reply"]["arguments"]["leases"])
        asked = 0
        for entry in self._recorded(version, "lease6-get"):
            ours = stand_in("lease6-get", "dhcp6", entry["arguments"])
            assert ours["result"] == entry["reply"]["result"], entry["arguments"]
            assert ours["text"] == entry["reply"]["text"], entry["arguments"]
            if ours["result"] == 0:
                assert ours["arguments"] == entry["reply"]["arguments"]
            asked += 1
        assert asked >= 3  # an address, a prefix with its type, a prefix without

    @pytest.mark.parametrize("version", ["3.0.5", "3.2.1", "3.3.4"])
    def test_a_page_and_the_page_of_an_empty_kea(self, version):
        every = next(e for e in self._recorded(version, "lease6-get-all") if e["reply"]["result"] == 0)
        full, empty = Kea6InMemory(every["reply"]["arguments"]["leases"]), Kea6InMemory([])
        for entry in self._recorded(version, "lease6-get-page"):
            ours = (full if entry["reply"]["result"] == 0 else empty)("lease6-get-page", "dhcp6", entry["arguments"])
            assert ours == entry["reply"], entry["arguments"]

    def test_jen_reads_every_lease_any_version_recorded(self):
        read = 0
        for entry in RECORDED:
            arguments = entry["reply"].get("arguments")
            if not entry["command"].startswith("lease6-get") or entry["reply"].get("result") != 0:
                continue
            for raw in arguments.get("leases", [arguments]):
                found = api_engine6._lease(raw, SERVER, entry["command"])
                assert found.address == str(ipaddress.IPv6Address(raw["ip-address"]))
                assert found.lease_type == {"IA_NA": 0, "IA_TA": 1, "IA_PD": 2}[raw["type"]]
                assert found.prefix_len == raw.get("prefix-len", 128)
                assert found.duid == raw["duid"].replace(":", "")
                assert found.mac == raw.get("hw-address", "")
                read += 1
        assert read > 60


class TestWhichEngine:
    @pytest.mark.parametrize(
        "host, holds, engine",
        [
            ("db.example", True, kea_store.SQL),
            ("db.example", False, kea_store.API),
            ("", True, kea_store.API),
            ("   ", True, kea_store.API),
            ("", False, kea_store.API),
        ],
    )
    def test_it_is_the_database_only_where_one_is_named_and_holds_leases(self, monkeypatch, host, holds, engine):
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", host)
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_LEASES", holds)
        assert kea_store.engine6() == engine

    def _applied(self, tmp_path, monkeypatch, body):
        """`extensions.KEA6_DB_HOLDS_LEASES` as `AppConfig.apply()` derives it from a parsed jen.config: (Q277) `model.holds6`, the one
        function `apply()` calls for it."""
        import configparser

        from jen.services.kea_store.model import holds6

        cfg = configparser.ConfigParser()
        cfg.read_string(body)
        return holds6(cfg, "leases")

    @pytest.mark.parametrize(
        "body, holds",
        [
            ("[kea_db]\nhost = a\n", True),
            ("[kea_db]\nhost = a\nleases = no\n", False),
            ("[kea_db]\nhost = a\nleases = no\n[kea6_db]\nhost = b\nleases = yes\n", True),
            ("[kea_db]\nhost = a\n[kea6_db]\nhost = b\nleases = no\n", False),
            ("[kea6_db]\nhost = b\n", True),
            # (Q277, W9 of the pass on Q276) the host line decides: a `[kea6_db]` with its own host does not read `[kea_db] leases`
            ("[kea_db]\nhost = a\nleases = no\n[kea6_db]\nhost = b\n", True),
            ("[kea_db]\nhost = a\nleases = no\n[kea6_db]\nhost =\n", True),
            ("[kea_db]\nhost = a\nleases = no\n[kea6_db]\ndatabase = kea6\n", False),
            ("[kea_db]\nhost = a\nleases = no\n[kea6_db]\ndatabase = kea6\nleases = yes\n", True),
        ],
    )
    def test_the_ipv6_switch_is_the_ipv4_one_unless_written(self, tmp_path, monkeypatch, body, holds):
        assert self._applied(tmp_path, monkeypatch, body) is holds

    def test_apply_assigns_it_with_exactly_that_expression(self):
        source = (ROOT / "jen/config.py").read_text(encoding="utf-8")
        assert source.count("extensions.KEA6_DB_HOLDS_LEASES = ") == 1
        assert 'extensions.KEA6_DB_HOLDS_LEASES = _holds6(cfg, "leases")' in source
        assert source.count("extensions.KEA6_DB_HOLDS_HOSTS = ") == 1
        assert 'extensions.KEA6_DB_HOLDS_HOSTS = _holds6(cfg, "reservations")' in source


class TestTheDoor:
    def test_every_ipv6_lease_function_needs_a_scope(self, kea):
        for call in (
            lambda: kea_store.lease6_page(Lease6Query(), scope=None),
            lambda: kea_store.active_lease6_counts(scope=[1]),
            lambda: kea_store.lease6_to_release("2001:db8:276::10", scope=None),
            lambda: kea_store.release_lease6("2001:db8:276::10", scope=1),
        ):
            with pytest.raises(TypeError):
                call()
        assert kea.calls == []

    def test_a_release_answers_for_every_subnet_and_says_so(self, kea):
        with pytest.raises(ValueError):
            kea_store.lease6_to_release("2001:db8:276::10", scope=ONE)
        with pytest.raises(ValueError):
            kea_store.release_lease6("2001:db8:276::10", scope=ONE)
        assert kea.calls == []

    def test_what_is_refused_before_a_read(self, kea):
        with pytest.raises(TypeError):
            kea_store.lease6_page({"sort": "address"}, scope=EVERY)
        with pytest.raises(ValueError):
            kea_store.lease6_page(Lease6Query(sort="expire; DROP"), scope=EVERY)
        with pytest.raises(ValueError):
            kea_store.lease6_page(Lease6Query(lease_type=7), scope=EVERY)
        with pytest.raises(ValueError):
            kea_store.lease6_page(Lease6Query(subnet_id=2), scope=ONE)
        assert kea.calls == []

    def test_a_withheld_database_password_is_refused_with_its_sentence(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_LEASES", True)
        monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "yes")
        for call in (
            lambda: kea_store.lease6_page(Lease6Query(), scope=EVERY),
            lambda: kea_store.active_lease6_counts(scope=EVERY),
            lambda: kea_store.lease6_to_release("2001:db8:276::10", scope=EVERY),
            lambda: kea_store.release_lease6("2001:db8:276::10", scope=EVERY),
        ):
            with pytest.raises(NotOnThisStore) as caught:
                call()
            assert caught.value.sentence == kea_store.IPV6_DATABASE_WITHHELD

    def test_the_sorts_of_the_two_engines_are_one_list(self):
        assert tuple(sql_engine.LEASE6_SORTS) == kea_store.LEASE6_SORTS == tuple(rows6.SORT_KEYS)

    def test_the_reading_is_reported_only_where_kea_is_asked(self, kea, monkeypatch):
        assert kea_store.lease6_snapshot_facts() is None  # nothing read yet
        kea_store.active_lease6_counts(scope=EVERY)
        assert kea_store.lease6_snapshot_facts()["leases"] == len(LEASES)
        kea_store.drop_lease6_snapshot()
        assert kea_store.lease6_snapshot_facts() is None
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db.example")
        assert kea_store.lease6_snapshot_facts() is None


class TestFromKeaDhcp6:
    def test_every_list_is_one_walk_in_pages_of_the_one_limit(self, kea, monkeypatch):
        monkeypatch.setattr(api_engine6, "LEASE_PAGE_LIMIT", 5)
        page = kea_store.lease6_page(Lease6Query(show_expired=True), scope=EVERY)
        assert page.total == 12
        sent = kea.sent("lease6-get-page")
        assert [a["limit"] for a in sent] == [5, 5, 5]
        assert [a["from"] for a in sent] == ["start", "2001:db8:276::14", "2001:db8:277::11"]
        kea_store.active_lease6_counts(scope=EVERY)
        kea_store.lease6_page(Lease6Query(search="alpha"), scope=EVERY)
        assert len(kea.sent("lease6-get-page")) == 3  # the same reading answered
        assert {command for command, _ in kea.calls} == {"lease6-get-page"}

    def test_only_current_leases_unless_asked_and_a_lease_that_never_expires_is_current(self, kea):
        current = kea_store.lease6_page(Lease6Query(), scope=EVERY)
        assert _addresses(current) == [
            "2001:db8:276::10",
            "2001:db8:276::11",
            "2001:db8:276::12",
            "2001:db8:276::15",
            "2001:db8:276:8100::",
            "2001:db8:277::10",
            "2001:db8:277::11",
            "2001:db8:277::12",
            "2001:db8:277:8100::",
        ]
        assert current.total == 9 and current.expiring_soon == 2
        every = kea_store.lease6_page(Lease6Query(show_expired=True), scope=EVERY)
        assert every.total == 12 and every.expiring_soon == 0
        assert {row["address"] for row in every.rows if row["expired"]} == {
            "2001:db8:276::13",
            "2001:db8:276::14",
            "2001:db8:276:8200::",
        }
        never = next(row for row in current.rows if row["address"] == "2001:db8:277::11")
        assert never["expired"] is False and never["expires_soon"] == 0

    def test_the_row(self, kea):
        page = kea_store.lease6_page(Lease6Query(address="2001:db8:276:8100::"), scope=EVERY)
        assert page.rows == [
            {
                "address": "2001:db8:276:8100::",
                "duid_hex": "0003000102760000000A",
                "mac": "02:76:00:00:00:0a",
                "mac_source": "duid",
                "valid_lifetime": 7200,
                "expire": datetime.datetime.fromtimestamp(NOW - 50 + 7200, datetime.timezone.utc).replace(tzinfo=None),
                "obtained": datetime.datetime.fromtimestamp(NOW - 50, datetime.timezone.utc).replace(tzinfo=None),
                "subnet_id": 1,
                "pref_lifetime": 3000,
                "lease_type": 2,
                "lease_type_name": "IA_PD",
                "iaid": 20,
                "prefix_len": 56,
                "hostname": "alpha.example.org",
                "state": 0,
                "expired": False,
                "expires_soon": 0,
            }
        ]
        captured = kea_store.lease6_page(Lease6Query(address="2001:db8:276::15"), scope=EVERY).rows[0]
        assert (captured["mac"], captured["mac_source"], captured["prefix_len"]) == ("02:76:00:00:00:15", "hwaddr", 128)
        opaque = kea_store.lease6_page(Lease6Query(address="2001:db8:276::12"), scope=EVERY).rows[0]
        assert (opaque["mac"], opaque["mac_source"]) == ("", "")

    def test_a_lease_outside_the_scope_is_not_returned_and_not_counted(self, kea):
        for query in (
            Lease6Query(),
            Lease6Query(show_expired=True),
            Lease6Query(search="alpha"),
            Lease6Query(search="2001:db8:277::10"),
            Lease6Query(search="2001:db8"),
            Lease6Query(duid_hex=DUID_A),
            Lease6Query(address="2001:db8:277::10"),
            Lease6Query(lease_type=2),
            Lease6Query(expiring=True),
            Lease6Query(sort="hostname", desc=True),
            Lease6Query(per_page=2, page=3),
        ):
            mine = kea_store.lease6_page(query, scope=ONE)
            assert all(row["subnet_id"] == 1 for row in mine.rows), query
            every = kea_store.lease6_page(dataclass_replace(query, subnet_id=1), scope=EVERY)
            assert (mine.rows, mine.total, mine.expiring_soon) == (every.rows, every.total, every.expiring_soon), query
            nothing = kea_store.lease6_page(query, scope=NONE)
            assert (nothing.rows, nothing.total, nothing.expiring_soon) == ([], 0, 0), query

    def test_the_counts_are_of_the_scope(self, kea):
        assert kea_store.active_lease6_counts(scope=EVERY) == [
            {"subnet_id": 1, "lease_type": 0, "cnt": 4},
            {"subnet_id": 1, "lease_type": 2, "cnt": 1},
            {"subnet_id": 2, "lease_type": 0, "cnt": 3},
            {"subnet_id": 2, "lease_type": 2, "cnt": 1},
        ]
        assert kea_store.active_lease6_counts(scope=Scope.of([2])) == [
            {"subnet_id": 2, "lease_type": 0, "cnt": 3},
            {"subnet_id": 2, "lease_type": 2, "cnt": 1},
        ]
        assert kea_store.active_lease6_counts(scope=NONE) == []

    @pytest.mark.parametrize(
        "search, found",
        [
            ("alpha", ["2001:db8:276::10", "2001:db8:276:8100::", "2001:db8:277::10"]),
            ("BRAVO", ["2001:db8:276::11"]),
            ("2001:db8:276::11", ["2001:db8:276::11"]),
            ("2001:0db8:0276:0000:0000:0000:0000:0011", ["2001:db8:276::11"]),
            ("2001:0db8:0277", ["2001:db8:277::10", "2001:db8:277::11", "2001:db8:277::12", "2001:db8:277:8100::"]),
            (":277::1", ["2001:db8:277::10", "2001:db8:277::11", "2001:db8:277::12"]),
            ("02:76:00:00:00:0b", ["2001:db8:276::11"]),
            ("0276000000", ["2001:db8:276::10", "2001:db8:276::11", "2001:db8:276:8100::", "2001:db8:277::10"]),
            ("printer_hall", ["2001:db8:276::12"]),
            ("printerxhall", []),
            ("nothing-here", []),
        ],
    )
    def test_search(self, kea, search, found):
        assert _addresses(kea_store.lease6_page(Lease6Query(search=search), scope=EVERY)) == found

    def test_the_exact_filters(self, kea):
        by_duid = kea_store.lease6_page(Lease6Query(duid_hex=DUID_A.upper()), scope=EVERY)
        assert _addresses(by_duid) == ["2001:db8:276::10", "2001:db8:276:8100::", "2001:db8:277::10"]
        assert _addresses(kea_store.lease6_page(Lease6Query(address="2001:DB8:276:0::10"), scope=EVERY)) == [
            "2001:db8:276::10"
        ]
        assert (
            kea_store.lease6_page(Lease6Query(address="2001:db8"), scope=EVERY).rows == []
        )  # not an address: nothing, never everything
        assert _addresses(kea_store.lease6_page(Lease6Query(lease_type=2), scope=EVERY)) == [
            "2001:db8:276:8100::",
            "2001:db8:277:8100::",
        ]
        assert _addresses(kea_store.lease6_page(Lease6Query(expiring=True), scope=EVERY)) == [
            "2001:db8:276::12",
            "2001:db8:277::12",
        ]
        assert kea_store.lease6_page(Lease6Query(expiring=True, show_expired=True), scope=EVERY).total == 12

    @pytest.mark.parametrize("sort", kea_store.LEASE6_SORTS)
    def test_each_sort_orders_by_its_key_and_then_by_address_both_ways(self, kea, sort):
        key = rows6.SORT_KEYS[sort]
        for desc in (False, True):
            got = kea_store.lease6_page(Lease6Query(show_expired=True, sort=sort, desc=desc), scope=EVERY).rows
            assert len(got) == 12
            for before, after in zip(got, got[1:], strict=False):
                a, b = key(before), key(after)
                assert (a >= b) if desc else (a <= b)
                if a == b:
                    assert ipaddress.IPv6Address(before["address"]) < ipaddress.IPv6Address(after["address"])

    def test_paging_cuts_and_the_total_is_the_whole_selection(self, kea):
        whole = _addresses(kea_store.lease6_page(Lease6Query(sort="hostname"), scope=EVERY))
        pages = [
            kea_store.lease6_page(Lease6Query(sort="hostname", per_page=4, page=n), scope=EVERY) for n in (1, 2, 3, 4)
        ]
        assert [len(page.rows) for page in pages] == [4, 4, 1, 0]
        assert list(itertools.chain.from_iterable(_addresses(page) for page in pages)) == whole
        assert {page.total for page in pages} == {9} and {page.expiring_soon for page in pages} == {2}

    def test_what_a_release_reads_first(self, kea):
        assert kea_store.lease6_to_release("2001:db8:276:8100::", scope=EVERY) == {
            "address": "2001:db8:276:8100::",
            "subnet_id": 1,
            "lease_type": 2,
            "prefix_len": 56,
            "duid_hex": "0003000102760000000A",
            "hostname": "alpha.example.org",
        }
        assert kea.sent("lease6-get") == [
            {"ip-address": "2001:db8:276:8100::", "type": "IA_NA"},
            {"ip-address": "2001:db8:276:8100::", "type": "IA_PD"},
        ]
        assert kea_store.lease6_to_release("2001:0DB8:0276::10", scope=EVERY)["address"] == "2001:db8:276::10"
        assert kea_store.lease6_to_release("2001:db8:276::13", scope=EVERY) is None  # past its end
        assert kea_store.lease6_to_release("2001:db8:276::14", scope=EVERY) is None  # declined
        assert kea_store.lease6_to_release("2001:db8:276::99", scope=EVERY) is None
        assert kea_store.lease6_to_release("not an address", scope=EVERY) is None
        assert kea_store.lease6_to_release("2001:db8:277::11", scope=EVERY)["subnet_id"] == 2  # never expires: current

    def test_a_release_deletes_an_address_and_a_prefix_by_its_type(self, kea):
        kea_store.active_lease6_counts(scope=EVERY)  # a reading is held
        done = kea_store.release_lease6("2001:db8:276::10", scope=EVERY)
        assert done == 1 and done.servers == [{"name": "kea-one", "result": 0}] and done.warning == ""
        assert kea.sent("lease6-del") == [{"ip-address": "2001:db8:276::10", "type": "IA_NA"}]
        assert kea_store.release_lease6("2001:db8:276:8100::", scope=EVERY) == 1
        assert kea.sent("lease6-del")[-1] == {"ip-address": "2001:db8:276:8100::", "type": "IA_PD"}
        # the reading was forgotten: the next list asks Kea and does not hold them
        left = _addresses(kea_store.lease6_page(Lease6Query(subnet_id=1), scope=EVERY))
        assert left == ["2001:db8:276::11", "2001:db8:276::12", "2001:db8:276::15"]

    def test_a_release_of_nothing_sends_no_delete(self, kea):
        for address in ("2001:db8:276::99", "words"):
            assert kea_store.release_lease6(address, scope=EVERY) == 0
        assert kea.sent("lease6-del") == []

    def test_a_release_goes_to_every_server_the_active_one_first(self, monkeypatch):
        found = Kea6InMemory(LEASES)
        asked = []

        def command(name, service="dhcp4", arguments=None, server=None, timeout=10):
            asked.append((name, server["name"]))
            if name == "lease6-del" and server is OTHER:
                return {"result": 1, "text": "Cannot connect to Kea API at http://kea-two", "transport": "connect"}
            return found(name, service, arguments)

        _on_kea(monkeypatch, command, servers=(SERVER, OTHER))
        done = kea_store.release_lease6("2001:db8:276::10", scope=EVERY)
        assert done == 1
        assert done.servers == [{"name": "kea-one", "result": 0}, {"name": "kea-two", "result": None}]
        assert done.warning.startswith("The lease was deleted on kea-one. kea-two did not answer, and still holds it")
        assert [who for name, who in asked if name == "lease6-del"] == ["kea-one", "kea-two"]
        asked.clear()
        again = kea_store.release_lease6("2001:db8:276::11", scope=EVERY, skip=("kea-two",))
        assert again == 1 and [who for name, who in asked if name == "lease6-del"] == ["kea-one"]

    def test_a_fault_of_the_active_server_raises_and_nothing_else_is_asked(self, monkeypatch):
        found = Kea6InMemory(LEASES)
        found.fail["lease6-del"] = {"result": 1, "text": "no", "transport": "timeout"}
        _on_kea(monkeypatch, found, servers=(SERVER, OTHER))
        with pytest.raises(StoreUnavailable):
            kea_store.release_lease6("2001:db8:276::10", scope=EVERY)
        assert len(found.sent("lease6-del")) == 1


def dataclass_replace(query, **changes):
    import dataclasses

    return dataclasses.replace(query, **changes)


class TestAReadThatCouldNotBeMade:
    READS = (
        lambda: kea_store.lease6_page(Lease6Query(), scope=EVERY),
        lambda: kea_store.active_lease6_counts(scope=EVERY),
        lambda: kea_store.lease6_page(Lease6Query(search="alpha"), scope=ONE),
    )

    def _each_read_says(self, sentence):
        for read in self.READS:
            api_engine6.SNAPSHOT6.drop()
            with pytest.raises(StoreUnavailable) as caught:
                read()
            assert caught.value.sentence == sentence

    def test_no_server(self, kea, monkeypatch):
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: None)
        self._each_read_says(api_engine6.NO_SERVER)

    def test_kea_dhcp6_did_not_answer(self, kea):
        kea.fail["lease6-get-page"] = {"result": 1, "text": "Kea API request timed out.", "transport": "timeout"}
        self._each_read_says(
            "kea-dhcp6 (kea-one) did not answer when Jen asked it for its leases: Kea API request timed out."
        )

    def test_jen_has_no_address_for_kea_dhcp6_and_its_own_sentence_is_shown(self, kea):
        kea.fail["lease6-get-page"] = {
            "result": 1,
            "text": "No address is configured for kea-dhcp6.",
            "said_by_jen": True,
        }
        self._each_read_says("No address is configured for kea-dhcp6.")

    def test_the_hook_is_not_loaded(self, kea):
        kea.fail["lease6-get-page"] = {"result": 2, "text": "'lease6-get-page' command not supported."}
        self._each_read_says(api_engine6.NO_HOOK.format(server="kea-one"))
        assert "libdhcp_lease_cmds.so" in api_engine6.NO_HOOK and "kea-dhcp6" in api_engine6.NO_HOOK

    @pytest.mark.parametrize("result", [1, 4, None, True, "0"])
    def test_a_refusal(self, kea, result):
        kea.fail["lease6-get-page"] = {"result": result, "text": "secret=hunter2 in a refusal"}
        self._each_read_says(api_engine6.REFUSED.format(server="kea-one", command="lease6-get-page"))

    @pytest.mark.parametrize(
        "arguments",
        [
            None,
            [],
            {"leases": "many"},
            {"leases": [{"ip-address": "2001:db8::1"}]},
            {"leases": [dict(LEASES[0], type="IA_XX")]},
            {"leases": [dict(LEASES[0], **{"ip-address": "10.0.0.1"})]},
            {"leases": [dict(LEASES[0], cltt="soon")]},
        ],
    )
    def test_an_answer_jen_cannot_read_is_never_a_shorter_list(self, kea, arguments):
        kea.fail["lease6-get-page"] = {"result": 0, "text": "found", "arguments": arguments}
        self._each_read_says(api_engine6.NOT_READABLE.format(server="kea-one", command="lease6-get-page"))

    def test_pages_that_do_not_ascend_are_not_a_reading(self, kea, monkeypatch):
        monkeypatch.setattr(api_engine6, "LEASE_PAGE_LIMIT", 2)
        kea.fail["lease6-get-page"] = {
            "result": 0,
            "text": "2",
            "arguments": {"leases": [LEASES[1], LEASES[0]], "count": 2},
        }
        self._each_read_says(api_engine6.NOT_READABLE.format(server="kea-one", command="lease6-get-page"))

    def test_a_release_whose_read_failed_deletes_nothing(self, kea):
        kea.fail["lease6-get"] = {"result": 1, "text": "x", "transport": "connect"}
        with pytest.raises(StoreUnavailable):
            kea_store.lease6_to_release("2001:db8:276::10", scope=EVERY)
        with pytest.raises(StoreUnavailable):
            kea_store.release_lease6("2001:db8:276::10", scope=EVERY)
        assert kea.sent("lease6-del") == []

    def test_a_refused_delete_has_its_own_sentence(self, kea):
        kea.fail["lease6-del"] = {"result": 1, "text": "no"}
        with pytest.raises(StoreUnavailable) as caught:
            kea_store.release_lease6("2001:db8:276::10", scope=EVERY)
        assert caught.value.sentence == api_engine6.WRITE_REFUSED.format(server="kea-one", command="lease6-del")

    def test_an_empty_kea_is_an_answer(self, monkeypatch):
        _on_kea(monkeypatch, Kea6InMemory([]))
        page = kea_store.lease6_page(Lease6Query(), scope=EVERY)
        assert (page.rows, page.total, page.expiring_soon) == ([], 0, 0)
        assert kea_store.active_lease6_counts(scope=EVERY) == []


class TestOneModuleSendsLease6:
    def _strings(self):
        for folder in ("jen", "plugins"):
            for path in sorted((ROOT / folder).rglob("*.py")):
                for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                    if isinstance(node, ast.Constant) and isinstance(node.value, str):
                        yield path.relative_to(ROOT).as_posix(), node.value

    def test_a_lease6_command_is_a_string_of_api_engine6_alone(self):
        """A lease command is a string that IS a command name. `stat-lease6-get` (the statistics hook) is not one."""
        where = {}
        for rel, value in self._strings():
            if value.startswith("lease6-") and " " not in value:
                where.setdefault(value, set()).add(rel)
        assert where == {
            "lease6-get-page": {"jen/services/kea_store/api_engine6.py"},
            "lease6-get": {"jen/services/kea_store/api_engine6.py"},
            "lease6-del": {"jen/services/kea_store/api_engine6.py"},
        }

    def test_the_page_command_is_sent_from_one_place_with_the_one_limit(self):
        source = (ROOT / "jen/services/kea_store/api_engine6.py").read_text(encoding="utf-8")
        assert source.count('"limit": LEASE_PAGE_LIMIT') == 1 and source.count('"limit"') == 1
        assert api_engine6.LEASE_PAGE_LIMIT == 1000

    def test_only_the_door_imports_the_engine(self):
        importers = set()
        for folder in ("jen", "plugins"):
            for path in sorted((ROOT / folder).rglob("*.py")):
                for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                    names = []
                    if isinstance(node, ast.ImportFrom):
                        names = [node.module or ""] + [alias.name for alias in node.names]
                    elif isinstance(node, ast.Import):
                        names = [alias.name for alias in node.names]
                    if any(name.split(".")[-1] == "api_engine6" for name in names):
                        importers.add(path.relative_to(ROOT).as_posix())
        assert importers == {"jen/services/kea_store/__init__.py"}


# ── the database ─────────────────────────────────────────────────────────────

PREFIX = "2001:db8:276:e"


def _seed(db):
    """The twelve leases above, as rows of `lease6` (a lease that never expires is left out: Kea's row for one keeps the renewal moment in
    `expire`, and the two engines answer differently for it, as KEASTORE-010 says for IPv4).

    The database's clock is the real one, and `NOW` is the moment this file was imported, which in a whole run is an hour or more ago: every row
    is moved by that much, so "ends within the hour" and "past its end" are true of the moment the rows are written."""
    later = int(time.time()) - NOW
    rows = []
    for found in LEASES:
        if found["valid-lft"] == INFINITE_LIFETIME:
            continue
        rows.append(
            (
                ipaddress.IPv6Address(found["ip-address"].replace("2001:db8:27", PREFIX)).packed,
                bytes.fromhex(found["duid"].replace(":", "")),
                found["valid-lft"],
                found["cltt"] + found["valid-lft"] + later,
                found["subnet-id"] + 2760,
                found["preferred-lft"],
                {"IA_NA": 0, "IA_PD": 2}[found["type"]],
                found["iaid"],
                found.get("prefix-len", 128),
                found["hostname"] or None,
                bytes.fromhex(found["hw-address"].replace(":", "")) if found.get("hw-address") else None,
                found["state"],
            )
        )
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease6")
        cur.executemany(
            "INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid, prefix_len, hostname, "
            "hwaddr, state) VALUES (%s, %s, %s, FROM_UNIXTIME(%s), %s, %s, %s, %s, %s, %s, %s, %s)",
            rows,
        )
    db.commit()
    return len(rows)


@pytest.fixture
def seeded(db, monkeypatch):
    import jen.models.db as db_mod

    count = _seed(db)
    monkeypatch.setattr(db_mod, "get_kea6_db", lambda: db)
    monkeypatch.setattr(db, "close", lambda: None)  # keep the fixture's connection
    monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_LEASES", True)
    monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "")
    assert kea_store.engine6() == kea_store.SQL
    yield count
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease6")
    db.commit()


def _through_kea(db, monkeypatch):
    found = Kea6WithLeases(db)
    monkeypatch.setattr(kea_svc, "kea_command", found)
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: SERVER)
    monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
    monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_LEASES", False)
    api_engine6.SNAPSHOT6.drop()
    assert kea_store.engine6() == kea_store.API
    return found


S1, S2 = 2761, 2762
QUERIES = [
    Lease6Query(),
    Lease6Query(show_expired=True),
    Lease6Query(subnet_id=S1),
    Lease6Query(subnet_id=S2, show_expired=True),
    Lease6Query(lease_type=0),
    Lease6Query(lease_type=2, show_expired=True),
    Lease6Query(search="alpha"),
    Lease6Query(search="BRAVO"),
    Lease6Query(search="printer_hall"),
    Lease6Query(search=f"{PREFIX}6::11"),
    Lease6Query(search="2001:0db8:0276:00e6"),
    Lease6Query(search="db8:276:e7"),
    Lease6Query(search="02:76:00:00:00:0b"),
    Lease6Query(search="0276000000", show_expired=True),
    Lease6Query(search="nothing-here"),
    Lease6Query(duid_hex=DUID_A),
    Lease6Query(duid_hex=DUID_C.upper(), show_expired=True),
    Lease6Query(address=f"{PREFIX}6::10"),
    Lease6Query(address=f"{PREFIX}6::13"),
    Lease6Query(address=f"{PREFIX}6::13", show_expired=True),
    Lease6Query(address="2001:db8"),
    Lease6Query(expiring=True),
    Lease6Query(expiring=True, search="hall"),
    Lease6Query(per_page=3, page=1),
    Lease6Query(per_page=3, page=2, show_expired=True),
    Lease6Query(per_page=3, page=9),
    Lease6Query(search="db8", per_page=2, page=2, sort="hostname", desc=True),
]
QUERIES += [
    Lease6Query(show_expired=True, sort=sort, desc=desc) for sort in kea_store.LEASE6_SORTS for desc in (False, True)
]
SCOPES = [EVERY, Scope.of([S1]), Scope.of([S2]), Scope.of([S1, S2]), Scope.of([9]), NONE]


class TestBothEnginesAnswerTheSame:
    def _both(self, db, monkeypatch, ask):
        from_database = ask()
        _through_kea(db, monkeypatch)
        return from_database, ask()

    def test_every_query_in_every_scope(self, db, seeded, monkeypatch):
        asked = []
        for query in QUERIES:
            for scope in SCOPES:
                if query.subnet_id is not None and not scope.allows(query.subnet_id):
                    continue
                asked.append((query, scope))
        from_database = [kea_store.lease6_page(query, scope=scope) for query, scope in asked]
        _through_kea(db, monkeypatch)
        compared = 0
        for (query, scope), sql in zip(asked, from_database, strict=True):
            api = kea_store.lease6_page(query, scope=scope)
            assert (api.total, api.expiring_soon) == (sql.total, sql.expiring_soon), (query, scope)
            assert api.rows == sql.rows, (query, scope)
            allowed = [row["subnet_id"] for row in sql.rows]
            assert all(scope.allows(subnet_id) for subnet_id in allowed), (query, scope)
            compared += 1
        assert compared == len(asked) > 150
        assert sum(page.total for page in from_database) > 300  # the comparison is not of empty answers

    def test_the_counts(self, db, seeded, monkeypatch):
        for scope in SCOPES:
            sql = [dict(row) for row in kea_store.active_lease6_counts(scope=scope)]
            assert all(scope.allows(row["subnet_id"]) for row in sql)
        every_sql = sorted(
            (r["subnet_id"], r["lease_type"], int(r["cnt"])) for r in kea_store.active_lease6_counts(scope=EVERY)
        )
        assert every_sql == [(S1, 0, 4), (S1, 2, 1), (S2, 0, 2), (S2, 2, 1)]
        by_scope = {
            n: sorted(
                (r["subnet_id"], r["lease_type"], int(r["cnt"])) for r in kea_store.active_lease6_counts(scope=scope)
            )
            for n, scope in enumerate(SCOPES)
        }
        _through_kea(db, monkeypatch)
        for n, scope in enumerate(SCOPES):
            api = sorted(
                (r["subnet_id"], r["lease_type"], int(r["cnt"])) for r in kea_store.active_lease6_counts(scope=scope)
            )
            assert api == by_scope[n], scope

    def test_what_a_release_reads(self, db, seeded, monkeypatch):
        asked = [
            f"{PREFIX}6::10",
            f"{PREFIX}6:8100::",
            f"{PREFIX}6::13",
            f"{PREFIX}6::14",
            f"{PREFIX}6::99",
            "words",
            "2001:0DB8:0276:0E6::15",
        ]
        sql = [kea_store.lease6_to_release(address, scope=EVERY) for address in asked]
        assert [found is not None for found in sql] == [True, True, False, False, False, False, True]
        _through_kea(db, monkeypatch)
        assert [kea_store.lease6_to_release(address, scope=EVERY) for address in asked] == sql

    def test_a_restricted_scope_never_reads_a_hidden_row_from_the_database(self, db, seeded, monkeypatch):
        """The scope is in the STATEMENT: what the database is asked for names the scope's subnets."""
        statements = []
        real = db.cursor

        def cursor(*args, **kwargs):
            cur = real(*args, **kwargs)
            execute = cur.execute

            def recording(sql, params=None):
                statements.append((sql, params))
                return execute(sql, params)

            cur.execute = recording
            return cur

        monkeypatch.setattr(db, "cursor", cursor)
        for query in (Lease6Query(), Lease6Query(search="db8"), Lease6Query(search="alpha", show_expired=True)):
            kea_store.lease6_page(query, scope=Scope.of([S1]))
        kea_store.active_lease6_counts(scope=Scope.of([S1]))
        selects = [(sql, params) for sql, params in statements if "FROM lease6" in sql]
        assert len(selects) >= 6
        for sql, params in selects:
            assert "lease6.subnet_id IN (%s)" in sql and S1 in list(params), sql


class TestALeaseThatNeverExpiresOnKeasDatabase:
    def test_it_was_obtained_at_the_moment_its_row_keeps_in_expire(self, db, seeded):
        """Kea's row for a lease that never expires keeps the renewal moment in `expire`; `expire - valid_lifetime` is 136 years before it
        (found against a real kea-dhcp6 on MariaDB: `tests/kea_compat/test_lease6_reads.py`)."""
        renewed = NOW - 500000
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid, prefix_len, hostname, "
                "state) VALUES (%s, %s, %s, FROM_UNIXTIME(%s), %s, 3000, 0, 99, 128, 'bootp', 0)",
                (
                    ipaddress.IPv6Address(f"{PREFIX}7::11").packed,
                    bytes.fromhex("0002abcd"),
                    INFINITE_LIFETIME,
                    renewed,
                    S2,
                ),
            )
        db.commit()
        row = kea_store.lease6_page(Lease6Query(address=f"{PREFIX}7::11", show_expired=True), scope=EVERY).rows[0]
        assert row["obtained"] == datetime.datetime.fromtimestamp(renewed, datetime.timezone.utc).replace(tzinfo=None)
        by_obtained = kea_store.lease6_page(Lease6Query(show_expired=True, sort="obtained"), scope=EVERY).rows
        assert by_obtained[0]["address"] == f"{PREFIX}7::11"  # the oldest renewal, and a real moment


class TestReleaseOnKeasDatabase:
    def _count(self, db):
        with db.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM lease6")
            found = cur.fetchone()["n"]
        db.commit()
        return found

    def test_it_deletes_the_one_row(self, db, seeded):
        assert kea_store.release_lease6(f"{PREFIX}6::10", scope=EVERY) == 1
        assert (
            kea_store.release_lease6("2001:0DB8:0276:0E6:8100::", scope=EVERY) == 1
        )  # a prefix, by any spelling of its address
        assert self._count(db) == seeded - 2
        assert kea_store.lease6_to_release(f"{PREFIX}6::10", scope=EVERY) is None

    def test_nothing_there_and_not_an_address_delete_nothing(self, db, seeded):
        assert kea_store.release_lease6(f"{PREFIX}6::99", scope=EVERY) == 0
        assert kea_store.release_lease6("words", scope=EVERY) == 0
        assert kea_store.release_lease6("", scope=EVERY) == 0
        assert self._count(db) == seeded


S3 = 2763


def _add_hostnames(db, hostnames):
    """One current lease per hostname in subnet S3, addresses in the order the names are given."""
    with db.cursor() as cur:
        for n, hostname in enumerate(hostnames, 1):
            cur.execute(
                "INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid, prefix_len, hostname, "
                "state) VALUES (%s, %s, 3600, FROM_UNIXTIME(%s), %s, 3000, 0, %s, 128, %s, 0)",
                (
                    ipaddress.IPv6Address(f"{PREFIX}8::{n:x}").packed,
                    bytes.fromhex(f"0002ab{n:02x}"),
                    int(time.time()) + 3000,
                    S3,
                    n,
                    hostname,
                ),
            )
    db.commit()


class TestBothEnginesAnswerTheSameQ277:
    """(Q277, BY10, BY19 of the pass on Q276) The search `::` and the hostname order, on both engines."""

    def test_the_search_of_two_colons_answers_the_same_rows(self, db, seeded, monkeypatch):
        query = Lease6Query(search="::", show_expired=True)
        sql = kea_store.lease6_page(query, scope=EVERY)
        _through_kea(db, monkeypatch)
        api = kea_store.lease6_page(query, scope=EVERY)
        assert api.rows == sql.rows
        assert (api.total, api.expiring_soon) == (sql.total, sql.expiring_soon)
        assert sql.total == 0, "`::` is an address, and no lease is at it and no name or DUID holds it"

    def test_hostnames_that_differ_in_punctuation_digits_and_case_sort_alike(self, db, seeded, monkeypatch):
        _add_hostnames(db, ["a_1", "a-1", "a.1", "a1", "A2", "", None, "zz_9", "ZZ-9"])
        asked = [
            Lease6Query(subnet_id=S3, sort="hostname"),
            Lease6Query(subnet_id=S3, sort="hostname", desc=True),
            Lease6Query(subnet_id=S3, sort="hostname", per_page=4, page=2),
        ]
        sql = [kea_store.lease6_page(query, scope=EVERY) for query in asked]
        _through_kea(db, monkeypatch)
        for query, expected in zip(asked, sql, strict=True):
            api = kea_store.lease6_page(query, scope=EVERY)
            assert api.rows == expected.rows, query
        names = [row["hostname"] or "" for row in sql[0].rows]
        assert names == ["", "", "a-1", "a.1", "a1", "A2", "a_1", "ZZ-9", "zz_9"]

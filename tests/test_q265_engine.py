"""
tests/test_q265_engine.py
─────────────────────────
Q265 (a step toward 7.3.0-beta.2): the engine that reads Kea's leases from Kea itself (`jen/services/kea_store/api_engine.py`), with no database.

  TestAsking                        what each of Kea's answers becomes: rows, "none", or `StoreUnavailable` with its sentence. Never an empty answer
                                    for a read that could not be made
  TestThePageLimit                  `lease4-get-page` is sent from one place with one limit; `lease4-get-all` is never sent (the measured trap)
  TestCurrent                       "current" on Jen's clock: state 0 and not past its end; a lease that never expires is current
  TestRows                          each read answers the keys and the types the database's cursor gave
  TestTheLeasesPage                 the page's filters, sorts, search and paging
  TestWrites                        release and delete are refused with a sentence: they are the next step's
  TestTheDoor                       the door picks the engine from `jen.config`; `statements()` needs the reservation half only (BO6)
  TestBothEnginesHaveEveryFunction  every lease function of the SQL engine has its twin here, with the same arguments
  TestLeaseStatements               `sql_engine.LEASE_STATEMENTS` is exactly the statements that read the lease table, and no module outside the door
                                    runs one by its name
  TestHolders                       the holders' functions with the lease half read from Kea and the reservation half from the holder's connection

`py -m pytest --noconftest tests/test_q265_engine.py -q` runs it anywhere.
"""

import ast
import contextlib
import datetime
import inspect
import pathlib
import time
import types

import pytest

from jen import extensions
from jen.services import kea as kea_svc
from jen.services import kea_store
from jen.services.kea_store import api_engine, sql_engine
from jen.services.kea_store.host_rows import HostRows
from jen.services.kea_store.model import INFINITE_LIFETIME, LeaseQuery, Scope, StoreUnavailable
from tests._kea_leases_standin import KeaInMemory, lease

ROOT = pathlib.Path(__file__).resolve().parent.parent
NOW = int(time.time())
SERVER = {"id": 1, "name": "kea-one"}

#: ten leases over two subnets: current, past their end, declined, reclaimed, never expiring, without a hostname, one client in two subnets
LEASES = [
    lease("10.1.0.10", "aa:bb:cc:00:00:10", 1, "alpha", cltt=NOW - 100, valid_lft=3600),
    lease(
        "10.1.0.11", "aa:bb:cc:00:00:11", 1, "bravo", cltt=NOW - 6400, valid_lft=86400, client_id="01:aa:bb:cc:00:00:11"
    ),
    lease("10.1.0.12", "aa:bb:cc:00:00:12", 1, "printer_hall", cltt=NOW - 5400, valid_lft=7200),
    lease(
        "10.1.0.13", "aa:bb:cc:00:00:13", 1, "charlie", cltt=NOW - 4200, valid_lft=3600
    ),  # past its end, still state 0
    lease("10.1.0.14", "aa:bb:cc:00:00:14", 1, "delta", state=1, cltt=NOW - 1000, valid_lft=86400),  # declined
    lease("10.1.0.15", "aa:bb:cc:00:00:15", 1, "echo", state=2, cltt=NOW - 9000, valid_lft=3600),  # reclaimed
    lease("10.1.0.16", "aa:bb:cc:00:00:16", 1, "", cltt=NOW - 600, valid_lft=3600),  # no hostname
    lease(
        "10.1.0.17",
        "aa:bb:cc:00:00:99",
        1,
        "roamer",
        cltt=NOW - 1100,
        valid_lft=3600,
        user_context={"ISC": {"relay-info": {"hop": 1}}},
    ),
    lease(
        "10.2.0.10", "aa:bb:cc:00:00:99", 2, "roamer", cltt=NOW - 3700, valid_lft=3600
    ),  # the roamer's earlier lease, past its end
    lease(
        "10.2.0.11", "aa:bb:cc:00:00:21", 2, "bootp", cltt=NOW - 500000, valid_lft=INFINITE_LIFETIME
    ),  # never expires
]
EVERY = Scope.ALL
ONE = Scope.of([1])


@pytest.fixture
def kea(monkeypatch):
    found = KeaInMemory(LEASES)
    monkeypatch.setattr(kea_svc, "kea_command", found)
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: SERVER)
    # (Q269) the one server these tests stand in for: a lease delete goes to every configured server
    monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
    monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
    monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
    monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", True)
    # the leases above are written against the moment this file was read; the engine's clock is held there, so a long run reads what a short one does
    monkeypatch.setattr(api_engine, "_now", lambda: NOW + 1)
    api_engine.SNAPSHOT.drop()
    yield found
    api_engine.SNAPSHOT.drop()


class TestAsking:
    def test_no_server_is_an_error_with_its_sentence(self, kea, monkeypatch):
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: None)
        with pytest.raises(StoreUnavailable) as caught:
            kea_store.active_counts([1], scope=EVERY)
        assert caught.value.sentence == api_engine.NO_SERVER

    @pytest.mark.parametrize(
        "transport, text",
        [("timeout", "Kea API request timed out."), ("connect", "Cannot connect to Kea API at http://k:8000")],
    )
    def test_no_answer_is_an_error_that_says_so(self, kea, transport, text):
        kea.fail["lease4-get-page"] = {"result": 1, "text": text, "transport": transport}
        with pytest.raises(StoreUnavailable) as caught:
            kea_store.active_counts([1], scope=EVERY)
        assert caught.value.sentence == f"Kea (kea-one) did not answer when Jen asked it for its leases: {text}"

    def test_a_kea_without_the_hook_is_an_error_that_names_the_hook(self, kea):
        kea.fail["lease4-get-page"] = {"result": 2, "text": "'lease4-get-page' command not supported."}
        kea.fail["lease4-get"] = {"result": 2, "text": "'lease4-get' command not supported."}
        for read in (
            lambda: kea_store.active_counts([1], scope=EVERY),
            lambda: kea_store.active_lease_at("10.1.0.10", scope=EVERY),
        ):
            with pytest.raises(StoreUnavailable) as caught:
                read()
            assert "libdhcp_lease_cmds.so" in caught.value.sentence and "kea-one" in caught.value.sentence

    def test_a_refusal_is_an_error_and_keas_own_text_stays_in_the_log(self, kea, caplog):
        kea.fail["lease4-get-page"] = {"result": 1, "text": "internal detail 10.9.9.9"}
        with pytest.raises(StoreUnavailable) as caught:
            kea_store.declined_leases(5, scope=EVERY)
        assert (
            caught.value.sentence
            == "Kea (kea-one) refused the command Jen reads its leases with (lease4-get-page). The details are in Jen's log."
        )
        assert "internal detail" in caplog.text

    @pytest.mark.parametrize(
        "reply",
        [
            {"result": 0, "text": "ok"},
            {"result": 0, "arguments": {"count": 1}},
            {"result": 0, "arguments": {"leases": "many"}},
            {"result": 0, "arguments": {"leases": [{"ip-address": "10.1.0.10"}]}},
            {"result": 0, "arguments": {"leases": [{**LEASES[0], "ip-address": "not an address"}]}},
            {"result": 0, "arguments": {"leases": [{**LEASES[0], "cltt": "soon"}]}},
        ],
    )
    def test_an_answer_that_cannot_be_read_is_an_error_never_fewer_leases(self, kea, reply):
        kea.fail["lease4-get-page"] = reply
        with pytest.raises(StoreUnavailable) as caught:
            kea_store.active_counts([1], scope=EVERY)
        assert "cannot read as leases" in caught.value.sentence

    def test_pages_that_do_not_ascend_are_an_error(self, kea):
        kea.fail["lease4-get-page"] = {"result": 0, "arguments": {"leases": [LEASES[1], LEASES[0]], "count": 2}}
        with pytest.raises(StoreUnavailable):
            kea_store.active_counts([1], scope=EVERY)

    def test_nothing_found_is_an_answer_not_an_error(self, kea):
        kea.leases = []
        assert kea_store.active_counts([1, 2], scope=EVERY) == {1: 0, 2: 0}
        assert kea_store.active_lease_at("10.1.0.10", scope=EVERY) is None
        assert kea_store.active_leases_of_mac("AABBCC000010", scope=EVERY) == []
        assert kea_store.active_leases_named("alpha", scope=EVERY) == []

    def test_text_that_is_not_an_address_matches_nothing_and_asks_nothing(self, kea):
        for text in ("", "10.1.0", "10.1.0.10 ", "::1", "alpha", None):
            assert kea_store.active_leases_at(text, scope=EVERY) == []
        assert kea.calls == []

    def test_one_clients_leases_are_asked_by_key_not_by_reading_every_lease(self, kea):
        kea_store.active_leases_of_mac("AABBCC000010", scope=EVERY)
        kea_store.active_lease_at("10.1.0.10", scope=EVERY)
        kea_store.active_leases_named("alpha", scope=EVERY)
        assert [command for command, _ in kea.calls] == [
            "lease4-get-by-hw-address",
            "lease4-get",
            "lease4-get-by-hostname",
        ]
        assert kea.calls[0][1] == {"hw-address": "aa:bb:cc:00:00:10"}

    def test_the_sentences_carry_no_address_of_the_api_and_no_account(self):
        for sentence in (
            api_engine.NO_SERVER,
            api_engine.NO_HOOK,
            api_engine.REFUSED,
            api_engine.NOT_READABLE,
            api_engine.WRITE_REFUSED,
            api_engine.STOPPED_PART_WAY,
        ):
            assert "http" not in sentence and "password" not in sentence.lower()


class TestThePageLimit:
    def test_every_lease_is_read_in_pages_of_the_one_limit(self, kea):
        kea.leases = [
            lease(f"10.{n // 65536}.{n // 256 % 256}.{n % 256}", "aa:bb:cc:00:00:01", 1, cltt=NOW, valid_lft=3600)
            for n in range(256, 2756)
        ]
        reading = api_engine.SNAPSHOT.leases(fresh=True)
        assert len(reading.rows) == 2500
        pages = [arguments for command, arguments in kea.calls if command == "lease4-get-page"]
        assert [page["limit"] for page in pages] == [1000, 1000, 1000]
        assert (
            pages[0]["from"] == "start"
            and pages[1]["from"] == reading.rows[999].ip
            and pages[2]["from"] == reading.rows[1999].ip
        )
        assert [found.ip for found in reading.rows] == [
            found["ip-address"]
            for found in sorted(kea.leases, key=lambda f: tuple(int(p) for p in f["ip-address"].split(".")))
        ]

    def test_a_last_page_that_is_exactly_full_is_followed_by_one_that_is_empty(self, kea, monkeypatch):
        monkeypatch.setattr(api_engine, "LEASE_PAGE_LIMIT", 5)
        assert len(api_engine.SNAPSHOT.leases(fresh=True).rows) == 10
        assert [arguments["from"] for command, arguments in kea.calls] == ["start", "10.1.0.14", "10.2.0.11"]

    def test_the_limit_is_one_thousand(self):
        assert api_engine.LEASE_PAGE_LIMIT == 1000

    def test_a_walk_that_does_not_end_is_an_error(self, kea, monkeypatch):
        monkeypatch.setattr(api_engine, "LEASE_PAGE_LIMIT", 2)
        monkeypatch.setattr(api_engine, "MAX_PAGES", 3)
        with pytest.raises(StoreUnavailable):
            api_engine.SNAPSHOT.leases(fresh=True)

    def _strings(self):
        for folder in ("jen", "plugins"):
            for path in sorted((ROOT / folder).rglob("*.py")):
                for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                    if isinstance(node, ast.Constant) and isinstance(node.value, str):
                        yield path.relative_to(ROOT).as_posix(), node.value

    def test_the_page_command_is_written_in_one_place_in_the_whole_tree(self):
        where = [rel for rel, value in self._strings() if value == "lease4-get-page"]
        assert where == ["jen/services/kea_store/api_engine.py"]
        source = (ROOT / "jen/services/kea_store/api_engine.py").read_text(encoding="utf-8")
        assert source.count('"limit": LEASE_PAGE_LIMIT') == 1 and source.count('"limit"') == 1

    def test_no_lease_command_is_sent_from_outside_the_engine_and_get_all_from_nowhere(self):
        """A lease command is a string that IS a command name. `stat-lease4-get` (the statistics hook, on the Servers page) is not one."""
        commands = {}
        for rel, value in self._strings():
            if value.startswith(("lease4-", "lease6-")) and " " not in value:
                commands.setdefault(value, set()).add(rel)
        # (Q266) and the one command that changes Kea's leases
        v4 = {
            "lease4-get-page",
            "lease4-get",
            "lease4-get-by-hw-address",
            "lease4-get-by-hostname",
            "lease4-del",
        }
        # (Q276) kea-dhcp6's three, all in `api_engine6` (the only module that sends a `lease6-` command): `lease6-get-all` is sent from nowhere
        v6 = {"lease6-get-page", "lease6-get", "lease6-del"}
        assert set(commands) == v4 | v6
        assert all(where == {"jen/services/kea_store/api_engine.py"} for name, where in commands.items() if name in v4)
        assert all(where == {"jen/services/kea_store/api_engine6.py"} for name, where in commands.items() if name in v6)


class TestCurrent:
    def test_the_counts_are_of_current_leases_on_jens_clock(self, kea):
        # subnet 1: .10 .11 .12 .16 .17 are current; .13 is past its end, .14 declined, .15 reclaimed. subnet 2: the one that never expires
        assert kea_store.active_counts([1, 2, 3], scope=EVERY) == {1: 5, 2: 1, 3: 0}
        assert kea_store.active_counts([1, 2], scope=ONE) == {1: 5}

    def test_a_lease_that_never_expires_is_current_and_is_never_expiring_soon(self, kea):
        found = kea_store.active_lease_at("10.2.0.11", scope=EVERY)
        assert found["mac_hex"] == "AABBCC000021" and found["expire"] > datetime.datetime(2100, 1, 1)
        page = kea_store.lease_page(LeaseQuery(subnet_id=2), scope=EVERY)
        assert [row["ip"] for row in page.rows] == ["10.2.0.11"] and page.expiring_soon == 0

    def test_a_lease_past_its_end_is_not_current_though_kea_still_says_state_0(self, kea):
        assert kea_store.active_lease_at("10.1.0.13", scope=EVERY) is None
        assert kea_store.active_holder_hex("10.1.0.13", scope=EVERY) is None
        assert kea_store.active_lease_to_release("10.2.0.10", scope=EVERY) is None

    def test_declined_is_state_1_with_its_end_ahead(self, kea):
        assert kea_store.declined_leases(10, scope=EVERY) == [
            {"ip": "10.1.0.14", "mac_hex": "AABBCC000014", "subnet_id": 1}
        ]

    def test_not_current_names(self, kea):
        assert kea_store.not_active_lease_names(scope=EVERY) == [
            {"subnet_id": 1, "hostname": "charlie"},
            {"subnet_id": 1, "hostname": "delta"},
            {"subnet_id": 1, "hostname": "echo"},
            {"subnet_id": 2, "hostname": "roamer"},
        ]

    def test_an_address_is_taken_while_its_lease_row_is_not_past_its_end_in_any_state(self, kea):
        first, last = 167837696, 167837951  # 10.1.0.0 to 10.1.0.255
        taken = sorted(row["address"] - first for row in kea_store.leased_addresses_between(first, last, scope=EVERY))
        assert taken == [10, 11, 12, 14, 16, 17]
        second = 167903232  # 10.2.0.0
        assert [
            row["address"] - second for row in kea_store.leased_addresses_between(second, second + 255, scope=EVERY)
        ] == [11]


class TestRows:
    def test_a_clients_leases(self, kea):
        rows = kea_store.active_leases_of_mac("aabbcc000099", scope=EVERY)
        assert rows == [
            {
                "ip": "10.1.0.17",
                "subnet_id": 1,
                "hostname": "roamer",
                "expire": datetime.datetime.fromtimestamp(NOW - 1100 + 3600, datetime.timezone.utc).replace(
                    tzinfo=None
                ),
                "valid_lifetime": 3600,
                "client_id": None,
                "user_context": '{"ISC": {"relay-info": {"hop": 1}}}',
            }
        ]
        assert kea_store.active_leases_of_mac("AABBCC000011", scope=EVERY)[0]["client_id"] == "01AABBCC000011"
        assert kea_store.active_subnet_of_mac("AABBCC000099", scope=EVERY) == {"subnet_id": 1}
        assert kea_store.active_leases_at("10.1.0.17", scope=EVERY) == rows

    def test_the_newest_lease_of_a_client_in_any_state(self, kea):
        newest = kea_store.newest_lease_of_mac("AABBCC000099", scope=EVERY)
        assert (newest["ip"], newest["state"], newest["valid_lifetime"]) == ("10.1.0.17", 0, 3600)
        assert set(newest) == {
            "ip",
            "hostname",
            "mac_hex",
            "subnet_id",
            "obtained",
            "expires",
            "valid_lifetime",
            "state",
        }
        device = kea_store.newest_lease_of_device("AABBCC000015", scope=EVERY)
        assert set(device) == {"ip", "hostname", "state", "subnet_id", "obtained", "expires"} and device["state"] == 2
        assert kea_store.newest_lease_of_mac("AABBCC0000FF", scope=EVERY) is None

    def test_by_hostname_is_exact_and_without_case(self, kea):
        assert kea_store.active_leases_named("ROAMER", scope=EVERY) == [{"h": "AABBCC000099", "subnet_id": 1}]
        assert kea_store.active_leases_named("roam", scope=EVERY) == []
        assert kea_store.active_hostname_at("10.1.0.16", scope=EVERY) == {"hostname": ""}

    def test_the_recent_leases_newest_first(self, kea):
        rows = kea_store.recent_active_leases(3, scope=EVERY)
        assert [row["ip"] for row in rows] == ["10.1.0.10", "10.1.0.16", "10.1.0.17"]
        assert set(rows[0]) == {"ip", "hostname", "mac_hex", "subnet_id", "obtained"} and isinstance(
            rows[0]["obtained"], datetime.datetime
        )
        assert [row["ip"] for row in kea_store.recent_active_leases_since(700, scope=EVERY)] == [
            "10.1.0.10",
            "10.1.0.16",
        ]
        assert kea_store.recent_active_leases(9, scope=Scope.of([2])) == kea_store.recent_active_leases_since(
            10**6, scope=Scope.of([2])
        )

    def test_the_rest_api_list(self, kea):
        rows = kea_store.leases_for_api(None, "", "", 100, scope=EVERY)
        assert [row["ip"] for row in rows] == [
            "10.2.0.11",
            "10.1.0.11",
            "10.1.0.10",
            "10.1.0.16",
            "10.1.0.17",
            "10.1.0.12",
        ]
        assert [row["ip"] for row in kea_store.leases_for_api(1, "0011", "", 100, scope=EVERY)] == ["10.1.0.11"]
        assert [row["ip"] for row in kea_store.leases_for_api(None, "", "RAV", 100, scope=EVERY)] == ["10.1.0.11"]
        assert [row["ip"] for row in kea_store.leases_for_api(None, "", "", 2, scope=ONE)] == ["10.1.0.11", "10.1.0.10"]

    def test_the_other_lists(self, kea):
        assert kea_store.active_named_leases(scope=Scope.of([2])) == [{"ip": "10.2.0.11", "hostname": "bootp"}]
        assert {"ip": "10.1.0.16", "hostname": "", "mac_hex": "AABBCC000016"} in kea_store.active_leases_of_subnet(
            1, scope=EVERY
        )
        assert kea_store.active_count_in_range(1, 167837706, 167837708, scope=EVERY) == 3
        assert kea_store.pool_use(1, [{"pool": "10.1.0.10 - 10.1.0.13"}, {"pool": "10.1.0.16/31"}], scope=EVERY) == 5
        expiries = {
            row["ip"]: row["ts"] for row in kea_store.lease_expiries((167837711, 167837713, 167837800), scope=EVERY)
        }
        assert expiries == {"10.1.0.15": NOW - 9000 + 3600, "10.1.0.17": NOW - 1100 + 3600}

    def test_search_reads_every_state_and_keeps_to_the_scope(self, kea):
        assert [row["ip"] for row in kea_store.search_leases("roam", scope=EVERY)] == ["10.1.0.17", "10.2.0.10"]
        assert [row["ip"] for row in kea_store.search_leases("roam", scope=ONE)] == ["10.1.0.17"]
        assert [row["ip"] for row in kea_store.search_leases("cc:00:00:15", scope=EVERY)] == ["10.1.0.15"]
        assert set(kea_store.search_leases("echo", scope=EVERY)[0]) == {
            "ip",
            "hostname",
            "mac_hex",
            "subnet_id",
            "expire",
            "state",
        }

    def test_an_underscore_in_a_search_is_any_one_character_as_in_the_database(self, kea):
        assert [row["ip"] for row in kea_store.search_leases("printer_hall", scope=EVERY)] == ["10.1.0.12"]
        assert [row["ip"] for row in kea_store.search_leases("r_amer", scope=ONE)] == ["10.1.0.17"]


class TestTheLeasesPage:
    def test_the_default_page_is_the_current_leases_newest_end_first(self, kea):
        page = kea_store.lease_page(LeaseQuery(), scope=EVERY)
        assert page.total == 6 and page.expiring_soon == 4
        assert [row["ip"] for row in page.rows] == [
            "10.2.0.11",
            "10.1.0.11",
            "10.1.0.10",
            "10.1.0.16",
            "10.1.0.17",
            "10.1.0.12",
        ]
        assert set(page.rows[0]) == {
            "ip",
            "hostname",
            "mac_hex",
            "subnet_id",
            "state",
            "expire",
            "obtained",
            "expires",
            "expires_soon",
        }
        assert [row["expires_soon"] for row in page.rows] == [0, 0, 1, 1, 1, 1]

    def test_show_expired_is_every_row_and_counts_no_expiring(self, kea):
        page = kea_store.lease_page(LeaseQuery(show_expired=True, sort="ip", desc=False), scope=EVERY)
        assert page.total == 10 and page.expiring_soon == 0 and [row["state"] for row in page.rows[4:6]] == [1, 2]

    def test_one_subnet_and_the_scope(self, kea):
        assert kea_store.lease_page(LeaseQuery(subnet_id=2), scope=EVERY).total == 1
        assert kea_store.lease_page(LeaseQuery(), scope=ONE).total == 5
        with pytest.raises(ValueError):
            kea_store.lease_page(LeaseQuery(subnet_id=2), scope=ONE)

    def test_search_expiring_and_paging(self, kea):
        assert [row["ip"] for row in kea_store.lease_page(LeaseQuery(search="00:1"), scope=EVERY).rows] == [
            "10.1.0.11",
            "10.1.0.10",
            "10.1.0.16",
            "10.1.0.12",
        ]
        assert kea_store.lease_page(LeaseQuery(expiring=True), scope=EVERY).total == 4
        second = kea_store.lease_page(LeaseQuery(sort="ip", desc=False, per_page=4, page=2), scope=EVERY)
        assert second.total == 6 and [row["ip"] for row in second.rows] == ["10.1.0.17", "10.2.0.11"]

    @pytest.mark.parametrize(
        "sort, first",
        [
            ("ip", "10.1.0.10"),
            ("hostname", "10.1.0.16"),
            ("mac", "10.1.0.10"),
            ("subnet", "10.1.0.10"),
            ("obtained", "10.2.0.11"),
            ("expires", "10.1.0.12"),
        ],
    )
    def test_each_sort_ascending(self, kea, sort, first):
        rows = kea_store.lease_page(LeaseQuery(sort=sort, desc=False), scope=EVERY).rows
        assert rows[0]["ip"] == first and len(rows) == 6

    def test_rows_of_one_key_keep_address_order_in_both_directions(self, kea):
        for desc in (False, True):
            rows = kea_store.lease_page(LeaseQuery(subnet_id=1, sort="subnet", desc=desc), scope=EVERY).rows
            assert [row["ip"] for row in rows] == ["10.1.0.10", "10.1.0.11", "10.1.0.12", "10.1.0.16", "10.1.0.17"]

    def test_the_reserved_filter_asks_the_caller_for_the_reserved_clients(self, kea):
        asked = []

        def reserved():
            asked.append(1)
            return {"AABBCC000011", "AABBCC000099"}

        query = LeaseQuery(conditions=(("EXISTS (...)", ()),), reserved_of=reserved, sort="ip", desc=False)
        assert [row["ip"] for row in kea_store.lease_page(query, scope=EVERY).rows] == ["10.1.0.11", "10.1.0.17"]
        assert asked == [1]
        with pytest.raises(TypeError):
            kea_store.lease_page(LeaseQuery(conditions=(("EXISTS (...)", ()),)), scope=EVERY)

    def test_a_window_of_minutes_shows_no_lease_as_on_the_database(self, kea):
        """The statement's window matches no row of Kea's database (registered); the page answers the same from Kea until it is fixed for both."""
        page = kea_store.lease_page(LeaseQuery(minutes=60), scope=EVERY)
        assert (page.rows, page.total, page.expiring_soon) == ([], 0, 0)


class TestWrites:
    """(Q266) The writes were refused in the step that added this engine; they are `tests/test_q266_store.py`'s now. Held here: a write is one
    command, `lease4-del`, and nothing else of Kea's is changed by this engine."""

    def test_a_release_is_one_lease4_del(self, kea):
        assert kea_store.release_lease("10.1.0.10", scope=EVERY) == 1
        assert kea.calls == [("lease4-del", {"ip-address": "10.1.0.10"})]


class TestTheDoor:
    def test_the_engine_follows_jen_config(self, kea, monkeypatch):
        assert kea_store._lease_engine() is api_engine
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", True)
        assert kea_store._lease_engine() is sql_engine
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        assert kea_store._lease_engine() is api_engine

    def test_statements_needs_the_reservation_half_only(self, kea, monkeypatch):
        stand_in = types.SimpleNamespace(
            _conn=None, _cur=object()
        )  # what a holder's connection has: HostRows reads these two

        @contextlib.contextmanager
        def connection(fresh=False):
            yield stand_in

        monkeypatch.setattr(sql_engine, "statements", connection)
        with kea_store.statements() as held:
            # leases are read from Kea: the reservation statements still have their connection
            assert held is stand_in
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", False)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", True)
        # Q268: reservations that are not in Kea's database are answered from Kea (HostRows), no longer refused
        with kea_store.statements() as held:
            assert isinstance(held, HostRows)
            assert held.base is stand_in  # the lease half still runs on the connection there is

    def test_a_scope_is_still_required(self, kea):
        with pytest.raises(TypeError):
            kea_store.active_counts([1], scope=None)
        with pytest.raises(ValueError):
            kea_store.active_lease_at("10.1.0.10", scope=ONE)

    def test_dropping_the_reading_makes_the_next_read_ask(self, kea):
        kea_store.active_counts([1], scope=EVERY)
        kea_store.active_counts([1], scope=EVERY)
        assert len(kea.calls) == 1
        kea_store.drop_lease_snapshot()
        kea_store.active_counts([1], scope=EVERY)
        assert len(kea.calls) == 2


_NOT_LEASE_READS = {
    "restrict",
    "statements",
    "statements6",
    "lease6_page",  # (Q276) the IPv6 leases have their own twin, `api_engine6`
    "active_lease6_counts",
    "lease6_to_release",
    "release_lease6",
    "reservation_status_condition",
    "lease_table_rows",  # (Q266) the database's own row count, asked only when the database is what is being changed to
    "lease_rows_without_hwaddr",  # (Q267) the database's own answer, asked before Kea is asked for a lease
    "host_table_rows",  # (Q268) the database's own row count of reservations, asked only when the database is what is being changed to
}


class TestBothEnginesHaveEveryFunction:
    def _functions(self, module):
        return {
            name: found
            for name, found in vars(module).items()
            if inspect.isfunction(found) and found.__module__ == module.__name__ and not name.startswith("_")
        }

    def test_every_lease_function_of_the_sql_engine_has_a_twin_with_the_same_arguments(self):
        ours = self._functions(api_engine)
        theirs = {name: found for name, found in self._functions(sql_engine).items() if name not in _NOT_LEASE_READS}
        assert len(theirs) == 32  # (Q272) 32: `active_leases_of_macs`
        for name, found in theirs.items():
            assert name in ours, f"api_engine has no {name}"
            assert list(inspect.signature(ours[name]).parameters) == list(inspect.signature(found).parameters), name

    def test_every_lease_function_of_the_door_reaches_both(self):
        """A door function that still names the SQL engine for a lease read would answer from the database on an install that has none."""
        source = (ROOT / "jen/services/kea_store/__init__.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in tree.body:
            if not isinstance(node, ast.FunctionDef) or node.name.startswith("_"):
                continue
            named = {
                inner.attr
                for inner in ast.walk(node)
                if isinstance(inner, ast.Attribute) and isinstance(inner.value, ast.Name) and inner.value.id == "_sql"
            }
            allowed = {
                "LEASE_SORTS",
                "LEASE_STATEMENTS",
                "Statements",
                "statements",
                "statements6",
                "lease6_page",
                "active_lease6_counts",
                "lease6_to_release",
                "release_lease6",
                "reservation_status_condition",
            }
            assert named <= allowed, f"{node.name} reads leases from the SQL engine by name: {sorted(named - allowed)}"


class TestLeaseStatements:
    def _class(self):
        tree = ast.parse((ROOT / "jen/services/kea_store/sql_engine.py").read_text(encoding="utf-8"))
        return next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Statements")

    def test_the_list_is_exactly_the_statements_that_read_the_lease_table(self):
        reads = set()
        for node in self._class().body:
            if not isinstance(node, ast.FunctionDef):
                continue
            body = ast.unparse(
                ast.Module(body=node.body[1:] if ast.get_docstring(node) else node.body, type_ignores=[])
            )
            if "lease4" in body or "active_lease4" in body or "ACTIVE_LEASE4" in body or "consumption" in body:
                reads.add(node.name)
        assert reads == set(sql_engine.LEASE_STATEMENTS)
        assert len(reads) == 9

    def test_no_module_outside_the_door_runs_one_by_its_name(self):
        found = []
        for folder in ("jen", "plugins"):
            for path in sorted((ROOT / folder).rglob("*.py")):
                rel = path.relative_to(ROOT).as_posix()
                if rel.startswith("jen/services/kea_store/"):
                    continue
                for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                    if (
                        isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr in sql_engine.LEASE_STATEMENTS
                    ):
                        if (
                            node.func.attr == "pool_use"
                            and isinstance(node.func.value, ast.Name)
                            and node.func.value.id == "__store"
                        ):
                            continue  # the door's own scoped function of that name
                        found.append(f"{rel}:{node.lineno} {node.func.attr}")
        assert found == []

    def test_a_name_that_is_not_of_the_kind_is_refused(self):
        with pytest.raises(ValueError):
            kea_store.lease_count_on(None, "alerts_check_alerts_1", 1)
        with pytest.raises(ValueError):
            kea_store.lease_rows_on(None, "dashboard_api_stats_2")
        with pytest.raises(ValueError):
            kea_store.lease_count_on(None, "reservations_export_reservations_1", 1)


class _Holder:
    """A holder's `statements()` with the reservation half's answers laid in: each statement records its call and loads what `fetchall` gives."""

    def __init__(self, answers):
        self.answers, self.ran, self._rows = answers, [], []

    def __getattr__(self, name):
        if name not in self.answers:
            raise AttributeError(name)

        def run(*args, **kwargs):
            self.ran.append(name)
            self._rows = list(self.answers[name])

        return run

    def fetchall(self):
        return self._rows


class TestHolders:
    def test_the_counts(self, kea):
        holder = _Holder({"reserved_hw_of_subnet": [{"mac_hex": "AABBCC000011"}, {"mac_hex": "AABBCC000013"}]})
        assert kea_store.lease_count_on(holder, "alerts_take_lease_snapshot_3", 1) == 5
        assert kea_store.lease_count_on(holder, "alerts_build_daily_summary_2", 2) == 1
        assert holder.ran == []
        assert kea_store.lease_count_on(holder, "dashboard_api_stats_2", 1) == 4
        assert kea_store.lease_count_on(holder, "alerts_take_lease_snapshot_2", 1) == 4
        assert holder.ran == ["reserved_hw_of_subnet", "reserved_hw_of_subnet"]
        assert kea_store.pool_use_on(holder, 1, [{"pool": "10.1.0.10 - 10.1.0.12"}]) == 3

    def test_the_alert_loops_rows(self, kea):
        holder = _Holder(
            {
                "reserved_hw_by_subnet": [
                    {"subnet_id": 1, "mac_hex": "AABBCC000011"},
                    {"subnet_id": 1, "mac_hex": "AABBCC000021"},
                ]
            }
        )
        rows = kea_store.lease_rows_on(holder, "alerts_check_alerts_1")
        assert len(rows) == 6 and rows[0] == {
            "ip": "10.1.0.10",
            "hwaddr": bytes.fromhex("aabbcc000010"),
            "hostname": "alpha",
            "subnet_id": 1,
        }
        marked = kea_store.lease_rows_on(holder, "alerts_check_alerts_2", fresh=True)
        assert {row["ip"]: row["is_reserved"] for row in marked} == {
            "10.1.0.10": 0,
            "10.1.0.11": 1,
            "10.1.0.12": 0,
            "10.1.0.16": 0,
            "10.1.0.17": 0,
            "10.2.0.11": 0,  # reserved in subnet 1, leased in subnet 2: the statement joins on the lease's own subnet
        }
        assert (
            sum(1 for command, _ in kea.calls if command == "lease4-get-page") == 2
        )  # the page's reading, then the loop's fresh one

    def test_held_rows(self, kea):
        holder = _Holder(
            {
                "reserved_addresses_by_hw": [
                    {"res_mac_hex": "AABBCC0000AA", "ip": "10.1.0.10", "subnet_id": 1},  # held by another client
                    {"res_mac_hex": "AABBCC000011", "ip": "10.1.0.11", "subnet_id": 1},  # held by its own client
                    {
                        "res_mac_hex": "AABBCC0000BB",
                        "ip": "10.1.0.13",
                        "subnet_id": 1,
                    },  # the lease there is past its end
                    {"res_mac_hex": "AABBCC0000CC", "ip": "10.1.0.200", "subnet_id": 1},  # no lease
                    {"res_mac_hex": "AABBCC0000DD", "ip": "10.2.0.11", "subnet_id": 2},  # held by another client
                ]
            }
        )
        rows = kea_store.held_rows_on(holder, 10)
        assert rows == [
            {"res_mac_hex": "AABBCC0000AA", "ip": "10.1.0.10", "subnet_id": 1, "holder_hex": "AABBCC000010"},
            {"res_mac_hex": "AABBCC0000DD", "ip": "10.2.0.11", "subnet_id": 2, "holder_hex": "AABBCC000021"},
        ]
        assert len(kea_store.held_rows_on(holder, 1)) == 1

    def test_the_reservations_list(self, kea):
        hosts = [
            {"host_id": 1, "ip": "10.1.0.11", "hostname": "bravo-res", "mac_hex": "AABBCC000011", "subnet_id": 1},
            {"host_id": 2, "ip": "10.1.0.13", "hostname": "charlie-res", "mac_hex": "AABBCC000013", "subnet_id": 1},
            {"host_id": 3, "ip": "10.1.0.50", "hostname": "nobody", "mac_hex": "AABBCC000050", "subnet_id": 1},
            {"host_id": 4, "ip": "10.2.0.11", "hostname": "bootp-res", "mac_hex": "AABBCC000021", "subnet_id": 2},
        ]
        holder = _Holder({"reservations_without_leases": hosts})
        rows, total = kea_store.reservation_page_on(
            holder, ["h.dhcp4_subnet_id > 0"], [], "all", "h.ipv4_address", "asc", None, 1
        )
        assert total == 4 and [row["lease_mac_hex"] for row in rows] == ["AABBCC000011", None, None, "AABBCC000021"]
        assert rows[1]["lease_expire"] is None and isinstance(rows[0]["lease_expire"], datetime.datetime)
        active, n = kea_store.reservation_page_on(holder, [], [], "active", "h.ipv4_address", "asc", None, 1)
        assert n == 2 and [row["host_id"] for row in active] == [1, 4]
        inactive, n = kea_store.reservation_page_on(holder, [], [], "inactive", "h.ipv4_address", "asc", 1, 2)
        assert n == 2 and [row["host_id"] for row in inactive] == [3]

"""
tests/test_q268_door.py
───────────────────────
Q268: which implementation of the reservation statements answers (`kea_store.statements()`), and what the door's own functions do with rows.

  TestTheDecisionTable            DESIGN.md "When which implementation answers": one test per row, including a silent Kea, `beside_leases`, `fresh`
  TestTheInertDefault             a unit test that does not name Kea's configuration sends no `config-get` for a reservation read
  TestTheFourLeaseJoins           `lease_count_on`, `lease_rows_on`, `held_rows_on`, `reservation_page_on` with `HostRows` and the leases in the table
                                  answer what the joined SQL answers on the same tables; then with a reservation of Kea's configuration file added
  TestTheReservedFilter           `lease_page`'s Reserved filter when reservations come from rows
  TestWhatTheInstallNeeds         `required_hooks()`, `reservations_readable()`, `config_reservations_read()`, `reservations_from_rows()`
  TestTheCheckedChange            `facts.change_hosts`: each refusal writes nothing; both directions write one value and forget what was read
  TestTheMismatches               `facts.mismatches` for the two sentences this release added

The data set is `tests/test_q268_rows.py`'s (its fixture is this module's own autouse one); Kea is the stand-in of `tests/test_q268_set.py`.
"""

import pytest

from jen import extensions
from jen.routes import leases as leases_routes
from jen.services import kea as kea_svc
from jen.services import kea_store
from jen.services.kea_store import facts, host_set, no_database, sql_engine
from jen.services.kea_store.host_rows import HostRows
from jen.services.kea_store.model import API, SQL, LeaseQuery, Scope, StoreUnavailable
from tests.test_q268_rows import (  # noqa: F401 - the data set is this module's autouse fixture
    _as_set,
    _number,
    _project,
    _the_data_set,
)
from tests.test_q268_set import HW1, SERVER, Kea, dhcp4_of

CONFIG_RESERVATION = {"hw-address": "aa:bb:cc:61:11:50", "ip-address": "10.61.0.150", "hostname": "cfg-res"}
CONFLICTING = {"hw-address": "aa:bb:cc:61:99:99", "ip-address": "10.61.0.150", "hostname": "cfg-conflict"}
# (address, identifier hex, subnet, state, expire): L1 owner of a reservation, L2 held by another client, L3 dynamic, L4 past its end, L5 declined,
# L6 owner in 62, L7 the roamer in 62, L8 owner of a twin
LEASES = [
    ("10.61.0.10", "AABBCC610010", 61, 0, "NOW() + INTERVAL 2 HOUR"),
    ("10.61.0.11", "DEADBEEF0011", 61, 0, "NOW() + INTERVAL 2 HOUR"),
    ("10.61.0.150", "AABBCC611150", 61, 0, "NOW() + INTERVAL 2 HOUR"),
    ("10.61.0.151", "AABBCC611151", 61, 0, "NOW() - INTERVAL 1 HOUR"),
    ("10.61.0.152", "AABBCC611152", 61, 1, "NOW() + INTERVAL 2 HOUR"),
    ("10.62.0.10", "AABBCC620010", 62, 0, "NOW() + INTERVAL 2 HOUR"),
    ("10.62.0.160", "AABBCC610010", 62, 0, "NOW() + INTERVAL 2 HOUR"),
    ("10.61.0.99", "AABBCC610099", 61, 0, "NOW() + INTERVAL 2 HOUR"),
]


@pytest.fixture
def kea(monkeypatch):
    found = Kea()
    monkeypatch.setattr(kea_svc, "kea_command", found)
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: SERVER)
    monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
    host_set.drop()
    yield found
    host_set.drop()


def configure(monkeypatch, *, leases=True, hosts=True, host="127.0.0.1"):
    monkeypatch.setattr(extensions, "KEA_DB_HOST", host)
    monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", leases)
    monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", hosts)


def kind_of(**kwargs):
    with kea_store.statements(**kwargs) as db:
        return type(db), db


def _with_leases(db):
    with db.cursor() as cur:
        for address, hexed, subnet, state, expire in LEASES:
            cur.execute(
                "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, hostname, state) "
                f"VALUES (INET_ATON(%s), UNHEX(%s), 3600, {expire}, %s, 'leased', %s)",  # nosec B608 - this file's own fixed fragments
                (address, hexed, subnet, state),
            )
    db.commit()


class TestTheDecisionTable:
    def test_a_database_that_holds_the_reservations_and_a_file_with_none_is_the_plain_statements(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch)
        kind, _ = kind_of()
        assert kind is sql_engine.Statements
        assert kea_store.reservations_from_rows() is False and kea_store.config_reservations_read() is True
        assert kea.count("config-get") == 1, "Kea is asked, once"

    def test_a_database_and_a_file_that_holds_some_is_rows_over_the_table_and_the_file(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch)
        kea.dhcp4 = dhcp4_of(subnets={61: [CONFIG_RESERVATION]})
        with kea_store.statements() as db:
            assert type(db) is HostRows and db.base is not None
            db.reservations_without_leases("h.ipv4_address", "asc", ["h.dhcp4_subnet_id > 0"], [])
            found = db.fetchall()
        sources = {row["source"] for row in found}
        assert sources == {"database", "config"}
        assert "cfg-res" in {row["hostname"] for row in found}
        assert len([row for row in found if row["source"] == "database"]) == 15, (
            "the table's whole IPv4 set, read whole"
        )
        assert kea.count("reservation-get-page") == 0, "Kea is not asked for what the table holds"

    def test_a_database_and_a_kea_that_is_silent_is_the_plain_statements_and_says_it_was_not_read(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch)
        kea.fail["config-get"] = {"result": 1, "text": "x", "transport": "connect"}
        kind, _ = kind_of()
        assert kind is sql_engine.Statements
        assert kea_store.config_reservations_read() is False and kea_store.reservations_from_rows() is False

    def test_a_database_and_no_server_is_the_plain_statements(self, kea, monkeypatch, real_config_reservations):
        configure(monkeypatch)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        kind, _ = kind_of()
        assert kind is sql_engine.Statements and kea.calls == []

    def test_with_neither_half_in_the_database_rows_come_from_the_file_alone_even_with_a_database_named(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch, leases=False, hosts=False)
        kea.dhcp4 = dhcp4_of(subnets={61: [CONFIG_RESERVATION]})
        kind, db = kind_of()
        assert kind is HostRows and db.base is None, "nothing is read from the database, so no connection is held"
        db.subnets_subnets_1(61)
        assert db.fetchone() == {"cnt": 1}

    def test_no_database_named_means_no_connection_under_the_rows(self, kea, monkeypatch, real_config_reservations):
        configure(monkeypatch, leases=False, hosts=False, host="")
        kea.dhcp4 = dhcp4_of(subnets={61: [CONFIG_RESERVATION]})
        kind, db = kind_of()
        assert kind is HostRows and db.base is None
        db.subnets_subnets_1(61)
        assert db.fetchone() == {"cnt": 1}

    def test_reservations_only_in_the_database_but_the_leases_in_the_table_keeps_the_connection_for_the_lease_statements(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch, leases=True, hosts=False)
        kea.dhcp4 = dhcp4_of(subnets={61: [CONFIG_RESERVATION]})
        with kea_store.statements() as db:
            assert type(db) is HostRows and db.base is not None
            db.alerts_take_lease_snapshot_3(61)
            assert db.fetchone() == {"cnt": 0}

    def test_kea_names_a_hosts_database_so_its_rows_are_asked_of_kea(self, kea, monkeypatch, real_config_reservations):
        configure(monkeypatch, leases=False, hosts=False, host="")
        kea.dhcp4 = dhcp4_of(subnets={61: [CONFIG_RESERVATION]}, **{"hosts-database": {"type": "mysql"}})
        kea.hosts = [{"subnet-id": 62, "hw-address": "aa:bb:cc:62:00:01", "ip-address": "10.62.0.1"}]
        _, db = kind_of()
        db.reservations_without_leases("h.ipv4_address", "asc", ["h.dhcp4_subnet_id > 0"], [])
        assert [(row["source"], row["subnet_id"]) for row in db.fetchall()] == [("config", 61), ("database", 62)]
        assert kea.count("reservation-get-page") == 2  # the page, and the result 3 that ends the read
        command, arguments = next(call for call in kea.calls if call[0] == "reservation-get-page")
        # (Q270, outside review finding 3) Kea reads no `operation-target` for a page (FACTS.md K4): it is not sent, and the one limit is
        assert "operation-target" not in arguments and arguments["limit"] == host_set.HOST_PAGE_LIMIT

    def test_kea_names_no_hosts_database_so_it_is_not_asked_for_one(self, kea, monkeypatch, real_config_reservations):
        configure(monkeypatch, leases=False, hosts=False, host="")
        kea.dhcp4 = dhcp4_of(subnets={61: [CONFIG_RESERVATION]})
        _, db = kind_of()
        db.subnets_subnets_1(61)
        db.fetchone()
        assert kea.count("reservation-get-page") == 0

    def test_where_kea_holds_them_and_kea_is_silent_the_first_statement_raises_and_the_second_does_too(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch, leases=False, hosts=False, host="")
        kea.fail["config-get"] = {"result": 1, "text": "x", "transport": "connect"}
        with kea_store.statements() as db:
            for _ in range(2):
                with pytest.raises(StoreUnavailable) as caught:
                    db.subnets_subnets_1(61)
                assert "did not answer" in caught.value.sentence
            assert db.fetchall() == [], "nothing was answered: no empty answer was made up for a statement that raised"

    def test_a_silent_kea_is_a_sentence_for_every_reading_statement(self, kea, monkeypatch, real_config_reservations):
        configure(monkeypatch, leases=False, hosts=False, host="")
        kea.fail["config-get"] = {"result": 1, "text": "x", "transport": "connect"}
        with kea_store.statements() as db:
            for call in (
                lambda: db.reserved_hw_by_subnet(),
                lambda: db.reservations_reservations_2(where=["h.dhcp4_subnet_id > 0"], params=[]),
                lambda: db.reservation_by_key(1, 0, "aa"),
                lambda: db.health_doctor_hosts_1(),
            ):
                with pytest.raises(StoreUnavailable):
                    call()

    def test_a_hosts_database_that_cannot_be_read_is_a_sentence_and_not_the_files_rows_alone(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch, leases=False, hosts=False, host="")
        kea.dhcp4 = dhcp4_of(subnets={61: [CONFIG_RESERVATION]}, **{"hosts-database": {"type": "mysql"}})
        kea.fail["reservation-get-page"] = {"result": 2, "text": "not supported"}
        with kea_store.statements() as db, pytest.raises(StoreUnavailable) as caught:
            db.subnets_subnets_1(61)
        assert "libdhcp_host_cmds.so" in caught.value.sentence

    def test_beside_leases_with_no_server_and_no_reservations_in_a_database_is_no_reservations(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch, leases=False, hosts=False, host="")
        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        kind, db = kind_of(beside_leases=True)
        assert kind is no_database.NoReservations
        db.subnets_subnets_1(61)
        assert db.fetchone() == {"cnt": 0}
        assert kea.calls == []

    def test_beside_leases_with_no_server_and_leases_in_a_database_is_the_plain_statements(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch, leases=True, hosts=False)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        kind, _ = kind_of(beside_leases=True)
        assert kind is sql_engine.Statements

    def test_beside_leases_with_a_server_is_rows_and_not_no_reservations(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch, leases=False, hosts=False, host="")
        kea.dhcp4 = dhcp4_of(subnets={61: [CONFIG_RESERVATION]})
        kind, db = kind_of(beside_leases=True)
        assert kind is HostRows
        db.subnets_subnets_1(61)
        assert db.fetchone() == {"cnt": 1}

    def test_without_beside_leases_no_server_is_a_sentence_for_the_page_that_is_the_reservations(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch, leases=False, hosts=False, host="")
        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: None)
        assert kea_store.reservations_readable() == (False, host_set.NO_SERVER)
        with kea_store.statements() as db, pytest.raises(StoreUnavailable) as caught:
            db.subnets_subnets_1(61)
        assert caught.value.sentence == host_set.NO_SERVER

    def test_fresh_asks_kea_again_inside_the_ttl_and_a_plain_read_does_not(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch, leases=False, hosts=False, host="")
        kea.dhcp4 = dhcp4_of(subnets={61: [CONFIG_RESERVATION]})
        for _ in range(2):
            with kea_store.statements() as db:
                db.subnets_subnets_1(61)
        assert kea.count("config-get") == 1
        for _ in range(2):
            with kea_store.statements(fresh=True) as db:
                db.subnets_subnets_1(61)
        assert kea.count("config-get") == 3

    def test_fresh_on_the_database_ends_the_holders_transaction(self, kea, monkeypatch, real_config_reservations, db):
        configure(monkeypatch)
        kea.dhcp4 = dhcp4_of(subnets={61: [CONFIG_RESERVATION]})
        with kea_store.statements() as first:
            first.subnets_subnets_1(61)
            before = first.fetchone()["cnt"]
            with db.cursor() as cur:
                cur.execute(
                    "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address) VALUES (UNHEX('AA11'), 0, 61, INET_ATON('10.61.0.250'))"
                )
            db.commit()
            with kea_store.statements(fresh=True) as again:
                again.subnets_subnets_1(61)
                assert again.fetchone()["cnt"] == before + 1, "the table's new row"

    def test_keas_answer_never_picks_the_engine(self, kea, monkeypatch, real_config_reservations):
        configure(monkeypatch, hosts=False)
        kea.dhcp4 = dhcp4_of(**{"hosts-database": {"type": "mysql"}})
        assert kea_store.engine().hosts == API
        configure(monkeypatch, hosts=True)
        kea.dhcp4 = dhcp4_of()
        host_set.drop()
        assert kea_store.engine().hosts == SQL


class TestTheInertDefault:
    def test_a_reservation_read_sends_no_config_get_without_the_opt_in(self, kea, monkeypatch):
        configure(monkeypatch)
        with kea_store.statements() as db:
            db.subnets_subnets_1(61)
            db.fetchone()
            assert type(db) is sql_engine.Statements
        assert kea.count("config-get") == 0
        assert kea_store.config_reservations_read() is False and kea_store.reservations_from_rows() is False

    def test_with_the_opt_in_it_is_asked(self, kea, monkeypatch, real_config_reservations):
        configure(monkeypatch)
        with kea_store.statements():
            pass
        assert kea.count("config-get") == 1

    def test_what_was_read_is_forgotten_between_tests(self, kea, monkeypatch, real_config_reservations):
        assert not host_set._config_cache


# ── the four lease joins ─────────────────────────────────────────────────────


@pytest.fixture
def joins(db, monkeypatch):
    """`(plain, rows, with_config)` holders over the one data set: the plain `Statements`, `HostRows` over the table alone, and `HostRows` over the table
    and `config` (a list of file reservations)."""
    configure(monkeypatch)
    _with_leases(db)
    base = sql_engine.Statements(db)

    def rows_over(*reservations):
        config = host_set.rows_of_config(dhcp4_of(subnets={61: list(reservations)})) if reservations else []
        return HostRows(base, lambda: host_set.rows_of_table(base) + config)

    return base, rows_over


class TestTheFourLeaseJoins:
    COUNTING = ["alerts_take_lease_snapshot_3", "alerts_build_daily_summary_2"]
    DYNAMIC = ["dashboard_api_stats_2", "alerts_take_lease_snapshot_2"]

    @pytest.mark.parametrize("statement", COUNTING + DYNAMIC)
    def test_lease_count_on_the_same_as_the_joined_sql(self, joins, statement):
        base, rows_over = joins
        for subnet_id in (61, 62, 63, 0):
            plain = kea_store.lease_count_on(base, statement, subnet_id)
            assert kea_store.lease_count_on(rows_over(), statement, subnet_id) == plain, (statement, subnet_id)

    def test_the_counts_are_the_ones_the_data_set_has(self, joins):
        base, rows_over = joins
        assert [kea_store.lease_count_on(rows_over(), "alerts_take_lease_snapshot_3", s) for s in (61, 62, 63)] == [
            4,
            2,
            0,
        ]
        assert [kea_store.lease_count_on(rows_over(), "dashboard_api_stats_2", s) for s in (61, 62, 63)] == [2, 0, 0]

    def test_a_reservation_of_the_file_is_a_client_that_is_not_dynamic(self, joins):
        base, rows_over = joins
        assert kea_store.lease_count_on(rows_over(CONFIG_RESERVATION), "dashboard_api_stats_2", 61) == 1
        assert kea_store.lease_count_on(rows_over(CONFIG_RESERVATION), "alerts_take_lease_snapshot_2", 61) == 1
        assert kea_store.lease_count_on(rows_over(CONFIG_RESERVATION), "alerts_take_lease_snapshot_3", 61) == 4

    def test_a_reservation_of_the_file_in_another_subnet_does_not_make_the_client_not_dynamic(self, joins):
        base, rows_over = joins
        other = {**CONFIG_RESERVATION, "ip-address": "10.62.0.150"}
        found = HostRows(
            base, lambda: host_set.rows_of_table(base) + host_set.rows_of_config(dhcp4_of(subnets={62: [other]}))
        )
        assert kea_store.lease_count_on(found, "dashboard_api_stats_2", 61) == 2

    def test_a_statement_that_does_not_count_is_refused(self, joins):
        base, rows_over = joins
        with pytest.raises(ValueError):
            kea_store.lease_count_on(rows_over(), "alerts_check_alerts_1", 61)

    @staticmethod
    def _normal(rows):
        return _as_set(
            [
                {
                    "ip": row["ip"],
                    "hostname": row["hostname"],
                    "subnet_id": row["subnet_id"],
                    "hwaddr": bytes(row["hwaddr"]).hex().upper() if row["hwaddr"] else "",
                    "is_reserved": int(row["is_reserved"]) if "is_reserved" in row else None,
                }
                for row in rows
            ]
        )

    @pytest.mark.parametrize("statement", ["alerts_check_alerts_1", "alerts_check_alerts_2"])
    def test_lease_rows_on_the_same_as_the_joined_sql(self, joins, statement):
        base, rows_over = joins
        plain = kea_store.lease_rows_on(base, statement)
        assert len(plain) == 6
        assert self._normal(kea_store.lease_rows_on(rows_over(), statement)) == self._normal(plain)

    def test_lease_rows_on_marks_a_client_the_file_reserves(self, joins):
        base, rows_over = joins
        found = kea_store.lease_rows_on(rows_over(CONFIG_RESERVATION), "alerts_check_alerts_2")
        marked = {row["ip"]: int(row["is_reserved"]) for row in found}
        assert marked["10.61.0.150"] == 1 and marked["10.61.0.11"] == 0 and marked["10.61.0.10"] == 1

    def test_lease_rows_on_by_the_other_statement_does_not_carry_the_mark(self, joins):
        base, rows_over = joins
        assert all("is_reserved" not in row for row in kea_store.lease_rows_on(rows_over(), "alerts_check_alerts_1"))

    def test_held_rows_on_the_same_as_the_joined_sql(self, joins):
        base, rows_over = joins
        cols = ["res_mac_hex", "ip", "subnet_id", "holder_hex"]
        plain = _project(kea_store.held_rows_on(base, 1000), cols)
        assert _as_set(plain) == _as_set(
            [
                {"res_mac_hex": "AABBCC610011", "ip": "10.61.0.11", "subnet_id": 61, "holder_hex": "DEADBEEF0011"},
                {"res_mac_hex": "AABBCC620098", "ip": "10.61.0.99", "subnet_id": 62, "holder_hex": "AABBCC610099"},
            ]
        )
        assert _as_set(_project(kea_store.held_rows_on(rows_over(), 1000), cols)) == _as_set(plain)

    def test_held_rows_on_is_limited(self, joins):
        base, rows_over = joins
        assert len(kea_store.held_rows_on(base, 1)) == 1 and len(kea_store.held_rows_on(rows_over(), 1)) == 1

    def test_held_rows_on_sees_a_file_reservation_whose_address_another_client_holds(self, joins):
        base, rows_over = joins
        found = kea_store.held_rows_on(rows_over(CONFLICTING), 1000)
        assert {"res_mac_hex": "AABBCC619999", "holder_hex": "AABBCC611150"} in [
            {k: row[k] for k in ("res_mac_hex", "holder_hex")} for row in found
        ]

    def test_held_rows_on_does_not_hold_a_file_reservation_against_its_own_client(self, joins):
        base, rows_over = joins
        found = kea_store.held_rows_on(rows_over(CONFIG_RESERVATION), 1000)
        assert "AABBCC611150" not in {row["res_mac_hex"] for row in found}

    PAGES = [
        (["h.dhcp4_subnet_id > 0"], []),
        (["h.dhcp4_subnet_id > 0", "h.dhcp4_subnet_id=%s"], [61]),
        (["h.dhcp4_subnet_id > 0", "h.dhcp4_subnet_id IN (%s,%s)"], [61, 62]),
        (["h.dhcp4_subnet_id > 0", "1=0"], []),
    ]
    SORTS = {
        "h.ipv4_address": lambda r: _number(r["ip"]),
        "COALESCE(h.hostname, '')": lambda r: (r["hostname"] or "").lower(),
        "h.dhcp_identifier": lambda r: r["mac_hex"],
        "h.dhcp4_subnet_id": lambda r: r["subnet_id"],
    }
    COLS = ["ip", "hostname", "mac_hex", "subnet_id", "id_type", "lease_mac_hex"]

    @staticmethod
    def _page(holder, where, params, status, sort_col, direction, per_page, page):
        rows, total = kea_store.reservation_page_on(
            holder, list(where), list(params), status, sort_col, direction, per_page, page
        )
        return list(rows), total

    @pytest.mark.parametrize("status", ["all", "active", "inactive", "anything-else"])
    @pytest.mark.parametrize("sort_col", list(SORTS))
    def test_reservation_page_on_the_same_as_the_joined_sql_unpaged(self, joins, status, sort_col):
        base, rows_over = joins
        order = self.SORTS[sort_col]
        for where, params in self.PAGES:
            for direction in ("asc", "desc"):
                sql, sql_total = self._page(base, where, params, status, sort_col, direction, None, 1)
                mine, mine_total = self._page(rows_over(), where, params, status, sort_col, direction, None, 1)
                assert mine_total == sql_total == len(sql)
                assert _as_set(_project(mine, self.COLS)) == _as_set(_project(sql, self.COLS)), (
                    where,
                    status,
                    sort_col,
                )
                assert [order(r) for r in mine] == [order(r) for r in sql]
                assert {r["ip"]: r["lease_expire"] is None for r in mine} == {
                    r["ip"]: r["lease_expire"] is None for r in sql
                }

    @pytest.mark.parametrize("status", ["all", "active", "inactive"])
    @pytest.mark.parametrize("per_page, page", [(3, 1), (3, 2), (3, 3), (3, 9), (5, 1), (1, 4)])
    def test_reservation_page_on_a_page_has_the_same_total_the_same_size_and_the_same_keys(
        self, joins, status, per_page, page
    ):
        base, rows_over = joins
        for sort_col, order in self.SORTS.items():
            sql, sql_total = self._page(base, *self.PAGES[0], status, sort_col, "asc", per_page, page)
            mine, mine_total = self._page(rows_over(), *self.PAGES[0], status, sort_col, "asc", per_page, page)
            assert (len(mine), mine_total) == (len(sql), sql_total)
            assert [order(r) for r in mine] == [order(r) for r in sql]

    def test_reservation_page_on_the_active_ones_are_those_with_a_current_lease(self, joins):
        base, rows_over = joins
        rows, total = self._page(rows_over(), *self.PAGES[0], "active", "h.ipv4_address", "asc", None, 1)
        assert {r["ip"] for r in rows} == {"10.61.0.10", "10.61.0.11", "10.61.0.99", "10.62.0.10"}
        assert total == 5, "two reservations name 10.61.0.99, and the one lease there is current for both"
        assert all(r["lease_expire"] is not None for r in rows)

    def test_reservation_page_on_a_file_reservation_has_its_lease(self, joins):
        base, rows_over = joins
        rows, total = self._page(
            rows_over(CONFIG_RESERVATION), *self.PAGES[1], "active", "h.ipv4_address", "asc", None, 1
        )
        mine = next(r for r in rows if r["hostname"] == "cfg-res")
        assert mine["lease_mac_hex"] == "AABBCC611150" and mine["lease_expire"] is not None
        assert mine["source"] == "config" and mine["key"] == "61~hw-address~aabbcc611150"
        plain, plain_total = self._page(base, *self.PAGES[1], "active", "h.ipv4_address", "asc", None, 1)
        assert total == plain_total + 1

    def test_reservation_page_on_a_file_reservation_with_a_lease_of_another_client_is_listed_with_that_client(
        self, joins
    ):
        base, rows_over = joins
        rows, _total = self._page(rows_over(CONFLICTING), *self.PAGES[0], "all", "h.ipv4_address", "asc", None, 1)
        mine = next(r for r in rows if r["hostname"] == "cfg-conflict")
        assert mine["lease_mac_hex"] == "AABBCC611150"

    def test_reservation_page_on_no_page_size_is_every_row_and_a_status_filter_runs_before_the_page(self, joins):
        base, rows_over = joins
        rows, total = self._page(rows_over(), *self.PAGES[0], "inactive", "h.ipv4_address", "asc", 2, 2)
        every, every_total = self._page(rows_over(), *self.PAGES[0], "inactive", "h.ipv4_address", "asc", None, 1)
        assert total == every_total == len(every) and len(rows) == min(2, max(0, every_total - 2))

    def test_the_joined_statements_are_refused_on_rows(self, joins):
        base, rows_over = joins
        with pytest.raises(ValueError):
            rows_over().reservations_reservations_1("h.ipv4_address", "asc", "", ["1=1"], [])


# ── the Leases page's Reserved filter ────────────────────────────────────────


class TestTheReservedFilter:
    @staticmethod
    def _query(reserved):
        return LeaseQuery(
            show_expired=True, conditions=((leases_routes.RESERVED_ANY, ()),), reserved_of=lambda: reserved
        )

    @staticmethod
    def _macs(page):
        return sorted(row["mac_hex"] for row in page.rows)

    def test_with_the_table_alone_the_filter_is_the_tables_own_condition(self, db, monkeypatch):
        configure(monkeypatch)
        _with_leases(db)
        monkeypatch.setattr(kea_store, "_config_rows_beside_the_table", lambda: None)
        page = kea_store.lease_page(self._query({"AABBCC611150"}), scope=Scope.ALL)
        assert self._macs(page) == sorted(["AABBCC610010", "AABBCC610010", "AABBCC610099", "AABBCC620010"])

    def test_where_reservations_come_from_rows_the_filter_is_the_hex_list(self, db, monkeypatch):
        configure(monkeypatch)
        _with_leases(db)
        monkeypatch.setattr(kea_store, "_config_rows_beside_the_table", lambda: (object(),))
        page = kea_store.lease_page(self._query({"aabbcc611150", "AABBCC620010"}), scope=Scope.ALL)
        assert self._macs(page) == ["AABBCC611150", "AABBCC620010"] and page.total == 2

    def test_an_empty_list_is_no_row_and_not_every_row(self, db, monkeypatch):
        configure(monkeypatch)
        _with_leases(db)
        monkeypatch.setattr(kea_store, "_config_rows_beside_the_table", lambda: (object(),))
        page = kea_store.lease_page(self._query(set()), scope=Scope.ALL)
        assert page.rows == [] and page.total == 0

    def test_a_query_with_no_conditions_or_no_function_is_left_as_it_was(self, db, monkeypatch):
        configure(monkeypatch)
        _with_leases(db)
        monkeypatch.setattr(kea_store, "_config_rows_beside_the_table", lambda: (object(),))
        assert kea_store.lease_page(LeaseQuery(show_expired=True), scope=Scope.ALL).total == len(LEASES)
        no_function = LeaseQuery(show_expired=True, conditions=((leases_routes.RESERVED_ANY, ()),))
        assert kea_store.lease_page(no_function, scope=Scope.ALL).total == 4

    def test_the_filter_keeps_the_pages_other_conditions(self, db, monkeypatch):
        configure(monkeypatch)
        _with_leases(db)
        monkeypatch.setattr(kea_store, "_config_rows_beside_the_table", lambda: (object(),))
        query = LeaseQuery(
            show_expired=True,
            subnet_id=62,
            conditions=((leases_routes.RESERVED_ANY, ()),),
            reserved_of=lambda: {"AABBCC610010", "AABBCC611150"},
        )
        assert self._macs(kea_store.lease_page(query, scope=Scope.ALL)) == ["AABBCC610010"]


# ── what the install needs ───────────────────────────────────────────────────


class TestWhatTheInstallNeeds:
    def test_a_database_that_holds_the_reservations_needs_the_host_hook(self, kea, monkeypatch):
        configure(monkeypatch)
        assert set(kea_store.required_hooks()) == {facts.HOST_HOOK}
        assert kea_store.required_hooks()[facts.HOST_HOOK]

    def test_leases_in_kea_need_the_lease_hook_as_well(self, kea, monkeypatch):
        configure(monkeypatch, leases=False, hosts=True)
        assert set(kea_store.required_hooks()) == {facts.LEASE_HOOK, facts.HOST_HOOK}

    def test_reservations_in_kea_with_no_hosts_database_need_no_host_hook(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch, leases=True, hosts=False)
        kea.dhcp4 = dhcp4_of(subnets={61: [HW1]})
        assert kea_store.required_hooks() == {}

    def test_a_hosts_database_in_keas_configuration_needs_the_host_hook(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch, leases=True, hosts=False)
        kea.dhcp4 = dhcp4_of(**{"hosts-database": {"type": "mysql"}})
        assert set(kea_store.required_hooks()) == {facts.HOST_HOOK}

    def test_a_silent_kea_is_not_called_missing_a_hook(self, kea, monkeypatch, real_config_reservations):
        configure(monkeypatch, leases=True, hosts=False)
        kea.fail["config-get"] = {"result": 1, "text": "x", "transport": "connect"}
        assert kea_store.required_hooks() == {}

    def test_no_server_asks_nothing(self, kea, monkeypatch, real_config_reservations):
        configure(monkeypatch, leases=True, hosts=False)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        assert kea_store.required_hooks() == {} and kea.calls == []

    @pytest.mark.parametrize(
        "hosts, servers, expected",
        [
            (True, [], (True, "")),
            (True, [SERVER], (True, "")),
            (False, [SERVER], (True, "")),
            (False, [], (False, host_set.NO_SERVER)),
        ],
    )
    def test_reservations_readable(self, kea, monkeypatch, hosts, servers, expected):
        configure(monkeypatch, leases=False, hosts=hosts)
        monkeypatch.setattr(extensions, "KEA_SERVERS", servers)
        assert kea_store.reservations_readable() == expected
        assert kea.calls == [], "it dials nothing"

    def test_where_kea_is_asked_for_the_reservations_a_silent_kea_is_the_reads_own_sentence(
        self, kea, monkeypatch, real_config_reservations
    ):
        configure(monkeypatch, hosts=False)
        kea.fail["config-get"] = {"result": 1, "text": "x", "transport": "connect"}
        assert kea_store.config_reservations_read() is True, (
            "reservations are asked of Kea: its silence is the read's own sentence"
        )
        assert kea_store.reservations_from_rows() is True


# ── the checked change ───────────────────────────────────────────────────────


@pytest.fixture
def written(monkeypatch):
    from jen.config import app_config

    out = []
    monkeypatch.setattr(app_config, "write_values", lambda items, **_kwargs: out.append(list(items)))
    return out


class TestTheCheckedChange:
    def test_what_is_neither_place_is_a_programming_error(self, kea):
        with pytest.raises(ValueError):
            facts.change_hosts("memfile")

    def test_what_it_already_is_changes_nothing(self, kea, written, monkeypatch):
        configure(monkeypatch, hosts=True)
        assert facts.change_hosts(SQL) == (False, facts.HOSTS_ALREADY)
        configure(monkeypatch, hosts=False)
        assert facts.change_hosts(API) == (False, facts.HOSTS_ALREADY)
        assert written == [] and kea.calls == []

    def test_to_kea_reads_the_reservations_once_and_saves(self, kea, written, monkeypatch):
        configure(monkeypatch, hosts=True)
        kea.dhcp4 = dhcp4_of(subnets={61: [HW1, {"hw-address": "aa:02", "ip-address": "10.61.0.2"}]})
        assert facts.change_hosts(API) == (True, facts.HOSTS_NOW_FROM_KEA.format(count="2 reservations"))
        assert written == [[("kea_db", "reservations", "no")]]
        assert not host_set._config_cache, "what was read is forgotten"

    def test_to_kea_with_one_reservation_says_one_reservation(self, kea, written, monkeypatch):
        configure(monkeypatch, hosts=True)
        kea.dhcp4 = dhcp4_of(subnets={61: [HW1]})
        assert facts.change_hosts(API)[1] == facts.HOSTS_NOW_FROM_KEA.format(count="1 reservation")

    def test_to_kea_counts_what_kea_holds_in_its_database_as_well(self, kea, written, monkeypatch):
        configure(monkeypatch, hosts=True)
        kea.dhcp4 = dhcp4_of(subnets={61: [HW1]}, **{"hosts-database": {"type": "mysql"}})
        kea.hosts = [{"subnet-id": 61, "hw-address": "aa:99", "ip-address": "10.61.0.9"}]
        assert facts.change_hosts(API)[1] == facts.HOSTS_NOW_FROM_KEA.format(count="2 reservations")

    def test_to_kea_is_refused_when_kea_does_not_answer(self, kea, written, monkeypatch):
        configure(monkeypatch, hosts=True)
        kea.fail["config-get"] = {"result": 1, "text": "x", "transport": "connect"}
        changed, sentence = facts.change_hosts(API)
        assert not changed and sentence.startswith("Nothing was changed")
        assert host_set.NO_ANSWER.format(server="kea-one", text="x") in sentence
        assert written == []

    def test_to_kea_is_refused_when_its_hosts_database_cannot_be_read(self, kea, written, monkeypatch):
        configure(monkeypatch, hosts=True)
        kea.dhcp4 = dhcp4_of(**{"hosts-database": {"type": "mysql"}})
        kea.fail["reservation-get-page"] = {"result": 2, "text": "not supported"}
        changed, sentence = facts.change_hosts(API)
        assert not changed and "libdhcp_host_cmds.so" in sentence and written == []

    def _to_database(self, monkeypatch, found, rows=7):
        configure(monkeypatch, hosts=False)
        monkeypatch.setattr(facts, "ask", lambda server=None: found)
        if isinstance(rows, Exception):

            def boom():
                raise rows

            monkeypatch.setattr(sql_engine, "host_table_rows", boom)
        else:
            monkeypatch.setattr(sql_engine, "host_table_rows", lambda: rows)
        return facts.change_hosts(SQL)

    def test_to_the_database_needs_kea_to_say_mysql_and_the_table_to_answer(self, kea, written, monkeypatch):
        host_set.config_part()
        assert host_set._config_cache
        assert self._to_database(monkeypatch, facts.Found("memfile", ("mysql",), frozenset())) == (
            True,
            facts.HOSTS_NOW_FROM_DATABASE.format(count="7 reservations"),
        )
        assert written == [[("kea_db", "reservations", "yes")]]
        assert not host_set._config_cache

    def test_to_the_database_with_one_row(self, kea, written, monkeypatch):
        assert self._to_database(monkeypatch, facts.Found("memfile", ("mysql",), frozenset()), rows=1)[1] == (
            facts.HOSTS_NOW_FROM_DATABASE.format(count="1 reservation")
        )

    def test_no_database_named(self, kea, written, monkeypatch):
        configure(monkeypatch, hosts=False, host="")
        assert facts.change_hosts(SQL) == (False, facts.NO_DATABASE)
        assert written == []

    def test_kea_did_not_say(self, kea, written, monkeypatch):
        assert self._to_database(monkeypatch, None) == (False, facts.KEA_DID_NOT_SAY)
        assert written == []

    @pytest.mark.parametrize("hosts", [(), ("postgresql",), ("cql",)])
    def test_kea_names_no_mysql_hosts_database(self, kea, written, monkeypatch, hosts):
        assert self._to_database(monkeypatch, facts.Found("memfile", hosts, frozenset())) == (
            False,
            facts.HOSTS_KEA_NOT_MYSQL,
        )
        assert written == []

    def test_the_table_cannot_be_read(self, kea, written, monkeypatch, caplog):
        secret = "pw-q268-door-secret"
        changed, sentence = self._to_database(
            monkeypatch,
            facts.Found("memfile", ("mysql",), frozenset()),
            rows=RuntimeError(f"Access denied using password {secret}"),
        )
        assert not changed and sentence == facts.HOSTS_TABLE_UNREADABLE
        assert written == [] and secret not in caplog.text and secret not in sentence

    def test_the_change_never_touches_the_leases_switch(self, kea, written, monkeypatch):
        configure(monkeypatch, hosts=True)
        kea.dhcp4 = dhcp4_of()
        facts.change_hosts(API)
        assert all(item[1] == "reservations" for call in written for item in call)


# ── the mismatches ───────────────────────────────────────────────────────────


class TestTheMismatches:
    @pytest.mark.parametrize(
        "leases, hosts, found, expected",
        [
            (SQL, SQL, facts.Found("mysql", ("mysql",), frozenset({facts.HOST_HOOK})), []),
            (
                SQL,
                SQL,
                facts.Found("mysql", ("mysql",), frozenset()),
                [],  # Q268: reservations read from the database are not this row's business; the hooks check names the missing hook
            ),
            (SQL, SQL, facts.Found("mysql", (), frozenset()), [("warn", facts.HOSTS_NOT_IN_MYSQL)]),
            (SQL, API, facts.Found("mysql", ("mysql",), frozenset()), [("fail", facts.HOST_HOOK_MISSING)]),
            (
                SQL,
                API,
                facts.Found("mysql", ("mysql",), frozenset({facts.HOST_HOOK})),
                [],  # asking Kea for reservations it keeps in MySQL is a supported choice (an install that gives Jen no database account)
            ),
            (SQL, API, facts.Found("mysql", (), frozenset()), []),
            (SQL, API, facts.Found("mysql", ("postgresql",), frozenset({facts.HOST_HOOK})), []),
        ],
    )
    def test_the_two_sentences_of_this_release(self, leases, hosts, found, expected):
        info = kea_store.StoreInfo(leases, hosts, "")
        assert facts.mismatches(info, found) == expected

    def test_every_sentence_ends_with_a_full_stop_and_names_no_address(self):
        for sentence in (
            facts.HOSTS_NOT_IN_MYSQL,
            facts.HOST_HOOK_MISSING,
            facts.HOSTS_ALREADY,
            facts.HOSTS_KEA_NOT_MYSQL,
            facts.HOSTS_TABLE_UNREADABLE,
        ):
            assert sentence.endswith(".") and "http" not in sentence

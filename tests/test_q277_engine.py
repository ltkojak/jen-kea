"""
tests/test_q277_engine.py
─────────────────────────
Q277 - IPv6 reservations through the door on Kea's own tables (`[kea6_db]`: `hosts` and `ipv6_reservations`), the two engines side by
side on the same reservations, the configuration file's reservations beside the table, which engine an install has, and a note held
by an IPv6 key. The engine that asks kea-dhcp6 alone is `tests/test_q277_host6.py`.
"""

import configparser
import ipaddress

import pytest

from jen import extensions
from jen.services import kea_store
from jen.services.kea_store import host6, model
from jen.services.kea_store.model import NotOnThisStore, Reservation6Query, Scope, StoreUnavailable
from tests._kea_hosts6_standin import Kea6WithHosts

SERVER = {"id": 1, "name": "kea-1"}

#: (duid or mac bytes, identifier type, IPv6 subnet, hostname, classes, [(address, prefix_len, type)])
SEED = [
    (
        bytes.fromhex("00030001aaaaaaaaaa01"),
        1,
        1,
        "Alpha",
        "",
        [("2001:db8:1::10", 128, 0), ("2001:db8:a000::", 56, 2)],
    ),
    (bytes.fromhex("aabbcc000001"), 0, 1, "by-mac", "", [("2001:db8:1::11", 128, 0)]),
    (bytes.fromhex("00030001bbbbbbbbbb02"), 1, 2, "beta", "c1,c2", [("2001:db8:2::b", 128, 0)]),
    (bytes.fromhex("00030001cccccccccc03"), 1, 3, "", "", []),
    (bytes.fromhex("00030001aaaaaaaaaa01"), 1, 2, "alpha-in-two", "", [("2001:db8:2::a", 128, 0)]),
]


def _clear(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM ipv6_reservations")
        cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IS NOT NULL")
    db.commit()


def _seed(db, seed=SEED):
    _clear(db)
    with db.cursor() as cur:
        # a reservation of IPv4 only is never an IPv6 row
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
            "VALUES (%s, 0, 1, 3232300000, 'q277-v4-only')",
            (bytes.fromhex("aabbcc7700ff"),),
        )
        for identifier, id_type, subnet_id, hostname, classes, entries in seed:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id, hostname, dhcp6_client_classes) "
                "VALUES (%s, %s, %s, %s, %s)",
                (identifier, id_type, subnet_id, hostname, classes),
            )
            host_id = cur.lastrowid
            for address, prefix_len, kind in entries:
                cur.execute(
                    "INSERT INTO ipv6_reservations (address, prefix_len, type, dhcp6_iaid, host_id) VALUES (%s, %s, %s, NULL, %s)",
                    (ipaddress.IPv6Address(address).packed, prefix_len, kind, host_id),
                )
    db.commit()


@pytest.fixture
def table(db, monkeypatch):
    """Kea's tables in the test database, seeded, read by the door's SQL engine."""
    import jen.models.db as db_mod

    monkeypatch.setattr(db_mod, "get_kea6_db", lambda: db)
    monkeypatch.setattr(db, "close", lambda: None)
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db.example")
    monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
    monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "")
    _seed(db)
    yield db
    _clear(db)
    with db.cursor() as cur:
        cur.execute("DELETE FROM hosts WHERE hostname = 'q277-v4-only'")
    db.commit()


def _as_kea(seed=SEED) -> list:
    """The seeded reservations as a kea-dhcp6 gives the ones of its hosts database."""
    out = []
    for identifier, id_type, subnet_id, hostname, classes, entries in seed:
        text = ":".join(f"{byte:02x}" for byte in identifier)
        raw = {"subnet-id": subnet_id, model.IDENTIFIER_TYPES[id_type]: text, "hostname": hostname}
        raw["ip-addresses"] = [address for address, _len, kind in entries if kind == 0]
        raw["prefixes"] = [f"{address}/{length}" for address, length, kind in entries if kind == 2]
        raw["client-classes"] = [name for name in classes.split(",") if name]
        out.append(raw)
    return out


def _comparable(rows):
    """What both engines must agree on: everything but the table's own row ids and Kea's own object."""
    out = []
    for row in rows:
        entries = [
            {k: v for k, v in entry.items() if k not in ("reservation_id", "iaid")} for entry in row["reservations"]
        ]
        out.append(
            {k: v for k, v in row.items() if k not in ("host_id", "raw", "reservations")} | {"reservations": entries}
        )
    return out


class TestWhichEngine:
    @pytest.mark.parametrize(
        "host, holds, engine",
        [
            ("db.example", True, model.SQL),
            ("db.example", False, model.API),
            ("", True, model.API),
            ("   ", True, model.API),
        ],
    )
    def test_it_is_the_database_only_where_one_is_named_and_holds_reservations(self, monkeypatch, host, holds, engine):
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", host)
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", holds)
        assert kea_store.engine6_hosts() == engine

    def test_the_lease_switch_does_not_decide_the_reservations_and_the_reverse(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_LEASES", False)
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
        assert (kea_store.engine6(), kea_store.engine6_hosts()) == (model.API, model.SQL)
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_LEASES", True)
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", False)
        assert (kea_store.engine6(), kea_store.engine6_hosts()) == (model.SQL, model.API)

    @pytest.mark.parametrize(
        "body, leases, reservations",
        [
            ("[kea_db]\nhost = a\n", True, True),
            ("[kea_db]\nhost = a\nleases = no\nreservations = no\n", False, False),
            # the host line decides (W9 of the pass on Q276): a [kea6_db] with its own host answers for itself
            ("[kea_db]\nhost = a\nleases = no\nreservations = no\n[kea6_db]\nhost = b\n", True, True),
            (
                "[kea_db]\nhost = a\nleases = no\nreservations = no\n[kea6_db]\nhost = b\nreservations = no\n",
                True,
                False,
            ),
            ("[kea_db]\nhost = a\n[kea6_db]\nhost = b\nleases = no\n", False, True),
            # no host line: [kea6_db] is [kea_db], and reads its switches unless it has its own
            ("[kea_db]\nhost = a\nreservations = no\n[kea6_db]\ndatabase = kea6\n", True, False),
            ("[kea_db]\nhost = a\nreservations = no\n[kea6_db]\nreservations = yes\n", True, True),
            ("[kea_db]\nhost = a\nleases = off\n", False, True),
        ],
    )
    def test_the_host_line_decides_whose_switch_is_read(self, body, leases, reservations):
        cfg = configparser.ConfigParser()
        cfg.read_string(body)
        assert (model.holds6(cfg, "leases"), model.holds6(cfg, "reservations")) == (leases, reservations)

    def test_readable(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
        monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "")
        assert kea_store.reservations6_readable() == (True, "")
        monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "kea_db")
        assert kea_store.reservations6_readable() == (False, kea_store.IPV6_DATABASE_WITHHELD)


class TestTheTables:
    def test_every_ipv6_reservation_in_host_id_order_and_no_ipv4_one(self, table):
        found = kea_store.reservations6(scope=Scope.ALL)
        assert found.config_read is True
        assert [r["hostname"] for r in found.rows] == ["Alpha", "by-mac", "beta", "", "alpha-in-two"]
        assert all(r["source"] == "database" and r["host_id"] and r["raw"] is None for r in found.rows)

    def test_a_row_has_the_shape_of_every_source_and_the_names_callers_always_read(self, table):
        row = kea_store.reservations6(scope=Scope.ALL).rows[0]
        assert row["key"] == "6~1~duid~00030001aaaaaaaaaa01"
        assert (row["id_type"], row["id_name"], row["identifier_hex"]) == (1, "duid", "00030001AAAAAAAAAA01")
        assert (row["addresses"], row["prefixes"]) == (("2001:db8:1::10",), ("2001:db8:a000::/56",))
        assert (row["duid_hex"], row["dhcp_identifier_type"], row["client_classes"]) == ("00030001AAAAAAAAAA01", 1, "")
        assert [(e["address"], e["prefix_len"], e["type"], e["type_name"]) for e in row["reservations"]] == [
            ("2001:db8:1::10", 128, 0, "IA_NA"),
            ("2001:db8:a000::", 56, 2, "IA_PD"),
        ]
        assert all(e["reservation_id"] for e in row["reservations"])

    def test_a_hardware_address_classes_and_a_reservation_of_a_name_only(self, table):
        rows = {r["hostname"]: r for r in kea_store.reservations6(scope=Scope.ALL).rows}
        assert (rows["by-mac"]["id_name"], rows["by-mac"]["key"]) == ("hw-address", "6~1~hw-address~aabbcc000001")
        assert rows["beta"]["classes"] == "c1,c2"
        assert rows[""]["reservations"] == [] and rows[""]["key"] == "6~3~duid~00030001cccccccccc03"

    def test_the_second_statement_is_asked_in_chunks_and_every_entry_is_read(self, table, monkeypatch):
        monkeypatch.setattr(host6, "_TABLE_CHUNK", 2)
        rows = kea_store.reservations6(scope=Scope.ALL).rows
        assert sum(len(r["reservations"]) for r in rows) == 5

    def test_the_scope(self, table):
        assert {r["subnet_id"] for r in kea_store.reservations6(scope=Scope.of([2])).rows} == {2}
        assert kea_store.reservations6(scope=Scope.of([])).rows == ()
        assert kea_store.reservation6_counts(scope=Scope.of([1])) == [
            {"subnet_id": 1, "rtype": 0, "cnt": 2},
            {"subnet_id": 1, "rtype": 2, "cnt": 1},
        ]

    def test_one_client_in_two_subnets_is_two_reservations_with_two_keys(self, table):
        one = kea_store.reservation6_by_key("6~1~duid~00030001aaaaaaaaaa01", scope=Scope.ALL)
        two = kea_store.reservation6_by_key("6~2~duid~00030001aaaaaaaaaa01", scope=Scope.ALL)
        assert (one["hostname"], two["hostname"]) == ("Alpha", "alpha-in-two")

    def test_a_database_with_a_password_jen_was_not_given_is_refused_before_a_connection(self, table, monkeypatch):
        import jen.models.db as db_mod

        monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "kea_db")
        monkeypatch.setattr(db_mod, "get_kea6_db", lambda: pytest.fail("a connection was tried"))
        with pytest.raises(NotOnThisStore) as raised:
            kea_store.reservations6(scope=Scope.ALL)
        assert raised.value.sentence == kea_store.IPV6_DATABASE_WITHHELD

    def test_the_statements_are_refused_where_the_database_does_not_hold_the_reservations(self, table, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", False)
        with pytest.raises(NotOnThisStore):
            kea_store.statements6()

    def test_the_old_helper_functions_read_through_the_door(self, table, monkeypatch):
        from jen.services import kea6

        monkeypatch.setattr(extensions, "SUBNET6_MAP", {1: {"name": "one"}, 2: {"name": "two"}, 3: {"name": "three"}})
        # (Q278) `kea6.get_ipv6_reservations` is gone (only tests called it): the same four questions of the door it read through
        assert [h["hostname"] for h in kea_store.reservations6(scope=Scope.ALL).rows if h["subnet_id"] == 1] == [
            "Alpha",
            "by-mac",
        ]
        assert [h for h in kea_store.reservations6(scope=Scope.of([2])).rows if h["subnet_id"] == 1] == []
        assert len(kea_store.reservations6(scope=Scope.of([2, 3])).rows) == 3
        with pytest.raises(TypeError):
            kea_store.reservations6()
        assert kea6.count_reservations6_by_subnet() == {
            1: {"IA_NA": 2, "IA_PD": 1},
            2: {"IA_NA": 2, "IA_PD": 0},
            3: {"IA_NA": 0, "IA_PD": 0},
        }
        assert kea6.count_reservations6_by_subnet([2]) == {2: {"IA_NA": 2, "IA_PD": 0}}


class TestBothEnginesGiveTheSameRows:
    """The same reservations read from Kea's tables and asked of kea-dhcp6: the same rows, counts, searches, sorts and pages."""

    @pytest.fixture
    def both(self, table, monkeypatch):
        from jen.services import kea

        stand_in = Kea6WithHosts({"subnet6": [{"id": n} for n in (1, 2, 3)]}, _as_kea())
        monkeypatch.setattr(kea, "kea_command", stand_in)
        monkeypatch.setattr(kea, "get_active_kea_server", lambda: SERVER)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
        monkeypatch.setattr(kea_store, "_current_lease6_by_address", lambda scope: {})

        def ask(function):
            monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
            from_table = function()
            monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", False)
            host6.drop6()
            from_kea = function()
            assert kea_store.engine6_hosts() == model.API
            return from_table, from_kea

        return ask

    def test_every_row(self, both):
        from_table, from_kea = both(lambda: kea_store.reservations6(scope=Scope.ALL).rows)
        assert len(from_table) == 5 and _comparable(from_table) == _comparable(from_kea)

    def test_the_counts(self, both):
        from_table, from_kea = both(lambda: kea_store.reservation6_counts(scope=Scope.of([1, 2])))
        assert from_table == from_kea and from_table

    @pytest.mark.parametrize(
        "query",
        [
            Reservation6Query(),
            Reservation6Query(subnet_id=2),
            Reservation6Query(search="alpha"),
            Reservation6Query(search="2001:0db8:0002"),
            Reservation6Query(search="aa:aa"),
            Reservation6Query(sort="address", desc=True),
            Reservation6Query(sort="identifier"),
            Reservation6Query(sort="subnet", desc=True, per_page=2, page=2),
            Reservation6Query(sort="hostname", per_page=2, page=3),
        ],
    )
    def test_a_page(self, both, query):
        from_table, from_kea = both(lambda: kea_store.reservation6_page(query, scope=Scope.of([1, 2, 3])))
        assert from_table.total == from_kea.total
        assert _comparable(from_table.rows) == _comparable(from_kea.rows)

    def test_the_reserved_clients(self, both):
        from_table, from_kea = both(lambda: kea_store.reserved6_clients(scope=Scope.ALL))
        assert from_table == from_kea and len(from_table) == 5


class TestTheConfigurationFileBesideTheTable:
    @pytest.fixture
    def kea6(self, table, monkeypatch, real_config_reservations):
        from jen.services import kea

        dhcp6 = {
            "subnet6": [
                {
                    "id": 1,
                    "reservations": [
                        {
                            "duid": "00:03:00:01:aa:aa:aa:aa:aa:01",
                            "ip-addresses": ["2001:db8:1::f"],
                            "hostname": "file-alpha",
                        },
                        {"duid": "00:03:00:01:dd:dd:dd:dd:dd:04", "hostname": "file-only"},
                    ],
                }
            ]
        }
        stand_in = Kea6WithHosts(dhcp6, None)
        monkeypatch.setattr(kea, "kea_command", stand_in)
        monkeypatch.setattr(kea, "get_active_kea_server", lambda: SERVER)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
        host6.drop6()
        return stand_in

    def test_the_files_reservations_follow_the_tables_and_shadow_them(self, kea6):
        found = kea_store.reservations6(scope=Scope.ALL)
        assert found.config_read is True
        assert [(r["source"], r["hostname"], r["shadowed"]) for r in found.rows] == [
            ("database", "Alpha", True),
            ("database", "by-mac", False),
            ("database", "beta", False),
            ("database", "", False),
            ("database", "alpha-in-two", False),
            ("config", "file-alpha", False),
            ("config", "file-only", False),
        ]
        assert kea6.sent("reservation-get-page") == []  # the table is read; kea-dhcp6 is asked for its file only

    def test_the_key_names_the_files_copy_and_the_count_leaves_the_shadowed_out(self, kea6):
        row = kea_store.reservation6_by_key("6~1~duid~00030001aaaaaaaaaa01", scope=Scope.ALL)
        assert (row["source"], row["hostname"]) == ("config", "file-alpha")
        assert {"subnet_id": 1, "rtype": 0, "cnt": 2} in kea_store.reservation6_counts(scope=Scope.ALL)

    def test_a_silent_kea_dhcp6_shows_the_table_alone_and_says_so(self, kea6):
        kea6.fail["config-get"] = {"result": 1, "text": "x", "transport": "refused"}
        found = kea_store.reservations6(scope=Scope.ALL)
        assert (found.config_read, found.config_sentence) == (False, kea_store.CONFIG6_NOT_SHOWN)
        assert len(found.rows) == 5 and not any(r["shadowed"] for r in found.rows)
        page = kea_store.reservation6_page(Reservation6Query(), scope=Scope.ALL)
        assert page.config_read is False and page.total == 5

    def test_an_answer_that_decides_a_write_or_leaves_jen_is_refused_then(self, kea6):
        kea6.fail["config-get"] = {"result": 1, "text": "x", "transport": "refused"}
        with pytest.raises(StoreUnavailable) as raised:
            kea_store.reservations6(scope=Scope.ALL, whole=True)
        assert "kea-dhcp6" in raised.value.sentence

    def test_no_kea_server_has_no_file_to_miss(self, kea6, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        found = kea_store.reservations6(scope=Scope.ALL, whole=True)
        assert found.config_read is True and len(found.rows) == 5 and kea6.calls == []


class TestTheUnitSuiteReadsTheTableAlone:
    def test_kea_dhcp6_is_not_asked_by_a_test_that_does_not_name_its_configuration(self, table, monkeypatch):
        from jen.services import kea

        asked = []
        monkeypatch.setattr(kea, "kea_command", lambda *a, **k: asked.append(a) or {"result": 1, "transport": "x"})
        monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
        found = kea_store.reservations6(scope=Scope.ALL, whole=True)
        assert found.config_read is True and len(found.rows) == 5 and asked == []


class TestANoteOfAnIpv6Reservation:
    def test_it_is_held_by_the_ipv6_key_and_never_by_the_ipv4_key_of_the_same_numbers(self):
        from jen.models.db import jen_db
        from jen.services import reservation_notes

        four = kea_store.reservation_key(5, "duid", "00030001aaaaaaaaaa01")
        six = kea_store.reservation_key6(5, "duid", "00030001aaaaaaaaaa01")
        with jen_db() as jdb:
            try:
                reservation_notes.save(jdb, four, "the IPv4 note")
                reservation_notes.save(jdb, six, "the IPv6 note")
                jdb.commit()
                assert reservation_notes.by_keys(jdb, [four, six]) == {four: "the IPv4 note", six: "the IPv6 note"}
                assert reservation_notes.of(jdb, six) == "the IPv6 note"
                reservation_notes.forget(jdb, six)
                jdb.commit()
                assert reservation_notes.by_keys(jdb, [four, six]) == {four: "the IPv4 note"}
            finally:
                reservation_notes.forget(jdb, four)
                reservation_notes.forget(jdb, six)
                jdb.commit()

    def test_the_count_of_notes_without_a_reservation_leaves_ipv6_keys_alone(self, monkeypatch):
        """`without_a_reservation` looks its keys up among IPv4 reservations: an IPv6 key is no IPv4 key, and is not called missing."""
        from jen.models.db import jen_db
        from jen.services import reservation_notes

        six = kea_store.reservation_key6(5, "duid", "00030001aaaaaaaaaa01")
        with jen_db() as jdb:
            try:
                before = reservation_notes.without_a_reservation()
                reservation_notes.save(jdb, six, "an IPv6 note")
                jdb.commit()
                assert reservation_notes.without_a_reservation() == before
            finally:
                reservation_notes.forget(jdb, six)
                jdb.commit()

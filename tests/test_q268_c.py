"""
tests/test_q268_c.py
────────────────────
Q268 lane C (7.3.0-beta.4): the rows of the pass on 7.3.0-beta.3 that belong to a reservation's note, the key's length, Health and the event stream.

  BQ1   a note keyed in the wrong database is matched again when `[kea_db]` is corrected (`matched_on`, migration 43)
  BQ3   identifiers of 129 to 255 bytes have a key; an `id_type` outside 0..4 has none (BQ19, second half)
  BQ10  Health counts notes held by a key no reservation has; `rekey_hosts` onto a key that has a note
  BQ5   Health's "Leases Kea stops on"
  BQ6   an IP's Timeline does not list every event with an empty MAC
  BQ7   an event whose MAC is not six bytes is kept, with no MAC
  BQ14  the survivors of the registry's mutations on KEASTORE-014 and -015 (tests only)

Everything runs against the real test database; the one thing stood in for is the NAME of Kea's database (a test has one database, where the rows of
BQ1 need two), and every such test has a sibling that reads the real name.
"""

import re

import pymysql
import pytest

from jen import extensions
from jen.models.db import jen_db
from jen.services import events, health, kea_store
from jen.services import reservation_notes as notes
from jen.services.kea_store import api_engine, model, sql_engine
from jen.services.kea_store.model import StoreUnavailable

IDENT_WRONG = "kea-wrong:3306/kea_wrong"
IDENT_RIGHT = "kea-right:3306/kea_right"
BASE_ID = 926800


def _wipe(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM hosts WHERE hostname LIKE 'q268c-%%'")
        cur.execute("DELETE FROM reservation_notes")
        cur.execute("DELETE FROM lease4 WHERE address BETWEEN INET_ATON('10.99.0.210') AND INET_ATON('10.99.0.219')")
        cur.execute("DELETE FROM events WHERE ip LIKE '10.99.0.23_'")
    db.commit()


def _host(db, n, identifier=None, id_type=0, subnet_id=1):
    """The reservation `n` of the test: row id BASE_ID + n (the id the two imagined databases share), its own address and name."""
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO hosts (host_id, dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
            "VALUES (%s, UNHEX(%s), %s, %s, INET_ATON(%s), %s)",
            (BASE_ID + n, identifier or f"aabbcc268f0{n}", id_type, subnet_id, f"10.99.0.21{n}", f"q268c-{n}"),
        )
    db.commit()
    return BASE_ID + n


def _drop_hosts(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM hosts WHERE hostname LIKE 'q268c-%%'")
    db.commit()


def _key(n, identifier=None):
    return f"1~hw-address~{identifier or f'aabbcc268f0{n}'}"


def _old_note(db, host_id, text):
    with db.cursor() as cur:
        cur.execute("INSERT INTO reservation_notes (host_id, notes) VALUES (%s, %s)", (host_id, text))
    db.commit()


def _rows(db):
    with db.cursor() as cur:
        cur.execute("SELECT host_id, res_key, notes, matched_on FROM reservation_notes ORDER BY id")
        rows = [(r["host_id"], r["res_key"], r["notes"], r["matched_on"]) for r in cur.fetchall()]
    db.commit()
    return rows


@pytest.fixture
def world(db):
    _wipe(db)
    yield db
    _wipe(db)


@pytest.fixture
def ident(monkeypatch):
    """The name Kea's database gives itself, as a value a test sets: one test database stands for two."""
    state = {"name": IDENT_RIGHT}

    def database_identity(self):
        self._cur.execute("SELECT %s AS ident", (state["name"],))

    monkeypatch.setattr(sql_engine.Statements, "database_identity", database_identity)
    return state


@pytest.fixture
def queries(monkeypatch):
    """Every statement any cursor executes, in order."""
    seen = []
    real = pymysql.cursors.Cursor.execute

    def record(self, query, args=None):
        seen.append(str(query))
        return real(self, query, args)

    monkeypatch.setattr(pymysql.cursors.Cursor, "execute", record)
    return seen


# ── BQ1 ───────────────────────────────────────────────────────────────────────


class TestTheDatabaseAKeyWasReadIn:
    def test_the_database_names_itself_by_host_port_and_schema(self, world):
        """Nothing stood in: the real statement on the real connection."""
        found = notes._current_identity()
        assert found and re.fullmatch(r".+:[0-9]+/.+", found), found
        with sql_engine.statements() as kdb, kdb.cursor() as cur:
            cur.database_identity()
            assert cur.fetchone()["ident"] == found
            assert found.endswith("/" + extensions.KEA_DB_NAME)

    def test_a_note_is_given_its_key_and_the_database_it_was_found_in(self, world, ident):
        one = _host(world, 1)
        _old_note(world, one, "of one")
        assert notes.follow_hosts() == (1, 0, 0)
        assert _rows(world) == [(one, _key(1), "of one", IDENT_RIGHT)]

    def test_the_reproduction_correcting_kea_db_puts_every_note_on_its_reservation(self, world, ident):
        """The pass's cell: three notes by row id, a wrong `[kea_db]` at the first read that has row 1 only (another reservation), then the right one."""
        _host(world, 1, identifier="ddeeff268f01")
        for n in (1, 2, 3):
            _old_note(world, BASE_ID + n, f"note {n}")
        ident["name"] = IDENT_WRONG
        notes.ensure()
        assert _rows(world) == [
            (BASE_ID + 1, "1~hw-address~ddeeff268f01", "note 1", IDENT_WRONG),
            (BASE_ID + 2, f"gone~{BASE_ID + 2}", "note 2", IDENT_WRONG),
            (BASE_ID + 3, f"gone~{BASE_ID + 3}", "note 3", IDENT_WRONG),
        ]
        # `[kea_db]` is corrected: the database named now has the right reservations under the same row ids
        _drop_hosts(world)
        for n in (1, 2, 3):
            _host(world, n)
        ident["name"] = IDENT_RIGHT
        notes.ensure()
        assert _rows(world) == [(BASE_ID + n, _key(n), f"note {n}", IDENT_RIGHT) for n in (1, 2, 3)]

    def test_a_note_whose_reservation_is_not_in_the_database_named_now_is_marked_gone_and_not_looked_for_again(
        self, world, ident, queries
    ):
        one = _host(world, 1)
        _old_note(world, one, "of one")
        notes.ensure()
        _drop_hosts(world)
        ident["name"] = IDENT_WRONG
        assert notes.rematch() == 1
        assert _rows(world) == [(one, f"gone~{one}", "of one", IDENT_WRONG)]
        del queries[:]
        assert notes.rematch() == 0
        assert not [q for q in queries if "FROM hosts" in q], "identities agree: hosts is not read"

    def test_a_key_another_note_holds_is_not_taken_by_a_note_matched_again(self, world, ident):
        """One rule (`_place`), as for a note that waits: the other note is the reservation's."""
        one = _host(world, 1)
        _old_note(world, one, "found in the first database")
        ident["name"] = IDENT_WRONG
        notes.ensure()
        with world.cursor() as cur:
            cur.execute(
                "UPDATE reservation_notes SET res_key='1~hw-address~ddeeff268f01' WHERE host_id=%s", (one,)
            )  # it was keyed to another reservation there
            cur.execute(
                "INSERT INTO reservation_notes (res_key, notes) VALUES (%s, 'the reservation''s own')", (_key(1),)
            )
        world.commit()
        ident["name"] = IDENT_RIGHT
        assert notes.rematch() == 1
        assert _rows(world) == [
            (one, f"gone~{one}", "found in the first database", IDENT_RIGHT),
            (None, _key(1), "the reservation's own", None),
        ]

    def test_the_same_reservation_in_the_database_named_now_only_changes_where_it_was_matched(self, world, ident):
        one = _host(world, 1)
        _old_note(world, one, "of one")
        ident["name"] = IDENT_WRONG
        notes.ensure()
        ident["name"] = IDENT_RIGHT
        assert notes.rematch() == 0, "the note did not move"
        assert _rows(world) == [(one, _key(1), "of one", IDENT_RIGHT)]

    def test_a_note_a_person_saved_is_never_matched_again(self, world, ident):
        one = _host(world, 1)
        with jen_db() as jdb:
            notes.save(jdb, _key(1), "typed by a person", host_id=one)
            jdb.commit()
        ident["name"] = IDENT_WRONG
        notes.ensure()
        assert _rows(world) == [(one, _key(1), "typed by a person", None)]
        assert notes.rematch() == 0

    def test_saving_a_matched_note_makes_it_a_persons(self, world, ident):
        one = _host(world, 1)
        _old_note(world, one, "found")
        notes.ensure()
        assert _rows(world)[0][3] == IDENT_RIGHT
        with jen_db() as jdb:
            notes.save(jdb, _key(1), "found, then edited", host_id=one)
            jdb.commit()
        assert _rows(world) == [(one, _key(1), "found, then edited", None)]

    def test_nothing_is_read_from_hosts_when_no_note_waits_and_the_identities_agree(self, world, ident, queries):
        one = _host(world, 1)
        _old_note(world, one, "of one")
        notes.ensure()
        del queries[:]
        notes.ensure()
        assert not [q for q in queries if "FROM hosts" in q]
        assert len([q for q in queries if "@@hostname" in q or "%s AS ident" in q]) == 1, queries
        assert not [q for q in queries if q.startswith("UPDATE")]

    def test_kea_is_not_asked_at_all_when_no_note_was_matched_in_a_database(self, world, queries):
        with jen_db() as jdb:
            notes.save(jdb, _key(1), "a person's")
            jdb.commit()
        del queries[:]
        notes.ensure()
        assert not [q for q in queries if "hosts" in q or "@@hostname" in q]

    def test_a_database_that_cannot_name_itself_moves_nothing_and_never_raises(self, world, ident, monkeypatch):
        one = _host(world, 1)
        _old_note(world, one, "of one")
        notes.ensure()

        def broken(self):
            raise pymysql.err.OperationalError(2003, "Can't connect")

        monkeypatch.setattr(sql_engine.Statements, "database_identity", broken)
        ident["name"] = IDENT_WRONG
        _drop_hosts(world)
        notes.ensure()
        assert _rows(world) == [(one, _key(1), "of one", IDENT_RIGHT)]

    def test_an_install_that_reads_no_reservations_from_a_database_matches_nothing_again(
        self, world, ident, monkeypatch
    ):
        one = _host(world, 1)
        _old_note(world, one, "of one")
        notes.ensure()
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", "no")
        ident["name"] = IDENT_WRONG
        assert notes.rematch() == 0
        assert _rows(world) == [(one, _key(1), "of one", IDENT_RIGHT)]

    def test_a_backup_from_before_migration_43_restored_has_no_match_to_correct(self, world, ident):
        """RESTORED, of the six layers: a pre-43 backup has keys and no `matched_on` (they are as a person's note is); a pre-42 one has row ids and no
        key, and the next read gives it both."""
        two, three = _host(world, 2), _host(world, 3)
        with world.cursor() as cur:
            cur.execute(
                "INSERT INTO reservation_notes (host_id, res_key, notes) VALUES (%s, %s, 'pre-43')", (two, _key(2))
            )
        world.commit()
        _old_note(world, three, "pre-42")
        ident["name"] = IDENT_WRONG
        notes.ensure()
        assert _rows(world) == [(two, _key(2), "pre-43", None), (three, _key(3), "pre-42", IDENT_WRONG)]

    def test_health_says_how_many_notes_were_matched_again(self, world, ident):
        _host(world, 1, identifier="ddeeff268f01")
        for n in (1, 2, 3):
            _old_note(world, BASE_ID + n, f"note {n}")
        ident["name"] = IDENT_WRONG
        notes.ensure()
        _drop_hosts(world)
        for n in (1, 2, 3):
            _host(world, n)
        ident["name"] = IDENT_RIGHT
        check = health._reservation_notes({})
        assert check.status == "ok"
        assert check.detail == (
            "every note is on its reservation; 3 notes were matched again to their reservations in the database [kea_db] names now"
        )
        assert health._reservation_notes({}).detail == "every note is on its reservation"

    def test_two_passes_at_once_leave_a_note_as_the_other_pass_made_it(self, world, monkeypatch):
        """KEASTORE-015's "each on its own guard" (mutation 015-D): the other pass moves the note between this one's read and its write, by each of the
        two things the write is guarded by."""
        one = _host(world, 1)
        for taken in ("a key", "a place"):
            with world.cursor() as cur:
                cur.execute("DELETE FROM reservation_notes")
            world.commit()
            _old_note(world, one, "of one")
            real = notes._keys_of_hosts

            def other_pass_first(host_ids, taken=taken, real=real):
                with jen_db() as jdb, jdb.cursor() as cur:
                    if taken == "a key":
                        cur.execute(
                            "UPDATE reservation_notes SET res_key='1~hw-address~0000000000ee' WHERE host_id=%s", (one,)
                        )
                    else:
                        cur.execute("UPDATE reservation_notes SET matched_on='the other pass' WHERE host_id=%s", (one,))
                    jdb.commit()
                return real(host_ids)

            monkeypatch.setattr(notes, "_keys_of_hosts", other_pass_first)
            assert notes.follow_hosts()[0] == 0, taken
            monkeypatch.setattr(notes, "_keys_of_hosts", real)
            row = _rows(world)[0]
            if taken == "a key":
                assert row[1] == "1~hw-address~0000000000ee", row
            else:
                assert row[1] is None and row[3] == "the other pass", row


# ── BQ3, BQ19 ─────────────────────────────────────────────────────────────────


class TestIdentifiersOf255Bytes:
    @pytest.mark.parametrize("size", [128, 129, 200, 255])
    def test_such_a_row_has_a_key_and_it_parses_back(self, size):
        mac_hex = "AB" * size
        key = notes.key_of_row({"subnet_id": 4294967295, "id_type": 3, "mac_hex": mac_hex})
        assert key == f"4294967295~client-id~{'ab' * size}"
        assert kea_store.parse_reservation_key(key) == (4294967295, "client-id", "ab" * size)

    def test_256_bytes_is_not_an_identifier_kea_keeps(self):
        assert notes.key_of_row({"subnet_id": 1, "id_type": 3, "mac_hex": "AB" * 256}) is None

    def test_the_longest_key_is_a_notes_key_and_its_note_is_read_back(self, world):
        key = kea_store.reservation_key(4294967295, "circuit-id", "ab" * 255)
        assert len(key) == 532
        with jen_db() as jdb:
            notes.save(jdb, key, "of the longest")
            jdb.commit()
            assert notes.of(jdb, key) == "of the longest"

    @pytest.mark.parametrize("id_type", [-1, 5, 9, None, "x"])
    def test_a_type_outside_0_to_4_gives_no_key(self, id_type):
        """-1 indexed the tuple from its end: flex-id."""
        assert notes.key_of_row({"subnet_id": 1, "id_type": id_type, "mac_hex": "AABB"}) is None

    def test_the_grammar_and_the_message_say_255(self):
        assert model.MAX_IDENTIFIER_BYTES == 255
        with pytest.raises(ValueError, match="1 to 255 bytes"):
            kea_store.reservation_key(1, "flex-id", "ab" * 256)


# ── BQ10 ──────────────────────────────────────────────────────────────────────


class TestANoteWithNoReservation:
    def test_a_key_with_no_reservation_is_counted_and_one_with_is_not(self, world):
        _host(world, 1)
        with jen_db() as jdb:
            notes.save(jdb, _key(1), "has its reservation")
            notes.save(jdb, _key(2), "has none")
            notes.save(jdb, "1~client-id~01aabbcc268f03", "has none either")
            jdb.commit()
        _old_note(world, 999001, "a gone one is not this")
        notes.follow_hosts()
        assert notes.without_a_reservation() == (2, False)

    def test_at_most_the_cap_is_looked_for_and_the_count_says_at_least(self, world, monkeypatch):
        monkeypatch.setattr(notes, "ORPHAN_CAP", 3)
        with jen_db() as jdb:
            for n in range(5):
                notes.save(jdb, f"1~hw-address~aabbcc2680{n:02d}", "x")
            jdb.commit()
        assert notes.without_a_reservation() == (3, True)

    def test_reservations_not_readable_says_nothing_not_none(self, world, monkeypatch):
        with jen_db() as jdb:
            notes.save(jdb, _key(2), "has none")
            jdb.commit()
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", "no")
        assert notes.without_a_reservation() is None
        check = health._reservation_notes({})
        assert (check.status, check.detail) == ("ok", "every note is on its reservation")

    def test_health_says_so_as_an_ok_row_with_a_sentence(self, world):
        with jen_db() as jdb:
            notes.save(jdb, _key(2), "has none")
            jdb.commit()
        check = health._reservation_notes({})
        assert check.status == "ok"
        assert (
            check.detail
            == "1 note is held by a key that no reservation in Kea has; it is kept and shown on no page until one does"
        )
        with jen_db() as jdb:
            notes.save(jdb, _key(3), "has none")
            jdb.commit()
        assert health._reservation_notes({}).detail == (
            "2 notes are held by keys that no reservation in Kea has; they are kept and shown on no page until one does"
        )

    def test_health_says_at_least_beyond_the_cap(self, world, monkeypatch):
        monkeypatch.setattr(notes, "ORPHAN_CAP", 2)
        with jen_db() as jdb:
            for n in range(4):
                notes.save(jdb, f"1~hw-address~aabbcc2680{n:02d}", "x")
            jdb.commit()
        assert health._reservation_notes({}).detail.startswith("at least 2 notes are held by keys")

    def test_rekey_onto_a_key_that_has_a_note_the_reservations_own_note_wins(self, world):
        """The identifier repair changed row `one`'s identifier to the one a stale note is held by: the note that was on the row takes the key, the
        stale note is marked gone."""
        one = _host(world, 1)
        with world.cursor() as cur:
            cur.execute(
                "INSERT INTO reservation_notes (host_id, res_key, notes) VALUES (%s, '1~hw-address~000000000001', 'the reservation''s own')",
                (one,),
            )
            cur.execute(
                "INSERT INTO reservation_notes (res_key, notes) VALUES (%s, 'stale, of another time')", (_key(1),)
            )
        world.commit()
        assert notes.rekey_hosts([one]) == 1
        stale = [r for r in _rows(world) if r[2].startswith("stale")]
        assert [r for r in _rows(world) if r[2].startswith("the res")] == [
            (one, _key(1), "the reservation's own", None)
        ]
        assert len(stale) == 1 and stale[0][1].startswith("gone~") and stale[0][0] is None

    def test_a_row_with_no_note_of_its_own_displaces_nothing(self, world):
        one = _host(world, 1)
        with jen_db() as jdb:
            notes.save(jdb, _key(1), "held by the key")
            jdb.commit()
        assert notes.rekey_hosts([one]) == 0
        assert _rows(world) == [(None, _key(1), "held by the key", None)]

    def test_rekey_keeps_where_a_matched_note_was_matched(self, world, ident):
        one = _host(world, 1)
        _old_note(world, one, "found")
        notes.ensure()
        with world.cursor() as cur:
            cur.execute("UPDATE reservation_notes SET res_key='1~hw-address~000000000001' WHERE host_id=%s", (one,))
        world.commit()
        assert notes.rekey_hosts([one]) == 1
        assert _rows(world) == [(one, _key(1), "found", IDENT_RIGHT)]


# ── BQ5 ───────────────────────────────────────────────────────────────────────


def _lease(db, ip, hwaddr, state=0, expire="NOW() + INTERVAL 1 HOUR"):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO lease4 (address, hwaddr, client_id, valid_lifetime, expire, subnet_id, state) "
            f"VALUES (INET_ATON(%s), {'NULL' if hwaddr is None else 'UNHEX(%s)'}, UNHEX('01AA'), 3600, {expire}, 1, %s)",
            (ip, state) if hwaddr is None else (ip, hwaddr, state),
        )
    db.commit()


class TestHealthNamesALeaseKeaStopsOn:
    def test_the_check_is_right_after_the_kea_database_one(self):
        ids = list(health._CHECK_META)
        assert ids[ids.index("db_kea") + 1] == "leases_kea_stops_on"
        assert health._CHECKS.index(health._leases_kea_stops_on) == health._CHECKS.index(health._db_kea) + 1
        assert health._CHECK_META["leases_kea_stops_on"] == ("Leases Kea stops on", "jen")

    def test_none_is_ok(self, world):
        _lease(world, "10.99.0.210", "aabbcc268a00")
        check = health._leases_kea_stops_on({})
        assert (check.status, check.title) == ("ok", "Leases Kea stops on")

    @pytest.mark.parametrize("rows", [1, 2])
    def test_a_row_fails_with_the_count_and_the_select(self, world, rows):
        for n in range(rows):
            _lease(world, f"10.99.0.21{n}", None)
        check = health._leases_kea_stops_on({})
        assert check.status == "fail"
        assert check.detail == api_engine.NO_HWADDR.format(
            count="1 lease" if rows == 1 else "2 leases",
            have="has" if rows == 1 else "have",
            them="it" if rows == 1 else "them",
        )
        assert check.detail.endswith("SELECT INET_NTOA(address) FROM lease4 WHERE hwaddr IS NULL")

    def test_no_kea_database_is_a_skip(self, world, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        assert health._leases_kea_stops_on({}).status == "skip"

    def test_a_count_that_could_not_be_made_is_a_warning(self, world, monkeypatch):
        def down():
            raise pymysql.err.OperationalError(2003, "Can't connect")

        monkeypatch.setattr(sql_engine, "lease_rows_without_hwaddr", down)
        check = health._leases_kea_stops_on({})
        assert (
            check.status == "warn" and "could not be asked" in check.detail and "OperationalError" not in check.detail
        )


# ── BQ6, BQ7 ──────────────────────────────────────────────────────────────────


class TestEventsWithNoMac:
    def test_an_ips_timeline_does_not_list_the_events_of_other_addresses(self, world):
        from jen.services.timeline import build_timeline

        events.emit("reservation.deleted", mac="", ip="10.99.0.231", subnet_id=1, detail="of 231")
        events.emit("reservation.deleted", mac="", ip="10.99.0.232", subnet_id=1, detail="of 232")
        rows = [r for r in build_timeline(ip="10.99.0.50")["rows"] if r["source"] == "event"]
        assert rows == []
        rows = [r for r in build_timeline(ip="10.99.0.231")["rows"] if r["source"] == "event"]
        assert [r["detail"] for r in rows] == ["of 231"]

    def test_a_clients_timeline_with_no_address_does_not_list_them_either(self, world):
        from jen.services.timeline import build_timeline

        events.emit("reservation.deleted", mac="", ip="10.99.0.232", subnet_id=1, detail="of 232")
        assert [r for r in build_timeline(mac="aa:bb:cc:dd:ee:77")["rows"] if r["source"] == "event"] == []

    def test_a_clients_events_are_still_its_own(self, world):
        from jen.services.timeline import build_timeline

        events.emit("lease.new", mac="aa:bb:cc:dd:ee:77", ip="10.99.0.233", subnet_id=1, detail="its own")
        events.emit("reservation.deleted", mac="", ip="10.99.0.233", subnet_id=1, detail="by address")
        rows = [r for r in build_timeline(mac="aa:bb:cc:dd:ee:77", ip="10.99.0.233")["rows"] if r["source"] == "event"]
        assert sorted(r["detail"] for r in rows) == ["by address", "its own"]
        assert {r["detail"]: r["related"] for r in rows} == {"by address": "address", "its own": None}


class TestAnEventsMacIsSixBytesOrNone:
    def _row(self, db, event_id):
        with db.cursor() as cur:
            cur.execute("SELECT mac, detail FROM events WHERE id=%s", (event_id,))
            row = cur.fetchone()
        db.commit()
        return row

    @pytest.mark.parametrize("mac", ["aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "aabbccddeeff"])
    def test_six_bytes_is_kept_as_written(self, world, mac):
        event = events.emit("reservation.changed", mac=mac, ip="10.99.0.234", subnet_id=1, detail="d")
        assert self._row(world, event["id"]) == {"mac": mac, "detail": "d"}
        assert event["mac"] == mac

    @pytest.mark.parametrize("size", [7, 8, 20, 255])
    def test_a_longer_one_keeps_its_row_with_no_mac_and_the_identifier_in_the_detail(self, world, size):
        identifier = ":".join(["ab"] * size) if size < 20 else "ab" * size
        event = events.emit("reservation.deleted", mac=identifier, ip="10.99.0.234", subnet_id=1, detail="gone")
        assert event["id"] is not None, "the row was lost: events.mac is VARCHAR(17)"
        row = self._row(world, event["id"])
        assert row["mac"] == "" and event["mac"] == ""
        assert row["detail"].startswith("gone [identifier ") and "abab" in row["detail"].replace(":", "")

    def test_none_and_empty_are_left_alone(self, world):
        none = events.emit("reservation.deleted", ip="10.99.0.234", subnet_id=1)
        empty = events.emit("reservation.deleted", mac="", ip="10.99.0.234", subnet_id=1)
        assert self._row(world, none["id"]) == {"mac": None, "detail": ""}
        assert self._row(world, empty["id"]) == {"mac": "", "detail": ""}

    @pytest.mark.parametrize("junk", ["aa:bb", "zz:zz:zz:zz:zz:zz", "aa:bb:cc:dd:ee:ff:"])
    def test_text_that_is_not_a_hardware_address_is_no_mac_either(self, world, junk):
        event = events.emit("reservation.deleted", mac=junk, ip="10.99.0.234", subnet_id=1)
        assert event["id"] is not None and self._row(world, event["id"])["mac"] == ""


# ── BQ14: the survivors of the registry's mutations (tests only) ─────────────


class TestTheGuardOfKeasLeaseTableSurvivesItsMutations:
    """KEASTORE-014, mutations 014-C and 014-D of the pass: the guard counts a row in EVERY state and does not depend on the port of `[kea_db]`."""

    @pytest.mark.parametrize(
        "state, expire", [(1, "NOW() + INTERVAL 1 HOUR"), (2, "NOW() - INTERVAL 1 DAY"), (3, "NOW() - INTERVAL 1 YEAR")]
    )
    def test_a_declined_expired_or_released_row_is_counted_and_refused(self, world, state, expire):
        """`lease4-get-page` returns leases of every state: a NULL row that is not current still reaches Kea."""
        _lease(world, "10.99.0.210", None, state=state, expire=expire)
        assert sql_engine.lease_rows_without_hwaddr() == 1
        with pytest.raises(StoreUnavailable):
            api_engine.refuse_a_lease_kea_stops_on()

    def test_the_port_of_the_database_is_not_a_reason_to_skip_the_guard(self, world, monkeypatch):
        _lease(world, "10.99.0.210", None)
        monkeypatch.setattr(extensions, "KEA_DB_PORT", "3307")
        with pytest.raises(StoreUnavailable):
            api_engine.refuse_a_lease_kea_stops_on()

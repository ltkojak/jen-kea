"""
tests/test_q267.py
──────────────────
Q267 (7.3.0-beta.3): a reservation is named by its KEY, and its note is held by it.

  - `jen/services/reservation_notes.py`: the one module that names the table; a note written before migration 42 (a row id and no key) is
    given its key from Kea's database when a note is next read or written, and a restore of a backup made before it is followed the same way
  - the routes: `/reservations/edit/<key>`, `/reservations/delete/<key>`, `res_keys[]`; a URL by row id is redirected; Kea is told which
    reservation by the key's own type and identifier
  - REST: `key` in every reservation, `DELETE /api/v1/reservations/<key>`
  - Health: the Kea database check on an install that has none (BP2), and the notes' own check
  - BP1 (KEASTORE-014): Kea is not asked for a lease while its database holds one with no hardware address

Everything here runs against the real test database; Kea is a stand-in that records what it is sent and keeps `hosts` in step.
"""

import ast
import hashlib
import re
from pathlib import Path

import pymysql
import pytest

from jen import extensions
from jen.models.db import jen_db
from jen.services import health, kea_store
from jen.services import kea as kea_svc
from jen.services import reservation_notes as notes
from jen.services.kea_store import api_engine, facts, sql_engine
from jen.services.kea_store.model import StoreUnavailable
from tests.conftest import restricted_client

ROOT = Path(__file__).resolve().parent.parent

MAC = "aabbcc267a01"
KEY = f"1~hw-address~{MAC}"
CLIENT_ID = "01aabbcc267a02"
KEY_BY_CLIENT_ID = f"1~client-id~{CLIENT_ID}"
API_KEY, API_KEY_ELSEWHERE = "q267-key-every-subnet", "q267-key-subnet-999-only"


def _wipe(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM hosts WHERE hostname LIKE 'q267-%%'")
        cur.execute("DELETE FROM reservation_notes")
        cur.execute("DELETE FROM lease4 WHERE address BETWEEN INET_ATON('10.99.0.200') AND INET_ATON('10.99.0.209')")
        cur.execute("DELETE FROM api_keys WHERE name LIKE 'q267-%%'")
        cur.execute("DELETE FROM events WHERE ip LIKE '10.99.0.2__'")
    db.commit()


def _host(db, identifier=MAC, id_type=0, ip="10.99.0.201", hostname="q267-one", subnet_id=1):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
            "VALUES (UNHEX(%s), %s, %s, INET_ATON(%s), %s)",
            (identifier, id_type, subnet_id, ip, hostname),
        )
        host_id = cur.lastrowid
    db.commit()
    return host_id


def _note_rows(db):
    with db.cursor() as cur:
        cur.execute("SELECT host_id, res_key, notes FROM reservation_notes ORDER BY id")
        rows = [(r["host_id"], r["res_key"], r["notes"]) for r in cur.fetchall()]
    db.commit()
    return rows


def _old_note(db, host_id, text):
    """A note as every release before 7.3.0-beta.3 wrote it, and as a backup made before migration 42 restores it: a row id and no key."""
    with db.cursor() as cur:
        cur.execute("INSERT INTO reservation_notes (host_id, notes) VALUES (%s, %s)", (host_id, text))
    db.commit()


@pytest.fixture
def world(db):
    _wipe(db)
    yield db
    _wipe(db)


@pytest.fixture
def kea(db, monkeypatch):
    """Kea's host commands: every call is recorded; a delete removes the row of `hosts` it names and an add inserts one (a NEW row id), as
    Kea does over its own connection."""
    calls = []
    types = {name: number for number, name in enumerate(kea_store.IDENTIFIER_TYPES)}

    def command(cmd, service="dhcp4", arguments=None, server=None):
        calls.append((cmd, arguments))
        with (
            pymysql.connect(
                host=extensions.KEA_DB_HOST,
                user=extensions.KEA_DB_USER,
                password=extensions.KEA_DB_PASS,
                database=extensions.KEA_DB_NAME,
                port=int(extensions.KEA_DB_PORT),
                autocommit=True,
            ) as own,
            own.cursor(pymysql.cursors.DictCursor) as cur,  # the get below reads its row by column name
        ):
            if cmd == "reservation-del":
                cur.execute(
                    "DELETE FROM hosts WHERE dhcp4_subnet_id=%s AND dhcp_identifier_type=%s AND dhcp_identifier=UNHEX(%s)",
                    (
                        arguments["subnet-id"],
                        types[arguments["identifier-type"]],
                        re.sub(r"[^0-9A-Fa-f]", "", arguments["identifier"]),
                    ),
                )
                return {
                    "result": 0 if cur.rowcount else 3,
                    "text": "deleted" if cur.rowcount else "Host not deleted (not found).",
                }
            if cmd == "reservation-get":
                cur.execute(
                    "SELECT HEX(dhcp_identifier) AS h, INET_NTOA(ipv4_address) AS ip, hostname FROM hosts "
                    "WHERE dhcp4_subnet_id=%s AND dhcp_identifier_type=%s AND dhcp_identifier=UNHEX(%s)",
                    (
                        arguments["subnet-id"],
                        types[arguments["identifier-type"]],
                        re.sub(r"[^0-9A-Fa-f]", "", arguments["identifier"]),
                    ),
                )
                found = cur.fetchone()
                if not found:
                    return {"result": 3, "text": "Host not found."}
                return {
                    "result": 0,
                    "text": "Host found.",
                    "arguments": {
                        "subnet-id": arguments["subnet-id"],
                        arguments["identifier-type"]: arguments["identifier"],
                        "ip-address": found["ip"],
                        "hostname": found["hostname"],
                    },
                }
            if cmd == "reservation-update":
                # (Q270) Kea's update is a delete and an add of the whole reservation: the row id is new
                res = arguments["reservation"]
                id_type = next(name for name in types if name in res)
                cur.execute(
                    "DELETE FROM hosts WHERE dhcp4_subnet_id=%s AND dhcp_identifier_type=%s AND dhcp_identifier=UNHEX(%s)",
                    (res["subnet-id"], types[id_type], re.sub(r"[^0-9A-Fa-f]", "", res[id_type])),
                )
                if not cur.rowcount:
                    return {"result": 1, "text": "Host not updated (not found)."}
                cur.execute(
                    "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                    "VALUES (UNHEX(%s), %s, %s, INET_ATON(%s), %s)",
                    (
                        re.sub(r"[^0-9A-Fa-f]", "", res[id_type]),
                        types[id_type],
                        res["subnet-id"],
                        res["ip-address"],
                        res.get("hostname") or "q267-added",
                    ),
                )
                return {"result": 0, "text": "Host updated."}
            if cmd == "reservation-add":
                res = arguments["reservation"]
                id_type = next(name for name in types if name in res)
                cur.execute(
                    "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                    "VALUES (UNHEX(%s), %s, %s, INET_ATON(%s), %s)",
                    (
                        re.sub(r"[^0-9A-Fa-f]", "", res[id_type]),
                        types[id_type],
                        res["subnet-id"],
                        res["ip-address"],
                        res.get("hostname") or "q267-added",
                    ),
                )
                return {"result": 0, "text": "Host added."}
        return {"result": 3, "text": "Host not found.", "arguments": {}}

    monkeypatch.setattr(kea_svc, "kea_command", command)
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: {"id": 1, "name": "Test Kea"})
    return calls


def _flashes(client):
    with client.session_transaction() as sess:
        return list(sess.get("_flashes", []))


# ── the module ────────────────────────────────────────────────────────────────


class TestTheKeyOfARow:
    @pytest.mark.parametrize("number, name", list(enumerate(kea_store.IDENTIFIER_TYPES)))
    def test_each_identifier_type_of_keas_table(self, number, name):
        assert notes.key_of_row({"subnet_id": 7, "id_type": number, "mac_hex": "AABB01"}) == f"7~{name}~aabb01"

    @pytest.mark.parametrize(
        "row",
        [
            {"subnet_id": None, "id_type": 0, "mac_hex": "AABB"},  # a reservation with no IPv4 subnet (an IPv6 one)
            {"subnet_id": 1, "id_type": 9, "mac_hex": "AABB"},  # not a type Kea has
            {"subnet_id": 1, "id_type": 0, "mac_hex": ""},
            {"subnet_id": 1, "id_type": 0, "mac_hex": None},
        ],
    )
    def test_a_row_that_has_no_key_has_none(self, row):
        assert notes.key_of_row(row) is None

    @pytest.mark.parametrize("row", [{"subnet_id": 1, "id_type": 0}, {"subnet_id": 1, "mac_hex": "AABB"}, {}])
    def test_a_row_a_statement_left_a_column_out_of_is_a_fault_not_a_row_with_no_key(self, row):
        """Found before filing: the statement the list reads with leases from Kea had no `id_type`, and with None for an answer the list
        lost every note and every link and said nothing."""
        with pytest.raises(KeyError):
            notes.key_of_row(row)

    def test_the_id_of_a_row_on_the_list_is_a_selector_htmx_can_use(self):
        assert notes.dom_id(KEY) == f"reservation-1-hw-address-{MAC}"
        assert "~" not in notes.dom_id(KEY_BY_CLIENT_ID)
        # two keys never share one: the subnet has no hyphen and neither has the hex, so the first and the last hyphen split it back
        assert notes.dom_id("1~duid~aa") != notes.dom_id("1~flex-id~aa")


class TestANoteIsHeldByItsKey:
    def test_saved_read_changed_and_forgotten(self, world):
        with jen_db() as jdb:
            assert notes.of(jdb, KEY) == "" and notes.by_keys(jdb, [KEY, KEY_BY_CLIENT_ID]) == {}
            notes.save(jdb, KEY, "first", host_id=41)
            notes.save(jdb, KEY_BY_CLIENT_ID, "second")
            jdb.commit()
            assert notes.by_keys(jdb, [KEY, KEY_BY_CLIENT_ID, None]) == {KEY: "first", KEY_BY_CLIENT_ID: "second"}
            notes.save(jdb, KEY, "first, changed", host_id=42)
            jdb.commit()
            assert notes.of(jdb, KEY) == "first, changed"
            notes.forget(jdb, KEY)
            jdb.commit()
            assert notes.of(jdb, KEY) == ""
        assert _note_rows(world) == [(None, KEY_BY_CLIENT_ID, "second")]

    def test_no_keys_asks_nothing(self, world):
        with jen_db() as jdb:
            assert notes.by_keys(jdb, []) == {} and notes.by_keys(jdb, [None, ""]) == {}

    def test_a_row_that_held_the_row_id_under_another_key_or_none_is_replaced(self, world):
        _old_note(world, 77, "written before the migration")
        with jen_db() as jdb:
            notes.save(jdb, "1~hw-address~0000000000aa", "of the identifier it had", host_id=78)
            jdb.commit()
            notes.save(jdb, KEY, "the note written now", host_id=77)
            notes.save(jdb, KEY_BY_CLIENT_ID, "takes 78", host_id=78)
            jdb.commit()
        assert _note_rows(world) == [(77, KEY, "the note written now"), (78, KEY_BY_CLIENT_ID, "takes 78")]

    def test_the_table_is_named_in_one_module_of_the_whole_tree(self):
        """A definition's every use: the table's statements are in `reservation_notes.py`, and its columns in the migrations. No route, no
        other service and no plugin names it in a statement."""
        statement = re.compile(r"\b(?:FROM|INTO|UPDATE|JOIN|TABLE)\s+reservation_notes\b", re.I)
        found = {}
        for top in ("jen", "plugins"):
            for path in sorted((ROOT / top).rglob("*.py")):
                count = len(statement.findall(path.read_text(encoding="utf-8")))
                if count:
                    found[path.relative_to(ROOT).as_posix()] = count
        assert set(found) == {"jen/models/migrations.py", "jen/services/reservation_notes.py"}, found


class TestANoteFromBeforeTheMigrationIsGivenItsKey:
    def test_each_note_follows_its_reservation_and_a_second_pass_changes_nothing(self, world):
        one = _host(world)
        two = _host(world, identifier=CLIENT_ID, id_type=3, ip="10.99.0.202", hostname="q267-two")
        _old_note(world, one, "of one")
        _old_note(world, two, "of two")
        with jen_db() as jdb:
            assert notes.counts(jdb) == (2, 0)
        assert notes.follow_hosts() == (2, 0, 0)
        assert _note_rows(world) == [(one, KEY, "of one"), (two, KEY_BY_CLIENT_ID, "of two")]
        assert notes.follow_hosts() == (0, 0, 0)
        with jen_db() as jdb:
            assert notes.counts(jdb) == (0, 0)

    def test_a_note_whose_reservation_is_gone_is_kept_and_marked(self, world):
        _old_note(world, 999001, "its reservation was deleted outside Jen")
        assert notes.follow_hosts() == (0, 1, 0)
        assert _note_rows(world) == [(999001, "gone~999001", "its reservation was deleted outside Jen")]
        with pytest.raises(ValueError):
            kea_store.parse_reservation_key("gone~999001")
        with jen_db() as jdb:
            assert notes.counts(jdb) == (0, 1)
        assert notes.follow_hosts() == (0, 0, 0), "a marked note is not looked for again on every read"

    def test_a_marked_note_is_found_again_when_health_looks(self, world):
        """The reservation was not in the database Jen read at the time (a `[kea_db]` that named another one): when it is there, the note is its."""
        one = _host(world)
        with world.cursor() as cur:
            cur.execute(
                "INSERT INTO reservation_notes (host_id, res_key, notes) VALUES (%s, %s, 'marked')",
                (one, f"gone~{one}"),
            )
        world.commit()
        assert notes.follow_hosts() == (0, 0, 0)
        assert notes.follow_hosts(include_gone=True) == (1, 0, 0)
        assert _note_rows(world) == [(one, KEY, "marked")]

    def test_a_key_another_note_already_holds_is_not_taken(self, world):
        one = _host(world)
        with jen_db() as jdb:
            notes.save(jdb, KEY, "the reservation's note")
            jdb.commit()
        _old_note(world, one, "a leftover of the same reservation")
        assert notes.follow_hosts() == (0, 1, 0)
        assert _note_rows(world) == [
            (None, KEY, "the reservation's note"),
            (one, f"gone~{one}", "a leftover of the same reservation"),
        ]

    def test_keas_database_not_answering_leaves_every_note_waiting(self, world, monkeypatch):
        one = _host(world)
        _old_note(world, one, "waits")

        def down(host_ids):
            raise pymysql.err.OperationalError(2003, "Can't connect")

        monkeypatch.setattr(notes, "_keys_of_hosts", down)
        assert notes.follow_hosts() == (0, 0, 1)
        assert _note_rows(world) == [(one, None, "waits")], (
            "nothing is marked gone on the strength of a database that did not answer"
        )

    @pytest.mark.parametrize("switch", ["host", "reservations"])
    def test_an_install_that_reads_no_reservations_from_a_database_leaves_them_waiting(
        self, world, monkeypatch, switch
    ):
        one = _host(world)
        _old_note(world, one, "waits")
        if switch == "host":
            monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        else:
            monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", "no")
        monkeypatch.setattr(notes, "_keys_of_hosts", lambda host_ids: pytest.fail("Kea's database was asked"))
        assert kea_store.engine().hosts != kea_store.SQL
        assert notes.follow_hosts() == (0, 0, 1)
        assert _note_rows(world) == [(one, None, "waits")]

    def test_a_pass_that_stops_half_way_is_finished_by_the_next(self, world, monkeypatch):
        one = _host(world)
        two = _host(world, identifier=CLIENT_ID, id_type=3, ip="10.99.0.202", hostname="q267-two")
        _old_note(world, one, "of one")
        _old_note(world, two, "of two")
        real = pymysql.cursors.Cursor.execute
        updates = []

        def stops_at_the_second(self, query, args=None):
            if str(query).startswith("UPDATE reservation_notes SET res_key"):
                updates.append(1)
                if len(updates) == 2:
                    # not a connection error: the pool would open a new connection and run the statement again
                    raise RuntimeError("the pass stops here")
            return real(self, query, args)

        monkeypatch.setattr(pymysql.cursors.Cursor, "execute", stops_at_the_second)
        assert notes.follow_hosts() == (1, 0, -1)
        monkeypatch.setattr(pymysql.cursors.Cursor, "execute", real)
        assert _note_rows(world) == [(one, KEY, "of one"), (two, None, "of two")]
        assert notes.follow_hosts() == (1, 0, 0)
        assert _note_rows(world) == [(one, KEY, "of one"), (two, KEY_BY_CLIENT_ID, "of two")]

    def test_ensure_is_one_statement_when_no_note_waits(self, world, monkeypatch):
        with jen_db() as jdb:
            notes.save(jdb, KEY, "has its key")
            jdb.commit()
        monkeypatch.setattr(notes, "follow_hosts", lambda **kw: pytest.fail("no note waits"))
        notes.ensure()

    def test_ensure_runs_the_pass_when_one_waits_and_never_raises(self, world, monkeypatch):
        one = _host(world)
        _old_note(world, one, "of one")
        notes.ensure()
        assert _note_rows(world) == [(one, KEY, "of one")]

        def broken():
            raise pymysql.err.OperationalError(2003, "Can't connect")

        import jen.models.db as models_db

        monkeypatch.setattr(models_db, "jen_db", broken)
        notes.ensure()
        assert notes.follow_hosts() == (0, 0, -1)

    def test_a_backup_from_before_the_migration_restored_is_followed_by_the_next_read(
        self, world, logged_in_client, mock_kea
    ):
        """RESTORED, of the six layers: a restore puts back rows that have a row id and no key, long after the upgrade. No startup step and
        no flag stands between them and the page: the list asks whether a note waits, every time."""
        one = _host(world)
        with jen_db() as jdb:
            notes.save(jdb, "1~hw-address~0000000000bb", "a note keyed long ago")
            jdb.commit()
        _old_note(world, one, "restored from an old backup")
        body = logged_in_client.get("/reservations").get_data(as_text=True)
        assert "restored from an old backup" in body
        assert (one, KEY, "restored from an old backup") in _note_rows(world)


class TestTheNoteFollowsARepairedIdentifier:
    def test_rekey_hosts_moves_the_note_to_the_reservations_new_key(self, world):
        one = _host(
            world, identifier="616162626363323637613031", hostname="q267-ascii"
        )  # the ASCII text of its own hex: the damage the repair undoes
        with jen_db() as jdb:
            notes.save(jdb, "1~hw-address~616162626363323637613031", "follows", host_id=one)
            jdb.commit()
        with world.cursor() as cur:
            cur.execute("UPDATE hosts SET dhcp_identifier=UNHEX(%s) WHERE host_id=%s", (MAC, one))
        world.commit()
        assert notes.rekey_hosts([one]) == 1
        assert _note_rows(world) == [(one, KEY, "follows")]
        assert notes.rekey_hosts([one]) == 0 and notes.rekey_hosts([]) == 0

    def test_the_repair_route_calls_it_with_the_repaired_rows(self):
        source = (ROOT / "jen/routes/database.py").read_text(encoding="utf-8")
        body = source[source.index("def kea_identifiers_repair():") :]
        body = body[: body.index("\n\n\n")]
        assert '__notes.rekey_hosts([r["host_id"] for r in results if r["status"] == "repaired"' in body
        assert body.index("__ident.repair(db, ids)") < body.index("__notes.rekey_hosts(")


# ── the routes ────────────────────────────────────────────────────────────────


class TestTheListNamesAReservationByItsKey:
    def test_the_row_its_box_and_its_actions_carry_the_key(self, world, logged_in_client, mock_kea):
        _host(world)
        _host(world, identifier=CLIENT_ID, id_type=3, ip="10.99.0.202", hostname="q267-two")
        body = logged_in_client.get("/reservations").get_data(as_text=True)
        assert f'<tr id="reservation-1-hw-address-{MAC}">' in body
        assert f'name="res_keys[]" value="{KEY}" form="bulk-form"' in body
        assert f'href="/reservations/edit/{KEY}"' in body
        assert (
            f'hx-post="/reservations/delete/{KEY}"' in body and f'hx-target="#reservation-1-hw-address-{MAC}"' in body
        )
        assert f'href="/reservations/edit/{KEY_BY_CLIENT_ID}"' in body
        assert "host_ids[]" not in body and not re.search(r"/reservations/(?:edit|delete)/\d+\"", body)

    def test_the_list_read_with_leases_from_kea_has_the_key_and_the_note(self, world, logged_in_client, monkeypatch):
        """The list has a second statement, the reservation half alone, for an install that reads leases from Kea itself."""
        from tests import _q265_on_kea

        _host(world)
        with jen_db() as jdb:
            notes.save(jdb, KEY, "q267 note on kea")
        _q265_on_kea.install(world, monkeypatch, lambda *a, **k: {"result": 3, "text": "none", "arguments": {}})
        assert kea_store.engine().leases == kea_store.API
        body = logged_in_client.get("/reservations").get_data(as_text=True)
        assert f'<tr id="reservation-1-hw-address-{MAC}">' in body and f'href="/reservations/edit/{KEY}"' in body
        assert "q267 note on kea" in body

    def test_every_statement_that_feeds_a_key_names_the_three_columns(self):
        """Every statement of the engine whose rows `key_of_row` is given: the subnet, the identifier's type and the identifier."""
        import inspect

        for name in (
            "api_api_v1_reservations_1",
            "reservations_reservations_1",
            "reservations_without_leases",
            "reservations_export_reservations_1",
            "reservation_by_key",
            "reservation_keys_of_hosts",
        ):
            text = inspect.getsource(getattr(sql_engine.Statements, name))
            for column in ("AS subnet_id", "AS id_type", "AS mac_hex"):
                assert column in text, (name, column)

    def test_no_template_names_a_reservation_by_row_id(self):
        for name in (
            "_reservation_row.html",
            "_reservations_results.html",
            "reservations.html",
            "edit_reservation.html",
        ):
            text = (ROOT / "templates" / name).read_text(encoding="utf-8")
            assert "host_id" not in text, name


class TestAUrlByRowIdIsRedirected:
    def test_the_edit_form(self, world, logged_in_client, mock_kea):
        one = _host(world)
        r = logged_in_client.get(f"/reservations/edit/{one}")
        assert r.status_code == 302 and r.headers["Location"].endswith(f"/reservations/edit/{KEY}")

    @pytest.mark.parametrize("path", ["/reservations/edit/{id}", "/reservations/delete/{id}"])
    def test_a_post_is_sent_again_with_its_form_and_kea_hears_nothing_until_then(
        self, world, logged_in_client, kea, path
    ):
        one = _host(world)
        r = logged_in_client.post(path.format(id=one), data={"hostname": "q267-renamed", "notes": "n"})
        assert r.status_code == 307 and r.headers["Location"].endswith(path.format(id=KEY))
        assert kea == []

    def test_the_whole_edit_through_the_old_url(self, world, logged_in_client, kea):
        one = _host(world)
        r = logged_in_client.post(
            f"/reservations/edit/{one}", data={"hostname": "q267-renamed", "notes": "kept"}, follow_redirects=True
        )
        assert b"Reservation updated." in r.data
        # (Q270) one command, no delete; the edit now reads where the reservation is kept first (`config-get`, BS23)
        assert [c for c, _a in kea if c != "config-get"] == ["reservation-get", "reservation-update"]
        (row,) = _note_rows(world)
        assert row[1:] == (KEY, "kept") and row[0] not in (None, one), "the new row id is kept beside the key"

    @pytest.mark.parametrize("method", ["get", "post"])
    def test_a_row_id_of_nothing_and_one_of_a_hidden_subnet_are_one_answer(self, world, client, db, kea, method):
        one = _host(world)
        restricted_client(client, db, allowed_subnets=[999])
        answers = []
        for host_id in (one, 99999999):
            r = getattr(client, method)(f"/reservations/edit/{host_id}")
            answers.append((r.status_code, r.headers.get("Location"), _flashes(client)[-1:]))
            with client.session_transaction() as sess:
                sess.pop("_flashes", None)
        assert answers[0] == answers[1] and answers[0][0] == 302 and answers[0][1].endswith("/reservations")
        assert answers[0][2] == [("error", "Reservation not found.")]
        assert kea == []

    def test_htmx_delete_of_a_row_id_of_nothing(self, world, logged_in_client, kea):
        r = logged_in_client.post("/reservations/delete/99999999", headers={"HX-Request": "true"})
        assert r.status_code == 404 and b"Reservation not found." in r.data


class TestEditAndDeleteByKey:
    def test_the_form_shows_the_note_and_posts_its_delete_to_the_key(self, world, logged_in_client, mock_kea):
        one = _host(world)
        _old_note(world, one, "written before the upgrade")
        html = logged_in_client.get(f"/reservations/edit/{KEY}").get_data(as_text=True)
        assert "written before the upgrade" in html and 'value="10.99.0.201"' in html
        assert f'action="/reservations/delete/{KEY}"' in html

    @pytest.mark.parametrize(
        "ref",
        [
            "1~hw-address~000000000000",  # a key of no reservation
            "1~HW-ADDRESS~" + MAC,  # not a key: one spelling per reservation
            "1~hw-address~" + MAC.upper(),
            "nonsense",
            "01~hw-address~" + MAC,
            "1~hw-address~" + MAC + "~x",
        ],
    )
    @pytest.mark.parametrize("method, action", [("get", "edit"), ("post", "edit"), ("post", "delete")])
    def test_what_names_no_reservation_is_not_found_and_kea_hears_nothing(
        self, world, logged_in_client, kea, ref, method, action
    ):
        _host(world)
        r = getattr(logged_in_client, method)(f"/reservations/{action}/{ref}")
        assert r.status_code == 302 and r.headers["Location"].endswith("/reservations")
        assert _flashes(logged_in_client)[-1] == ("error", "Reservation not found.")
        assert kea == []

    @pytest.mark.parametrize("method, action", [("get", "edit"), ("post", "edit"), ("post", "delete")])
    def test_hidden_and_nonexistent_are_one_answer(self, world, client, db, kea, method, action):
        _host(world)
        restricted_client(client, db, allowed_subnets=[999])
        answers = []
        for ref in (KEY, "1~hw-address~000000000000"):
            r = getattr(client, method)(f"/reservations/{action}/{ref}")
            answers.append((r.status_code, r.headers.get("Location"), r.get_data(), _flashes(client)[-1:]))
            with client.session_transaction() as sess:
                sess.pop("_flashes", None)
        assert answers[0] == answers[1] and answers[0][3] == [("error", "Reservation not found.")]
        assert kea == [] and len(_hosts_named(world, "q267-one")) == 1

    def test_an_edit_tells_kea_which_reservation_as_it_always_did_and_keeps_the_note_on_the_key(
        self, world, logged_in_client, kea
    ):
        one = _host(world)
        _old_note(world, one, "old")
        r = logged_in_client.post(f"/reservations/edit/{KEY}", data={"hostname": "q267-renamed", "notes": "new"})
        assert r.status_code == 302
        sent = dict(kea)
        assert (
            "reservation-del" not in sent and "reservation-add" not in sent
        )  # (Q270, BS2) an edit is ONE `reservation-update`
        assert sent["reservation-update"]["operation-target"] == "database"
        assert sent["reservation-update"]["reservation"] == {
            "subnet-id": 1,
            "hw-address": "AA:BB:CC:26:7A:01",
            "ip-address": "10.99.0.201",
            "hostname": "q267-renamed",
        }
        (row,) = _note_rows(world)
        assert row[1:] == (KEY, "new") and row[0] != one

    def test_a_reservation_by_client_id_is_edited_as_one_by_client_id(self, world, logged_in_client, kea):
        """Until 7.3.0-beta.3 every reservation was sent to Kea as one by hardware address with the first six bytes of its identifier: Kea
        found no such reservation to delete, and the edit stopped with "the reservation was not changed"."""
        _host(world, identifier=CLIENT_ID, id_type=3, ip="10.99.0.202", hostname="q267-two")
        r = logged_in_client.post(
            f"/reservations/edit/{KEY_BY_CLIENT_ID}", data={"hostname": "q267-two-renamed", "notes": "n"}
        )
        assert r.status_code == 302 and _flashes(logged_in_client)[-1] == ("success", "Reservation updated.")
        sent = dict(kea)
        assert sent["reservation-get"] == {
            "subnet-id": 1,
            "identifier-type": "client-id",
            "identifier": CLIENT_ID,
            "operation-target": "database",
        }
        assert "reservation-del" not in sent and "reservation-add" not in sent  # (Q270, BS2)
        assert sent["reservation-update"]["reservation"] == {
            "subnet-id": 1,
            "client-id": CLIENT_ID,
            "ip-address": "10.99.0.202",
            "hostname": "q267-two-renamed",
        }
        with world.cursor() as cur:
            cur.execute(
                "SELECT dhcp_identifier_type AS t, HEX(dhcp_identifier) AS h FROM hosts WHERE hostname LIKE 'q267-%%'"
            )
            assert [(r["t"], r["h"].lower()) for r in cur.fetchall()] == [(3, CLIENT_ID)]
        world.commit()
        assert _note_rows(world)[0][1:] == (KEY_BY_CLIENT_ID, "n")

    def test_a_delete_by_client_id_and_what_its_event_carries(self, world, logged_in_client, kea):
        _host(world, identifier=CLIENT_ID, id_type=3, ip="10.99.0.202", hostname="q267-two")
        with jen_db() as jdb:
            notes.save(jdb, KEY_BY_CLIENT_ID, "goes with it")
            jdb.commit()
        r = logged_in_client.post(f"/reservations/delete/{KEY_BY_CLIENT_ID}", headers={"HX-Request": "true"})
        assert (r.status_code, r.data) == (200, b"")
        assert kea == [
            (
                "reservation-del",
                {
                    "subnet-id": 1,
                    "identifier-type": "client-id",
                    "identifier": CLIENT_ID,
                    "operation-target": "database",
                },
            )
        ]
        assert _note_rows(world) == [] and _hosts_named(world, "q267-two") == []
        with world.cursor() as cur:
            cur.execute("SELECT details FROM audit_log WHERE action='DELETE_RESERVATION'")
            assert cur.fetchone()["details"] == "MAC=", "a client id cut to six bytes is the address of no client"
        world.commit()

    def test_a_delete_kea_refuses_answers_a_row_with_the_lists_own_id(self, world, logged_in_client, monkeypatch):
        _host(world)
        monkeypatch.setattr(kea_svc, "kea_command", lambda *a, **kw: {"result": 1, "text": "no"})
        r = logged_in_client.post(f"/reservations/delete/{KEY}", headers={"HX-Request": "true"})
        assert r.status_code == 422 and f'<tr id="reservation-1-hw-address-{MAC}">'.encode() in r.data


def _hosts_named(db, hostname):
    with db.cursor() as cur:
        cur.execute("SELECT host_id FROM hosts WHERE hostname=%s", (hostname,))
        rows = list(cur.fetchall())
    db.commit()
    return rows


class TestTheBulkFormsPostKeys:
    def test_delete_by_keys_of_two_types(self, world, logged_in_client, kea):
        _host(world)
        _host(world, identifier=CLIENT_ID, id_type=3, ip="10.99.0.202", hostname="q267-two")
        with jen_db() as jdb:
            notes.save(jdb, KEY, "one")
            notes.save(jdb, KEY_BY_CLIENT_ID, "two")
            jdb.commit()
        r = logged_in_client.post(
            "/reservations/bulk-delete",
            data={"res_keys[]": [KEY, KEY_BY_CLIENT_ID, "not a key", "1~hw-address~000000000000"]},
            follow_redirects=True,
        )
        assert b"Deleted 2 reservations." in r.data
        assert kea == [
            (
                "reservation-del",
                {
                    "subnet-id": 1,
                    "identifier-type": "hw-address",
                    "identifier": "aa:bb:cc:26:7a:01",
                    "operation-target": "database",
                },
            ),
            (
                "reservation-del",
                {
                    "subnet-id": 1,
                    "identifier-type": "client-id",
                    "identifier": CLIENT_ID,
                    "operation-target": "database",
                },
            ),
        ]
        assert _note_rows(world) == []

    @pytest.mark.parametrize("route", ["bulk-delete", "bulk-export"])
    def test_a_form_drawn_before_the_upgrade_is_told_to_reload_and_nothing_is_done(
        self, world, logged_in_client, kea, route
    ):
        one = _host(world)
        r = logged_in_client.post(f"/reservations/{route}", data={"host_ids[]": [str(one)]})
        assert r.status_code == 302 and r.headers["Location"].endswith("/reservations")
        assert _flashes(logged_in_client)[-1] == (
            "error",
            "This page is from before the upgrade. Reload it and select again.",
        )
        assert kea == [] and len(_hosts_named(world, "q267-one")) == 1

    def test_the_export_carries_the_note_of_each_key_and_no_row_of_a_hidden_subnet(
        self, world, client, db, logged_in_client, mock_kea
    ):
        one = _host(world)
        _old_note(world, one, "exported")
        text = logged_in_client.post("/reservations/bulk-export", data={"res_keys[]": [KEY]}).get_data(as_text=True)
        # (Q268, BQ13) the two columns at the end name the reservation by its identifier's type and the whole identifier
        assert (
            text.splitlines()[1]
            == "10.99.0.201,aa:bb:cc:26:7a:01,q267-one,1,Test Network,,exported,hw-address,aabbcc267a01"
        )
        restricted_client(client, db, allowed_subnets=[999])
        text = client.post("/reservations/bulk-export", data={"res_keys[]": [KEY]}).get_data(as_text=True)
        assert text.splitlines() == [
            "ip,mac,hostname,subnet_id,subnet_name,dns_override,notes,identifier_type,identifier"
        ]


class TestAddKeepsItsNoteByKey:
    def test_the_note_of_an_added_reservation(self, world, logged_in_client, kea):
        r = logged_in_client.post(
            "/reservations/add",
            data={
                "ip": "10.99.0.203",
                "mac": "AA-BB-CC-26-7A-03",
                "hostname": "q267-added",
                "notes": "typed",
                "subnet_id": "1",
            },
        )
        assert r.status_code == 302
        (row,) = _note_rows(world)
        assert (
            row[1:] == ("1~hw-address~aabbcc267a03", "typed")
            and row[0] == _hosts_named(world, "q267-added")[0]["host_id"]
        )


# ── REST ──────────────────────────────────────────────────────────────────────


@pytest.fixture
def api_keys(world):
    with world.cursor() as cur:
        for raw, scope in ((API_KEY, None), (API_KEY_ELSEWHERE, "[999]")):
            cur.execute(
                "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, subnet_access, active, can_write) VALUES (%s, %s, %s, 1, %s, 1, 1)",
                (raw, hashlib.sha256(raw.encode()).hexdigest(), raw[:8], scope),
            )
    world.commit()
    return {"Authorization": f"Bearer {API_KEY}"}, {"Authorization": f"Bearer {API_KEY_ELSEWHERE}"}


class TestRestCarriesTheKey:
    def test_every_reservation_of_the_list_has_its_key(self, world, client, api_keys, mock_kea):
        _host(world)
        _host(world, identifier=CLIENT_ID, id_type=3, ip="10.99.0.202", hostname="q267-two")
        rows = client.get("/api/v1/reservations", headers=api_keys[0]).get_json()["reservations"]
        mine = {r["hostname"]: r["key"] for r in rows if r["hostname"].startswith("q267-")}
        assert mine == {"q267-one": KEY, "q267-two": KEY_BY_CLIENT_ID}
        for row in rows:
            assert kea_store.parse_reservation_key(row["key"])[0] == row["subnet_id"]

    def test_create_answers_the_key_and_keeps_the_note_by_it(self, world, client, api_keys, kea):
        body = {
            "subnet_id": 1,
            "ip": "10.99.0.204",
            "mac": "aa:bb:cc:26:7a:04",
            "hostname": "q267-rest",
            "notes": "by REST",
        }
        r = client.post("/api/v1/reservations", headers=api_keys[0], json=body)
        answer = r.get_json()
        assert r.status_code == 201 and answer["key"] == "1~hw-address~aabbcc267a04"
        assert _note_rows(world) == [(answer["host_id"], "1~hw-address~aabbcc267a04", "by REST")]

    def test_delete_by_key(self, world, client, api_keys, kea):
        _host(world, identifier=CLIENT_ID, id_type=3, ip="10.99.0.202", hostname="q267-two")
        with jen_db() as jdb:
            notes.save(jdb, KEY_BY_CLIENT_ID, "goes")
            jdb.commit()
        r = client.delete(f"/api/v1/reservations/{KEY_BY_CLIENT_ID}", headers=api_keys[0])
        assert r.status_code == 200
        assert r.get_json() == {
            "deleted": KEY_BY_CLIENT_ID,
            "key": KEY_BY_CLIENT_ID,
            "ip": "10.99.0.202",
            "mac": "",
            "subnet_id": 1,
        }
        assert kea == [
            (
                "reservation-del",
                {
                    "subnet-id": 1,
                    "identifier-type": "client-id",
                    "identifier": CLIENT_ID,
                    "operation-target": "database",
                },
            )
        ]
        assert _note_rows(world) == []
        with world.cursor() as cur:
            cur.execute("SELECT details FROM audit_log WHERE action='DELETE_RESERVATION'")
            assert cur.fetchone()["details"] == f"[api-key:{API_KEY}] MAC= key={KEY_BY_CLIENT_ID}"
        world.commit()

    def test_delete_by_row_id_still_works_and_answers_the_key_too(self, world, client, api_keys, kea):
        one = _host(world)
        _old_note(world, one, "goes")
        r = client.delete(f"/api/v1/reservations/{one}", headers=api_keys[0])
        assert r.status_code == 200
        assert r.get_json() == {
            "deleted": one,
            "key": KEY,
            "ip": "10.99.0.201",
            "mac": "aa:bb:cc:26:7a:01",
            "subnet_id": 1,
        }
        assert kea == [
            (
                "reservation-del",
                {
                    "subnet-id": 1,
                    "identifier-type": "hw-address",
                    "identifier": "aa:bb:cc:26:7a:01",
                    "operation-target": "database",
                },
            )
        ]
        assert _note_rows(world) == []
        with world.cursor() as cur:
            cur.execute("SELECT details FROM audit_log WHERE action='DELETE_RESERVATION'")
            assert cur.fetchone()["details"] == f"[api-key:{API_KEY}] MAC=aa:bb:cc:26:7a:01 host_id={one}"
        world.commit()

    @pytest.mark.parametrize("ref", ["1~hw-address~000000000000", "nonsense", "1~HW-ADDRESS~" + MAC])
    def test_what_names_no_reservation_is_404_with_what_was_asked(self, world, client, api_keys, kea, ref):
        _host(world)
        r = client.delete(f"/api/v1/reservations/{ref}", headers=api_keys[0])
        assert r.status_code == 404 and r.get_json()["error"] == f"No reservation with key {ref}."
        assert kea == []

    def test_a_key_scoped_to_another_subnet_gets_the_answer_of_no_reservation(self, world, client, api_keys, kea):
        one = _host(world)
        hidden = client.delete(f"/api/v1/reservations/{KEY}", headers=api_keys[1])
        nothing = client.delete("/api/v1/reservations/1~hw-address~000000000000", headers=api_keys[1])
        assert hidden.status_code == nothing.status_code == 404
        assert hidden.get_json()["error"] == f"No reservation with key {KEY}."
        by_id = client.delete(f"/api/v1/reservations/{one}", headers=api_keys[1])
        assert by_id.status_code == 404 and by_id.get_json()["error"] == f"No reservation with host_id {one}."
        assert kea == [] and len(_hosts_named(world, "q267-one")) == 1

    def test_the_spec_names_the_key_and_both_deletes(self):
        from jen.routes import api_spec

        spec = api_spec.build_spec("7.3.0")
        assert "delete" in spec["paths"]["/api/v1/reservations/{host_id}"]
        assert "delete" in spec["paths"]["/api/v1/reservations/{res_key}"]
        assert "key" in spec["components"]["schemas"]["Reservation"]["properties"]
        assert "key" in spec["components"]["schemas"]["ReservationDeleted"]["properties"]


# ── Health ────────────────────────────────────────────────────────────────────


class TestHealthOnAnInstallWithNoKeaDatabase:
    """BP2: 7.3.0-beta.2 made an install with no Kea database a supported one, and its Health page said "Kea database: FAIL"."""

    @pytest.mark.parametrize("blank", ["", "   "])
    def test_the_check_has_no_row_and_nothing_is_dialed(self, monkeypatch, blank):
        # (Q269, R39) a check that cannot apply is not a skipped row: it answers None and `run_checks` leaves it out
        monkeypatch.setattr(extensions, "KEA_DB_HOST", blank)
        monkeypatch.setattr(health, "_db_roundtrip", lambda *a: pytest.fail("the database was asked"))
        assert health._db_kea({}) is None

    def test_with_a_database_it_is_asked_as_before(self):
        c = health._db_kea({})
        assert (c.id, c.status) == ("db_kea", "ok") and c.detail.startswith("responded in ")

    def test_a_database_that_is_named_and_down_still_fails(self, monkeypatch):
        import jen.models.db as models_db

        def down():
            raise pymysql.err.OperationalError(2003, "Can't connect")

        monkeypatch.setattr(models_db, "kea_db", down)
        c = health._db_kea({})
        assert (c.status, c.detail) == ("fail", "unreachable — see server logs")


class TestHealthSaysWhereTheNotesAre:
    def test_it_is_a_check_of_the_page(self):
        assert health._reservation_notes in health._CHECKS
        assert health._CHECK_META["reservation_notes"] == ("Reservation notes", "jen")

    def test_every_note_on_its_reservation(self, world):
        one = _host(world)
        _old_note(world, one, "moved by opening Health")
        c = health._reservation_notes({})
        assert (c.status, c.detail) == ("ok", "every note is on its reservation")
        assert _note_rows(world) == [(one, KEY, "moved by opening Health")]

    def test_notes_that_wait_are_a_warning(self, world, monkeypatch):
        _old_note(world, _host(world), "waits")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", "no")
        c = health._reservation_notes({})
        assert c.status == "warn"
        assert c.detail == (
            "1 note could not be matched to its reservation yet: Kea's database is not read on this install or did not answer. "
            "It is not shown until it is."
        )

    def test_notes_of_reservations_that_are_gone_are_said_and_are_not_a_warning(self, world):
        _old_note(world, 999001, "a")
        c = health._reservation_notes({})
        assert c.status == "ok"
        assert (
            c.detail
            == "1 note belongs to a reservation that is no longer in Kea's database; it is kept and shown on no page"
        )
        _old_note(world, 999002, "b")
        c = health._reservation_notes({})
        assert (
            c.detail
            == "2 notes belong to reservations that are no longer in Kea's database; they are kept and shown on no page"
        )


# ── BP1: a lease Kea stops on ─────────────────────────────────────────────────


def _lease(db, ip, hwaddr):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO lease4 (address, hwaddr, client_id, valid_lifetime, expire, subnet_id, state) "
            "VALUES (INET_ATON(%s), "
            + ("NULL" if hwaddr is None else "UNHEX(%s)")
            + ", UNHEX('01AA'), 3600, NOW() + INTERVAL 1 HOUR, 1, 0)",
            (ip,) if hwaddr is None else (ip, hwaddr),
        )
    db.commit()


class TestKeaIsNotAskedForALeaseItStopsOn:
    """KEASTORE-014. kea-dhcp4 3.0.5 and 3.2.1 abort when `lease4-get` or `lease4-get-page` returns a lease whose hardware address is NULL in
    Kea's MySQL lease table (measured on both by the pass on 7.3.0-beta.2, BP1). Jen asks the table first, and does not ask Kea."""

    def test_no_such_row_refuses_nothing(self, world):
        _lease(world, "10.99.0.200", "aabbcc267a00")
        _lease(
            world, "10.99.0.201", ""
        )  # an EMPTY hardware address is what Kea itself writes for a client that sent none: Kea reads it back
        assert sql_engine.lease_rows_without_hwaddr() == 0
        api_engine.refuse_a_lease_kea_stops_on()

    @pytest.mark.parametrize(
        "rows, opening",
        [
            (1, "1 lease in Kea's database (the table lease4 in [kea_db]) has no hardware address"),
            (2, "2 leases in Kea's database (the table lease4 in [kea_db]) have no hardware address"),
        ],
    )
    def test_such_a_row_is_refused_with_how_to_find_it(self, world, rows, opening):
        for n in range(rows):
            _lease(world, f"10.99.0.20{n}", None)
        with pytest.raises(StoreUnavailable) as refused:
            api_engine.refuse_a_lease_kea_stops_on()
        sentence = refused.value.sentence
        assert sentence.startswith(
            opening + ", and Kea 3.0 and 3.2 stop when they are asked for such a lease. Jen did not ask Kea."
        )
        assert sentence.endswith("with: SELECT INET_NTOA(address) FROM lease4 WHERE hwaddr IS NULL")

    def test_every_read_of_the_kea_engine_asks_first_and_kea_hears_nothing(self, world, monkeypatch):
        _lease(world, "10.99.0.200", None)
        monkeypatch.setattr(kea_svc, "kea_command", lambda *a, **kw: pytest.fail(f"Kea was asked: {a[:1]}"))
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: {"id": 1, "name": "Test Kea"})
        for read in (
            lambda: api_engine._at("10.99.0.200"),
            lambda: api_engine._walk_every_lease(),
            lambda: api_engine._of_mac("aabbcc267a00"),
            lambda: api_engine._named("anything"),
        ):
            with pytest.raises(StoreUnavailable) as refused:
                read()
            assert "has no hardware address" in refused.value.sentence

    def test_the_guard_is_the_first_thing_the_one_reader_does(self):
        tree = ast.parse((ROOT / "jen/services/kea_store/api_engine.py").read_text(encoding="utf-8"))
        functions = {node.name: node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
        first = [
            s for s in functions["_ask"].body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
        ][0]
        assert ast.unparse(first) == "refuse_a_lease_kea_stops_on()"
        # and Kea is sent a lease command from two functions only: the reader (through `_reply`) and the one delete, which reads first
        senders = [name for name, node in functions.items() if "_kea.kea_command(" in ast.unparse(node)]
        assert senders == ["_reply"]
        callers = sorted(
            name for name, node in functions.items() if re.search(r"\b_reply\(", ast.unparse(node)) and name != "_reply"
        )
        assert callers == ["_ask", "_delete"]

    def test_the_checked_change_to_kea_itself_is_refused_and_writes_nothing(self, world, monkeypatch):
        from jen.config import app_config

        _lease(world, "10.99.0.200", None)
        monkeypatch.setattr(kea_svc, "kea_command", lambda *a, **kw: pytest.fail("Kea was asked"))
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: {"id": 1, "name": "Test Kea"})
        monkeypatch.setattr(app_config, "write_values", lambda *a, **kw: pytest.fail("jen.config was written"))
        changed, sentence = facts.change_leases(kea_store.API)
        assert changed is False
        assert sentence.startswith(
            "Nothing was changed: Jen could not read Kea's leases from Kea itself. 1 lease in Kea's database "
        )

    def test_no_kea_database_means_no_table_to_ask(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        monkeypatch.setattr(sql_engine, "lease_rows_without_hwaddr", lambda: pytest.fail("the table was asked"))
        api_engine.refuse_a_lease_kea_stops_on()

    def test_a_table_that_cannot_be_read_refuses_nothing(self, monkeypatch):
        def unreadable():
            raise pymysql.err.ProgrammingError(1146, "Table 'kea.lease4' doesn't exist")

        monkeypatch.setattr(sql_engine, "lease_rows_without_hwaddr", unreadable)
        api_engine.refuse_a_lease_kea_stops_on()

    def test_an_install_that_reads_leases_from_its_database_is_not_touched(self, world, logged_in_client, mock_kea):
        """The SQL engine never asks Kea for a lease: its pages show the row, as they did."""
        _lease(world, "10.99.0.200", None)
        assert kea_store.engine().leases == kea_store.SQL
        assert logged_in_client.get("/leases").status_code == 200

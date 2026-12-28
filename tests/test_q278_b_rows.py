# ruff: noqa: F811 - the fixture `world` is imported from Q277's page tests and asked for by name
"""
tests/test_q278_b_rows.py
─────────────────────────
Q278 lane B: the rows of the pass on 7.4.0-beta.1 that live on the IPv6 Reservations pages and in `host6.py`.

  TestWhatTheEditThatCouldNotBePutBackSays     BZ5: the sentence names the hostname, classes, excluded prefixes, options and user context too
  TestAPartlyImportedFile                      BZ6: which lines to remove before a retry, and the import check made linear
  TestAnAddressIsAsKeaStoresIt                 BZ12: an address with a zone is not an address, in every caller
  TestAnExportThatTheDatabaseRefused           BZ14 (export half): the sentence, never the driver's text and never "check the logs"
  TestDeletingTheFilesCopyOfAPair              BZ18 (a): the database copy remains, and the sentence says so
  TestAWriteIsNeverDecidedFromAPartialReading  row 10: the edit, the delete and the bulk delete with kea-dhcp6's file part unread (SQL engine)
  TestTheStaleProse                            BZ19 and BZ13: the sentences of the docs that were false
  TestTheDeadReaderIsGone                      `kea6.get_ipv6_reservations` had only test callers

BZ8 is `tests/test_q277_host6.py::TestOnlyTheseModulesSendAReservationCommandToDhcp6` and `tests/test_q270_r.py` (the guards, widened).
The pages run on `tests/test_q277_page.py`'s `world` (kea-dhcp6 with a file and a hosts database, the API engine); the partial reading needs the
SQL engine, so TestAWriteIsNeverDecidedFromAPartialReading has a world of its own.
"""

import copy
import ipaddress
import re
import time
import types

import pymysql
import pytest

from jen import extensions
from jen.services import kea, kea_changeset, kea_store
from jen.services.kea_store import host6
from tests._kea_hosts6_standin import Kea6WithHosts
from tests.test_q277_page import (  # noqa: F401 - `world` is a fixture, asked for by name
    D_ALPHA,
    D_BETA,
    HEADER,
    K_ALPHA,
    K_BETA,
    SERVER,
    V4,
    V6,
    _add_form,
    _audits,
    _clean,
    _edit_form,
    _note,
    _save_note,
    _set_ipv6,
    _text,
    _upload,
    duid,
    hexed,
    key,
    world,
)


def _logs_of(caplog, needle):
    return [r.getMessage() for r in caplog.records if needle in r.getMessage()]


# ── BZ5 ──────────────────────────────────────────────────────────────────────


class TestWhatTheEditThatCouldNotBePutBackSays:
    def _lose(self, logged_in_client, world, monkeypatch, **held):
        world.kea.database[0].update(held)
        host6.drop6()
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_BETA}"))
        form = _edit_form(page, addresses="2001:db8:277:a::50")
        world.kea.database.append({"subnet-id": 10, "duid": duid(7), "ip-addresses": ["2001:db8:277:a::50"]})
        monkeypatch.setattr(host6, "taken6", lambda *a, **k: (False, []))
        world.kea.fail["reservation-add"] = {"result": 1, "text": "Host database not available"}
        host6.drop6()
        return _text(logged_in_client.post(f"/reservations/edit6/{K_BETA}", data=form, follow_redirects=True))

    def test_it_names_the_hostname_the_classes_the_options_and_the_user_context(
        self, logged_in_client, world, monkeypatch
    ):
        text = self._lose(
            logged_in_client,
            world,
            monkeypatch,
            **{
                "option-data": [{"name": "dns-servers", "data": "2001:db8::53"}, {"code": 59, "data": "http://x/boot"}],
                "user-context": {"site": "hq"},
                "excluded-prefixes": [],
            },
        )
        assert (
            "Jen could not put it back: 00:03:00:01:00:00:00:00:02:02, 2001:db8:277:a::11. It also held: "
            'hostname beta; client classes c1; options dns-servers=2001:db8::53, code 59=http://x/boot; user context {"site":"hq"}.'
        ) in text

    def test_a_reservation_that_held_nothing_more_says_nothing_more(self, logged_in_client, world, monkeypatch):
        world.kea.database[0].pop("client-classes")
        world.kea.database[0].pop("hostname")
        text = self._lose(logged_in_client, world, monkeypatch)
        assert "Jen could not put it back: 00:03:00:01:00:00:00:00:02:02, 2001:db8:277:a::11." in text
        assert "It also held" not in text

    def test_the_sentence_is_capped_in_the_flash_and_whole_in_the_log(
        self, logged_in_client, world, monkeypatch, caplog
    ):
        text = self._lose(logged_in_client, world, monkeypatch, **{"user-context": {"note": "x" * 3000}})
        assert "(the rest is in Jen's log)" in text and "x" * 3000 not in text
        assert [m for m in _logs_of(caplog, "could not be put back") if "x" * 3000 in m]


# ── BZ6 ──────────────────────────────────────────────────────────────────────


def _reference_taken6(rows, subnet_id, id_name, identifier_hex, addresses, prefixes, ip_unique=True, except_key=None):
    """`host6.taken6` as it was before Q278: every row, every call."""
    wanted = set(addresses) | set(prefixes)
    client = False
    held = []
    for row in rows:
        if row["subnet_id"] != subnet_id or (except_key and row["key"] == except_key):
            continue
        if row["id_name"] == id_name and row["identifier_hex"] == str(identifier_hex).upper():
            client = True
        if ip_unique:
            held += [item for item in row["addresses"] + row["prefixes"] if item in wanted and item not in held]
    return client, held


class TestAPartlyImportedFile:
    def test_the_sentence_says_which_lines_to_remove_before_a_retry(self, logged_in_client, world, db, monkeypatch):
        body = HEADER + "".join(
            f"10,,duid,{hexed(duid(60 + n))},r{n},2001:db8:277:a::{0x70 + n:x},,\n" for n in range(1, 6)
        )
        real = world.kea.__call__
        count = []

        def refuse_fourth(command, *args, **kwargs):
            if command == "reservation-add":
                count.append(1)
                if len(count) == 4:
                    return {"result": 1, "text": "Database duplicate entry error"}
            return real(command, *args, **kwargs)

        monkeypatch.setattr(kea, "kea_command", refuse_fourth)
        text = _text(_upload(logged_in_client, body))
        assert "Imported 3 of 5; line 5 was refused by Kea: Database duplicate entry error." in text
        assert "The 3 rows already added stay. Remove these lines of the file before importing it again: 2-4." in text

    def test_with_nothing_added_there_is_no_line_to_remove(self, logged_in_client, world, monkeypatch):
        body = HEADER + f"10,,duid,{hexed(duid(60))},r1,2001:db8:277:a::71,,\n"
        monkeypatch.setattr(
            kea,
            "kea_command",
            lambda command, *a, **k: (
                {"result": 1, "text": "no"} if command == "reservation-add" else world.kea(command, *a, **k)
            ),
        )
        text = _text(_upload(logged_in_client, body))
        assert "Imported 0 of 1; line 2 was refused by Kea" in text and "Remove these lines" not in text

    @pytest.mark.parametrize(
        ("lines", "text"),
        [([2], "2"), ([2, 3, 4], "2-4"), ([7, 2, 3, 9, 10, 11], "2-3, 7, 9-11"), ([5, 5], "5"), ([], "")],
    )
    def test_the_lines_are_ranges(self, lines, text):
        from jen.routes import reservations

        assert reservations._line_ranges(lines) == text

    def test_the_index_answers_what_the_pass_over_every_row_answered(self):
        import random

        rng = random.Random(278)
        rows = []
        for n in range(300):
            subnet = rng.choice([1, 2, 3])
            addresses = tuple(f"2001:db8:{subnet}::{rng.randrange(40):x}" for _ in range(rng.randrange(3)))
            prefixes = tuple(f"2001:db8:{subnet}:{rng.randrange(8):x}00::/56" for _ in range(rng.randrange(2)))
            rows.append(
                {
                    "subnet_id": subnet,
                    "key": f"6~{subnet}~duid~{n:04x}",
                    "id_name": rng.choice(["duid", "hw-address"]),
                    "identifier_hex": f"{rng.randrange(30):04X}",
                    "addresses": addresses,
                    "prefixes": prefixes,
                }
            )
        index = host6.Taken6Index(rows)
        for _ in range(2000):
            subnet = rng.choice([1, 2, 3])
            ask = (
                subnet,
                rng.choice(["duid", "hw-address"]),
                f"{rng.randrange(30):04x}",
                [f"2001:db8:{subnet}::{rng.randrange(40):x}" for _ in range(rng.randrange(4))],
                [f"2001:db8:{subnet}:{rng.randrange(8):x}00::/56" for _ in range(rng.randrange(3))],
            )
            for unique in (True, False):
                except_key = rng.choice([None, rng.choice(rows)["key"]])
                want = _reference_taken6(rows, *ask, ip_unique=unique, except_key=except_key)
                assert index.taken(*ask, ip_unique=unique, except_key=except_key) == want
                assert host6.taken6(rows, *ask, ip_unique=unique, except_key=except_key) == want
        # a row added after the index was made is a row the next question sees
        added = {
            "subnet_id": 1,
            "key": None,
            "id_name": "duid",
            "identifier_hex": "FFFF",
            "addresses": ("2001:db8:1::ffff",),
            "prefixes": (),
        }
        assert index.taken(1, "duid", "ffff", ["2001:db8:1::ffff"], []) == (False, [])
        index.add(added)
        assert index.taken(1, "duid", "ffff", ["2001:db8:1::ffff"], []) == (True, ["2001:db8:1::ffff"])

    def test_a_file_is_checked_in_the_time_of_its_rows_not_of_their_square(self, monkeypatch):
        """8,000 rows: the check of each row against every row before it was 32 million comparisons (20,000 rows took 68 s on a real
        kea-dhcp6, 7.4.0-beta.1); the index makes it 8,000 questions. A bound a slow box still meets, a quadratic check does not."""
        import csv
        import io

        from jen.routes import reservations
        from jen.services.kea_store.model import Scope

        monkeypatch.setattr(extensions, "SUBNET6_MAP", {10: {"name": "x", "cidr": "2001:db8:277::/48"}})
        monkeypatch.setattr(reservations, "_scope6_res", lambda: Scope.ALL)
        count = 8000
        body = HEADER + "".join(f"10,,duid,{n:020x},h{n},2001:db8:277::{n + 1:x},,\n" for n in range(count))
        found = kea_store.Hosts6((), True, "", True)
        started = time.monotonic()
        items, errors = reservations._import6_rows(csv.DictReader(io.StringIO(body)), found)
        elapsed = time.monotonic() - started
        assert errors == [] and len(items) == count
        assert elapsed < 6.0, f"{count} rows took {elapsed:.1f} s"

    def test_a_row_is_still_refused_for_a_client_or_an_address_an_earlier_row_takes(self, monkeypatch):
        import csv
        import io

        from jen.routes import reservations
        from jen.services.kea_store.model import Scope

        monkeypatch.setattr(extensions, "SUBNET6_MAP", {10: {"name": "x", "cidr": "2001:db8:277::/48"}})
        monkeypatch.setattr(reservations, "_scope6_res", lambda: Scope.ALL)
        body = (
            HEADER
            + "10,,duid,0a,one,2001:db8:277::1,,\n"
            + "10,,duid,0a,again,2001:db8:277::2,,\n"
            + "10,,duid,0b,takes-it,2001:db8:277::1,,\n"
            + "10,,duid,0c,fine,2001:db8:277::3,,\n"
        )
        items, errors = reservations._import6_rows(
            csv.DictReader(io.StringIO(body)), kea_store.Hosts6((), True, "", True)
        )
        assert [item[0] for item in items] == [2, 5]
        assert errors == [
            "line 3: That client already has a reservation in this subnet.",
            "line 4: 2001:db8:277::1 is already reserved in this subnet.",
        ]


# ── BZ12 ─────────────────────────────────────────────────────────────────────


class TestAnAddressIsAsKeaStoresIt:
    @pytest.mark.parametrize("text", ["2001:db8:277:a::e1%eth0", "fe80::1%1", " 2001:db8::1%x ", "2001:db8::1%"])
    def test_an_address_with_a_zone_is_not_an_address(self, text):
        with pytest.raises(ValueError):
            host6.canonical_address(text)
        with pytest.raises(ValueError):
            host6.canonical_prefix(f"{text.strip()}/64")

    def test_an_address_without_one_is_as_it_was(self):
        assert host6.canonical_address(" 2001:DB8:0:0::E1 ") == "2001:db8::e1"
        assert host6.canonical_prefix("2001:DB8:277:F000::/56") == "2001:db8:277:f000::/56"

    def test_a_kea_reply_that_names_one_is_no_reservation_jen_can_show(self):
        assert host6.row6_of({"duid": "00:03:00:01:aa", "ip-addresses": ["2001:db8::1%eth0"]}, 1, host6.CONFIG) is None
        assert host6.row6_of({"duid": "00:03:00:01:aa", "prefixes": ["2001:db8::%eth0/64"]}, 1, host6.CONFIG) is None

    def test_the_boxes_refuse_it(self, world):
        from jen.services import reservations6_ops as reservations  # (Q279) moved out of the route module

        assert reservations.addresses6("2001:db8:277:a::e1%eth0", 10) == (
            [],
            ["Invalid address: 2001:db8:277:a::e1%eth0"],
        )
        assert reservations.prefixes6("2001:db8:277:f000::%eth0/56")[1] == [
            "Invalid prefix: 2001:db8:277:f000::%eth0/56 (an address, a slash and a length from 1 to 128)"
        ]

    def test_the_add_form_refuses_the_zoned_spelling_of_an_address_another_client_holds(self, logged_in_client, world):
        r = logged_in_client.post(
            "/reservations/add6",
            data=_add_form(identifier=duid(9), addresses="2001:db8:277:a::11%eth0"),
            follow_redirects=True,
        )
        assert "Invalid address: 2001:db8:277:a::11%eth0" in _text(r)
        assert world.write_commands() == [] and world.changes == []

    def test_the_import_refuses_it_with_its_line(self, logged_in_client, world):
        body = HEADER + f"10,,duid,{hexed(duid(40))},zoned,2001:db8:277:a::11%eth0,,\n"
        text = _text(_upload(logged_in_client, body))
        assert "line 2: Invalid address: 2001:db8:277:a::11%eth0" in text and world.write_commands() == []


# ── BZ14, the export half ────────────────────────────────────────────────────


class TestAnExportThatTheDatabaseRefused:
    @pytest.fixture
    def refused(self, world, monkeypatch):
        """The SQL engine, and kea-dhcp6's database refusing Jen: pymysql's own error, with the host and the account in its text."""
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)

        def refuse():
            raise pymysql.err.OperationalError(1045, "Access denied for user 'kea_secret_account'@'10.9.8.7'")

        monkeypatch.setattr(kea_store, "_table_rows6", refuse)
        return world

    @pytest.mark.parametrize(
        ("method", "url", "data"),
        [("get", "/reservations/export6", None), ("post", "/reservations/bulk-export6", {"keys": [K_BETA]})],
    )
    def test_the_flash_is_the_sentence_not_the_drivers_text_and_not_check_the_logs(
        self, logged_in_client, refused, caplog, method, url, data
    ):
        r = getattr(logged_in_client, method)(url, **({"data": data} if data else {}), follow_redirects=True)
        text = _text(r)
        from jen.routes import reservations

        assert reservations.IPV6_DATABASE_NOT_READ in text
        assert "Access denied" not in text and "kea_secret_account" not in text and "10.9.8.7" not in text
        assert "Export failed" not in text
        assert [m for m in _logs_of(caplog, "Access denied") if "kea_secret_account" in m], (
            "the driver's text is in the log"
        )

    def test_the_stores_own_refusal_is_still_its_own_sentence(self, logged_in_client, world):
        world.kea.fail["config-get"] = {"result": -1, "text": "timed out", "transport": True}
        host6.drop6()
        r = logged_in_client.get("/reservations/export6", follow_redirects=True)
        assert "did not answer" in _text(r)


# ── BZ18 (a) ─────────────────────────────────────────────────────────────────


class TestDeletingTheFilesCopyOfAPair:
    def test_the_single_delete_says_the_database_copy_remains_and_keeps_the_note(self, logged_in_client, world, db):
        from jen.services import reservations6_ops as reservations  # (Q279) moved out of the route module

        _save_note(db, K_ALPHA, "the printer")
        r = logged_in_client.post(f"/reservations/delete6/{K_ALPHA}", follow_redirects=True)
        text = _text(r)
        assert "IPv6 reservation deleted for duid" in text and "from kea-dhcp6's configuration file" in text
        assert reservations.DATABASE_COPY_REMAINS6 in text
        assert not [x for x in world.kea.file_reservations() if x.get("duid") == D_ALPHA]
        assert [x["hostname"] for x in world.kea.database if x.get("duid") == D_ALPHA] == ["shadowed-copy"]
        assert _note(db, K_ALPHA) == "the printer", "the reservation that is left keeps its note"
        assert any("database's copy remains" in d for d in _audits(db, "DELETE_RESERVATION6"))

    def test_a_reservation_with_no_copy_is_deleted_as_it_was(self, logged_in_client, world, db):
        from jen.services import reservations6_ops as reservations  # (Q279) moved out of the route module

        _save_note(db, K_BETA, "gone")
        text = _text(logged_in_client.post(f"/reservations/delete6/{K_BETA}", follow_redirects=True))
        assert "IPv6 reservation deleted for duid" in text and reservations.DATABASE_COPY_REMAINS6 not in text
        assert _note(db, K_BETA) is None

    def test_the_bulk_delete_counts_the_pairs_that_still_have_a_copy(self, logged_in_client, world, db):
        _save_note(db, K_ALPHA, "stays")
        _save_note(db, K_BETA, "goes")
        r = logged_in_client.post("/reservations/bulk-delete6", data={"keys": [K_ALPHA, K_BETA]}, follow_redirects=True)
        text = _text(r)
        assert "Deleted 2 reservations." in text
        assert "1 of them also exist in the hosts database, which remains and is the copy kea-dhcp6 uses now." in text
        assert _note(db, K_ALPHA) == "stays" and _note(db, K_BETA) is None

    def test_the_second_delete_of_the_key_removes_the_database_copy_as_an_ordinary_row(self, logged_in_client, world):
        logged_in_client.post(f"/reservations/delete6/{K_ALPHA}", follow_redirects=True)
        text = _text(logged_in_client.post(f"/reservations/delete6/{K_ALPHA}", follow_redirects=True))
        assert "IPv6 reservation deleted for duid" in text and "remains" not in text
        assert not [x for x in world.kea.database if x.get("duid") == D_ALPHA]


# ── row 10 ───────────────────────────────────────────────────────────────────

CLIENT = duid(11)
K_CLIENT = key(10, "duid", CLIENT)


@pytest.fixture
def sql_world(db, monkeypatch, real_config_reservations):
    """The SQL engine: a client has a row in Kea's tables AND a reservation in kea-dhcp6's file (the file's is the one Kea uses, the row is
    shadowed), and kea-dhcp6 is asked for its configuration through a stand-in that can refuse `config-get`."""
    import jen.models.db as db_mod

    _set_ipv6(True)
    monkeypatch.setattr(extensions, "SUBNET_MAP", {k: dict(v) for k, v in V4.items()})
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
    monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db.example")
    monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
    monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "")
    monkeypatch.setattr(db_mod, "get_kea6_db", lambda: db)
    monkeypatch.setattr(db, "close", lambda: None)
    monkeypatch.setattr(kea, "get_active_kea_server", lambda: SERVER)
    dhcp6 = {
        "subnet6": [
            {
                "id": 10,
                "subnet": V6[10]["cidr"],
                "reservations": [{"duid": CLIENT, "ip-addresses": ["2001:db8:277:a::f"], "hostname": "file-copy"}],
            }
        ]
    }
    database_copy = {"subnet-id": 10, "duid": CLIENT, "ip-addresses": ["2001:db8:277:a::11"], "hostname": "table-copy"}
    stand = Kea6WithHosts(dhcp6, [copy.deepcopy(database_copy)])
    monkeypatch.setattr(kea, "kea_command", stand)
    with db.cursor() as cur:
        cur.execute("DELETE FROM ipv6_reservations")
        cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IS NOT NULL")
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id, hostname) VALUES (%s, 1, 10, 'table-copy')",
            (bytes.fromhex(hexed(CLIENT)),),
        )
        cur.execute(
            "INSERT INTO ipv6_reservations (address, prefix_len, type, dhcp6_iaid, host_id) VALUES (%s, 128, 0, NULL, %s)",
            (ipaddress.IPv6Address("2001:db8:277:a::11").packed, cur.lastrowid),
        )
    db.commit()
    changes = []

    def apply_change(service, mutate, summary, code_messages=None):
        changes.append((service, summary))
        cfg, code = mutate({"Dhcp6": copy.deepcopy(stand.dhcp6)})
        if code == "ok":
            stand.dhcp6 = cfg["Dhcp6"]
        return types.SimpleNamespace(status="ok" if code == "ok" else "noop", last_code=code, lines=[])

    monkeypatch.setattr(kea_changeset, "apply_change", apply_change)
    monkeypatch.setattr(
        kea_changeset, "first_write_target", lambda service="dhcp4": {"id": 1} if service == "dhcp6" else None
    )
    host6.drop6()
    _clean(db)
    yield types.SimpleNamespace(kea=stand, changes=changes, db=db)
    host6.drop6()
    _clean(db)
    with db.cursor() as cur:
        cur.execute("DELETE FROM ipv6_reservations")
        cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IS NOT NULL")
    db.commit()
    _set_ipv6(False)


def _table_hostnames(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT hostname FROM hosts WHERE dhcp6_subnet_id IS NOT NULL")
        return [r["hostname"] for r in cur.fetchall()]


class TestAWriteIsNeverDecidedFromAPartialReading:
    """With kea-dhcp6's file part not read, the table's row of a client the file also holds is not known to be shadowed: a write that went to it
    would go to the copy Kea does not use. `_row6` asks whole (Q278), and the door's `reservation6_by_key` raises without the file's part."""

    def _silent(self, w):
        w.kea.fail["config-get"] = {"result": -1, "text": "timed out", "transport": True}
        host6.drop6()

    def test_with_the_file_read_the_key_names_the_files_copy_and_the_edit_goes_to_the_file(
        self, logged_in_client, sql_world
    ):
        form = {
            "hostname": "renamed",
            "addresses": "2001:db8:277:a::f",
            "prefixes": "",
            "notes": "",
            "seen": "",
        }
        logged_in_client.post(f"/reservations/edit6/{K_CLIENT}", data=form, follow_redirects=True)
        assert [x["hostname"] for x in sql_world.kea.file_reservations()] == ["renamed"]
        assert sql_world.kea.sent("reservation-update") == [] and sql_world.kea.sent("reservation-add") == []

    def test_the_edit_refuses_with_the_stores_sentence_and_writes_nothing(self, logged_in_client, sql_world):
        self._silent(sql_world)
        form = {"hostname": "renamed", "addresses": "2001:db8:277:a::11", "prefixes": "", "notes": "x", "seen": ""}
        text = _text(logged_in_client.post(f"/reservations/edit6/{K_CLIENT}", data=form, follow_redirects=True))
        assert "did not answer" in text
        assert sql_world.kea.sent("reservation-update") == [] and sql_world.kea.sent("reservation-add") == []
        assert sql_world.changes == [] and _table_hostnames(sql_world.db) == ["table-copy"]
        assert _note(sql_world.db, K_CLIENT) is None

    def test_the_delete_refuses_with_the_stores_sentence_and_deletes_nothing(self, logged_in_client, sql_world):
        self._silent(sql_world)
        text = _text(logged_in_client.post(f"/reservations/delete6/{K_CLIENT}", follow_redirects=True))
        assert "did not answer" in text
        assert sql_world.kea.sent("reservation-del") == [] and sql_world.changes == []
        assert len(sql_world.kea.database) == 1 and len(sql_world.kea.file_reservations()) == 1

    def test_the_bulk_delete_refuses_with_the_stores_sentence_and_deletes_nothing(self, logged_in_client, sql_world):
        self._silent(sql_world)
        text = _text(
            logged_in_client.post("/reservations/bulk-delete6", data={"keys": [K_CLIENT]}, follow_redirects=True)
        )
        assert "did not answer" in text and "Deleted" not in text
        assert sql_world.kea.sent("reservation-del") == [] and sql_world.changes == []

    def test_the_edit_page_and_the_old_delete_route_refuse_too(self, logged_in_client, sql_world):
        self._silent(sql_world)
        assert "did not answer" in _text(logged_in_client.get(f"/reservations/edit6/{K_CLIENT}", follow_redirects=True))
        r = logged_in_client.post(
            "/reservations/delete6", data={"subnet_id": "10", "duid": CLIENT}, follow_redirects=True
        )
        assert "did not answer" in _text(r) and sql_world.kea.sent("reservation-del") == []


# ── the prose ────────────────────────────────────────────────────────────────


class TestTheStaleProse:
    def _doc(self, name):
        import pathlib

        return (pathlib.Path(__file__).resolve().parent.parent / "docs" / name).read_text(encoding="utf-8")

    def test_the_architecture_does_not_say_ipv6_reservations_need_the_database(self):
        text = self._doc("ARCHITECTURE.md")
        assert "IPv6 reservations still need the database" not in text
        assert "and `[kea6_db]` has no `host` line: a section that names its own database answers for itself" in text

    def test_the_engine6_docstring_and_the_config_comment_name_the_host_line_condition(self):
        import pathlib

        root = pathlib.Path(__file__).resolve().parent.parent
        assert "has no host line" in kea_store.engine6.__doc__
        assert "AND\n#: `[kea6_db]` has no host line" in (root / "jen" / "extensions.py").read_text(encoding="utf-8")

    @pytest.mark.parametrize("name", ["admin-guide.md", "release-history/upgrading-7.3.0-to-7.4.0.md"])
    def test_the_install_shape_is_described(self, name):
        text = self._doc(name)
        assert "`[kea_db] reservations = no` and no `host` line in `[kea6_db]`" in text
        assert "write `reservations = yes` under `[kea6_db]`" in text and "libdhcp_host_cmds.so" in text


class TestTheDeadReaderIsGone:
    def test_kea6_has_no_get_ipv6_reservations_and_nothing_calls_one(self):
        import pathlib

        from jen.services import kea6

        assert not hasattr(kea6, "get_ipv6_reservations")
        root = pathlib.Path(__file__).resolve().parent.parent
        for base in ("jen", "plugins", "templates", "tools"):
            for path in (root / base).rglob("*"):
                if path.suffix in (".py", ".html", ".sh") and path.is_file():
                    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                        if re.search(r"get_ipv6_reservations\(", line) and "kea6_get_ipv6" not in line:
                            raise AssertionError(f"{path.relative_to(root)}:{number}: {line.strip()[:100]}")

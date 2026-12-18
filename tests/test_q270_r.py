# ruff: noqa: F811 - the fixtures `world` and `_clean` are imported from Q267's and Q268's tests and asked for by name
"""
tests/test_q270_r.py
────────────────────
Q270 lane R: a reservation is read, changed, checked and put back in ONE store.

  TestEveryHostCommandNamesItsStore   row 1: `kea_add`, `kea_delete`, `kea_get`, `kea_update` send `operation-target: database`; what that does on a Kea with two stores
  TestTheRestoreOfAKeaApiFile         row 2 (the outside review's finding 1, BS25): `dbexport._restore_kea_api_rows` reads, deletes, adds and puts back in the DATABASE
  TestTheRestoreCounts                row 7 (BS26): `import_kea_api(...).counts` and the audit row of the route
  TestTheEditIsOneCommand             rows 3 and 4 (BS2, BS3, BS23): one `reservation-update`, the rival row refused, the file read before anything
  TestTheEditOfAGlobalReservation     row 5 (BS11)
  TestTheBulkExport                   row 6 (BS24)
  TestTheDoctorAndTheSwitch           row 8 (BS20): `ip-reservations-unique: false`
  TestAddReservations4                row 9 (the outside review's finding 2): the file's own check of an address under each switch
  TestThePageIsReadWithNoTarget       row 10 (finding 3): `reservation-get-page` is sent with the one limit and no target; a page of source 0 is left out
  TestOneReadingOfAnIdentifier        row 11: `kea_config_edit.identifier_bytes` is the reading, `_hex_of` and `reservation_identifier_hex` use it

STAND-IN: `tests/_two_store_kea.TwoStoreKea`, a REAL local HTTP server keeping the configuration file's reservations and a hosts database's in two lists and answering the
host commands as `pass/q270/k/FACTS.md` records kea-dhcp4 3.0.5, 3.2.1 and 3.3.4 answering them. Every scenario ends by asserting the EXACT contents of BOTH stores.
The classes that need no database (`TestTheDoctorAndTheSwitch`, `TestAddReservations4`, `TestOneReadingOfAnIdentifier`) run under `--noconftest`.
"""

import base64
import copy
import gzip
import json
import os
import random
import tempfile
import time
from pathlib import Path

import pytest

from jen import extensions
from jen.services import config_doctor as doctor
from jen.services import dbexport, kea_config_edit
from jen.services import kea as kea_svc
from jen.services.kea_store import host_set, host_writes
from tests._two_store_kea import DUPLICATE, TwoStoreKea
from tests.test_q267 import world  # noqa: F401 - Q267's wipe of the test database
from tests.test_q268_b import _clean  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent
SUBNET = 7


def R(n, ip, host="h", **extra):
    """A reservation of client `aa:bb:cc:70:00:<n>` in subnet 7, as `reservation-get-page` gives one."""
    return {
        "subnet-id": SUBNET,
        "hw-address": f"aa:bb:cc:70:00:{n:02x}",
        "ip-address": ip,
        "hostname": host,
        **extra,
    }


def key_of(n):
    return f"{SUBNET}~hw-address~aabbcc7000{n:02x}"


@pytest.fixture
def two(monkeypatch):
    """The two-store Kea as the install's one Kea, reached over HTTP; reservations are asked of it (no `[kea_db]`)."""
    fake = TwoStoreKea().start()
    server = {"id": 7, "name": "kea-one", "api_url": fake.url, "api_user": "", "api_pass": ""}
    fake.server = server
    monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
    monkeypatch.setattr(extensions, "KEA_API_URL", fake.url)
    monkeypatch.setattr(extensions, "KEA_API_USER", "")
    monkeypatch.setattr(extensions, "KEA_API_PASS", "")
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: server)
    host_set.drop()
    yield fake
    fake.stop()
    host_set.drop()


def _backup_file(reservations):
    meta = {
        "database": "kea-api",
        "kea_api_version": 1,
        "tables": ["reservations"],
        "row_counts": {"reservations": len(reservations)},
    }
    return gzip.compress(json.dumps({"data": {"reservations": reservations}, "_meta": meta}).encode())


MODES = ["skip", "overwrite"]


# ── row 1 ────────────────────────────────────────────────────────────────────


class TestEveryHostCommandNamesItsStore:
    def test_each_command_carries_the_database_target_beside_its_arguments(self, two):
        host_writes.kea_add(R(1, "10.77.0.1"))
        host_writes.kea_update(R(1, "10.77.0.1", "new"))
        host_writes.kea_get(SUBNET, "hw-address", "aa:bb:cc:70:00:01")
        host_writes.kea_delete(SUBNET, "hw-address", "aa:bb:cc:70:00:01")
        for command in ("reservation-add", "reservation-update", "reservation-get", "reservation-del"):
            (arguments,) = two.sent(command)
            assert arguments["operation-target"] == "database", command
        assert "operation-target" not in two.sent("reservation-add")[0]["reservation"]
        assert two.stores() == {"file": [], "database": []}

    def test_a_client_in_both_stores_is_read_deleted_and_updated_in_the_database_only(self, two):
        file_copy, database_copy = R(12, "10.77.0.20", "c-file"), R(12, "10.77.0.21", "c-db")
        two.file, two.database = [file_copy], [database_copy]
        got = host_writes.kea_get(SUBNET, "hw-address", "aa:bb:cc:70:00:0c")
        assert got["arguments"] == database_copy, "FACTS K1 (C, database): the database's copy, not the file's"
        updated = R(12, "10.77.0.21", "c-new")
        assert host_writes.kea_update(updated)["result"] == 0
        assert two.stores() == {"file": [file_copy], "database": [updated]}
        assert host_writes.kea_delete(SUBNET, "hw-address", "aa:bb:cc:70:00:0c")["result"] == 0
        assert two.stores() == {"file": [file_copy], "database": []}

    def test_a_client_only_the_file_holds_is_not_found_not_deleted_and_not_updated(self, two):
        file_copy = R(10, "10.77.0.5", "a-file")
        two.file = [file_copy]
        assert host_writes.kea_get(SUBNET, "hw-address", "aa:bb:cc:70:00:0a")["result"] == 3
        assert host_writes.kea_delete(SUBNET, "hw-address", "aa:bb:cc:70:00:0a")["result"] == 3
        assert host_writes.kea_update(R(10, "10.77.0.5", "a-new"))["result"] == 1
        assert two.stores() == {"file": [file_copy], "database": []}

    def test_update_replaces_the_whole_reservation(self, two):
        two.database = [R(11, "10.77.0.9", "b", **{"client-classes": ["k-class"]})]
        host_writes.kea_update(R(11, "10.77.0.9", "b-new"))
        assert two.stores()["database"] == [R(11, "10.77.0.9", "b-new")], "FACTS K3 a: what is not sent is dropped"

    def test_the_commands_are_sent_by_no_one_else_in_the_tree(self):
        """Every sender of a host-commands command is `host_writes` (IPv4 `-add/-del/-get/-update`), `host6_writes` (the IPv6 four, which
        `tests/test_q277_host6.py` holds to dhcp6), or one of the two readers of a hosts database (`host_set.py` and `host6.py`, which send
        `reservation-get-page` and nothing else); the rest of the tree reaches them through their functions. `kea6.py` sent the IPv6 ones until
        Q277 and sends none now. (Q278, BZ8) The check reads the syntax (`tests/_reservation_senders.py`) and knows `reservation-get-page` and
        `reservation-get-all`; each module that sends one is named there with the reason."""
        from tests import _reservation_senders as senders

        assert senders.second_senders() == []
        for module, (commands, why) in senders.ALLOWED.items():
            assert (ROOT / module).is_file() and commands and why


# ── row 2: the restore ───────────────────────────────────────────────────────


def _run(mode, reservations):
    return dbexport._restore_kea_api_rows(reservations, mode)


class TestTheRestoreOfAKeaApiFile:
    @pytest.mark.parametrize("mode", MODES)
    def test_a_client_that_is_nowhere_is_added(self, two, mode):
        backup = R(1, "10.77.0.42", "back")
        rows = _run(mode, [dict(backup, **{"host-id": 3})])
        assert [r["status"] for r in rows] == ["added"]
        assert two.stores() == {"file": [], "database": [backup]}

    @pytest.mark.parametrize("mode", MODES)
    def test_a_client_only_the_database_holds(self, two, mode):
        old = R(1, "10.77.0.9", "old", **{"client-classes": ["k"]})
        backup = R(1, "10.77.0.10", "back")
        two.database = [old]
        rows = _run(mode, [backup])
        if mode == "skip":
            assert [r["status"] for r in rows] == ["skipped"]
            assert two.stores() == {"file": [], "database": [old]}
        else:
            assert [r["status"] for r in rows] == ["added"]
            assert two.stores() == {"file": [], "database": [backup]}

    @pytest.mark.parametrize("mode", MODES)
    def test_a_client_only_the_file_holds_is_added_to_the_database_and_the_file_never_moves(self, two, mode):
        """The outside review's reproductions A and B: file .5, database none, backup .42. Before this Q `reservation-get` (no target) answered the FILE's copy:
        Skip skipped it, Overwrite's delete answered 3 and the row failed."""
        file_copy = R(1, "10.77.0.5", "in-the-file")
        backup = R(1, "10.77.0.42", "back")
        two.file = [file_copy]
        rows = _run(mode, [backup])
        assert [r["status"] for r in rows] == ["added"], rows
        assert two.stores() == {"file": [file_copy], "database": [backup]}

    @pytest.mark.parametrize("mode", MODES)
    def test_a_client_in_both_stores_the_databases_row_is_the_one_read_and_replaced(self, two, mode):
        file_copy = R(1, "10.77.0.5", "file-copy")
        database_row = R(
            1,
            "10.77.0.9",
            "db-copy",
            **{"client-classes": ["k"], "option-data": [{"name": "routers", "data": "10.77.0.1"}]},
        )
        backup = R(1, "10.77.0.10", "back")
        two.file, two.database = [file_copy], [database_row]
        rows = _run(mode, [backup])
        if mode == "skip":
            assert [r["status"] for r in rows] == ["skipped"]
            assert two.stores() == {"file": [file_copy], "database": [database_row]}
        else:
            assert [r["status"] for r in rows] == ["added"]
            assert two.stores() == {"file": [file_copy], "database": [backup]}

    def test_an_add_that_is_refused_puts_the_databases_row_back_exactly(self, two):
        """The outside review's reproduction C: file .5, database .9 (with a class and an option), backup .10 refused."""
        file_copy = R(1, "10.77.0.5", "file-copy")
        database_row = R(
            1,
            "10.77.0.9",
            "db-copy",
            **{"client-classes": ["k"], "option-data": [{"name": "routers", "data": "10.77.0.1"}]},
        )
        two.file, two.database = [file_copy], [copy.deepcopy(database_row)]
        two.refuse_add = lambda reservation: "refused by Kea" if reservation["ip-address"] == "10.77.0.10" else None
        rows = _run("overwrite", [R(1, "10.77.0.10", "back")])
        assert rows[0]["status"] == "failed" and rows[0]["text"].endswith("The reservation Kea had was put back.")
        assert two.stores() == {"file": [file_copy], "database": [database_row]}

    def test_an_add_refused_and_a_put_back_refused_is_a_failure_that_says_so(self, two):
        file_copy = R(1, "10.77.0.5", "file-copy")
        two.file, two.database = [file_copy], [R(1, "10.77.0.9", "db-copy")]
        two.refuse_add = "refused by Kea"
        rows = _run("overwrite", [R(1, "10.77.0.10", "back")])
        assert rows[0]["status"] == "failed" and rows[0]["text"].endswith(
            "The reservation Kea had could not be put back."
        )
        assert two.stores() == {"file": [file_copy], "database": []}

    def test_the_put_back_is_stripped_of_what_reservation_add_does_not_take(self, two):
        two.database = [R(1, "10.77.0.9", "db-copy", **{"host-id": 5})]
        two.refuse_add = lambda reservation: "no" if reservation["ip-address"] == "10.77.0.10" else None
        rows = _run("overwrite", [R(1, "10.77.0.10", "back", **{"host-id": 8})])
        assert rows[0]["status"] == "failed"
        assert all("host-id" not in add["reservation"] for add in two.sent("reservation-add"))
        assert two.stores()["database"] == [R(1, "10.77.0.9", "db-copy")]

    def test_a_delete_that_answers_not_found_goes_on_to_the_add(self, two):
        two.database = [R(1, "10.77.0.9", "old")]
        two.hooks["reservation-del"] = lambda fake: (
            fake.database.clear()
        )  # the row went away between the get and the delete
        rows = _run("overwrite", [R(1, "10.77.0.10", "back")])
        assert [r["status"] for r in rows] == ["added"]
        assert two.stores()["database"] == [R(1, "10.77.0.10", "back")]

    # a lost reply at each of the four commands; a second reservation behind it is still restored
    def _two_clients(self, two):
        first_old = R(1, "10.77.0.9", "old-one")
        two.database = [first_old]
        return first_old, R(1, "10.77.0.10", "back-one"), R(2, "10.77.0.11", "back-two")

    UNKNOWN = "Kea did not answer, so Jen cannot tell whether this reservation was written. Restore the file again: a reservation that is already there is skipped."

    @pytest.mark.parametrize("applied", ["before", "after"])
    def test_a_lost_reply_to_the_get(self, two, applied):
        old, back1, back2 = self._two_clients(two)
        two.lose, two.lose_on = {"reservation-get": applied}, {"reservation-get": {1}}
        rows = _run("overwrite", [back1, back2])
        assert rows[0] == {"n": 1, "status": "unknown", "text": self.UNKNOWN}
        assert rows[1]["status"] == "added"
        assert two.stores()["database"] == [old, back2]

    def test_a_lost_reply_to_the_delete(self, two):
        old, back1, back2 = self._two_clients(two)
        two.lose, two.lose_on = {"reservation-del": "before"}, {"reservation-del": {1}}
        rows = _run("overwrite", [back1, back2])
        assert rows[0] == {"n": 1, "status": "unknown", "text": self.UNKNOWN} and rows[1]["status"] == "added"
        assert two.stores()["database"] == [old, back2], "the delete was not applied and no add followed it"

    def test_a_lost_reply_to_the_delete_that_was_applied(self, two):
        old, back1, back2 = self._two_clients(two)
        two.lose, two.lose_on = {"reservation-del": "after"}, {"reservation-del": {1}}
        rows = _run("overwrite", [back1, back2])
        assert rows[0]["status"] == "unknown" and rows[1]["status"] == "added"
        assert two.stores()["database"] == [back2], "applied, and Jen sent no add after a reply it never had"
        assert [a["reservation"]["hostname"] for a in two.sent("reservation-add")] == ["back-two"]

    @pytest.mark.parametrize("applied,expected", [("before", ["back-two"]), ("after", ["back-one", "back-two"])])
    def test_a_lost_reply_to_the_add(self, two, applied, expected):
        old, back1, back2 = self._two_clients(two)
        two.lose, two.lose_on = {"reservation-add": applied}, {"reservation-add": {1}}
        rows = _run("overwrite", [back1, back2])
        assert rows[0]["status"] == "unknown" and rows[1]["status"] == "added"
        assert [r["hostname"] for r in two.stores()["database"]] == expected
        assert len(two.sent("reservation-add")) == 2, "no put-back was tried after an add whose reply never came"

    def test_a_lost_reply_to_the_put_back(self, two):
        old, back1, back2 = self._two_clients(two)
        two.refuse_add = lambda reservation: "no" if reservation["hostname"] == "back-one" else None
        two.lose, two.lose_on = (
            {"reservation-add": "after"},
            {"reservation-add": {2}},
        )  # the second add sent is the put-back
        rows = _run("overwrite", [back1, back2])
        assert rows[0] == {"n": 1, "status": "unknown", "text": self.UNKNOWN} and rows[1]["status"] == "added"
        assert two.stores()["database"] == [old, back2]

    def test_the_summary_counts_the_unknown_and_lists_them_with_the_failures(self, two):
        old, back1, back2 = self._two_clients(two)
        two.lose, two.lose_on = {"reservation-add": "before"}, {"reservation-add": {1}}
        lines = dbexport.import_kea_api(_backup_file([back1, back2]), duplicate_mode="overwrite")
        assert lines[0].startswith(dbexport.ERR_MARK) and "1 added, 0 skipped, 0 failed, 1 not known" in lines[0]
        assert lines[1] == f"{dbexport.ERR_MARK} reservation 1: {self.UNKNOWN}"
        assert lines.counts == {"added": 1, "skipped": 0, "failed": 0, "unknown": 1}

    @pytest.mark.parametrize("mode", MODES)
    def test_the_same_file_restored_a_second_time(self, two, mode):
        file_copy = R(9, "10.77.0.5", "file-copy")
        two.file = [file_copy]
        backups = [R(1, "10.77.0.10", "one", **{"client-classes": ["k"]}), R(2, "10.77.0.11", "two")]
        first = _run(mode, backups)
        after_first = two.stores()
        assert [r["status"] for r in first] == ["added", "added"]
        second = _run(mode, backups)
        after_second = two.stores()
        if mode == "skip":
            assert [r["status"] for r in second] == ["skipped", "skipped"]
            assert after_second == after_first
        else:
            assert [r["status"] for r in second] == ["added", "added"]
            assert sorted(after_second["database"], key=lambda r: r["hw-address"]) == sorted(
                after_first["database"], key=lambda r: r["hw-address"]
            )
            assert after_second["file"] == [file_copy]


# ── row 7 ────────────────────────────────────────────────────────────────────


def _staged(file_bytes):
    os.makedirs(extensions.CONTENT_TMP_DIR, exist_ok=True)
    fd, path = tempfile.mkstemp(dir=extensions.CONTENT_TMP_DIR, suffix=".jen-import")
    with os.fdopen(fd, "wb") as f:
        f.write(file_bytes)
    return base64.b64encode(path.encode()).decode()


class TestTheRestoreCounts:
    def test_the_counts_are_the_reservations_and_not_the_lines(self, two):
        two.database = [R(1, "10.77.0.9", "kept")]
        two.refuse_add = lambda reservation: "no" if reservation["hostname"].startswith("bad") else None
        file_rows = (
            [R(1, "10.77.0.9", "x")]
            + [R(2 + i, f"10.77.1.{i + 1}", f"bad{i}") for i in range(12)]
            + [R(30, "10.77.2.1", "good")]
        )
        lines = dbexport.import_kea_api(_backup_file(file_rows))
        assert lines.counts == {"added": 1, "skipped": 1, "failed": 12, "unknown": 0}
        assert len(lines) == 1 + dbexport.KEA_API_FAILURES_SHOWN + 1, (
            "twelve failures, ten of them listed, one line for the rest"
        )

    def test_the_audit_row_carries_the_restores_own_counts(
        self, logged_in_client, two, db, world, real_config_reservations
    ):
        two.refuse_add = lambda reservation: "no" if reservation["hostname"].startswith("bad") else None
        file_rows = [R(2 + i, f"10.77.1.{i + 1}", f"bad{i}") for i in range(12)] + [R(30, "10.77.2.1", "good")]
        logged_in_client.post(
            "/database/import/confirm", data={"tmp_path": _staged(_backup_file(file_rows)), "duplicate_mode": "skip"}
        )
        db.commit()
        with db.cursor() as cur:
            cur.execute(
                "SELECT action, entity, details FROM audit_log WHERE action LIKE 'DB_IMPORT%%' ORDER BY id DESC LIMIT 1"
            )
            row = cur.fetchone()
        db.commit()
        assert (row["action"], row["entity"]) == ("DB_IMPORT_FAILED", "kea-api")
        assert "added=1 skipped=0 failed=12 unknown=0" in row["details"] and "parts" not in row["details"]


# ── rows 3, 4 ────────────────────────────────────────────────────────────────


def B(**extra):
    """Client 11 in the database: a class and an option the edit form does not show."""
    return R(
        11,
        "10.77.0.9",
        "b-host",
        **{"client-classes": ["k-class"], "option-data": [{"name": "routers", "data": "10.77.0.1"}]},
        **extra,
    )


@pytest.fixture
def route_world(db, monkeypatch, real_config_reservations, two, world):
    monkeypatch.setattr(kea_svc, "kea_is_up", lambda *a, **kw: True)
    monkeypatch.setattr(extensions, "SUBNET_MAP", {SUBNET: {"name": "Q270R", "cidr": "10.77.0.0/24"}})
    with db.cursor() as cur:
        cur.execute("DELETE FROM reservation_notes")
    db.commit()
    return two


def _said(client):
    with client.session_transaction() as sess:
        return [text for _style, text in sess.get("_flashes", [])]


def _post_edit(client, n, hostname="b-new", **extra):
    return client.post(
        f"/reservations/edit/{key_of(n)}", data={"hostname": hostname, "dns_override": "", "notes": "", **extra}
    )


def _edited(**extra):
    """B as the edit writes it: the hardware address as Jen sends it (capitals, colons), the class and the option the form does not show carried."""
    return {
        "subnet-id": SUBNET,
        "hw-address": "AA:BB:CC:70:00:0B",
        "ip-address": "10.77.0.9",
        "hostname": "b-new",
        "client-classes": ["k-class"],
        "option-data": [{"name": "routers", "data": "10.77.0.1"}],
        **extra,
    }


class TestTheEditIsOneCommand:
    def test_a_plain_edit_is_one_update_that_keeps_what_the_form_does_not_show(self, logged_in_client, route_world):
        route_world.database = [B()]
        r = _post_edit(logged_in_client, 11)
        assert r.status_code == 302 and "Reservation updated." in _said(logged_in_client)
        assert route_world.stores() == {"file": [], "database": [_edited()]}
        assert len(route_world.sent("reservation-update")) == 1
        assert route_world.sent("reservation-del") == [] and route_world.sent("reservation-add") == []
        assert route_world.sent("reservation-update")[0]["operation-target"] == "database"

    def test_two_database_rows_at_the_address_refuse_the_edit_and_send_nothing(self, logged_in_client, route_world):
        """BS3: Kea's update is a delete and an add, and Kea refuses the add where another row holds the address: the row would be gone."""
        other = R(14, "10.77.0.9", "rival")
        route_world.database = [B(), other]
        _post_edit(logged_in_client, 11)
        assert _said(logged_in_client) == [
            "Kea holds two reservations for 10.77.0.9 in this subnet. Kea would refuse to write this one back, and it would be lost: remove one of the two first."
        ]
        assert route_world.stores() == {"file": [], "database": [B(), other]}
        for command in ("reservation-update", "reservation-del", "reservation-add"):
            assert route_world.sent(command) == []

    def test_where_addresses_may_repeat_the_same_edit_goes_through(self, logged_in_client, route_world):
        other = R(14, "10.77.0.9", "rival")
        route_world.ip_unique = False
        route_world.database = [B(), other]
        _post_edit(logged_in_client, 11)
        assert "Reservation updated." in _said(logged_in_client)
        assert route_world.stores()["database"] == [other, _edited()]

    def test_the_rival_is_a_database_row_and_not_the_files(self, logged_in_client, route_world):
        route_world.file = [R(14, "10.77.0.9", "file-rival")]
        route_world.database = [B()]
        _post_edit(logged_in_client, 11)
        assert "Reservation updated." in _said(logged_in_client)
        assert route_world.stores()["database"] == [_edited()]

    def test_an_update_whose_reply_is_lost_and_applied_late_is_not_followed_by_a_delete(
        self, logged_in_client, route_world
    ):
        """BS2: a Kea that answers late must not be answered with a delete and an add."""
        route_world.database = [B()]
        route_world.lose = {"reservation-update": "late"}
        _post_edit(logged_in_client, 11)
        assert _said(logged_in_client) == [
            "Kea did not answer in time. The change to 10.77.0.9 may still be applied: check the reservation before editing it again."
        ]
        time.sleep(route_world.late_delay + 0.5)
        assert route_world.stores() == {"file": [], "database": [_edited()]}, (
            "Kea applied it late: the reservation EXISTS with the edit"
        )
        assert route_world.sent("reservation-del") == [] and route_world.sent("reservation-add") == []
        assert len(route_world.sent("reservation-update")) == 1

    def test_an_update_refused_before_it_touched_the_row_leaves_it(self, logged_in_client, route_world):
        route_world.database = [B()]
        route_world.reject_update = "no such option"
        _post_edit(logged_in_client, 11)
        assert _said(logged_in_client) == ["Kea error: no such option - the reservation was not changed."]
        assert route_world.stores() == {"file": [], "database": [B()]}
        assert route_world.sent("reservation-add") == []

    def test_an_update_that_took_the_row_out_is_put_back_exactly(self, logged_in_client, route_world):
        route_world.database = [B()]
        route_world.refuse_update = DUPLICATE
        _post_edit(logged_in_client, 11)
        assert _said(logged_in_client) == [
            f"Kea error: {DUPLICATE} - the reservation for 10.77.0.9 was put back with its address, hostname and options."
        ]
        assert route_world.stores() == {"file": [], "database": [B()]}, (
            "classes and options included: the row as it was read"
        )

    def test_an_update_that_took_the_row_out_and_a_put_back_that_is_refused(self, logged_in_client, route_world):
        route_world.database = [B()]
        route_world.refuse_update = DUPLICATE
        route_world.refuse_add = "no room"
        _post_edit(logged_in_client, 11)
        said = " ".join(_said(logged_in_client))
        assert "could NOT be put back" in said and "no room" in said
        assert route_world.stores() == {"file": [], "database": []}

    def test_an_update_that_finds_nothing_when_the_read_found_nothing_is_a_deleted_reservation(
        self, logged_in_client, route_world
    ):
        route_world.database = [B()]
        seen = []

        def vanish(fake):
            seen.append(1)
            if (
                len(seen) == 1
            ):  # the first `reservation-get` of the edit: the reservation went away after the page was read
                fake.database.clear()

        route_world.hooks["reservation-get"] = vanish
        _post_edit(logged_in_client, 11)
        assert _said(logged_in_client) == [routes().GONE_SINCE_EDIT]
        assert route_world.stores() == {"file": [], "database": []} and route_world.sent("reservation-add") == []

    def test_a_client_in_both_stores_the_databases_row_is_the_one_edited_and_the_files_copy_never_moves(
        self, route_world, app
    ):
        file_copy = R(11, "10.77.0.20", "c-file")
        route_world.file, route_world.database = [file_copy], [B()]
        host = {
            "subnet_id": SUBNET,
            "ip": "10.77.0.9",
            "hostname": "b-host",
            "key": key_of(11),
            "host_id": None,
            "source": "database",
        }
        with app.test_request_context("/"):
            assert (
                routes()._edit_in_database(host, key_of(11), "hw-address", "AA:BB:CC:70:00:0B", "b-new", "", "") is None
            )
        assert route_world.stores() == {"file": [file_copy], "database": [_edited()]}
        assert all(a["operation-target"] == "database" for c, a in route_world.received if c.startswith("reservation-"))

    def test_an_edit_that_cannot_be_read_back_says_it_could_not_tell(self, logged_in_client, route_world):
        route_world.database = [B()]
        route_world.refuse_update = DUPLICATE
        route_world.lose = {"reservation-get": "before"}
        route_world.lose_on = {"reservation-get": {2, 3}}
        _post_edit(logged_in_client, 11)
        assert any(
            "Jen could not tell whether the reservation for 10.77.0.9 was removed" in t for t in _said(logged_in_client)
        )


def routes():
    from jen.routes import reservations

    return reservations


class TestTheEditReadsTheFileFirst:
    def test_an_edit_of_a_reservation_held_in_both_stores_is_refused_while_the_file_cannot_be_read(
        self, logged_in_client, db, monkeypatch, real_config_reservations, world
    ):
        """BS23: `config-get` failing made the table's twin the reservation, and the Edit changed it and said it was updated."""
        from tests import test_q269_n as n

        yes = n.YesWorld(monkeypatch, db)
        yes.twin()
        yes.go_down()
        logged_in_client.post(
            f"/reservations/edit/{n.CFG_KEY}", data={"hostname": "q270r-new", "dns_override": "", "notes": ""}
        )
        said = " ".join(_said(logged_in_client))
        assert "did not answer" in said and "Reservation updated." not in said
        assert yes.in_table() == 1 and yes.in_table("q270r-new") == 0
        assert yes.sent("reservation-del") == [] and yes.sent("reservation-add") == []
        with db.cursor() as cur:
            cur.execute("DELETE FROM hosts WHERE hostname LIKE 'q269n-%%'")
        db.commit()


# ── row 5 ────────────────────────────────────────────────────────────────────


class TestTheEditOfAGlobalReservation:
    GLOBAL = "0~hw-address~aabbcc7000aa"

    def test_the_form_and_the_post_answer_as_the_delete_answers(self, logged_in_client, route_world):
        route_world.file = [dict(R(0xAA, "10.77.0.77", "global"), **{"subnet-id": 0})]
        get = logged_in_client.get(f"/reservations/edit/{self.GLOBAL}")
        assert get.status_code == 302 and _said(logged_in_client) == ["Reservation not found."]
        with logged_in_client.session_transaction() as sess:
            sess.pop("_flashes", None)
        post = logged_in_client.post(
            f"/reservations/edit/{self.GLOBAL}", data={"hostname": "x", "dns_override": "", "notes": ""}
        )
        assert post.status_code == 302 and _said(logged_in_client) == ["Reservation not found."]
        with logged_in_client.session_transaction() as sess:
            sess.pop("_flashes", None)
        logged_in_client.post(f"/reservations/delete/{self.GLOBAL}")
        assert _said(logged_in_client) == ["Reservation not found."], "the sentence is the delete's own"
        assert route_world.sent("reservation-update") == [] and len(route_world.stores()["file"]) == 1


# ── row 6 ────────────────────────────────────────────────────────────────────


class TestTheBulkExport:
    def test_it_refuses_exactly_as_the_csv_export_does(
        self, logged_in_client, db, monkeypatch, real_config_reservations, world
    ):
        from tests import test_q269_n as n

        yes = n.YesWorld(monkeypatch, db)
        yes.twin()
        yes.go_down()
        logged_in_client.get("/reservations/export")
        csv_said = _said(logged_in_client)
        with logged_in_client.session_transaction() as sess:
            sess.pop("_flashes", None)
        r = logged_in_client.post("/reservations/bulk-export", data={"res_keys[]": [n.CFG_KEY]})
        assert r.status_code == 302 and "text/csv" not in r.headers.get("Content-Type", "")
        assert csv_said and _said(logged_in_client) == csv_said
        with db.cursor() as cur:
            cur.execute("DELETE FROM hosts WHERE hostname LIKE 'q269n-%%'")
        db.commit()


# ── row 8 ────────────────────────────────────────────────────────────────────

TWO_AT_ONE = [
    {"subnet_id": 3, "identifier_type": "hw-address", "identifier": "aabbccddee01", "ip": "10.0.3.20"},
    {"subnet_id": 3, "identifier_type": "hw-address", "identifier": "aabbccddee02", "ip": "10.0.3.20"},
]
SUBNET3 = {"subnet4": [{"id": 3, "subnet": "10.0.3.0/24", "pools": [{"pool": "10.0.3.100 - 10.0.3.200"}]}]}


def _ids(findings):
    return [f["id"] for f in findings]


class TestTheDoctorAndTheSwitch:
    @pytest.mark.parametrize("switch", [None, True])
    def test_the_same_address_twice_is_a_finding_where_kea_refuses_it(self, switch):
        cfg = dict(SUBNET3, **({} if switch is None else {"ip-reservations-unique": switch}))
        found = doctor._check_duplicate_reservations(cfg, TWO_AT_ONE)
        assert "duplicate_reservation_address" in _ids(found)

    def test_the_same_address_twice_is_no_finding_where_kea_allows_it(self):
        cfg = dict(SUBNET3, **{"ip-reservations-unique": False})
        assert doctor._check_duplicate_reservations(cfg, TWO_AT_ONE) == []
        assert "duplicate_reservation_address" not in _ids(doctor.diagnose(cfg, TWO_AT_ONE))

    def test_the_identifier_finding_is_unchanged_under_either_switch(self):
        same_client = [dict(TWO_AT_ONE[0]), dict(TWO_AT_ONE[0], ip="10.0.3.21")]
        for cfg in (SUBNET3, dict(SUBNET3, **{"ip-reservations-unique": False})):
            assert "duplicate_reservation_identifier" in _ids(doctor._check_duplicate_reservations(cfg, same_client))


# ── row 9 ────────────────────────────────────────────────────────────────────


def _cfg(switch="absent", held=()):
    section = {"subnet4": [{"id": 3, "subnet": "10.0.3.0/24", "reservations": [dict(h) for h in held]}]}
    if switch != "absent":
        section["ip-reservations-unique"] = switch
    return {"Dhcp4": section}


HELD = {"hw-address": "aa:bb:cc:dd:ee:01", "ip-address": "10.0.3.20"}
SECOND_CLIENT = {"hw-address": "aa:bb:cc:dd:ee:02", "ip-address": "10.0.3.20"}


class TestAddReservations4:
    @pytest.mark.parametrize("switch", [True, False, "absent"])
    def test_the_same_client_twice_is_refused_under_every_switch(self, switch):
        again = {"hw-address": "AA:BB:CC:DD:EE:01", "ip-address": "10.0.3.99"}
        _cfg_after, code = kea_config_edit.add_reservations4(_cfg(switch, [HELD]), [(3, again)])
        assert code == "exists"

    @pytest.mark.parametrize("switch,code", [(True, "exists"), (False, "ok"), ("absent", "exists")])
    def test_a_second_client_at_a_held_address(self, switch, code):
        after, got = kea_config_edit.add_reservations4(_cfg(switch, [HELD]), [(3, dict(SECOND_CLIENT))])
        assert got == code
        assert len(after["Dhcp4"]["subnet4"][0]["reservations"]) == (2 if code == "ok" else 1)

    @pytest.mark.parametrize("switch,code", [(True, "exists"), (False, "ok"), ("absent", "exists")])
    def test_two_rows_of_one_call_at_one_address(self, switch, code):
        rows = [
            (3, {"hw-address": "aa:bb:cc:dd:ee:05", "ip-address": "10.0.3.50"}),
            (3, {"hw-address": "aa:bb:cc:dd:ee:06", "ip-address": "10.0.3.50"}),
        ]
        after, got = kea_config_edit.add_reservations4(_cfg(switch), rows)
        assert got == code
        if code == "ok":
            assert len(after["Dhcp4"]["subnet4"][0]["reservations"]) == 2
        # (a refused call returns the copy it was working on, with the rows added before the refusal: the change set discards it on any code but "ok")

    def test_the_routes_check_of_an_address_the_database_holds_under_each_switch(self, route_world):
        """The Add form, the REST create and the CSV import all ask `kea_store.taken_by_another`: an address a DATABASE row holds is taken under true and absent, and free
        under false. (What the change set stand-ins could not reach: the File transport's own `apply_change` over a real host; `tests/kea_compat` runs it.)"""
        from jen.services import kea_store

        route_world.database = [R(5, "10.77.0.50", "held")]
        for switch, expected in ((None, True), (True, True), (False, False)):
            route_world.ip_unique = switch
            host_set.drop()
            with kea_store.statements() as db, db.cursor() as cur:
                taken, _client = kea_store.taken_by_another(cur, SUBNET, "10.77.0.50", "hw-address", "AABBCC700099")
            assert taken is expected, switch


# ── row 10 ───────────────────────────────────────────────────────────────────


class TestThePageIsReadWithNoTarget:
    def test_the_limit_is_sent_and_no_target(self, two):
        two.database = [R(1, "10.77.0.1"), R(2, "10.77.0.2")]
        assert len(host_set.database_hosts_from_kea()) == 2
        pages = two.sent("reservation-get-page")
        assert pages and all("operation-target" not in arguments for arguments in pages)
        assert pages[0]["limit"] == host_set.HOST_PAGE_LIMIT

    def test_a_page_of_source_0_between_pages_of_source_1_is_still_left_out(self, two):
        """The design never trusted the target (FACTS K4: Kea takes no notice of it): the source says what a page is."""
        one, zero, three = R(1, "10.77.0.1", "db-a"), R(2, "10.77.0.2", "file-page"), R(3, "10.77.0.3", "db-b")

        def page(host, source, start):
            return {
                "result": 0,
                "arguments": {"hosts": [host], "count": 1, "next": {"from": start, "source-index": source}},
            }

        two.script_pages = [
            page(one, 1, 1),
            page(zero, 0, 2),
            page(three, 1, 3),
            {"result": 3, "text": "0 IPv4 host(s) found.", "arguments": {"hosts": [], "count": 0}},
        ]
        assert host_set.database_hosts_from_kea() == [one, three]


# ── row 11 ───────────────────────────────────────────────────────────────────


def _old_reading(value):
    """The reading `_hex_of` and `reservation_identifier_hex` had before Q270, for an identifier spelled as pairs of digits."""
    text = value.strip().replace(":", "").replace("-", "").replace(" ", "")
    return bytes.fromhex(text).hex().upper()


class TestOneReadingOfAnIdentifier:
    def test_the_rule_lives_in_the_pure_module_and_the_other_name_points_at_it(self):
        from jen.services import kea_api_config

        assert kea_api_config.identifier_bytes is kea_config_edit.identifier_bytes
        imports = [
            line
            for line in (ROOT / "jen/services/kea_config_edit.py").read_text(encoding="utf-8").splitlines()
            if line.startswith(("import ", "from "))
        ]
        assert not any("kea_api_config" in line for line in imports)

    def test_the_recorded_spellings_give_the_same_key_as_the_daemons(self):
        from tests.test_q270_t import RECORDED

        for file_spelling, daemon_spelling, same in RECORDED:
            if "-" in file_spelling:
                continue
            a, b = host_set._hex_of(file_spelling), host_set._hex_of(daemon_spelling)
            assert (a == b and a is not None) is same, (file_spelling, daemon_spelling, a, b)
            assert kea_config_edit.reservation_identifier_hex(file_spelling) == a

    @pytest.mark.parametrize(
        "spelling,expected",
        [("1:2:3:4:5:6", "010203040506"), ("1:2:3", "010203"), ("abc", "0ABC"), ("aa:bb:cc:dd:ee:ff", "AABBCCDDEEFF")],
    )
    def test_a_colon_and_a_no_separator_spelling_are_read_as_the_daemon_reads_them(self, spelling, expected):
        assert host_set._hex_of(spelling) == kea_config_edit.reservation_identifier_hex(spelling) == expected

    def test_a_dash_is_still_read_with_the_bytes_it_always_had(self):
        for spelling in ("AA-BB-CC-DD-EE-FF", "aa-bb-cc"):
            assert (
                host_set._hex_of(spelling)
                == kea_config_edit.reservation_identifier_hex(spelling)
                == _old_reading(spelling)
            )

    def test_an_even_colon_separated_two_digit_identifier_keeps_its_key(self):
        rng = random.Random(270)
        for _ in range(400):
            count = rng.choice([1, 2, 3, 6, 7, 8, 16])
            groups = [f"{rng.randrange(256):02{rng.choice('xX')}}" for _ in range(count)]
            spelling = rng.choice([":", ""]).join(groups)
            assert (
                host_set._hex_of(spelling)
                == kea_config_edit.reservation_identifier_hex(spelling)
                == _old_reading(spelling)
            )

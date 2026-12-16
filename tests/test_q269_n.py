# ruff: noqa: F811 - the fixtures `world`, `kea`, `api_keys`, `config_world` and `database_world` are imported from earlier tests and asked for by name
"""
tests/test_q269_n.py
────────────────────
Q269 lane N (7.3.0-beta.5): never act on "none" when the truth is "could not be read".

THE SHAPE: `[kea_db] reservations = yes` (Kea's reservations are in the `hosts` table), Kea's `config-get` fails (so the reservations in Kea's
configuration FILE are unknown for up to ten seconds) while the database and the host commands still answer. Before this lane every function below
read "the file's reservations are unknown" as "the file has none".

THE RULE: a function that needs the file's reservations to DECIDE or to CHANGE something refuses with the store's own sentence when they cannot be
read; a function that only SHOWS a list shows what it has and says, in the same answer, that the file's are missing. Nothing is deleted, released,
cleared or announced on an unreadable answer.

  TestDeleteIsRefused               BR9   single, bulk and REST delete; BR23 a global reservation is not found; BR40 the bulk count
  TestAddAndImportAskEverySource    BR10  one check for the import, the Add form and the REST create
  TestSubnetDeleteAndRelease        BR21, BR22
  TestTheStaleAlertPass             BR11
  TestTheAlertLoopKeepsTheLeaseHalf BR8
  TestInvestigationSaysSo           BR17  and the count of the callers of `load_reservations4`
  TestDoctorAndHealthSaySo          BR18
  TestWhatLeavesJenWhole            BR12  REST list and stats, search, `/api/stats`, the export and the DDNS reconcile
  TestSmallRows                     BR36 and BR39
  TestARestrictedAdminIsHeldAsBefore

STAND-INS, named where used: `tests/test_q268_b.World` (Kea over the lease table of the test database, its host commands and a fake Kea host the REAL change set
runs over), with `[kea_db]` put back on the test database so the reservations of the `hosts` table are read beside the file's; `down` makes `config-get` answer
a transport failure (a Kea that does not answer), nothing else.
"""

import re
from pathlib import Path

import pytest

from jen import extensions
from jen.services import kea as kea_svc
from jen.services import kea_store
from jen.services.kea_store import host_set
from tests.conftest import restricted_client
from tests.test_q267 import api_keys, kea, world  # noqa: F401
from tests.test_q268_b import (  # noqa: F401
    CFG_KEY,
    CFG_MAC,
    CID_KEY,
    EAST,
    EAST_NET,
    WEST,
    WEST_KEY,
    WEST_NET,
    World,
    _audit,
    _clean,
    _flashes,
    _note,
    _notes,
    config_world,
    database_world,
)

ROOT = Path(__file__).resolve().parent.parent
HX = {"HX-Request": "true"}
TWIN = "q269n-twin"
TWIN_IP = f"{EAST_NET}.150"
GHOST_KEY = f"{EAST}~hw-address~aabbcc6800ee"
LEASED_IP = f"{EAST_NET}.99"
WEST_MAC = "aa:bb:cc:68:00:03"


class YesWorld(World):
    """`World` with `[kea_db] leases = yes, reservations = yes`: the table's reservations are read beside the file's."""

    def __init__(self, monkeypatch, db):
        host = extensions.KEA_DB_HOST
        super().__init__(monkeypatch, db)
        monkeypatch.setattr(extensions, "KEA_DB_HOST", host)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", True)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", True)
        self.is_down = False
        inner = kea_svc.kea_command

        def gated(command, *args, **kwargs):
            # (Q275, BW7) a Kea that is down does not answer a `version-get` either: the second asking of a plugin's read is one
            if self.is_down and command in ("config-get", "version-get"):
                return {"result": 1, "transport": True, "text": "no answer"}
            return inner(command, *args, **kwargs)

        monkeypatch.setattr(kea_svc, "kea_command", gated)
        self.db = db
        host_set.drop()

    def go_down(self):
        self.is_down = True
        host_set.drop()

    def come_back(self):
        self.is_down = False
        host_set.drop()

    def twin(self, identifier="aabbcc680001", subnet_id=EAST, ip=TWIN_IP, hostname=TWIN):
        """A reservation of the `hosts` table for a client the configuration file ALSO reserves (the one Kea does not use)."""
        with self.db.cursor() as cur:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX(%s), 0, %s, INET_ATON(%s), %s)",
                (identifier, subnet_id, ip, hostname),
            )
        self.db.commit()

    def in_table(self, hostname=TWIN):
        self.db.commit()
        with self.db.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM hosts WHERE hostname=%s", (hostname,))
            found = cur.fetchone()["n"]
        self.db.commit()
        return found

    def lease(self, ip=LEASED_IP, mac="AABBCC680001", subnet_id=EAST):
        with self.db.cursor() as cur:
            cur.execute(
                "INSERT INTO lease4 (address, hwaddr, client_id, valid_lifetime, expire, subnet_id, state) "
                "VALUES (INET_ATON(%s), UNHEX(%s), UNHEX('01AA'), 3600, NOW() + INTERVAL 1 HOUR, %s, 0)",
                (ip, mac, subnet_id),
            )
        self.db.commit()

    def lease_present(self, ip=LEASED_IP):
        self.db.commit()
        with self.db.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM lease4 WHERE address=INET_ATON(%s)", (ip,))
            found = cur.fetchone()["n"]
        self.db.commit()
        return found


@pytest.fixture
def yes_world(db, monkeypatch, real_config_reservations, world):
    with db.cursor() as cur:
        cur.execute("DELETE FROM hosts WHERE hostname LIKE 'q269n-%%'")
        cur.execute("DELETE FROM lease4 WHERE address BETWEEN INET_ATON('10.98.7.0') AND INET_ATON('10.98.8.255')")
    db.commit()
    found = YesWorld(monkeypatch, db)
    yield found
    with db.cursor() as cur:
        cur.execute("DELETE FROM hosts WHERE hostname LIKE 'q269n-%%'")
        cur.execute("DELETE FROM lease4 WHERE address BETWEEN INET_ATON('10.98.7.0') AND INET_ATON('10.98.8.255')")
        cur.execute("DELETE FROM devices WHERE mac LIKE 'aa:bb:cc:68:%%'")
        cur.execute("DELETE FROM settings WHERE setting_key LIKE 'alert_state:stale_reservation:%%'")
    db.commit()


def _said(client):
    return " ".join(_flashes(client))


# ── BR9, BR23, BR40 ──────────────────────────────────────────────────────────


class TestDeleteIsRefused:
    def test_a_single_delete_of_a_file_reservation_deletes_nothing_while_the_file_is_not_read(
        self, logged_in_client, yes_world, db
    ):
        yes_world.twin()
        _note(CFG_KEY, "stays")
        yes_world.go_down()
        r = logged_in_client.post(f"/reservations/delete/{CFG_KEY}", headers=HX)
        assert r.status_code == 503 and "did not answer" in r.get_data(as_text=True)
        assert yes_world.in_table() == 1 and yes_world.sent("reservation-del") == []
        assert _notes(db) == [(CFG_KEY, None, "stays")] and _audit(db, "DELETE_RESERVATION") == []

    def test_the_same_delete_answers_normally_when_kea_answers(self, logged_in_client, yes_world, db):
        yes_world.twin()
        r = logged_in_client.post(f"/reservations/delete/{CFG_KEY}", headers=HX)
        assert r.status_code == 200 and len(yes_world.applied()) == 1, "the file's row goes through the change set"

    def test_a_bulk_delete_deletes_nothing_and_says_why(self, logged_in_client, yes_world, db):
        yes_world.twin()
        yes_world.go_down()
        logged_in_client.post("/reservations/bulk-delete", data={"res_keys[]": [CFG_KEY]})
        assert "did not answer" in _said(logged_in_client) and "Deleted" not in _said(logged_in_client)
        assert yes_world.in_table() == 1 and _audit(db, "BULK_DELETE_RESERVATIONS") == []

    def test_a_rest_delete_by_key_is_503_with_the_sentence(self, client, yes_world, api_keys):
        yes_world.twin()
        yes_world.go_down()
        r = client.delete(f"/api/v1/reservations/{CFG_KEY}", headers=api_keys[0])
        assert r.status_code == 503 and "did not answer" in r.get_json()["error"]
        assert yes_world.in_table() == 1

    def test_a_rest_delete_by_row_id_is_503_too(self, client, yes_world, api_keys, db):
        yes_world.twin()
        with db.cursor() as cur:
            cur.execute("SELECT host_id FROM hosts WHERE hostname=%s", (TWIN,))
            host_id = cur.fetchone()["host_id"]
        db.commit()
        yes_world.go_down()
        r = client.delete(f"/api/v1/reservations/{host_id}", headers=api_keys[0])
        assert r.status_code == 503 and yes_world.in_table() == 1

    def test_a_global_reservation_is_not_found_on_the_form_route(self, logged_in_client, yes_world):
        """BR23: a global reservation (subnet 0) is on no list; its key answers as no reservation, and nothing is deleted."""
        yes_world.twin(identifier="aabbcc680077", subnet_id=0, ip="10.98.7.77", hostname="q269n-global")
        key = "0~hw-address~aabbcc680077"
        r = logged_in_client.post(f"/reservations/delete/{key}", headers=HX)
        assert r.status_code == 404 and "Reservation not found." in r.get_data(as_text=True)
        logged_in_client.post("/reservations/bulk-delete", data={"res_keys[]": [key]})
        assert yes_world.in_table("q269n-global") == 1 and yes_world.sent("reservation-del") == []

    def test_a_global_reservation_is_not_found_on_the_rest_route(self, client, yes_world, api_keys):
        yes_world.twin(identifier="aabbcc680077", subnet_id=0, ip="10.98.7.77", hostname="q269n-global")
        r = client.delete("/api/v1/reservations/0~hw-address~aabbcc680077", headers=api_keys[0])
        assert r.status_code == 404 and yes_world.in_table("q269n-global") == 1

    def test_a_bulk_delete_counts_only_what_the_change_set_removed_and_keeps_the_other_notes(
        self, logged_in_client, config_world
    ):
        """BR40: Kea's `config-get` shows a reservation the file does not hold; it is neither counted as deleted nor stripped of its note."""
        config_world.kea.fallback = _with_ghost(config_world.kea.fallback)
        host_set.drop()
        _note(CFG_KEY, "gone with the row")
        _note(GHOST_KEY, "kept: the file never held it")
        logged_in_client.post("/reservations/bulk-delete", data={"res_keys[]": [CFG_KEY, GHOST_KEY]})
        said = _said(logged_in_client)
        assert "Deleted 1 reservation." in said and "1 failed" in said, said
        from jen.models.db import jen_db

        with jen_db() as jdb, jdb.cursor() as cur:
            cur.execute("SELECT res_key FROM reservation_notes ORDER BY res_key")
            keys = [r["res_key"] for r in cur.fetchall()]
        assert keys == [GHOST_KEY], keys


def _with_ghost(inner):
    def with_ghost(command, *args, **kwargs):
        reply = inner(command, *args, **kwargs)
        if command == "config-get":
            east = next(s for s in reply["arguments"]["Dhcp4"]["subnet4"] if s["id"] == EAST)
            east["reservations"].append(
                {"hw-address": "aa:bb:cc:68:00:ee", "ip-address": f"{EAST_NET}.60", "hostname": "cfg-ghost"}
            )
        return reply

    return with_ghost


# ── BR10 ─────────────────────────────────────────────────────────────────────


class TestAddAndImportAskEverySource:
    def _add(self, client, ip, mac="aa:bb:cc:68:01:01"):
        return client.post(
            "/reservations/add", data={"ip": ip, "mac": mac, "hostname": "q269n-new", "subnet_id": str(EAST)}
        )

    def test_the_add_form_refuses_an_address_the_file_reserves(self, logged_in_client, yes_world):
        r = self._add(logged_in_client, f"{EAST_NET}.50")
        assert r.status_code == 400 and f"{EAST_NET}.50 is already reserved in subnet {EAST}" in r.get_data(
            as_text=True
        )
        assert yes_world.sent("reservation-add") == [] and yes_world.applied() == []

    def test_the_add_form_refuses_a_client_the_file_reserves(self, logged_in_client, yes_world):
        r = self._add(logged_in_client, f"{EAST_NET}.170", mac=CFG_MAC)
        assert r.status_code == 400 and "already reserved" in r.get_data(as_text=True)
        assert yes_world.sent("reservation-add") == []

    def test_the_add_form_is_refused_with_the_sentence_while_the_file_is_not_read(self, logged_in_client, yes_world):
        yes_world.go_down()
        r = self._add(logged_in_client, f"{EAST_NET}.171")
        assert r.status_code == 400 and "did not answer" in r.get_data(as_text=True)
        assert yes_world.sent("reservation-add") == [] and yes_world.in_table("q269n-new") == 0

    def test_the_rest_create_refuses_an_address_the_file_reserves(self, client, yes_world, api_keys):
        body = {"subnet_id": EAST, "ip": f"{EAST_NET}.50", "mac": "aa:bb:cc:68:01:02"}
        r = client.post("/api/v1/reservations", headers=api_keys[0], json=body)
        assert r.status_code == 409 and "already reserved" in r.get_json()["error"]
        assert yes_world.sent("reservation-add") == []

    def test_the_rest_create_is_503_while_the_file_is_not_read(self, client, yes_world, api_keys):
        yes_world.go_down()
        body = {"subnet_id": EAST, "ip": f"{EAST_NET}.172", "mac": "aa:bb:cc:68:01:03"}
        r = client.post("/api/v1/reservations", headers=api_keys[0], json=body)
        assert r.status_code == 503 and "did not answer" in r.get_json()["error"]
        assert yes_world.in_table("q269n-new") == 0

    def test_the_import_is_refused_with_the_sentence_while_the_file_is_not_read(self, logged_in_client, yes_world):
        yes_world.go_down()
        csv_text = f"ip,mac,hostname,subnet_id\n{EAST_NET}.173,aa:bb:cc:68:01:04,q269n-imp,{EAST}\n"
        import io

        logged_in_client.post("/reservations/import", data={"csv_file": (io.BytesIO(csv_text.encode()), "r.csv")})
        assert "did not answer" in _said(logged_in_client) and "Import complete" not in _said(logged_in_client)
        assert yes_world.in_table("q269n-imp") == 0

    def test_the_three_make_the_one_check(self):
        """The import, the Add form and the REST create all ask `kea_store.taken_by_another`, and none writes its own statement pair."""
        for name in ("routes/reservations.py", "routes/api.py"):
            text = (ROOT / "jen" / name).read_text(encoding="utf-8")
            assert "taken_by_another" in text, name
        assert "reservations_import_reservations_3" not in (ROOT / "jen/routes/reservations.py").read_text(
            encoding="utf-8"
        )


# ── BR21, BR22 ───────────────────────────────────────────────────────────────


class TestSubnetDeleteAndRelease:
    def test_a_subnet_whose_reservations_are_only_in_the_file_is_kept_while_the_file_is_not_read(
        self, logged_in_client, yes_world
    ):
        yes_world.go_down()
        logged_in_client.post(f"/subnets/delete/{WEST}")
        assert "did not answer" in _said(logged_in_client)
        assert yes_world.applied() == [] and WEST in extensions.SUBNET_MAP

    def test_the_same_subnet_is_refused_for_its_reservation_when_kea_answers(self, logged_in_client, yes_world):
        logged_in_client.post(f"/subnets/delete/{WEST}")
        assert "it still has 1 reservation" in _said(logged_in_client) and yes_world.applied() == []

    def test_a_release_is_refused_while_the_file_is_not_read(self, logged_in_client, yes_world):
        yes_world.lease(mac="AABBCC680003", ip=f"{WEST_NET}.99", subnet_id=WEST)
        yes_world.go_down()
        logged_in_client.post("/leases/release", data={"ip": f"{WEST_NET}.99"})
        assert "Jen could not tell whether this client has a reservation:" in _said(logged_in_client)
        assert yes_world.lease_present(f"{WEST_NET}.99") == 1

    def test_the_same_release_says_the_client_is_reserved_when_kea_answers(self, logged_in_client, yes_world):
        yes_world.lease(mac="AABBCC680003", ip=f"{WEST_NET}.99", subnet_id=WEST)
        logged_in_client.post("/leases/release", data={"ip": f"{WEST_NET}.99"})
        assert "has a reservation, so its lease was not released" in _said(logged_in_client)
        assert yes_world.lease_present(f"{WEST_NET}.99") == 1

    def test_a_bulk_release_releases_nothing_while_the_file_is_not_read(self, logged_in_client, yes_world):
        yes_world.lease(mac="AABBCC680003", ip=f"{WEST_NET}.99", subnet_id=WEST)
        yes_world.go_down()
        logged_in_client.post("/leases/bulk-release", data={"ips[]": [f"{WEST_NET}.99"]})
        assert "could not tell whether" in _said(logged_in_client)
        assert yes_world.lease_present(f"{WEST_NET}.99") == 1


# ── BR11 ─────────────────────────────────────────────────────────────────────


class TestTheStaleAlertPass:
    def _stale_device(self, db):
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO devices (mac, last_ip, last_subnet_id, first_seen, last_seen) "
                "VALUES (%s, %s, %s, DATE_SUB(NOW(), INTERVAL 90 DAY), DATE_SUB(NOW(), INTERVAL 60 DAY))",
                (WEST_MAC, f"{WEST_NET}.50", WEST),
            )
        db.commit()

    def test_a_pass_that_could_not_read_every_source_changes_no_state_and_sends_nothing(
        self, db, yes_world, monkeypatch, caplog
    ):
        from jen.services import alerts

        self._stale_device(db)
        told, cleared = [], []
        monkeypatch.setattr(alerts, "notify_condition", lambda kind, key, active, kwargs=None: told.append((kind, key)))
        monkeypatch.setattr(alerts, "_clear_orphan_states", lambda kind, live: cleared.append((kind, set(live))))
        with db.cursor() as cur:
            alerts.check_stale_reservation_alerts(cur)  # Kea answers: the file-reserved client is told
        assert told == [("stale_reservation", WEST_MAC)] and cleared == [("stale_reservation", {WEST_MAC})]
        told.clear()
        cleared.clear()
        yes_world.go_down()
        with caplog.at_level("WARNING"), db.cursor() as cur:
            alerts.check_stale_reservation_alerts(cur)  # Kea silent
        assert told == [] and cleared == [], "no state is cleared and nothing is sent on a read that failed"
        assert len([r for r in caplog.records if "stale reservation pass" in r.getMessage()]) == 1
        yes_world.come_back()
        with db.cursor() as cur:
            alerts.check_stale_reservation_alerts(cur)
        assert cleared == [("stale_reservation", {WEST_MAC})], "the next pass starts from the state the first left"


# ── BR8 ──────────────────────────────────────────────────────────────────────


class TestTheAlertLoopKeepsTheLeaseHalf:
    def test_reservations_no_and_unreadable_the_lease_half_still_runs(self, db, yes_world, monkeypatch, caplog):
        """The device inventory is the lease half: it ran no more, because the lease read that joins reservations raised."""
        from datetime import datetime, timedelta, timezone

        from jen.services import alerts

        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", False)
        yes_world.lease(mac="AABBCC680099", ip=f"{EAST_NET}.98")
        with (
            db.cursor() as cur
        ):  # (Q270, BS8) a device Jen already knows is kept current; one it has never seen waits for a cycle that can tell
            cur.execute(
                "INSERT INTO devices (mac, last_ip, last_subnet_id, first_seen, last_seen) "
                "VALUES ('aa:bb:cc:68:00:99', %s, %s, DATE_SUB(NOW(), INTERVAL 90 DAY), DATE_SUB(NOW(), INTERVAL 60 DAY))",
                (f"{EAST_NET}.98", EAST),
            )
        db.commit()
        yes_world.go_down()
        clock = {"now": datetime(2026, 1, 1, tzinfo=timezone.utc)}
        monkeypatch.setattr(alerts, "_utcnow", lambda: clock["now"])
        monkeypatch.setattr(alerts, "run_snapshot_pass", lambda: None)
        monkeypatch.setattr(alerts, "send_daily_summary", lambda: None)
        monkeypatch.setitem(alerts.__dict__, "__kea_is_up", lambda **k: True)
        monkeypatch.setitem(alerts.__dict__, "__kea_command", lambda *a, **k: {"result": 1})
        monkeypatch.setitem(alerts.__dict__, "__get_active_kea_server", lambda: None)
        monkeypatch.setitem(alerts.__dict__, "__check_config_drift", list)
        import time as _time

        class Stop(BaseException):
            pass

        def fake_sleep(seconds):
            clock["now"] += timedelta(seconds=seconds)
            if clock["now"] >= datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=1):
                raise Stop

        monkeypatch.setattr(_time, "sleep", fake_sleep)
        with caplog.at_level("WARNING"), pytest.raises(Stop):
            alerts.check_alerts()
        db.commit()
        with db.cursor() as cur:
            cur.execute(
                "SELECT last_seen > DATE_SUB(NOW(), INTERVAL 1 DAY) AS fresh FROM devices WHERE mac='aa:bb:cc:68:00:99'"
            )
            assert cur.fetchone()["fresh"] == 1, "the device inventory (the lease half) ran"
        db.commit()
        assert any("reservations could not be read" in r.getMessage() for r in caplog.records)
        assert not any("Alert thread error" in r.getMessage() for r in caplog.records)

    def test_a_lease_that_arrived_in_an_unreadable_cycle_is_announced_by_the_next_readable_one(
        self, db, yes_world, monkeypatch
    ):
        """(Q270, BS31 b; KEASTORE-018, reader E's mutation K018: `if reservations_read:` -> `if True:` before `last_seen_leases = current_leases`.) Three cycles: the first is readable and
        has no lease (the baseline); a lease arrives and Kea goes silent for the second (reservations unreadable); Kea answers again for the third. The lease is announced ONCE, by the third:
        a cycle that could not tell reserved from not leaves what it remembered as it was."""
        from datetime import datetime, timedelta, timezone

        from jen.services import alerts

        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", False)
        arrived = f"{EAST_NET}.97"
        clock = {"now": datetime(2026, 1, 1, tzinfo=timezone.utc)}
        monkeypatch.setattr(alerts, "_utcnow", lambda: clock["now"])
        monkeypatch.setattr(alerts, "run_snapshot_pass", lambda: None)
        monkeypatch.setattr(alerts, "send_daily_summary", lambda: None)
        monkeypatch.setitem(alerts.__dict__, "__kea_is_up", lambda **k: True)
        monkeypatch.setitem(alerts.__dict__, "__kea_command", lambda *a, **k: {"result": 1})
        monkeypatch.setitem(alerts.__dict__, "__get_active_kea_server", lambda: None)
        monkeypatch.setitem(alerts.__dict__, "__check_config_drift", list)
        sent = []  # (cycle, kind, ip)
        cycle = {"n": 0}
        monkeypatch.setattr(alerts, "send_alert", lambda kind, **k: sent.append((cycle["n"], kind, k.get("ip"))))
        import time as _time

        class Stop(BaseException):
            pass

        sleeps = {"n": 0}

        def fake_sleep(seconds):
            # six sleeps precede the body of a cycle: the world for body k is set at sleep 6k
            clock["now"] += timedelta(seconds=seconds)
            sleeps["n"] += 1
            if sleeps["n"] % 6 == 0:
                cycle["n"] = sleeps["n"] // 6
                if cycle["n"] == 2:
                    yes_world.lease(ip=arrived, mac="AABBCC680097")
                    yes_world.go_down()
                elif cycle["n"] == 3:
                    yes_world.come_back()
                elif cycle["n"] == 4:
                    raise Stop

        monkeypatch.setattr(_time, "sleep", fake_sleep)
        with pytest.raises(Stop):
            alerts.check_alerts()
        announced = [row for row in sent if row[1] in ("new_lease", "new_reserved_lease") and row[2] == arrived]
        assert announced == [(3, "new_lease", arrived)], sent


# ── BR17 ─────────────────────────────────────────────────────────────────────


class TestInvestigationSaysSo:
    def test_the_page_says_the_reservations_could_not_be_read_and_never_none(self, logged_in_client, yes_world):
        yes_world.go_down()
        body = logged_in_client.get(f"/client?q={CFG_MAC}").get_data(as_text=True)
        assert "Reservations could not be read: " in body and "did not answer" in body
        assert "No reservation." not in body

    def test_the_page_says_none_when_there_is_none_to_read(self, logged_in_client, yes_world):
        body = logged_in_client.get("/client?q=aa:bb:cc:68:09:09").get_data(as_text=True)
        assert "Reservations could not be read" not in body

    def test_the_subject_carries_the_sentence_and_the_list_stays_a_list(self, yes_world):
        from jen.services import client_subject

        yes_world.go_down()
        rows = client_subject.load_reservations4("AABBCC680001")
        assert rows == [] and client_subject.unread_of(rows).startswith("Kea (")
        assert client_subject.resolve(CFG_MAC).reservations_unread == client_subject.unread_of(rows)
        yes_world.come_back()
        assert client_subject.unread_of(client_subject.load_reservations4("AABBCC680001")) == ""

    def test_every_caller_of_load_reservations4_says_so(self):
        """The definition's grep, over the whole tree: the uses are the three of `resolve`, Explain's wrapper (two: its own page and Trace's),
        and Timeline's; every file that calls one reads the `unread` sentence too."""
        calls = {}
        for path in sorted((ROOT / "jen").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            n = len(re.findall(r"(?<![A-Za-z0-9])(?:load_reservations4|_load_reservations)\(", text)) - len(
                re.findall(r"def (?:load_reservations4|_load_reservations)\(", text)
            )
            if n:
                calls[path.relative_to(ROOT).as_posix()] = (n, "unread_of" in text)
        assert calls == {
            "jen/routes/explain.py": (2, True),
            "jen/routes/trace.py": (1, True),
            "jen/services/client_subject.py": (3, True),
            "jen/services/timeline.py": (1, True),
        }, calls


# ── BR18 ─────────────────────────────────────────────────────────────────────


class TestDoctorAndHealthSaySo:
    SENTENCE = "reservations could not be read, so the reservation checks did not run"

    def test_the_hosts_are_none_and_not_an_empty_list(self, yes_world):
        from jen.services import health

        assert isinstance(health._doctor_hosts(), list)
        yes_world.go_down()
        assert health._doctor_hosts() is None

    def test_health_warns_and_the_checks_that_need_no_reservation_still_show(self, yes_world):
        from jen.services import health

        yes_world.go_down()
        cfg = yes_world.dhcp4
        cfg["subnet4"][0]["pools"] = []  # a finding that needs no reservation list... and one that does
        check = health._config_doctor({"dhcp4_config": cfg, "unrestricted": True})
        assert check.status in ("warn", "fail") and self.SENTENCE in check.detail

    def test_health_is_ok_with_no_finding_when_the_reservations_were_read(self, yes_world):
        from jen.services import health

        check = health._config_doctor({"dhcp4_config": yes_world.dhcp4, "unrestricted": True})
        assert self.SENTENCE not in check.detail

    def test_the_doctor_page_shows_the_same_sentence_and_not_no_findings(self, logged_in_client, database_world):
        """`reservations = no`, Kea's `config-get` answering and its reservation commands not (its host commands are not loaded)."""
        inner = database_world.kea.fallback

        def no_hook(command, *args, **kwargs):
            if command == "reservation-get-page":
                return {"result": 2, "text": "'reservation-get-page' command not supported."}
            return inner(command, *args, **kwargs)

        database_world.kea.fallback = no_hook
        host_set.drop()
        body = logged_in_client.get("/tools/doctor").get_data(as_text=True)
        assert self.SENTENCE in body
        assert "No findings" not in body

    def test_diagnose_without_hosts_still_works_and_skips_the_four_reservation_checks(self):
        from jen.services import config_doctor

        cfg = {"subnet4": [{"id": 1, "subnet": "10.0.0.0/24", "pools": []}]}
        assert any(f["id"] == "subnet_without_pools_or_reservations" for f in config_doctor.diagnose(cfg, None))
        assert not any(
            f["id"] == "subnet_without_pools_or_reservations"
            for f in config_doctor.diagnose(cfg, None, reservations_read=False)
        )


# ── BR12 ─────────────────────────────────────────────────────────────────────


class TestWhatLeavesJenWhole:
    def test_the_sentence_is_one(self):
        template = (ROOT / "templates/_reservations_results.html").read_text(encoding="utf-8")
        assert kea_store.CONFIG_NOT_SHOWN in template

    def test_the_rest_list_says_it_is_incomplete_while_the_file_is_not_read(self, client, yes_world, api_keys):
        whole = client.get("/api/v1/reservations", headers=api_keys[0]).get_json()
        assert "incomplete" not in whole and "warning" not in whole
        yes_world.go_down()
        part = client.get("/api/v1/reservations", headers=api_keys[0]).get_json()
        assert part["incomplete"] is True and part["warning"] == kea_store.CONFIG_NOT_SHOWN
        assert set(whole) <= set(part), "additive: no field removed"

    def test_the_rest_stats_say_so_too(self, client, yes_world, api_keys):
        assert "incomplete" not in client.get("/api/v1/subnets", headers=api_keys[0]).get_json()
        yes_world.go_down()
        part = client.get("/api/v1/subnets", headers=api_keys[0]).get_json()
        assert part["incomplete"] is True and part["warning"] == kea_store.CONFIG_NOT_SHOWN

    def test_the_dashboard_stats_say_so(self, logged_in_client, yes_world):
        assert "incomplete" not in logged_in_client.get("/api/stats").get_json()
        yes_world.go_down()
        part = logged_in_client.get("/api/stats").get_json()
        assert part.get("incomplete") is True and part["warning"] == kea_store.CONFIG_NOT_SHOWN

    def test_search_says_so(self, logged_in_client, yes_world):
        yes_world.twin()
        yes_world.go_down()
        body = logged_in_client.get("/search?q=q269n&list=1").get_data(as_text=True)
        assert kea_store.CONFIG_NOT_SHOWN in body and TWIN_IP in body

    def test_the_export_is_refused_when_the_last_read_showed_a_reservation_in_the_file(
        self, logged_in_client, yes_world
    ):
        logged_in_client.get("/reservations")  # a successful read: the file holds three
        yes_world.go_down()
        r = logged_in_client.get("/reservations/export")
        assert r.status_code == 302 and "did not answer" in _said(logged_in_client)

    def test_the_export_is_refused_when_nothing_has_been_read_yet(self, logged_in_client, yes_world):
        yes_world.go_down()
        r = logged_in_client.get("/reservations/export")
        assert r.status_code == 302 and "did not answer" in _said(logged_in_client)

    def test_the_export_is_refused_when_the_last_read_showed_none_in_the_file(self, logged_in_client, yes_world):
        """(Q273, BU10) Until 7.3.1 this export went on. What an earlier read showed says nothing about a file that cannot be read now."""
        for subnet in yes_world.dhcp4["subnet4"]:
            subnet["reservations"] = []
        host_set.drop()
        yes_world.twin()
        logged_in_client.get("/reservations")  # a successful read: the file holds none
        assert (
            logged_in_client.get("/reservations/export").status_code == 200
        )  # the control: Kea answers, and it is exported
        yes_world.go_down()
        r = logged_in_client.get("/reservations/export")
        assert r.status_code == 302 and "did not answer" in _said(logged_in_client)

    def test_the_ddns_reconcile_is_refused_when_the_file_may_hold_reservations(self, logged_in_client, yes_world):
        yes_world.go_down()
        r = logged_in_client.get("/ddns/reconcile")
        assert r.status_code == 302 and "did not answer" in _said(logged_in_client)


# ── BR36, BR39 ───────────────────────────────────────────────────────────────


class TestSmallRows:
    def _create(self, client, api_keys):
        body = {"subnet_id": EAST, "ip": f"{WEST_NET}.5", "mac": "aa:bb:cc:68:02:01"}
        return client.post("/api/v1/reservations", headers=api_keys[0], json=body)

    def test_a_rest_create_outside_its_subnet_is_400_for_a_file_target(self, client, config_world, api_keys):
        r = self._create(client, api_keys)
        assert r.status_code == 400 and "is not inside" in r.get_json()["error"]
        assert config_world.applied() == []

    def test_a_rest_create_outside_its_subnet_is_400_for_a_database_target(self, client, database_world, api_keys):
        r = self._create(client, api_keys)
        assert r.status_code == 400 and "is not inside" in r.get_json()["error"]
        assert database_world.sent("reservation-add") == []

    def test_an_edit_that_lost_a_race_to_a_delete_is_an_error_line_and_the_list(self, logged_in_client, config_world):
        config_world.kea.fallback = _with_ghost(config_world.kea.fallback)
        host_set.drop()
        r = logged_in_client.post(f"/reservations/edit/{GHOST_KEY}", data={"hostname": "renamed"})
        assert r.status_code == 302 and r.headers["Location"].endswith("/reservations")
        assert "was deleted since this page was loaded" in _said(logged_in_client)
        assert "Reservation updated." not in _said(logged_in_client)


# ── a restricted admin is held as before ─────────────────────────────────────


class TestARestrictedAdminIsHeldAsBefore:
    def test_a_hidden_key_is_a_missing_one_for_the_single_and_the_bulk_delete(self, client, db, yes_world):
        restricted_client(client, db, allowed_subnets=[WEST])
        hidden = client.post(f"/reservations/delete/{CFG_KEY}", headers=HX)
        missing = client.post(f"/reservations/delete/{EAST}~hw-address~aabbcc6800ff", headers=HX)
        assert (hidden.status_code, hidden.get_data()) == (missing.status_code, missing.get_data())
        client.post("/reservations/bulk-delete", data={"res_keys[]": [CFG_KEY]})
        assert "Deleted 0 reservations." in _said(client) and yes_world.applied() == []

    def test_an_add_in_a_hidden_subnet_is_refused(self, client, db, yes_world):
        restricted_client(client, db, allowed_subnets=[WEST])
        r = client.post(
            "/reservations/add",
            data={"ip": f"{EAST_NET}.175", "mac": "aa:bb:cc:68:03:01", "subnet_id": str(EAST)},
        )
        assert r.status_code == 400 and "Subnet not found." in r.get_data(as_text=True)

    def test_a_subnet_delete_and_a_release_in_a_hidden_subnet_are_the_missing_answer(self, client, db, yes_world):
        restricted_client(client, db, allowed_subnets=[WEST])
        yes_world.lease()
        client.post("/leases/release", data={"ip": LEASED_IP})
        assert f"No active lease found for {LEASED_IP}." in _said(client) and yes_world.lease_present() == 1
        client.post(f"/subnets/delete/{EAST}")
        assert "Subnet not found." in _said(client) and yes_world.applied() == []

    def test_a_scoped_key_gets_a_404_for_a_hidden_key_on_rest_delete(self, client, yes_world, api_keys):
        r = client.delete(f"/api/v1/reservations/{CFG_KEY}", headers=api_keys[1])
        assert r.status_code == 404 and yes_world.applied() == []


class _OneAnswer:
    """A cursor's two statements of `taken_by_another`, each answering a row: an address and a client that ARE reserved."""

    def reservations_import_reservations_3(self, **kwargs):
        pass

    def reservations_import_reservations_2(self, **kwargs):
        pass

    def fetchone(self):
        return {"host_id": 1}


class TestKeasOwnSwitchForOneAddressTwice:
    """Kea refuses a second reservation of an address in a subnet unless its configuration says `ip-reservations-unique: false`. The check BR10 put
    before every Add must not refuse what that Kea accepts: an install that reserves one address for two clients on purpose keeps adding them."""

    def _config(self, monkeypatch, dhcp4):
        monkeypatch.setattr(
            kea_svc, "kea_command", lambda command, *a, **k: {"result": 0, "arguments": {"Dhcp4": dict(dhcp4)}}
        )
        host_set.drop()

    def test_the_switch_is_read_from_the_running_configuration(self, monkeypatch):
        self._config(monkeypatch, {"ip-reservations-unique": False})
        assert host_set.config_part(fresh=True).ip_unique is False
        self._config(monkeypatch, {"ip-reservations-unique": True})
        assert host_set.config_part(fresh=True).ip_unique is True
        self._config(monkeypatch, {})
        assert host_set.config_part(fresh=True).ip_unique is True  # Kea's default
        host_set.drop()

    def test_an_address_is_taken_only_where_kea_refuses_it_and_a_client_always(self, monkeypatch):
        monkeypatch.setattr(kea_store, "addresses_are_unique", lambda: True)
        assert kea_store.taken_by_another(_OneAnswer(), 1, "10.0.0.5", "hw-address", "aabbccddeeff") == (True, True)
        monkeypatch.setattr(kea_store, "addresses_are_unique", lambda: False)
        assert kea_store.taken_by_another(_OneAnswer(), 1, "10.0.0.5", "hw-address", "aabbccddeeff") == (False, True)

    def test_a_kea_that_cannot_be_asked_is_taken_to_refuse_it(self, monkeypatch):
        def silent():
            raise kea_store.StoreUnavailable("Kea did not answer.")

        monkeypatch.setattr(host_set, "config_part", silent)
        assert kea_store.addresses_are_unique() is True

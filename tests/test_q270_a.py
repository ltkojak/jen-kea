# ruff: noqa: F811 - the fixtures `world`, `api_keys`, `config_world`, `yes_world` are imported from earlier tests and asked for by name
"""
tests/test_q270_a.py
────────────────────
Q270 lane A (7.3.0-beta.6): an unreadable cycle never acts as "none"; the starter configuration; small rows.

  TestAnUnreadableCycleDoesNotMarkADeviceSeen   BS8   the alert loop: unreadable then readable = one alert and one event
  TestTheSnapshotIsNotStoredHalfRead            BS21
  TestTheProblemsSweepKeepsWhatItCannotJudge    BS22
  TestRestAndTheDnsTabSaySo                     BS7
  TestTheStarterNamesItsMysqlBackend            BS5
  TestTheScheduleStatusFits                     BS27
  TestTheKeaPartIsNamedForWhatItHolds           BS28

STAND-INS: `tests/test_q269_n.YesWorld` (Kea over the lease table of the test database; `go_down` makes `config-get` answer a transport failure, so the
reservations of Kea's configuration file are unknown while the database still answers). The alert loop runs for real, with its sleep replaced by a
clock that applies one scripted step before each cycle.
"""

import re
from datetime import datetime, timedelta, timezone

import pytest

from jen import extensions
from jen.services import dbexport, kea_authoring, kea_store
from tests._kea6_helpers import FakeSSHClient
from tests.test_q267 import api_keys, kea, world  # noqa: F401
from tests.test_q268_b import (  # noqa: F401
    CFG_MAC,
    EAST,
    EAST_NET,
    config_world,
    database_world,
)
from tests.test_q269_n import yes_world  # noqa: F401

NEW_MAC = "aa:bb:cc:68:00:77"
NEW_HEX = "AABBCC680077"
NEW_IP = f"{EAST_NET}.77"


def run_cycles(monkeypatch, yes_world, steps):
    """Run the REAL alert loop for len(steps) cycles. `steps[k]` is applied just before cycle k+1: "lease" adds the new client's lease, "down" and
    "up" make Kea's configuration unreadable and readable, None does nothing. Returns (alerts, events): what `send_alert` and `__emit_event` were
    asked for, as (kind, mac) pairs."""
    from jen.services import alerts

    alerts_sent, events = [], []
    monkeypatch.setattr(alerts, "send_alert", lambda kind, **kw: alerts_sent.append((kind, kw.get("mac"))) or [])
    monkeypatch.setitem(alerts.__dict__, "__emit_event", lambda kind, **kw: events.append((kind, kw.get("mac"))))
    clock = {"now": datetime(2026, 1, 1, tzinfo=timezone.utc), "calls": 0}
    monkeypatch.setattr(alerts, "_utcnow", lambda: clock["now"])
    monkeypatch.setattr(alerts, "run_snapshot_pass", lambda: None)
    monkeypatch.setattr(alerts, "send_daily_summary", lambda: None)
    monkeypatch.setattr(alerts, "check_stale_reservation_alerts", lambda cur: None)
    monkeypatch.setitem(alerts.__dict__, "__kea_is_up", lambda **k: True)
    monkeypatch.setitem(alerts.__dict__, "__kea_command", lambda *a, **k: {"result": 1})
    monkeypatch.setitem(alerts.__dict__, "__get_active_kea_server", lambda: None)
    monkeypatch.setitem(alerts.__dict__, "__check_config_drift", list)
    import time as _time

    class Stop(BaseException):
        pass

    def fake_sleep(seconds):
        clock["calls"] += 1
        cycle, first = divmod(clock["calls"] - 1, 6)  # six sleeps of five seconds lead into each cycle's work
        clock["now"] += timedelta(seconds=seconds)
        if first:
            return
        if cycle >= len(steps):
            raise Stop
        for step in (steps[cycle] or "").split("+"):
            if step == "lease":
                yes_world.lease(mac=NEW_HEX, ip=NEW_IP)
            elif step == "down":
                yes_world.go_down()
            elif step == "up":
                yes_world.come_back()

    monkeypatch.setattr(_time, "sleep", fake_sleep)
    with pytest.raises(Stop):
        alerts.check_alerts()
    return alerts_sent, events


def _device_rows(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM devices WHERE mac=%s", (NEW_MAC,))
        found = cur.fetchone()["n"]
    db.commit()
    return found


class TestAnUnreadableCycleDoesNotMarkADeviceSeen:
    NEW = [("new_device", NEW_MAC)]
    FIRST_SEEN = [("device.first_seen", NEW_MAC)]

    def test_a_device_first_seen_in_an_unreadable_cycle_is_announced_by_the_first_readable_one(
        self, db, yes_world, monkeypatch
    ):
        sent, events = run_cycles(monkeypatch, yes_world, [None, "lease+down", "up"])
        assert [a for a in sent if a[0] == "new_device"] == self.NEW
        assert [e for e in events if e[0] == "device.first_seen"] == self.FIRST_SEEN

    def test_two_unreadable_cycles_then_a_readable_one_announce_it_once(self, db, yes_world, monkeypatch):
        sent, events = run_cycles(monkeypatch, yes_world, [None, "lease+down", "down", "up"])
        assert [a for a in sent if a[0] == "new_device"] == self.NEW
        assert [e for e in events if e[0] == "device.first_seen"] == self.FIRST_SEEN

    def test_a_readable_cycle_alone_announces_it_once_as_before(self, db, yes_world, monkeypatch):
        sent, events = run_cycles(monkeypatch, yes_world, [None, "lease", None])
        assert [a for a in sent if a[0] == "new_device"] == self.NEW
        assert [e for e in events if e[0] == "device.first_seen"] == self.FIRST_SEEN

    def test_nothing_is_announced_while_the_reservations_cannot_be_read_and_the_device_is_not_stored(
        self, db, yes_world, monkeypatch
    ):
        sent, events = run_cycles(monkeypatch, yes_world, [None, "lease+down", "down"])
        assert [a for a in sent if a[0] in ("new_device", "new_lease", "new_reserved_lease")] == []
        assert [e for e in events if e[0] == "device.first_seen"] == []
        assert _device_rows(db) == 0, (
            "the devices table is what a restart seeds `known_macs` from: not written from a cycle that could not tell"
        )

    def test_it_is_never_announced_twice(self, db, yes_world, monkeypatch):
        sent, _events = run_cycles(monkeypatch, yes_world, [None, "lease+down", "up", None, None])
        assert [a for a in sent if a[0] == "new_device"] == self.NEW
        assert [a for a in sent if a[0] == "new_lease"] == [("new_lease", NEW_MAC)]


class TestTheSnapshotIsNotStoredHalfRead:
    @staticmethod
    def _count(db):
        db.commit()
        with db.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM lease_history")
            found = cur.fetchone()["n"]
        db.commit()
        return found

    def _arm(self, monkeypatch):
        from jen.services import alerts

        monkeypatch.setitem(alerts.__dict__, "__kea_command", lambda *a, **k: {"result": 1})
        monkeypatch.setitem(alerts.__dict__, "__get_active_kea_server", lambda: None)
        return alerts

    def test_a_pass_that_cannot_read_the_reservations_stores_nothing_and_the_next_one_does(
        self, db, yes_world, monkeypatch, caplog
    ):
        alerts = self._arm(monkeypatch)
        yes_world.lease(mac=NEW_HEX, ip=NEW_IP)
        before = self._count(db)
        yes_world.go_down()
        with caplog.at_level("WARNING"):
            alerts.take_lease_snapshot()
        assert self._count(db) == before, "no row of a half-read pass"
        assert len([r for r in caplog.records if "lease snapshot skipped" in r.getMessage()]) == 1
        yes_world.come_back()
        alerts.take_lease_snapshot()
        assert self._count(db) > before


def _sweeps():
    """`sweep` calls that are a minute apart (a sweep resolves what it did not see in THIS second: two in one second would prove nothing)."""
    from jen.services import client_problems

    clock = {"now": client_problems._now()}

    def sweep():
        clock["now"] += timedelta(minutes=1)
        return client_problems.sweep(now=clock["now"], servers=[])

    return sweep


class TestTheProblemsSweepKeepsWhatItCannotJudge:
    HELD_IP = f"{EAST_NET}.50"  # the file's reservation of CFG_MAC

    @staticmethod
    def _row(db):
        db.commit()
        with db.cursor() as cur:
            cur.execute(
                "SELECT first_seen, resolved_at FROM client_problems WHERE kind='reservation-held' AND mac=%s",
                (CFG_MAC,),
            )
            rows = cur.fetchall()
        db.commit()
        return rows

    def test_an_unreadable_pass_resolves_nothing_and_the_problem_keeps_its_first_seen(self, db, yes_world):
        sweep = _sweeps()
        with db.cursor() as cur:
            cur.execute("DELETE FROM client_problems WHERE kind='reservation-held'")
        db.commit()
        yes_world.lease(mac="AABBCC680055", ip=self.HELD_IP)
        sweep()
        opened = self._row(db)
        assert len(opened) == 1 and opened[0]["resolved_at"] is None, (
            "the file's reservation is held by another client: a problem"
        )
        yes_world.go_down()
        summary = sweep()
        assert self._row(db) == opened, "an unreadable pass leaves it open, with its first_seen"
        assert summary["errors"] == []
        yes_world.come_back()
        sweep()
        assert self._row(db) == opened, "and the next readable pass finds it still there: one problem, not two"

    def test_a_readable_pass_still_resolves_what_is_gone(self, db, yes_world):
        sweep = _sweeps()
        with db.cursor() as cur:
            cur.execute("DELETE FROM client_problems WHERE kind='reservation-held'")
        db.commit()
        yes_world.lease(mac="AABBCC680055", ip=self.HELD_IP)
        sweep()
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease4 WHERE address=INET_ATON(%s)", (self.HELD_IP,))
        db.commit()
        sweep()
        rows = self._row(db)
        assert len(rows) == 1 and rows[0]["resolved_at"] is not None

    def test_the_age_rule_does_not_close_it_on_an_unreadable_pass_either(self, db, yes_world):
        sweep = _sweeps()
        with db.cursor() as cur:
            cur.execute("DELETE FROM client_problems WHERE kind='reservation-held'")
        db.commit()
        yes_world.lease(mac="AABBCC680055", ip=self.HELD_IP)
        sweep()
        with db.cursor() as cur:
            cur.execute(
                "UPDATE client_problems SET last_seen=DATE_SUB(NOW(), INTERVAL 3 DAY) WHERE kind='reservation-held'"
            )
        db.commit()
        yes_world.go_down()
        sweep()
        assert self._row(db)[0]["resolved_at"] is None


class TestRestAndTheDnsTabSaySo:
    def test_the_rest_timeline_says_incomplete_with_the_stores_sentence(self, client, yes_world, api_keys):
        yes_world.go_down()
        body = client.get(f"/api/v1/timeline/{CFG_MAC}", headers=api_keys[0]).get_json()
        assert body["reservation"] is None
        assert body["incomplete"] is True and "did not answer" in body["warning"]

    def test_the_rest_timeline_has_neither_field_when_the_reservations_were_read(self, client, yes_world, api_keys):
        body = client.get(f"/api/v1/timeline/{CFG_MAC}", headers=api_keys[0]).get_json()
        assert "incomplete" not in body and "warning" not in body

    def test_the_dns_tab_says_so_where_the_records_would_be(self, logged_in_client, yes_world):
        yes_world.lease(mac=NEW_HEX, ip=NEW_IP)  # a client Jen finds by its lease while the reservations cannot be read
        yes_world.go_down()
        page = logged_in_client.get(f"/client?q={NEW_MAC}&tab=dns").get_data(as_text=True)
        assert 'id="client-dns-reservations-unread"' in page and "did not answer" in page

    def test_the_dns_tab_is_quiet_when_the_reservations_were_read(self, logged_in_client, yes_world):
        yes_world.lease(mac=NEW_HEX, ip=NEW_IP)
        page = logged_in_client.get(f"/client?q={NEW_MAC}&tab=dns").get_data(as_text=True)
        assert "client-dns-reservations-unread" not in page


class TestTheStarterNamesItsMysqlBackend:
    DB = {"host": "10.0.0.5", "user": "kea", "password": "x", "name": "kea"}
    SOCKET = {"scheme": "http", "address": "127.0.0.1", "port": 8000, "user": "u", "password": "p", "tls": None}

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    @pytest.mark.parametrize("api_socket", [None, SOCKET])
    def test_every_variant_lists_the_hook_exactly_when_a_database_is_named(self, service, api_socket):
        subnets = {1: {"name": "LAN", "cidr": "10.0.0.0/24"}}
        for lease_db, expected in ((self.DB, 1), ({"host": ""}, 0), ({}, 0)):
            config = kea_authoring.build_new_kea_config(
                service, ["eth0"], lease_db, "/run/kea/s.sock", subnets, api_socket=api_socket
            )
            (section,) = config.values()
            libraries = [h["library"] for h in section["hooks-libraries"]]
            assert libraries.count("libdhcp_mysql.so") == expected, (service, lease_db, libraries)
            if expected:
                assert section["lease-database"]["type"] == "mysql"
                assert all("/" in lib for lib in libraries if lib != "libdhcp_mysql.so"), (
                    "the two command hooks keep their full path"
                )
            else:
                assert section["lease-database"]["type"] == "memfile"

    def test_the_page_says_a_passed_test_does_not_start_kea(self, logged_in_client, monkeypatch):
        server = {"id": 1, "name": "s1", "ssh_host": "10.0.0.5", "api_url": "http://10.0.0.5:8004"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "LAN", "cidr": "192.168.1.0/24"}})
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        monkeypatch.setattr(extensions, "KEA_API_URL", "http://10.0.0.5:8004")
        import jen.services.kea6 as kea6_module

        monkeypatch.setattr(
            kea6_module, "_connect_ssh", lambda s: FakeSSHClient([("", ""), ("", ""), ("", ""), ("", "")])
        )
        body = logged_in_client.get("/settings/infrastructure/author-kea/dhcp4").get_data(as_text=True)
        assert "A passed test does not start Kea: after applying, check that the service is running." in body


class TestTheScheduleStatusFits:
    def test_a_cut_status_is_255_characters_and_ends_in_an_ellipsis(self):
        assert dbexport._cut_status("x" * 255) == "x" * 255
        cut = dbexport._cut_status("y" * 400)
        assert len(cut) == 255 and cut.endswith("…") and cut[:254] == "y" * 254

    def test_a_scheduled_backup_whose_kea_part_fails_with_a_long_sentence_records_the_failure(
        self, db, monkeypatch, tmp_path
    ):
        monkeypatch.setattr(dbexport, "BACKUP_DIR", str(tmp_path))

        def boom(_f):
            raise RuntimeError("z" * 400)

        monkeypatch.setattr(dbexport, "write_kea_backup", boom)
        with db.cursor() as cur:
            cur.execute(
                "REPLACE INTO backup_schedule (id, enabled, frequency, hour, keep_count, include_jen, include_kea, last_status) "
                "VALUES (1, 1, 'daily', 3, 7, 0, 1, 'the old success')"
            )
        db.commit()
        dbexport.run_scheduled_backup()
        db.commit()
        with db.cursor() as cur:
            cur.execute("SELECT last_status FROM backup_schedule WHERE id=1")
            status = cur.fetchone()["last_status"]
        assert status != "the old success" and "FAILED" in status
        assert len(status) == 255 and status.endswith("…")


class TestTheKeaPartIsNamedForWhatItHolds:
    API_LABEL = "Kea reservations (IPv4, asked of Kea)"

    def test_the_label_has_one_source(self, monkeypatch):
        monkeypatch.setattr(kea_store, "export_kind", lambda: kea_store.EXPORT_API)
        assert dbexport.kea_backup_label() == self.API_LABEL
        monkeypatch.setattr(kea_store, "export_kind", lambda: kea_store.EXPORT_TABLES)
        assert dbexport.kea_backup_label() == dbexport.KEA_BACKUP_LABEL

    def test_a_kea_that_cannot_be_asked_does_not_stop_the_label(self, monkeypatch):
        def silent():
            raise kea_store.StoreUnavailable("Kea did not answer")

        monkeypatch.setattr(kea_store, "export_kind", silent)
        assert dbexport.kea_backup_label() == dbexport.KEA_BACKUP_LABEL

    @pytest.mark.parametrize("tab", ["backups", "schedule"])
    def test_the_tabs_name_the_file_and_no_database(self, logged_in_client, monkeypatch, tab):
        monkeypatch.setattr(kea_store, "export_kind", lambda: kea_store.EXPORT_API)
        monkeypatch.setattr(extensions, "KEA_DB_NAME", "q270a_unused_db")
        page = logged_in_client.get(f"/settings/databases?tab={tab}").get_data(as_text=True)
        assert self.API_LABEL in page
        (line,) = [ln for ln in page.splitlines() if self.API_LABEL in ln]
        assert "q270a_unused_db" not in line
        assert not re.search(r"Kea reservations \(IPv4 and IPv6\)</span> \(", page)

    def test_the_tabs_keep_the_database_where_the_part_is_its_tables(self, logged_in_client, monkeypatch):
        monkeypatch.setattr(kea_store, "export_kind", lambda: kea_store.EXPORT_TABLES)
        page = logged_in_client.get("/settings/databases?tab=backups").get_data(as_text=True)
        assert "Kea reservations (IPv4 and IPv6)</span> (" in page

    def test_the_flash_uses_the_same_label(self, logged_in_client, monkeypatch):
        monkeypatch.setattr(kea_store, "export_kind", lambda: kea_store.EXPORT_API)

        def refused(_f):
            raise kea_store.StoreUnavailable("Kea did not answer")

        monkeypatch.setattr(dbexport, "write_kea_backup", refused)
        logged_in_client.post("/database/backup/now", data={"include": "kea"})
        with logged_in_client.session_transaction() as sess:
            flashed = " ".join(m for _c, m in sess.get("_flashes", []))
        assert f"{self.API_LABEL} backup failed" in flashed and "IPv4 and IPv6" not in flashed

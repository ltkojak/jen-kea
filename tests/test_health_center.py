"""
tests/test_health_center.py
───────────────────────────
v5.12.0 — the Health Center. Step 1 covers the check engine
(jen/services/health.py), kea.server_clock_offset, and the _endpoint_for
d2 branch. The page/route/nav/alert tests live further down (step 2/3).
"""

import http.server
import json
import threading
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

import pytest

from jen import extensions
from jen.services import health, scheduler
from jen.services import kea as kea_svc

# ── shared ctx builders ────────────────────────────────────────────────────


def _status(name="kea-a", up=True, ha_state=None, sid=1, role="primary"):
    return {"server": {"id": sid, "name": name, "role": role}, "up": up, "ha_state": ha_state, "version": "2.6.1"}


def _ctx(**over):
    base = {
        "server_status": [_status()],
        "active_server": {"id": 1, "name": "kea-a"},
        "dhcp4_config": {"subnet4": [], "hooks-libraries": []},
        "subnet_filter": lambda _sid: True,
    }
    base.update(over)
    return base


# ── kea_reachable ──────────────────────────────────────────────────────────


class TestKeaReachable:
    def test_all_up(self):
        c = health._kea_reachable(_ctx(server_status=[_status("kea-a"), _status("kea-b", sid=2)]))
        assert c.status == "ok" and "2/2" in c.detail

    def test_one_down(self):
        c = health._kea_reachable(_ctx(server_status=[_status("kea-a"), _status("kea-b", up=False, sid=2)]))
        assert c.status == "fail" and "kea-b" in c.detail

    def test_all_down(self):
        c = health._kea_reachable(_ctx(server_status=[_status(up=False)]))
        assert c.status == "fail"

    def test_no_status_at_all(self):
        c = health._kea_reachable(_ctx(server_status=[]))
        assert c.status == "fail"


# ── kea_version_supported ──────────────────────────────────────────────────


class TestKeaVersion:
    def test_ca_mode_kea_30_warns(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        st = _status()
        st["version"] = "3.0.0"
        c = health._kea_version_supported(_ctx(server_status=[st]))
        assert c.status == "warn" and "deprecated" in c.detail

    def test_ca_mode_kea_32_fails(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        st = _status()
        st["version"] = "3.2.1"
        c = health._kea_version_supported(_ctx(server_status=[st]))
        assert c.status == "fail" and "removed" in c.detail

    def test_ca_mode_kea_26_ok(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        c = health._kea_version_supported(_ctx())
        assert c.status == "ok"

    def test_direct_mode_old_kea_fails(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        st = _status()
        st["version"] = "2.6.1"
        c = health._kea_version_supported(_ctx(server_status=[st]))
        assert c.status == "fail" and "2.7.2" in c.detail

    def test_no_version_skips(self):
        st = _status()
        st["version"] = ""
        c = health._kea_version_supported(_ctx(server_status=[st]))
        assert c.status == "skip"


# ── kea_ha_state ───────────────────────────────────────────────────────────


class TestKeaHaState:
    def test_non_ha_skips(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1}])
        c = health._kea_ha_state(_ctx())
        assert c.status == "skip"

    def test_healthy_pair_ok(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1}, {"id": 2}])
        monkeypatch.setattr(extensions, "cfg", _FakeCfg({"kea": {"ha_mode": "hot-standby"}}))
        ss = [_status("kea-a", ha_state="hot-standby"), _status("kea-b", sid=2, ha_state="hot-standby")]
        c = health._kea_ha_state(_ctx(server_status=ss))
        assert c.status == "ok"

    def test_partner_down_warns(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1}, {"id": 2}])
        monkeypatch.setattr(extensions, "cfg", _FakeCfg({"kea": {"ha_mode": "hot-standby"}}))
        ss = [_status("kea-a", ha_state="partner-down"), _status("kea-b", sid=2, ha_state=None, up=False)]
        c = health._kea_ha_state(_ctx(server_status=ss))
        assert c.status == "warn" and "partner-down" in c.detail

    def test_terminated_fails(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1}, {"id": 2}])
        monkeypatch.setattr(extensions, "cfg", _FakeCfg({"kea": {"ha_mode": "hot-standby"}}))
        ss = [_status("kea-a", ha_state="terminated"), _status("kea-b", sid=2, ha_state="hot-standby")]
        c = health._kea_ha_state(_ctx(server_status=ss))
        assert c.status == "fail" and "kea-a" in c.detail


# ── kea_hooks ──────────────────────────────────────────────────────────────


class TestKeaHooks:
    def _cfg(self, libs):
        return {"hooks-libraries": [{"library": f"/usr/lib/kea/hooks/{n}"} for n in libs]}

    def test_all_present_ok(self):
        c = health._kea_hooks(_ctx(dhcp4_config=self._cfg(["libdhcp_host_cmds.so", "libdhcp_lease_cmds.so"])))
        assert c.status == "ok"

    def test_lease_cmds_is_not_required(self):
        """v5.67.0-beta.10 (Q122) — no lease4-*/lease6-* command is sent anywhere; leases are read from Kea's database."""
        c = health._kea_hooks(_ctx(dhcp4_config=self._cfg(["libdhcp_host_cmds.so"])))
        assert c.status == "ok", c.detail

    def test_missing_host_cmds_fails_naming_it(self):
        c = health._kea_hooks(_ctx(dhcp4_config=self._cfg(["libdhcp_lease_cmds.so"])))
        assert c.status == "fail" and "libdhcp_host_cmds.so" in c.detail

    def test_no_config_skips(self):
        c = health._kea_hooks(_ctx(dhcp4_config=None))
        assert c.status == "skip"

    def test_ha_hook_required_when_ha(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1}, {"id": 2}])
        monkeypatch.setattr(extensions, "cfg", _FakeCfg({"kea": {"ha_mode": "hot-standby"}}))
        c = health._kea_hooks(_ctx(dhcp4_config=self._cfg(["libdhcp_host_cmds.so", "libdhcp_lease_cmds.so"])))
        assert c.status == "fail" and "libdhcp_ha.so" in c.detail


# ── kea_time_sync ──────────────────────────────────────────────────────────


class TestKeaTimeSync:
    def test_no_header_skips(self, monkeypatch):
        monkeypatch.setattr("jen.services.kea.server_clock_offset", lambda *a, **kw: None)
        c = health._kea_time_sync(_ctx())
        assert c.status == "skip"

    def test_small_offset_ok(self, monkeypatch):
        monkeypatch.setattr("jen.services.kea.server_clock_offset", lambda *a, **kw: 4.0)
        c = health._kea_time_sync(_ctx())
        assert c.status == "ok"

    def test_medium_offset_warns(self, monkeypatch):
        monkeypatch.setattr("jen.services.kea.server_clock_offset", lambda *a, **kw: -75.0)
        c = health._kea_time_sync(_ctx())
        assert c.status == "warn" and "behind" in c.detail

    def test_large_offset_fails(self, monkeypatch):
        monkeypatch.setattr("jen.services.kea.server_clock_offset", lambda *a, **kw: 900.0)
        c = health._kea_time_sync(_ctx())
        assert c.status == "fail"


# ── kea_config_drift ───────────────────────────────────────────────────────


class TestKeaConfigDrift:
    def test_no_drift_ok(self, monkeypatch):
        monkeypatch.setattr("jen.services.config_drift.check_config_drift", lambda **kw: [])
        c = health._kea_config_drift(_ctx())
        assert c.status == "ok"

    def test_drift_warns(self, monkeypatch):
        monkeypatch.setattr(
            "jen.services.config_drift.check_config_drift",
            lambda **kw: [{"message": "subnet 3 disagrees", "subnet_id": 3}],
        )
        c = health._kea_config_drift(_ctx())
        assert c.status == "warn" and "subnet 3 disagrees" in c.detail


# ── kea_write_gate ─────────────────────────────────────────────────────────


class TestTheWriteGateRow:
    """Q219 BI5 b (AD-Q1): Health reads the gate the card, the Servers badge and the bundle already read. `warn` names every Live API server whose gate is closed with the sentence BY THE READER'S ROLE;
    `ok` only when every Live API server's gate is open; `skip` when none is on Live API."""

    def _gate(self, monkeypatch, servers, closed, *, superadmin):
        from types import SimpleNamespace

        from jen.services import capabilities as caps
        from jen.services import kea_api_config as api

        monkeypatch.setattr(extensions, "KEA_SERVERS", servers)
        monkeypatch.setattr("flask.has_request_context", lambda: True)
        monkeypatch.setattr(
            "flask_login.current_user", SimpleNamespace(is_authenticated=True, is_superadmin=superadmin)
        )
        monkeypatch.setattr(api, "stored_probe", lambda sid: {"at": "x", "config_api": True})
        monkeypatch.setattr(
            api,
            "probe_gate",
            lambda server, source="jen": (
                "the daemon's account (_kea) may not write its file" if server["id"] in closed else ""
            ),
        )
        monkeypatch.setattr(caps, "_age_days", lambda *a, **k: 0, raising=False)
        return health._kea_write_gate(_ctx())

    SERVERS = [
        {"id": 1, "name": "kea-a", "api_url": "http://a", "config_transport": "api"},
        {"id": 2, "name": "kea-b", "api_url": "http://b", "config_transport": "api"},
        {"id": 3, "name": "kea-c", "api_url": "http://c", "config_transport": "off"},
    ]

    def test_every_gate_open_is_ok(self, monkeypatch):
        c = self._gate(monkeypatch, self.SERVERS, closed=(), superadmin=True)
        assert c.id == "kea_write_gate" and c.status == "ok" and "2 Live API" in c.detail

    def test_a_closed_gate_warns_and_names_the_server_with_a_superadmins_words(self, monkeypatch):
        c = self._gate(monkeypatch, self.SERVERS, closed=(2,), superadmin=True)
        assert c.status == "warn" and "kea-b" in c.detail and "kea-a" not in c.detail
        assert "_kea" in c.detail, c.detail

    @pytest.mark.parametrize("superadmin", [False])
    def test_an_admin_or_a_viewer_reads_the_mode_sentence_and_no_host_fact(self, monkeypatch, superadmin):
        c = self._gate(monkeypatch, self.SERVERS, closed=(1, 2), superadmin=superadmin)
        assert c.status == "warn" and "kea-a" in c.detail and "kea-b" in c.detail
        assert "_kea" not in c.detail and "a superadmin has read its Write mode card" in c.detail

    def test_no_server_on_live_api_is_a_skip(self, monkeypatch):
        c = self._gate(monkeypatch, [self.SERVERS[2]], closed=(), superadmin=True)
        assert c.status == "skip"

    def test_the_check_is_registered_in_the_kea_group(self):
        assert health._CHECK_META["kea_write_gate"][1] == "kea" and "kea_write_gate" in health.CHECK_IDS


# ── kea_subnets_declared ───────────────────────────────────────────────────


class TestKeaSubnetsDeclared:
    def test_all_named_ok(self, monkeypatch):
        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "LAN"}, 2: {"name": "IoT"}})
        cfg = {"subnet4": [{"id": 1}, {"id": 2}]}
        c = health._kea_subnets_declared(_ctx(dhcp4_config=cfg))
        assert c.status == "ok"

    def test_undeclared_kea_subnet_warns(self, monkeypatch):
        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "LAN"}})
        cfg = {"subnet4": [{"id": 1}, {"id": 9}]}
        c = health._kea_subnets_declared(_ctx(dhcp4_config=cfg))
        assert c.status == "warn" and "9" in c.detail

    def test_counts_a_subnet_nested_in_a_shared_network(self, monkeypatch):
        # v5.15.0 — id 70 lives in Dhcp4.shared-networks; before it was
        # wrongly reported as orphaned (declared in Jen, absent in Kea).
        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "LAN"}, 70: {"name": "Guest"}})
        cfg = {"subnet4": [{"id": 1}], "shared-networks": [{"name": "g", "subnet4": [{"id": 70}]}]}
        c = health._kea_subnets_declared(_ctx(dhcp4_config=cfg))
        assert c.status == "ok"

    def test_orphaned_jen_subnet_warns(self, monkeypatch):
        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "LAN"}, 7: {"name": "Old"}})
        cfg = {"subnet4": [{"id": 1}]}
        c = health._kea_subnets_declared(_ctx(dhcp4_config=cfg))
        assert c.status == "warn" and "7" in c.detail


class TestConfigDoctorCheck:
    """v5.40.0 (Q41) — the Health twin of jen/services/config_doctor.py.
    The check function itself reads hosts/HA from the real DB/Kea
    (_doctor_hosts / _doctor_ha_configs) rather than from ctx like most
    other checks, since config_doctor.diagnose() needs the reservation
    rows and (for HA) a second server's config that the shared health
    ctx doesn't otherwise carry — monkeypatched here to isolate the
    severity-selection logic from the two DB-backed tests below."""

    def test_skips_without_config(self):
        c = health._config_doctor(_ctx(dhcp4_config=None))
        assert c.status == "skip"

    def test_ok_when_no_findings(self, monkeypatch):
        monkeypatch.setattr(health, "_doctor_hosts", list)
        monkeypatch.setattr(health, "_doctor_ha_configs", lambda: None)
        cfg = {"subnet4": [{"id": 1, "subnet": "10.0.0.0/24", "pools": [{"pool": "10.0.0.10 - 10.0.0.50"}]}]}
        c = health._config_doctor(_ctx(dhcp4_config=cfg))
        assert c.status == "ok"

    def test_warn_when_only_warn_findings(self, monkeypatch):
        monkeypatch.setattr(health, "_doctor_hosts", list)
        monkeypatch.setattr(health, "_doctor_ha_configs", lambda: None)
        cfg = {"subnet4": [{"id": 1, "subnet": "10.0.0.0/24", "reservation-mode": "out-of-pool"}]}
        c = health._config_doctor(_ctx(dhcp4_config=cfg))
        assert c.status == "warn"
        # Q248 (V28): the page is carried as a link, never printed in the sentence
        assert c.link == "/tools/doctor" and c.link_label == "Open Doctor" and "/tools/doctor" not in c.detail

    def test_fail_when_any_fail_finding(self, monkeypatch):
        monkeypatch.setattr(health, "_doctor_hosts", list)
        monkeypatch.setattr(health, "_doctor_ha_configs", lambda: None)
        cfg = {
            "subnet4": [
                {
                    "id": 1,
                    "subnet": "10.0.0.0/24",
                    "pools": [{"pool": "10.0.0.10 - 10.0.0.50"}, {"pool": "10.0.0.40 - 10.0.0.60"}],
                }
            ]
        }
        c = health._config_doctor(_ctx(dhcp4_config=cfg))
        assert c.status == "fail"

    def test_doctor_hosts_reads_the_real_table(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM hosts")
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX('AABBCCDDEE01'), 0, 1, INET_ATON('10.0.0.20'), 'test')"
            )
        db.commit()
        rows = health._doctor_hosts()
        assert any(r["ip"] == "10.0.0.20" and r["subnet_id"] == 1 for r in rows)


class TestPacketHealthCheck:
    """Q42 — reads server_stats directly off the real DB (like
    _doctor_hosts above), not from ctx: the snapshots come from
    alerts.take_server_stats_snapshot, not the shared health ctx."""

    def _insert(self, db, server_id, minutes_ago, stats):
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO server_stats (server_id, snapshot_time, stats) "
                "VALUES (%s, DATE_SUB(NOW(), INTERVAL %s MINUTE), %s)",
                (server_id, minutes_ago, json.dumps(stats)),
            )
        db.commit()

    def test_skips_with_no_rows(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM server_stats")
        db.commit()
        c = health._packet_health(_ctx())
        assert c.status == "skip"

    def test_skips_with_only_one_snapshot(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM server_stats")
        db.commit()
        self._insert(db, 1, 30, {"pkt4-received": 100})
        c = health._packet_health(_ctx())
        assert c.status == "skip"

    def test_ok_when_clean(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM server_stats")
        db.commit()
        self._insert(db, 1, 30, {"pkt4-received": 100, "pkt4-ack-sent": 90})
        self._insert(db, 1, 0, {"pkt4-received": 200, "pkt4-ack-sent": 180})
        c = health._packet_health(_ctx())
        assert c.status == "ok"

    def test_fail_when_drops_high(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM server_stats")
        db.commit()
        self._insert(db, 1, 30, {"pkt4-received": 100, "pkt4-receive-drop": 0})
        self._insert(db, 1, 0, {"pkt4-received": 200, "pkt4-receive-drop": 50})
        c = health._packet_health(_ctx())
        assert c.status == "fail"
        # (Q267, BP28) the name of server 1 as Health itself reads it now. This asserted "Test Kea", the name conftest gives the server;
        # a test file that ran before this one and re-derived the config globals left "Kea Server 1" (the fallback of `jen/config.py`),
        # so the test passed or failed by the order of the files. What it holds is that the detail names the server.
        assert c.detail.startswith(health._server_name_by_id(1) + ": ")

    def test_ok_with_no_traffic_note(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM server_stats")
        db.commit()
        self._insert(db, 1, 30, {"pkt4-received": 0})
        self._insert(db, 1, 0, {"pkt4-received": 0})
        c = health._packet_health(_ctx())
        assert c.status == "ok"
        assert "no traffic" in c.detail

    def test_doctor_ha_configs_none_when_not_ha(self, monkeypatch):
        monkeypatch.setattr(health, "_ha_configured", lambda: False)
        assert health._doctor_ha_configs() is None


# ── capacity ───────────────────────────────────────────────────────────────


class TestPoolUtilization:
    def _seed(self, db, rows):
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease_history")
            for sid, active, size, mins_ago in rows:
                cur.execute(
                    "INSERT INTO lease_history (subnet_id, active_leases, pool_used, pool_size, snapshot_time) "
                    "VALUES (%s, %s, %s, %s, DATE_SUB(NOW(), INTERVAL %s MINUTE))",
                    (sid, active, active, size, mins_ago),
                )
        db.commit()

    def test_no_rows_skips(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease_history")
        db.commit()
        c = health._pool_utilization(_ctx())
        assert c.status == "skip"

    def test_below_threshold_ok(self, db):
        self._seed(db, [(1, 10, 100, 5)])
        c = health._pool_utilization(_ctx())
        assert c.status == "ok"

    def test_over_threshold_warns(self, db):
        self._seed(db, [(1, 85, 100, 5)])
        c = health._pool_utilization(_ctx())
        assert c.status == "warn"

    def test_near_exhaustion_fails(self, db):
        self._seed(db, [(1, 98, 100, 5)])
        c = health._pool_utilization(_ctx())
        assert c.status == "fail"

    def test_near_exhaustion_is_the_alerts_own_definition_free_addresses_not_a_flat_95_percent(self, db):
        """v5.69.0-beta.3 (Q172, item 10; DEF-002): `pool_exhaustion_free` addresses or fewer left is exhaustion - five of a small pool, not 95 % of a large one."""
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("pool_exhaustion_free", "5")
        _invalidate_settings_cache()
        self._seed(db, [(1, 15, 20, 5)])  # 75 %, five free: exhausted
        assert health._pool_utilization(_ctx()).status == "fail"
        self._seed(db, [(1, 9600, 10000, 5)])  # 96 %, four hundred free: over the utilization threshold, not exhausted
        c = health._pool_utilization(_ctx())
        assert c.status == "warn" and "near exhaustion" not in c.detail
        set_global_setting("pool_exhaustion_free", "500")
        _invalidate_settings_cache()
        assert health._pool_utilization(_ctx()).status == "fail", "the setting is the alert's own"

    def test_restricted_viewer_only_sees_own(self, db):
        self._seed(db, [(1, 98, 100, 5), (2, 10, 100, 5)])
        c = health._pool_utilization(_ctx(subnet_filter=lambda sid: sid == 2))
        assert c.status == "ok"  # subnet 1 (the hot one) filtered out


class TestPoolExhaustionForecast:
    """v5.36.0 (Q35)."""

    def _seed_days(self, db, sid, peaks, pool_size=254):
        """One snapshot per day, oldest first, ending yesterday."""
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease_history WHERE subnet_id=%s", (sid,))
            for i, peak in enumerate(peaks):
                days_ago = len(peaks) - i
                cur.execute(
                    "INSERT INTO lease_history (subnet_id, active_leases, pool_used, pool_size, snapshot_time) "
                    "VALUES (%s, %s, %s, %s, DATE_SUB(NOW(), INTERVAL %s DAY))",
                    (sid, peak, peak, pool_size, days_ago),
                )
        db.commit()

    def _clear(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease_history")
        db.commit()

    def test_no_rows_skips(self, db):
        self._clear(db)
        c = health._pool_exhaustion_forecast(_ctx())
        assert c.status == "skip" and c.id == "pool_exhaustion_forecast" and c.group == "capacity"

    def test_too_little_history_skips_and_counts_days(self, db):
        self._clear(db)
        self._seed_days(db, 1, [10, 20, 30])
        c = health._pool_exhaustion_forecast(_ctx())
        assert c.status == "skip" and "3 so far" in c.detail

    def test_flat_pool_is_ok(self, db):
        self._clear(db)
        self._seed_days(db, 1, [50] * 10)
        c = health._pool_exhaustion_forecast(_ctx())
        assert c.status == "ok" and "none reach 90%" in c.detail

    def test_slow_rise_warns(self, db):
        self._clear(db)
        # +4/day from 100 on a 254 pool: 90% (228.6) in ~23 days after today
        self._seed_days(db, 1, [100 + 4 * i for i in range(10)])
        c = health._pool_exhaustion_forecast(_ctx())
        assert c.status == "warn" and "90% in ~" in c.detail

    def test_fast_rise_fails(self, db):
        self._clear(db)
        self._seed_days(db, 1, [100 + 12 * i for i in range(10)])
        c = health._pool_exhaustion_forecast(_ctx())
        assert c.status == "fail" and "imminent" in c.detail

    def test_restricted_viewer_only_sees_own(self, db):
        self._clear(db)
        self._seed_days(db, 1, [100 + 12 * i for i in range(10)])
        self._seed_days(db, 2, [50] * 10)
        c = health._pool_exhaustion_forecast(_ctx(subnet_filter=lambda sid: sid == 2))
        assert c.status == "ok"

    def test_lease_history_window_groups_by_subnet(self, db):
        self._clear(db)
        self._seed_days(db, 1, [1, 2])
        self._seed_days(db, 2, [3])
        win = health.lease_history_window()
        assert sorted(win) == [1, 2] and [r["active_leases"] for r in win[1]] == [1, 2]


class TestPoolForecastAlert:
    """v5.36.0 (Q35): once per subnet per 7 days, only within 30 days of 90 %."""

    def _rows(self, peaks, pool_size=254, today=None):
        from datetime import datetime, timedelta

        today = today or datetime(2026, 9, 15)
        return [
            {"snapshot_time": today - timedelta(days=len(peaks) - i), "pool_used": p, "pool_size": pool_size}
            for i, p in enumerate(peaks)
        ]

    def _run(self, monkeypatch, history, calls, today):
        from jen.services import alerts

        monkeypatch.setattr("jen.services.health.lease_history_window", lambda days=31: history)
        monkeypatch.setattr(alerts, "send_alert", lambda *a, **kw: calls.append(kw) or [("test", True, "")])
        alerts.check_pool_forecast_alerts(today=today)

    def test_fires_once_then_again_after_seven_days(self, db, monkeypatch):
        from datetime import date, timedelta

        from jen.models.user import set_global_setting
        from jen.services import alerts as alerts_mod

        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "LAN", "cidr": "10.0.0.0/24"}})
        set_global_setting("pool_forecast_alerted_1", "")
        calls = []
        today = date(2026, 9, 15)
        hist = {1: self._rows([100 + 8 * i for i in range(10)])}
        self._run(monkeypatch, hist, calls, today)
        assert len(calls) == 1 and calls[0]["subnet"] == "LAN" and calls[0]["subnet_id"] == 1
        assert alerts_mod.alert_delivery("pool_forecast", 1)["notified"] is True
        self._run(monkeypatch, hist, calls, today + timedelta(days=3))
        assert len(calls) == 1
        self._run(monkeypatch, hist, calls, today + timedelta(days=7))
        assert len(calls) == 2

    def test_flat_or_far_off_never_fires(self, db, monkeypatch):
        from datetime import date

        from jen.models.user import set_global_setting

        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "LAN", "cidr": "10.0.0.0/24"}})
        set_global_setting("pool_forecast_alerted_1", "")
        calls = []
        self._run(monkeypatch, {1: self._rows([50] * 10)}, calls, date(2026, 9, 15))
        self._run(monkeypatch, {1: self._rows([10 + i for i in range(10)])}, calls, date(2026, 9, 15))
        assert calls == []

    def test_alert_type_is_registered(self):
        from jen.services import alerts

        assert "pool_forecast" in alerts.DEFAULT_TEMPLATES and "pool_forecast" in alerts.ALERT_TYPE_LABELS


class TestReportsForecastCard:
    """v5.36.0 (Q35): the Reports card shows the forecast line and the
    chart gets the projection data."""

    def _seed(self, db, sid, peaks, pool_size=254):
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease_history")
            for i, peak in enumerate(peaks):
                cur.execute(
                    "INSERT INTO lease_history (subnet_id, active_leases, dynamic_leases, reserved_leases, pool_used, pool_size, snapshot_time) "
                    "VALUES (%s, %s, %s, 0, %s, %s, DATE_SUB(NOW(), INTERVAL %s DAY))",
                    (sid, peak, peak, peak, pool_size, len(peaks) - i),
                )
        db.commit()

    def test_rising_subnet_shows_days_to_ninety(self, logged_in_client, db):
        self._seed(db, 1, [100 + 8 * i for i in range(10)])
        r = logged_in_client.get("/reports?days=30")
        body = r.data.decode()
        assert r.status_code == 200
        assert "reaches 90% in ~" in body and "Peak <strong>172/254</strong>" in body
        assert "const FORECAST" in body and "Projected total (trend of daily peaks)" in body

    def test_short_history_says_so(self, logged_in_client, db):
        self._seed(db, 1, [10, 20])
        body = logged_in_client.get("/reports?days=30").data.decode()
        assert "not enough history (2 of 7 days needed)" in body

    # ── v5.67.0-beta.12 (Q124): the projection for every trend, and no struck-out legend entry ──

    def _forecast_json(self, body):
        import json
        import re

        m = re.search(r"const FORECAST = (\{.*?\});\n", body, re.S)
        assert m, "the page no longer embeds FORECAST"
        return json.loads(m.group(1))

    def test_a_falling_subnet_gets_a_projection_and_the_card_says_where_it_is_heading(self, logged_in_client, db):
        self._seed(db, 1, [200 - 9 * i for i in range(10)])  # falling ~9/day
        body = logged_in_client.get("/reports?days=30").data.decode()
        fc = self._forecast_json(body)["1"]
        assert fc["trend"] == "falling" and len(fc["projection"]) == 31 and fc["days_to_90pct"] is None
        assert "falling — about" in body and "in 30 days" in body
        assert "No projection" not in body

    def test_a_flat_subnet_says_it_is_holding(self, logged_in_client, db):
        self._seed(db, 1, [80] * 10)
        body = logged_in_client.get("/reports?days=30").data.decode()
        assert "flat — holding near 80" in body

    def test_no_history_enough_adds_no_projection_dataset_and_says_why(self, logged_in_client, db):
        self._seed(db, 1, [10, 20])
        body = logged_in_client.get("/reports?days=30").data.decode()
        assert self._forecast_json(body)["1"]["projection"] == []
        assert "No projection yet: 5 more days of history needed." in body
        # the dataset is only pushed when there IS a projection, and is never added hidden
        assert "if (proj.length) {\n            datasets.push({" in body
        assert "hidden: proj.length" not in body

    def test_the_legend_labels_are_the_new_ones_and_the_old_one_is_gone(self, logged_in_client, db):
        self._seed(db, 1, [100 + 8 * i for i in range(10)])
        body = logged_in_client.get("/reports?days=30").data.decode()
        assert "label: 'Pool used'" in body and "label: 'Reservations configured'" in body
        assert "Dynamic Leases" not in body, "dynamic_leases is no longer a capacity series (Q154)"
        assert "label: 'Projected total (trend of daily peaks)'" in body
        assert "'Projected (trend)'" not in body

    def test_a_chart_with_a_projection_carries_no_note_under_it(self, logged_in_client, db):
        self._seed(db, 1, [100 + 8 * i for i in range(10)])
        assert "chart-note" not in logged_in_client.get("/reports?days=30").data.decode()

    def test_the_tooltip_on_a_projected_point_says_projected(self, logged_in_client, db):
        self._seed(db, 1, [100 + 8 * i for i in range(10)])
        assert "Projected total:" in logged_in_client.get("/reports?days=30").data.decode()


class TestLeaseSnapshotFresh:
    def test_no_rows_skips(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease_history")
        db.commit()
        c = health._lease_snapshot_fresh(_ctx())
        assert c.status == "skip"

    def test_recent_ok(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease_history")
            cur.execute("INSERT INTO lease_history (subnet_id, snapshot_time) VALUES (1, NOW())")
        db.commit()
        c = health._lease_snapshot_fresh(_ctx())
        assert c.status == "ok"

    def test_stale_warns(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease_history")
            cur.execute(
                "INSERT INTO lease_history (subnet_id, snapshot_time) VALUES (1, DATE_SUB(NOW(), INTERVAL 180 MINUTE))"
            )
        db.commit()
        c = health._lease_snapshot_fresh(_ctx())
        assert c.status == "warn"


# ── ddns ───────────────────────────────────────────────────────────────────


class TestD2:
    def _cfg(self, enabled):
        return {"dhcp-ddns": {"enable-updates": enabled}}

    def test_skip_when_disabled(self):
        c = health._d2_reachable(_ctx(dhcp4_config=self._cfg(False)))
        assert c.status == "skip" and "disabled" in c.detail

    def test_skip_in_direct_mode(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        c = health._d2_reachable(_ctx(dhcp4_config=self._cfg(True)))
        assert c.status == "skip" and "direct" in c.detail

    def test_ok_when_d2_answers(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        monkeypatch.setattr("jen.services.kea.kea_command", lambda *a, **kw: {"result": 0, "text": "2.6.1"})
        c = health._d2_reachable(_ctx(dhcp4_config=self._cfg(True)))
        assert c.status == "ok"

    def test_warn_when_d2_silent(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        monkeypatch.setattr("jen.services.kea.kea_command", lambda *a, **kw: {"result": 1, "text": "no d2"})
        c = health._d2_reachable(_ctx(dhcp4_config=self._cfg(True)))
        assert c.status == "warn"

    def test_errors_counter_warns(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        monkeypatch.setattr(
            "jen.services.kea.kea_command",
            lambda *a, **kw: {"result": 0, "arguments": {"ncr-error": [[3, "t"]], "update-error": [[1, "t"]]}},
        )
        c = health._d2_errors(_ctx(dhcp4_config=self._cfg(True)))
        assert c.status == "warn" and "ncr-error=3" in c.detail

    def test_errors_zero_ok(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        monkeypatch.setattr(
            "jen.services.kea.kea_command",
            lambda *a, **kw: {"result": 0, "arguments": {"ncr-error": [[0, "t"]]}},
        )
        c = health._d2_errors(_ctx(dhcp4_config=self._cfg(True)))
        assert c.status == "ok"


class TestDnsReconcileCheck:
    """v5.47.0 (Q48) — must never resolve anything itself: reads the
    dns_reconcile_last setting jen/routes/ddns.py::ddns_reconcile()
    caches, same "skip until DDNS is on and a real run exists" gate
    TestD2's own tests exercise for d2_reachable/d2_errors."""

    def _cfg(self, enabled):
        return {"dhcp-ddns": {"enable-updates": enabled}}

    def test_skip_when_ddns_disabled(self):
        c = health._dns_reconcile(_ctx(dhcp4_config=self._cfg(False)))
        assert c.status == "skip" and "disabled" in c.detail

    def test_skip_when_no_run_yet(self, db):
        from jen.models.user import set_global_setting

        set_global_setting("dns_reconcile_last", "")
        c = health._dns_reconcile(_ctx(dhcp4_config=self._cfg(True)))
        assert c.status == "skip"
        assert "no reconcile run" in c.detail

    def test_ok_when_all_matched(self, db):
        from jen.models.user import set_global_setting

        set_global_setting(
            "dns_reconcile_last",
            json.dumps({"ts": datetime.now(timezone.utc).isoformat(), "total": 5, "verdicts": {"ok": 5}}),
        )
        c = health._dns_reconcile(_ctx(dhcp4_config=self._cfg(True)))
        assert c.status == "ok"
        assert "5" in c.detail

    def test_warn_when_mismatches(self, db):
        from jen.models.user import set_global_setting

        set_global_setting(
            "dns_reconcile_last",
            json.dumps(
                {"ts": datetime.now(timezone.utc).isoformat(), "total": 5, "verdicts": {"ok": 3, "wrong-ptr": 2}}
            ),
        )
        c = health._dns_reconcile(_ctx(dhcp4_config=self._cfg(True)))
        assert c.status == "warn"
        assert "2/5" in c.detail

    def test_skip_when_total_zero(self, db):
        from jen.models.user import set_global_setting

        set_global_setting(
            "dns_reconcile_last",
            json.dumps({"ts": datetime.now(timezone.utc).isoformat(), "total": 0, "verdicts": {}}),
        )
        c = health._dns_reconcile(_ctx(dhcp4_config=self._cfg(True)))
        assert c.status == "skip"

    def test_a_restricted_caller_never_sees_the_fleet_wide_summary(self, db):
        """v5.49.0-beta.6 (Q56-2) - the cached summary cannot be filtered per
        subnet, so a subnet-restricted caller gets a skip, not the counts."""
        from jen.models.user import set_global_setting

        set_global_setting(
            "dns_reconcile_last",
            json.dumps(
                {"ts": datetime.now(timezone.utc).isoformat(), "total": 4242, "verdicts": {"ok": 4200, "wrong-ptr": 42}}
            ),
        )
        scoped = health._dns_reconcile(_ctx(dhcp4_config=self._cfg(True), unrestricted=False))
        assert scoped.status == "skip" and "4242" not in scoped.detail and "mismatched" not in scoped.detail
        full = health._dns_reconcile(_ctx(dhcp4_config=self._cfg(True)))
        assert (
            "42/4,242 names mismatched" in full.detail
        )  # the unrestricted view is unchanged (Q248, V36: the count agrees and is grouped)

    def test_unparseable_summary_skips_not_raises(self, db):
        from jen.models.user import set_global_setting

        set_global_setting("dns_reconcile_last", "not-json-at-all")
        c = health._dns_reconcile(_ctx(dhcp4_config=self._cfg(True)))
        assert c.status == "skip"


# ── jen ────────────────────────────────────────────────────────────────────


class TestCertExpiry:
    @pytest.mark.parametrize(
        "days,expected",
        [(40, "ok"), (20, "warn"), (5, "fail"), (-1, "fail"), (None, "skip")],
    )
    def test_thresholds(self, monkeypatch, days, expected):
        monkeypatch.setattr(health, "cert_days_left", lambda: days)
        c = health._cert_expiry(_ctx())
        assert c.status == expected


class TestSchemaCurrent:
    def test_current_ok(self, db):
        c = health._schema_current(_ctx())
        assert c.status == "ok"

    def test_behind_fails(self, db, monkeypatch):
        monkeypatch.setattr("jen.models.migrations.latest_version", lambda: 9999)
        c = health._schema_current(_ctx())
        assert c.status == "fail" and "9999" in c.detail


class TestDbChecks:
    def test_jen_ok(self, db):
        assert health._db_jen(_ctx()).status == "ok"

    def test_kea_ok(self, db):
        assert health._db_kea(_ctx()).status == "ok"


class TestHelperInstalled:
    """v5.19.1 — three buckets against JEN_HELPER_WANT_VERSION, not two
    against JEN_HELPER_MIN_VERSION: no helper at all (legacy warn), a
    helper below WANT (new "no atomic concurrency guard" warn — this is
    the case that used to show as "ok"), and fully current."""

    def test_no_ssh_skips(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a"}])
        c = health._helper_installed(_ctx())
        assert c.status == "skip"

    def test_at_want_is_ok(self, monkeypatch):
        from jen.services import kea_host

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "10.0.0.5"}])
        monkeypatch.setattr(
            "jen.services.kea_host.helper_status", lambda: {"1": {"version": kea_host.JEN_HELPER_WANT_VERSION}}
        )
        c = health._helper_installed(_ctx())
        assert c.status == "ok"
        assert f"v{kea_host.JEN_HELPER_WANT_VERSION}" in c.detail

    def test_at_want_but_legacy_grant_still_present_warns(self, monkeypatch):
        # v5.20.0 — the helper being current doesn't mean the host is
        # hardened if the old NOPASSWD: python3 grant is still there.
        from jen.services import kea_host

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "10.0.0.5"}])
        monkeypatch.setattr(
            "jen.services.kea_host.helper_status",
            lambda: {"1": {"version": kea_host.JEN_HELPER_WANT_VERSION, "legacy_grant": True}},
        )
        c = health._helper_installed(_ctx())
        assert c.status == "warn"
        assert "legacy python3 root grant is still present" in c.detail
        assert "kea-a" in c.detail

    def test_v6_with_legacy_grant_still_present_says_not_needed_at_all(self, monkeypatch):
        """v5.66.0 (Q103) — a host already on the signed-update version doesn't need one more
        hop; the wording says so instead of implying the grant is still legitimately expected."""
        from jen.services import kea_host

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "10.0.0.5"}])
        monkeypatch.setattr(
            "jen.services.kea_host.helper_status",
            lambda: {"1": {"version": kea_host.SIGNED_UPDATE_HELPER_MIN_VERSION, "legacy_grant": True}},
        )
        c = health._helper_installed(_ctx())
        assert c.status == "warn"
        assert "legacy python3 root grant is still present" in c.detail
        assert "updates are signed and need no grant" in c.detail
        assert "needed once more to reach helper v6" not in c.detail
        assert "kea-a" in c.detail

    def test_below_v6_with_legacy_grant_still_present_says_one_more_hop(self, monkeypatch):
        """v5.66.0 (Q103) — below the signed-update version, the grant is still legitimately
        needed once more, and the wording says so rather than reading as a plain security gap."""
        from jen.services import kea_host

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "10.0.0.5"}])
        monkeypatch.setattr(
            "jen.services.kea_host.helper_status",
            lambda: {"1": {"version": kea_host.JEN_HELPER_WANT_VERSION, "legacy_grant": True}},
        )
        c = health._helper_installed(_ctx())
        assert c.status == "warn"
        assert "needed once more to reach helper v6, then never again" in c.detail
        assert "updates are signed and need no grant" not in c.detail

    def test_legacy_grant_false_or_absent_does_not_warn(self, monkeypatch):
        from jen.services import kea_host

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "10.0.0.5"}])
        monkeypatch.setattr(
            "jen.services.kea_host.helper_status",
            lambda: {"1": {"version": kea_host.JEN_HELPER_WANT_VERSION, "legacy_grant": False}},
        )
        c = health._helper_installed(_ctx())
        assert c.status == "ok"

    def test_below_want_warns_no_atomic_guard(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "10.0.0.5"}])
        monkeypatch.setattr("jen.services.kea_host.helper_status", lambda: {"1": {"version": 1}})
        c = health._helper_installed(_ctx())
        assert c.status == "warn"
        assert "no atomic concurrency guard" in c.detail
        assert "kea-a" in c.detail

    def test_missing_warns(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "10.0.0.5"}])
        monkeypatch.setattr("jen.services.kea_host.helper_status", dict)
        c = health._helper_installed(_ctx())
        assert c.status == "warn" and "kea-a" in c.detail
        assert "legacy root path" in c.detail

    def test_one_legacy_one_behind_joins_both_sentences(self, monkeypatch):
        monkeypatch.setattr(
            extensions,
            "KEA_SERVERS",
            [
                {"id": 1, "name": "kea-legacy", "ssh_host": "10.0.0.5"},
                {"id": 2, "name": "kea-old", "ssh_host": "10.0.0.6"},
            ],
        )
        monkeypatch.setattr("jen.services.kea_host.helper_status", lambda: {"2": {"version": 1}})
        c = health._helper_installed(_ctx())
        assert c.status == "warn"
        assert "kea-legacy" in c.detail and "legacy root path" in c.detail
        assert "kea-old" in c.detail and "no atomic concurrency guard" in c.detail


class TestHelperBuildOnAnIscPackagedKea:
    """v5.68.0-beta.6 (Q141) - a helper build below 10 on a Kea installed from ISC's packages cannot validate configs (its daemon binary
    is owned by the service account, which that helper refuses and reports as "not installed"); the row says so when it can tell."""

    ISC = "3.0.4 isc20260728182757 deb"

    def _go(self, monkeypatch, build, version, helper_version=7):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "10.0.0.5"}])
        monkeypatch.setattr(
            "jen.services.kea_host.helper_status", lambda: {"1": {"version": helper_version, "build": build}}
        )
        status = {**_status(), "version": version}
        return health._helper_installed(_ctx(server_status=[status]))

    def test_an_old_build_on_an_isc_kea_warns_and_names_the_fix(self, monkeypatch):
        c = self._go(monkeypatch, 7, self.ISC)
        assert c.status == "warn" and "kea-a" in c.detail
        assert "helper build < 10 on an ISC-packaged Kea cannot validate configs" in c.detail
        assert "Update helper" in c.detail

    def test_build_10_is_fine(self, monkeypatch):
        assert "cannot validate configs" not in self._go(monkeypatch, 10, self.ISC).detail

    def test_an_old_build_on_a_kea_that_is_not_isc_packaged_is_not_flagged(self, monkeypatch):
        assert "cannot validate configs" not in self._go(monkeypatch, 7, "2.4.1").detail

    def test_an_unrecorded_build_is_not_guessed_at(self, monkeypatch):
        assert "cannot validate configs" not in self._go(monkeypatch, None, self.ISC).detail


class TestBackgroundWorkers:
    def test_none_skips(self, monkeypatch):
        monkeypatch.setattr("jen.services.background.STARTED_AT", None)
        c = health._background_workers(_ctx())
        assert c.status == "skip"

    def test_set_ok(self, monkeypatch):
        """Q154: "ok" needs the workers PROVEN alive (tests/test_health_liveness.py covers every way they are not), so this stands in a live set."""
        from jen.services import background

        monkeypatch.setattr(background, "STARTED_AT", datetime.now(timezone.utc) - timedelta(hours=2))
        monkeypatch.setattr(
            background,
            "liveness",
            lambda: {
                "started_at": datetime.now(timezone.utc),
                "alert_thread": True,
                "periodic_thread": True,
                "dispatcher": True,
                "queue_depth": 0,
                "scheduler": {"exists": True, "running": True, "jobs": list(scheduler.CORE_JOB_IDS), "error": ""},
            },
        )
        c = health._background_workers(_ctx())
        assert c.status == "ok"


class TestUpdateAvailable:
    def test_always_skips_no_network(self):
        c = health._update_available(_ctx())
        assert c.status == "skip"


class TestLayoutTrusted:
    """v5.67.0-beta.7 (Q119, item d) — jen-update-root.py is root:root
    0700, so this reads its cached result rather than exec'ing it."""

    def test_no_cache_file_yet_skips(self, tmp_path, monkeypatch):
        monkeypatch.setattr(extensions, "CONTENT_DIR", str(tmp_path))
        c = health._layout_trusted(_ctx())
        assert c.status == "skip"

    def test_ok_cache_is_ok(self, tmp_path, monkeypatch):
        monkeypatch.setattr(extensions, "CONTENT_DIR", str(tmp_path))
        (tmp_path / ".layout-check-result").write_text("ok\n")
        c = health._layout_trusted(_ctx())
        assert c.status == "ok"

    def test_error_cache_is_a_fail_with_the_real_refusal_text(self, tmp_path, monkeypatch):
        monkeypatch.setattr(extensions, "CONTENT_DIR", str(tmp_path))
        (tmp_path / ".layout-check-result").write_text(
            "error: app_dir (/opt/jen) existing parent /opt is writable by group or other\n"
        )
        c = health._layout_trusted(_ctx())
        assert c.status == "fail"
        assert c.detail == "app_dir (/opt/jen) existing parent /opt is writable by group or other"
        assert "error:" not in c.detail, "the 'error: ' prefix is for the cache file, not the operator-facing detail"


class TestPrivilegedTriggers:
    """v7.1.0-beta.3 (Q213) - Update Now and a plugin install are a request file a path unit watches for; the check asks systemd whether both are watching."""

    def _check(self, monkeypatch, deployment, active):
        from jen.services import privileged, runtime

        monkeypatch.setattr(runtime, "deployment", lambda: deployment)
        monkeypatch.setattr(privileged, "path_unit_active", lambda kind: kind in active)
        return health._privileged_triggers(_ctx())

    def test_both_watching_is_ok(self, monkeypatch):
        assert self._check(monkeypatch, "systemd", {"update", "plugins"}).status == "ok"

    def test_one_that_is_not_watching_is_named_with_the_repair(self, monkeypatch):
        c = self._check(monkeypatch, "systemd", {"update"})
        assert c.status == "warn"
        assert "jen-plugin-install.path not active" in c.detail and "jen-update.path" not in c.detail
        assert "sudo ./install.sh" in c.detail

    def test_neither_names_both(self, monkeypatch):
        c = self._check(monkeypatch, "systemd", set())
        assert c.status == "warn" and "jen-update.path and jen-plugin-install.path not active" in c.detail

    def test_a_container_is_not_asked(self, monkeypatch):
        def never(kind):
            raise AssertionError("systemd was asked in a container")

        from jen.services import privileged, runtime

        monkeypatch.setattr(runtime, "deployment", lambda: "docker")
        monkeypatch.setattr(privileged, "path_unit_active", never)
        assert health._privileged_triggers(_ctx()).status == "skip"


# ── run_checks resilience ──────────────────────────────────────────────────


# (Q279, row CG of the pass on Q278) the kea-dhcp6 row exists only while IPv6 is on; these tests run with it off
# (Q282) so are the kea-dhcp6 HA row and the write-gate row of kea-dhcp6, which has its own write mode while IPv6 is on
ROWS_WITH_IPV6_OFF = [
    cid for cid in health.CHECK_IDS if cid not in ("kea6_reachable", "kea6_ha_state", "kea6_write_gate")
]


class TestRunChecks:
    def test_a_raising_check_becomes_fail_and_the_rest_run(self, monkeypatch, mock_kea, db):
        boom = list(health._CHECKS)

        def _explode(_ctx):
            raise RuntimeError("kaboom")

        boom[0] = _explode
        monkeypatch.setattr(health, "_CHECKS", boom)
        checks = health.run_checks(_ctx())
        by_id = {c.id: c for c in checks}
        assert by_id["kea_reachable"].status == "fail"
        # Q204 AT2: the exception is in the log; the row a viewer reads carries the fixed sentence
        assert "kaboom" not in by_id["kea_reachable"].detail
        assert by_id["kea_reachable"].detail == health.CHECK_ERRORED_DETAIL
        assert len(checks) == len(ROWS_WITH_IPV6_OFF)

    def test_every_id_present_and_grouped(self, mock_kea, db):
        checks = health.run_checks(_ctx())
        assert [c.id for c in checks] == ROWS_WITH_IPV6_OFF
        assert all(c.group in health.GROUP_ORDER for c in checks)

    def test_summarize(self):
        checks = [health.Check("a", "A", "jen", "ok"), health.Check("b", "B", "jen", "warn")]
        assert health.summarize(checks) == {"ok": 1, "warn": 1, "fail": 0, "skip": 0}


class TestTheThreeChecksThatNameSubnetsAreForUnrestrictedAccounts:
    """Q204 AT1 (b, M2): `kea_config_drift` (a drift message names a subnet's id, name and CIDR), `kea_subnets_declared` (the undeclared and orphaned id sets) and `config_doctor` (the first finding's
    title and detail over the WHOLE config) are read by `/health-center/data` for any viewer. Like the Doctor page they `skip` for an account that may not see every subnet; four siblings already did."""

    SENTENCE = "fleet-wide summary is for unrestricted accounts"

    def _restricted(self, **over):
        return _ctx(unrestricted=False, **over)

    def test_the_drift_check_skips_for_a_restricted_ctx_and_does_not_look(self, monkeypatch):
        def boom(**kw):
            raise AssertionError("a restricted caller's drift check must not even run the comparison")

        monkeypatch.setattr("jen.services.config_drift.check_config_drift", boom)
        c = health._kea_config_drift(self._restricted())
        assert (c.status, c.detail) == ("skip", self.SENTENCE)

    def test_the_drift_check_runs_and_names_the_subnet_for_an_unrestricted_one(self, monkeypatch):
        monkeypatch.setattr(
            "jen.services.config_drift.check_config_drift",
            lambda **kw: [{"message": "Jen has subnet 2 ('Guest', 10.9.0.0/24)"}],
        )
        for ctx in (_ctx(), _ctx(unrestricted=True)):
            c = health._kea_config_drift(ctx)
            assert c.status == "warn" and "Guest" in c.detail

    def test_the_declared_check_skips_for_a_restricted_ctx(self, monkeypatch):
        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "LAN"}, 7: {"name": "Old"}})
        cfg = {"subnet4": [{"id": 1}, {"id": 9}]}
        c = health._kea_subnets_declared(self._restricted(dhcp4_config=cfg))
        assert (c.status, c.detail) == ("skip", self.SENTENCE)
        assert health._kea_subnets_declared(_ctx(dhcp4_config=cfg)).status == "warn"

    def test_the_doctor_check_skips_for_a_restricted_ctx_even_with_a_finding(self, monkeypatch):
        monkeypatch.setattr(health, "_doctor_hosts", list)
        monkeypatch.setattr(health, "_doctor_ha_configs", lambda: None)
        cfg = {"subnet4": [{"id": 1, "subnet": "10.0.0.0/24", "pools": [{"pool": "10.0.0.10 - 10.1.0.50"}]}]}
        c = health._config_doctor(self._restricted(dhcp4_config=cfg))
        assert (c.status, c.detail) == ("skip", self.SENTENCE)
        unrestricted = health._config_doctor(_ctx(dhcp4_config=cfg))
        assert unrestricted.status == "fail" and "10.0.0.0/24" in unrestricted.detail

    def test_the_whole_run_for_a_restricted_ctx_carries_no_subnet_fact_from_those_three(self, mock_kea, db):
        by_id = {c.id: c for c in health.run_checks(_ctx(unrestricted=False))}
        for cid in ("kea_config_drift", "kea_subnets_declared", "config_doctor"):
            assert by_id[cid].status == "skip" and by_id[cid].detail == self.SENTENCE, cid

    def test_the_removed_keys_check_skips_for_a_restricted_ctx_and_names_the_subnet_for_an_unrestricted_one(self):
        """Q204 second pass H1: `kea32_removed_keys` prints the PATH of a finding - `subnet4[id 2]`, a shared network's name, a class's name - over the whole config."""
        cfg = {
            "subnet4": [{"id": 2, "subnet": "10.77.0.0/24", "reservation-mode": "all"}],
            "shared-networks": [{"name": "ZZ-SECRET-B", "subnet4": []}],
        }
        restricted = health._kea32_removed_keys(_ctx(unrestricted=False, dhcp4_config=cfg))
        assert (restricted.status, restricted.detail) == ("skip", self.SENTENCE)
        full = health._kea32_removed_keys(_ctx(dhcp4_config=cfg))
        assert full.status == "warn" and "id 2" in full.detail

    def test_readiness_checks_carries_the_callers_flag(self):
        cfg = {"subnet4": [{"id": 2, "subnet": "10.77.0.0/24", "reservation-mode": "all"}]}
        rows = {c.id: c for c in health.readiness_checks(_ctx(dhcp4_config=cfg), unrestricted=False)}
        assert rows["kea32_removed_keys"].status == "skip" and "id 2" not in rows["kea32_removed_keys"].detail
        rows = {c.id: c for c in health.readiness_checks(_ctx(dhcp4_config=cfg))}
        assert "id 2" in rows["kea32_removed_keys"].detail

    def test_every_caller_that_serves_a_user_who_may_be_scoped_passes_the_flag(self):
        """Q204 second pass H1/H2, a source row over the whole tree: a `run_checks(` / `readiness_checks(` call is either a superadmin's (named) or passes `unrestricted`."""
        import ast
        import pathlib

        root = pathlib.Path(__file__).resolve().parent.parent
        superadmin_or_light = {
            ("jen/routes/servers.py", "ha_maintenance_begin"),  # @_superadmin_required
            ("jen/services/support_bundle.py", "_collect_health"),  # the superadmin's bundle
            (
                "jen/routes/settings/infrastructure.py",
                "settings_kea",
            ),  # readiness_checks(light_ctx): no config, the check skips
        }
        offenders = []
        for path in sorted((root / "jen").rglob("*.py")):
            rel = path.relative_to(root).as_posix()
            if rel == "jen/services/health.py":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)]:
                for call in [c for c in ast.walk(fn) if isinstance(c, ast.Call)]:
                    name = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "")
                    if name not in ("run_checks", "readiness_checks"):
                        continue
                    if "unrestricted" in ast.unparse(call) or (rel, fn.name) in superadmin_or_light:
                        continue
                    offenders.append(f"{rel}:{call.lineno} {fn.name}")
        assert not offenders, offenders


class TestARunnerNeverShowsWhatACheckRaised:
    """Q204 AT2 (M5, LEAK-001): a check that raises became `fail` with `f"check errored: {e}"`, and that detail reaches `@viewer_or_above` JSON - a `pymysql` or `requests` message carries host,
    port and path. Both runners put the exception in the log and the fixed sentence on the row."""

    DRIVER = Exception("(2003, \"Can't connect to MySQL server on 'kea-db.internal.example' (timed out)\")")

    def test_run_checks_logs_the_exception_and_shows_the_fixed_sentence(self, monkeypatch, caplog, mock_kea, db):
        boom = list(health._CHECKS)
        boom[0] = lambda _ctx: (_ for _ in ()).throw(self.DRIVER)
        monkeypatch.setattr(health, "_CHECKS", boom)
        with caplog.at_level("WARNING", logger=health.logger.name):
            checks = health.run_checks(_ctx())
        row = {c.id: c for c in checks}[health.CHECK_IDS[0]]
        assert row.status == "fail"
        assert row.detail == health.CHECK_ERRORED_DETAIL == "check errored — see server logs"
        assert "kea-db.internal.example" not in json.dumps(row.as_dict())
        assert "kea-db.internal.example" in caplog.text, "the Jen log keeps the reason"

    def test_readiness_checks_logs_the_exception_and_shows_the_fixed_sentence(self, monkeypatch, caplog):
        rid = next(cid for cid, (_title, group) in health._CHECK_META.items() if group == "readiness")

        def explode(_ctx):
            raise self.DRIVER

        explode.__name__ = "_" + rid
        monkeypatch.setattr(health, "_READINESS_CHECKS", [explode])
        with caplog.at_level("WARNING", logger=health.logger.name):
            out = health.readiness_checks(_ctx())
        assert [(c.id, c.status, c.detail) for c in out] == [(rid, "fail", health.CHECK_ERRORED_DETAIL)]
        assert "kea-db.internal.example" not in json.dumps(out[0].as_dict())
        assert "kea-db.internal.example" in caplog.text

    def test_the_drift_checks_own_except_says_the_same_sentence(self, monkeypatch):
        def boom(**kw):
            raise self.DRIVER

        monkeypatch.setattr("jen.services.config_drift.check_config_drift", boom)
        c = health._kea_config_drift(_ctx())
        assert (c.status, c.detail) == ("fail", health.CHECK_ERRORED_DETAIL)


# ── kea.server_clock_offset against a real local server ─────────────────────


class _DateHandler(http.server.BaseHTTPRequestHandler):
    date_offset_s = 0  # class attr set per test
    send_date = True

    def log_message(self, *a):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        body = b'{"result":0,"arguments":{"extended":"3.0.0"}}'
        # send_response_only, not send_response: the latter auto-adds its
        # own current-time Date header, which would mask the one we set.
        self.send_response_only(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if type(self).send_date:
            when = datetime.now(timezone.utc) + timedelta(seconds=type(self).date_offset_s)
            self.send_header("Date", format_datetime(when, usegmt=True))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def date_server(monkeypatch):
    servers = []

    def _start(offset_s=0, with_date=True):
        handler = type("H", (_DateHandler,), {"date_offset_s": offset_s, "send_date": with_date})
        httpd = http.server.HTTPServer(("127.0.0.1", 0), handler)
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        servers.append(httpd)
        url = f"http://127.0.0.1:{httpd.server_address[1]}"
        monkeypatch.setattr(extensions, "KEA_API_URL", url)
        monkeypatch.setattr(extensions, "KEA_API_USER", "u")
        monkeypatch.setattr(extensions, "KEA_API_PASS", "p")
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        return url

    yield _start
    for s in servers:
        s.shutdown()


class TestServerClockOffset:
    def test_offset_from_date_header(self, date_server):
        date_server(offset_s=-120)
        off = kea_svc.server_clock_offset()
        assert off is not None and -125 < off < -115

    def test_in_sync(self, date_server):
        date_server(offset_s=0)
        off = kea_svc.server_clock_offset()
        assert off is not None and abs(off) < 5

    def test_no_date_header_returns_none(self, date_server):
        date_server(with_date=False)
        assert kea_svc.server_clock_offset() is None

    def test_unreachable_returns_none(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_API_URL", "http://127.0.0.1:1")
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        assert kea_svc.server_clock_offset() is None


# ── _endpoint_for d2 branch ────────────────────────────────────────────────


class TestEndpointForD2:
    """v5.23.0 (Q19) note: server=None (the primary) now reads
    extensions.D2_API_URL/USER/PASS directly — AppConfig.apply() is what
    bakes the ca-mode-falls-back-to-[kea] / direct-mode-no-fallback
    behavior into that global (same shape as KEA6_API_URL), so these
    tests set it explicitly to simulate each mode rather than relying on
    _endpoint_for to re-derive it. See tests/test_kea_transport.py's
    TestD2Transport for the full precedence matrix (per-server
    api_d2_url, etc.)."""

    def test_ca_mode_uses_v4_endpoint(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        monkeypatch.setattr(extensions, "KEA_API_URL", "http://kea:8000")
        monkeypatch.setattr(extensions, "KEA_API_USER", "u4")
        monkeypatch.setattr(extensions, "KEA_API_PASS", "p4")
        monkeypatch.setattr(extensions, "D2_API_URL", "http://kea:8000")  # ca-mode fallback
        monkeypatch.setattr(extensions, "D2_API_USER", "u4")
        monkeypatch.setattr(extensions, "D2_API_PASS", "p4")
        assert kea_svc._endpoint_for(None, "d2") == ("http://kea:8000", "u4", "p4")

    def test_ca_mode_per_server(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        srv = {
            "api_url": "http://kea-b:8000",
            "api_user": "ub",
            "api_pass": "pb",
            "api_d2_pass": "pb",
            "api_d2_url": "http://kea-b:8000",
            "api_d2_user": "ub",
        }  # (Q180/Q181: resolved, as derive_kea_servers makes it in CA mode)
        assert kea_svc._endpoint_for(srv, "d2") == ("http://kea-b:8000", "ub", "pb")

    def test_direct_mode_returns_error_dict(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        monkeypatch.setattr(extensions, "D2_API_URL", "")  # no v4 fallback in direct mode
        r = kea_svc._endpoint_for(None, "d2")
        assert isinstance(r, dict) and r["result"] == 1 and "[d2] api_url" in r["text"]

    def test_kea_command_d2_posts_service_d2_in_ca(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        monkeypatch.setattr(extensions, "KEA_API_URL", "http://kea:8000")

        calls = []

        class _Fake:
            import requests as _r

            exceptions = _r.exceptions

            def post(self, url, json=None, **kw):
                calls.append(json)

                class _R:
                    status_code = 200

                    def raise_for_status(self):
                        pass

                    def json(self):
                        return {"result": 0}

                return _R()

        monkeypatch.setattr(kea_svc, "http", _Fake())
        kea_svc.kea_command("version-get", service="d2")
        assert calls[0] == {"command": "version-get", "service": ["d2"]}


# ── small fake configparser for ha_mode ────────────────────────────────────


class _FakeCfg:
    def __init__(self, data):
        self.data = data

    def get(self, section, key, fallback=""):
        return self.data.get(section, {}).get(key, fallback)

    def has_section(self, section):
        return section in self.data


# ── the page, the JSON twin, the partial (step 2) ──────────────────────────


def _check_status(payload: dict, check_id: str) -> str:
    return next(c["status"] for c in payload["checks"] if c["id"] == check_id)


class TestHealthCenterPage:
    def test_page_renders_for_superadmin(self, logged_in_client, mock_kea, db):
        r = logged_in_client.get("/health-center")
        assert r.status_code == 200
        body = r.data.decode()
        for cid in ROWS_WITH_IPV6_OFF:
            assert f'data-check="{cid}"' in body, cid
        assert 'data-check="kea6_reachable"' not in body

    def test_page_renders_for_plain_admin_and_viewer(self, client, db, mock_kea):
        from tests.conftest import restricted_client

        for role in ("admin", "viewer"):
            c, _uid = restricted_client(client, db, allowed_subnets=None, role=role, username=f"hc_{role}")
            assert c.get("/health-center").status_code == 200

    def test_json_twin_shape(self, logged_in_client, mock_kea, db):
        data = logged_in_client.get("/health-center/data").get_json()
        assert set(data) == {"checked_at", "summary", "checks"}
        assert set(data["summary"]) == {"ok", "warn", "fail", "skip"}
        assert [c["id"] for c in data["checks"]] == ROWS_WITH_IPV6_OFF
        assert all({"id", "title", "group", "status", "detail"} <= set(c) for c in data["checks"])

    def test_partial_is_not_a_full_page(self, logged_in_client, mock_kea, db):
        r = logged_in_client.get("/health-center/data?partial=1")
        assert r.status_code == 200
        body = r.data.decode()
        assert "<html" not in body.lower()
        assert 'data-check="db_jen"' in body

    def test_login_required(self, client, db):
        r = client.get("/health-center", follow_redirects=False)
        assert r.status_code in (302, 401)

    def test_restricted_viewer_capacity_is_scoped(self, client, db, mock_kea):
        from tests.conftest import restricted_client

        with db.cursor() as cur:
            cur.execute("DELETE FROM lease_history")
            cur.execute(
                "INSERT INTO lease_history (subnet_id, active_leases, pool_used, pool_size, snapshot_time) "
                "VALUES (1, 98, 98, 100, NOW()), (2, 5, 5, 100, NOW())"
            )
        db.commit()

        full, _u1 = restricted_client(client, db, allowed_subnets=None, role="admin", username="hc_full")
        assert _check_status(full.get("/health-center/data").get_json(), "pool_utilization") == "fail"

        scoped, _u2 = restricted_client(client, db, allowed_subnets=[2], role="viewer", username="hc_scoped")
        assert _check_status(scoped.get("/health-center/data").get_json(), "pool_utilization") == "ok"


class TestHealthNav:
    def test_health_in_network_strip(self):
        from jen.routes.settings import nav as navmod

        assert "Health" in [t["label"] for t in navmod.SECTION_STRIPS["network"]]

    def test_health_activates_network_and_its_strip_item(self):
        from jen.routes.settings import nav as navmod

        ctx = navmod.nav_context("health.health_center", "viewer")
        assert [i for i in ctx["top"] if i["active"]][0]["id"] == "network"
        assert [t["label"] for t in ctx["strip"] if t["active"]] == ["Health"]


# ── the cert_expiring alert (step 3) ───────────────────────────────────────


class TestCertExpiringAlert:
    def _run(self, monkeypatch, days, calls):
        from jen.services import alerts

        monkeypatch.setattr("jen.services.health.cert_days_left", lambda: days)
        monkeypatch.setattr(
            alerts, "send_alert", lambda *a, **kw: calls.append(kw.get("days_left")) or [("test", True, "")]
        )
        alerts.check_cert_expiry_alert()

    def test_no_ssl_never_fires(self, db, monkeypatch):
        from jen.models.user import set_global_setting

        set_global_setting("cert_expiry_alerted", "0")
        calls = []
        self._run(monkeypatch, None, calls)
        assert calls == []

    def test_fires_once_per_bucket_and_only_tightens(self, db, monkeypatch):
        from jen.models.user import set_global_setting

        set_global_setting("cert_expiry_alerted", "0")
        calls = []
        self._run(monkeypatch, 25, calls)
        assert calls == [25]  # crossed 30
        self._run(monkeypatch, 20, calls)
        assert calls == [25]  # still the 30 bucket — no re-fire
        self._run(monkeypatch, 6, calls)
        assert calls == [25, 6]  # crossed 7
        self._run(monkeypatch, 0, calls)
        assert calls == [25, 6, 0]  # crossed 1
        self._run(monkeypatch, -3, calls)
        assert calls == [25, 6, 0]  # still the 1 bucket

    def test_resets_and_can_fire_again_after_renewal(self, db, monkeypatch):
        from jen.models.user import get_global_setting, set_global_setting

        set_global_setting("cert_expiry_alerted", "0")
        calls = []
        self._run(monkeypatch, 5, calls)
        assert calls == [5]
        self._run(monkeypatch, 200, calls)  # renewed
        assert get_global_setting("cert_expiry_alerted") == "0"
        self._run(monkeypatch, 5, calls)
        assert calls == [5, 5]


class TestKeaTlsExpiry:
    """v5.29.0 (Q29, C4) — the Jen-managed Kea CA / client cert / issued
    server certs. Wider bands than the web-UI cert (5-year leaves):
    warn ≤ 90 days, fail ≤ 14 or expired; skip when no CA exists."""

    def _wire(
        self,
        monkeypatch,
        ca=3000,
        client=1500,
        copies=(),
        client_ok=True,
        present=True,
        stale=(),
        parked=(),
        orphans=(),
    ):
        import types

        from jen.services import kea_tls

        # Q197 (AM4): Health asks the rotation inventory which copies are STALE (their endpoint is not https now) and leaves them out of the count; the servers of this fixture carry no URL, so the inventory
        # is faked - `stale` names the "<server id>-<service>" copies it reports as stale, and nothing is refused unless a test says so
        monkeypatch.setattr(
            kea_tls,
            "rotation_inventory",
            lambda servers, url_for=None, **_kw: types.SimpleNamespace(
                refusals=[], stale=list(stale), parked=list(parked), orphans=list(orphans)
            ),
        )

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a"}, {"id": 2, "name": "kea-b"}])
        monkeypatch.setattr(
            kea_tls, "ca_state", lambda: ("ok", "") if present else ("none", "")
        )  # (Q192: Jen's CA is read ONLY through ca_state)
        monkeypatch.setattr(kea_tls, "ca_refusal", lambda: "")
        monkeypatch.setattr(
            kea_tls,
            "client_state",
            lambda: ("ok", "") if client_ok else ("damaged", "jen-kea-client.pem was not issued by the current CA"),
        )
        monkeypatch.setattr(kea_tls, "ca_paths", lambda: ("/ssl/kea-ca.crt", "/ssl/kea-ca.key"))
        monkeypatch.setattr(kea_tls, "client_paths", lambda: ("/ssl/jen-kea-client.pem", "/ssl/jen-kea-client.key"))
        monkeypatch.setattr(kea_tls, "issued_by", lambda cert, ca_path: client_ok)
        days = {"/ssl/kea-ca.crt": ca, "/ssl/jen-kea-client.pem": client}
        monkeypatch.setattr(kea_tls, "days_left", lambda p: days.get(p))
        monkeypatch.setattr(
            kea_tls,
            "issued_server_copies",
            lambda strict=False: [
                {"server_id": sid, "service": svc, "path": f"/ssl/kea-servers/{sid}-{svc}.crt", "days_left": d}
                for sid, svc, d in copies
            ],
        )

    def test_no_ca_skips(self, monkeypatch):
        self._wire(monkeypatch, present=False)
        c = health._kea_tls_expiry(_ctx())
        assert c.status == "skip"

    def test_all_far_out_is_ok_and_counts_servers(self, monkeypatch):
        self._wire(monkeypatch, copies=[("1", "dhcp4", 1700), ("2", "dhcp4", 1650), ("1", "d2", 1600)])
        c = health._kea_tls_expiry(_ctx())
        assert c.status == "ok"
        assert "3 server certificates valid" in c.detail and "1,500 days" in c.detail

    def test_a_server_cert_within_90_days_warns_and_names_it(self, monkeypatch):
        self._wire(monkeypatch, copies=[("1", "dhcp4", 1700), ("2", "dhcp6", 45)])
        c = health._kea_tls_expiry(_ctx())
        assert c.status == "warn"
        assert "kea-b kea-dhcp6 expires in 45 days" in c.detail
        assert "kea-a" not in c.detail

    def test_within_14_days_fails(self, monkeypatch):
        self._wire(monkeypatch, client=10)
        c = health._kea_tls_expiry(_ctx())
        assert c.status == "fail" and "client certificate expires in 10 days" in c.detail

    def test_expired_fails_and_says_so(self, monkeypatch):
        self._wire(monkeypatch, copies=[("1", "dhcp4", -3)])
        c = health._kea_tls_expiry(_ctx())
        assert c.status == "fail" and "kea-a kea-dhcp4 expired 3 days ago" in c.detail

    def test_client_cert_not_signed_by_the_current_ca_fails(self, monkeypatch):
        self._wire(monkeypatch, client_ok=False)
        c = health._kea_tls_expiry(_ctx())
        assert (
            c.status == "fail" and "not issued by the current CA" in c.detail
        )  # (Q192, adjusted: the reason now comes from `client_state`)

    def test_a_directory_that_cannot_be_listed_is_unknown_not_none_issued(self, monkeypatch):
        """Q189 (AE1): `issued_server_copies(strict=True)` raises on an unlistable directory; the row says the expiry is UNKNOWN (a warning), never 'valid' with zero servers."""
        from jen.services import kea_tls

        self._wire(monkeypatch)

        def unlistable(strict=False):
            if strict:
                raise PermissionError(13, "Permission denied")
            return []

        monkeypatch.setattr(kea_tls, "issued_server_copies", unlistable)
        c = health._kea_tls_expiry(_ctx())
        assert c.status == "warn" and "could not read its certificate directory" in c.detail and "unknown" in c.detail

    def test_a_certificate_that_cannot_be_read_is_not_counted_as_valid(self, monkeypatch):
        self._wire(monkeypatch, copies=[("1", "dhcp4", 1700), ("2", "dhcp4", None)])
        c = health._kea_tls_expiry(_ctx())
        assert c.status == "warn" and "kea-b kea-dhcp4 cannot be read" in c.detail and "expiry is unknown" in c.detail

    def test_an_https_endpoint_without_a_record_makes_the_row_say_rotate_would_be_refused(self, monkeypatch):
        import types

        from jen.services import kea_tls

        self._wire(monkeypatch)
        monkeypatch.setattr(
            kea_tls,
            "rotation_inventory",
            lambda servers, url_for=None, **_kw: types.SimpleNamespace(
                refusals=[
                    "kea-b kea-dhcp4 is an https endpoint at https://10.0.0.6:8004 and Jen has no complete record"
                ],
                stale=[],
                parked=[],
                orphans=[],
            ),
        )
        c = health._kea_tls_expiry(_ctx())
        assert c.status == "warn" and "Rotate Kea CA would be refused" in c.detail and "kea-b kea-dhcp4" in c.detail

    def test_a_stale_record_is_named_and_is_not_counted_valid_or_expiring(self, monkeypatch):
        """Q197 (AM4): an expired copy for an endpoint that is not https now is a record of nothing - no 'expired', no count - and the row says it is stale and what to do."""
        self._wire(
            monkeypatch,
            copies=[("1", "dhcp4", 1700), ("2", "dhcp4", -3)],
            stale=["2-dhcp4"],
        )
        c = health._kea_tls_expiry(_ctx())
        assert c.status == "ok", (c.status, c.detail)
        assert "1 server certificate valid" in c.detail and "expired" not in c.detail
        assert "stale record for kea-b kea-dhcp4 (its server is no longer configured): Rotate ignores it" in c.detail
        assert "forget it under Settings → Kea to clear this" in c.detail

    def test_a_parked_record_is_counted_watched_and_named(self, monkeypatch):
        """Q198 (AN2): a record for a CONFIGURED server whose endpoint is not https now is parked - its daemon may still present the certificate - so it is counted and its expiry is watched."""
        self._wire(monkeypatch, copies=[("1", "dhcp4", 1700), ("2", "dhcp4", 45)], parked=["2-dhcp4"])
        c = health._kea_tls_expiry(_ctx())
        assert c.status == "warn" and "kea-b kea-dhcp4 expires in 45 days" in c.detail, c.detail
        assert "parked record for kea-b kea-dhcp4" in c.detail and "stale record" not in c.detail
        assert "remove the socket under Settings → Kea to drop it" in c.detail

    def test_an_expired_parked_record_fails(self, monkeypatch):
        self._wire(monkeypatch, copies=[("2", "dhcp4", -3)], parked=["2-dhcp4"])
        c = health._kea_tls_expiry(_ctx())
        assert c.status == "fail" and "kea-b kea-dhcp4 expired 3 days ago" in c.detail, c.detail

    def test_a_live_endpoints_copy_is_still_counted_when_another_is_stale(self, monkeypatch):
        self._wire(monkeypatch, copies=[("1", "dhcp4", 45), ("2", "dhcp4", 1700)], stale=["2-dhcp4"])
        c = health._kea_tls_expiry(_ctx())
        assert c.status == "warn" and "kea-a kea-dhcp4 expires in 45 days" in c.detail

    def test_registered_in_the_jen_group(self):
        assert "kea_tls_expiry" in health.CHECK_IDS
        assert health._CHECK_META["kea_tls_expiry"][1] == "jen"
        assert health._kea_tls_expiry in health._CHECKS

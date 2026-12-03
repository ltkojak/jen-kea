"""
tests/test_alerts.py
────────────────────
Tests for the alert system — test button, channel configuration,
alert log, and HTMX partial responses.
"""

import json
import time

import pytest


class TestAlertEndpoints:
    """Alert summary API and settings page."""

    def test_alert_summary_returns_json(self, logged_in_client):
        """api/alert-summary returns valid JSON with alerts key."""
        r = logged_in_client.get("/api/alert-summary")
        assert r.status_code == 200
        data = json.loads(r.data)
        assert "alerts" in data
        assert isinstance(data["alerts"], list)

    def test_alert_summary_structure(self, logged_in_client, db):
        """api/alert-summary entries have expected fields."""
        # Insert a test alert log entry
        with db.cursor() as cur:
            cur.execute("""
                INSERT INTO alert_log (channel_type, alert_type, message, status, error)
                VALUES ('telegram', 'kea_down', 'Test message', 'failed', 'Connection refused')
            """)
        db.commit()
        time.sleep(0.1)

        r = logged_in_client.get("/api/alert-summary")
        data = json.loads(r.data)
        assert len(data["alerts"]) > 0
        alert = data["alerts"][0]
        for field in ["type", "channel", "status", "sent_at", "error"]:
            assert field in alert

    def test_alert_summary_includes_error(self, logged_in_client, db):
        """api/alert-summary includes error detail when present."""
        with db.cursor() as cur:
            cur.execute("""
                INSERT INTO alert_log (channel_type, alert_type, message, status, error)
                VALUES ('telegram', 'new_device', 'New device', 'failed', 'Token invalid')
            """)
        db.commit()

        r = logged_in_client.get("/api/alert-summary")
        data = json.loads(r.data)
        errors = [a["error"] for a in data["alerts"] if a["error"]]
        assert any("Token invalid" in e for e in errors)

    def test_settings_alerts_page_loads(self, logged_in_client):
        """Settings → Alerts page loads."""
        r = logged_in_client.get("/settings/alerts")
        assert r.status_code == 200

    def test_settings_alerts_shows_recent_log(self, logged_in_client, db):
        """Settings → Logs → Alert log shows recent deliveries (moved off the Alerts page in v5.9.0)."""
        with db.cursor() as cur:
            cur.execute("""
                INSERT INTO alert_log (channel_type, alert_type, message, status)
                VALUES ('telegram', 'kea_up', 'Kea is up', 'sent')
            """)
        db.commit()

        r = logged_in_client.get("/settings/logs?tab=alerts")
        assert r.status_code == 200
        assert b"kea_up" in r.data or b"kea up" in r.data

    def test_test_alert_requires_channel(self, logged_in_client):
        """Test alert with no channels configured returns error."""
        r = logged_in_client.post("/settings/test-alert/999", follow_redirects=True)
        assert r.status_code in (200, 404)


class TestHTMXRoutes:
    """HTMX partial response routes."""

    def test_reservations_htmx_returns_fragment(self, logged_in_client, mock_kea_reservations):
        """Reservations with HX-Request returns HTML fragment not full page."""
        r = logged_in_client.get("/reservations", headers={"HX-Request": "true"})
        assert r.status_code == 200
        # Fragment should NOT contain full page structure
        assert b"<!DOCTYPE html>" not in r.data
        assert b"<html" not in r.data

    def test_leases_htmx_returns_fragment(self, logged_in_client, mock_kea_db):
        """Leases with HX-Request returns HTML fragment not full page."""
        r = logged_in_client.get("/leases", headers={"HX-Request": "true"})
        assert r.status_code == 200
        assert b"<!DOCTYPE html>" not in r.data
        assert b"<html" not in r.data

    def test_dashboard_htmx_returns_fragment(self, logged_in_client, mock_kea):
        """Dashboard with HX-Request returns recent leases fragment."""
        r = logged_in_client.get("/?hours=1", headers={"HX-Request": "true"})
        assert r.status_code == 200
        assert b"<!DOCTYPE html>" not in r.data

    def test_delete_reservation_htmx_returns_empty(self, logged_in_client, monkeypatch):
        """Deleting a reservation via HTMX returns empty string (removes row)."""
        from jen.models import db as db_mod
        from jen.services import kea as kea_svc

        # Mock Kea to return the host for lookup and success for delete
        def mock_kea_cmd(cmd, *a, server=None, **kw):
            if "get" in cmd:
                return {
                    "result": 0,
                    "arguments": {
                        "hosts": [
                            {
                                "hw-address": "aa:bb:cc:dd:ee:01",
                                "ip-address": "10.99.0.10",
                                "hostname": "test",
                                "dhcp4-subnet-id": 1,
                                "id": 101,
                            }
                        ]
                    },
                }
            return {"result": 0, "text": "deleted"}

        monkeypatch.setattr(kea_svc, "kea_command", mock_kea_cmd)
        monkeypatch.setattr(
            kea_svc,
            "get_active_kea_server",
            lambda: {"id": 1, "api_url": "http://localhost:18000", "api_user": "test", "api_pass": "test"},
        )

        # Mock the Kea DB for the host lookup
        class MockCursor:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

            def execute(self, sql, args=None):
                self._sql = sql

            def fetchone(self):
                # (Q267) the row the route reads by the reservation's key: its row id and its identifier's type beside what it always read
                return {"host_id": 101, "ip": "10.99.0.10", "mac_hex": "AABBCCDDEE01", "subnet_id": 1, "id_type": 0}

            def fetchall(self):
                return []

            def close(self):
                pass

        class MockConn:
            def cursor(self):
                return MockCursor()

            def close(self):
                pass

            def commit(self):
                pass

        monkeypatch.setattr(db_mod, "get_kea_db", lambda: MockConn())

        r = logged_in_client.post(
            "/reservations/delete/1~hw-address~aabbccddee01", headers={"HX-Request": "true"}, data={"subnet_id": "1"}
        )
        assert r.status_code == 200
        assert r.data == b""


@pytest.fixture
def mock_kea_reservations(monkeypatch):
    from jen.services import kea as kea_svc

    monkeypatch.setattr(
        kea_svc,
        "kea_command",
        lambda cmd, *a, **kw: {
            "result": 0,
            "arguments": {
                "hosts": [
                    {
                        "hw-address": "aa:bb:cc:dd:ee:01",
                        "ip-address": "10.99.0.10",
                        "hostname": "test-host",
                        "dhcp4-subnet-id": 1,
                        "id": 101,
                    },
                ]
            },
        },
    )
    monkeypatch.setattr(kea_svc, "kea_is_up", lambda *a, **kw: True)
    monkeypatch.setattr(
        kea_svc,
        "get_active_kea_server",
        lambda: {"id": 1, "api_url": "http://localhost:18000", "api_user": "test", "api_pass": "test"},
    )


@pytest.fixture
def mock_kea_db(monkeypatch):
    class MockCursor:
        def __init__(self):
            self._rows = []

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def execute(self, sql, args=None):
            self._rows = []

        def fetchone(self):
            return None

        def fetchall(self):
            return []

        def close(self):
            pass

    class MockConn:
        def cursor(self):
            return MockCursor()

        def close(self):
            pass

        def commit(self):
            pass

    from jen.models import db as db_mod

    monkeypatch.setattr(db_mod, "get_kea_db", lambda: MockConn())


class TestUntrustedHostnameHtmlEscaping:
    """v5.1.15 — a device's DHCP hostname (option 12) is fully
    attacker/device-controlled: any client on the network can set it to
    anything, including raw HTML special characters. An ordinary,
    not-even-malicious hostname like "AT&T-Hotspot" broke Telegram's
    strict HTML validation (parse_mode=HTML) and Pushover's (html=1),
    causing the ENTIRE alert to be silently rejected — not just for that
    one device once, but every single time that device's lease went
    active, while every other device's alerts kept working fine
    unaffected. This is what "some notifications never go out" actually
    looked like: not a broken channel, not a broken alert type, a
    content-dependent per-message failure with no retry.

    Fixed by escaping only the genuinely untrusted value (hostname) at
    each call site — not generically inside render_template_str, since
    daily_summary's `summary` kwarg is pre-built HTML from Jen itself
    (deliberate <b> tags) and blanket-escaping every kwarg would have
    turned that into visible "&lt;b&gt;" text instead of fixing
    anything.
    """

    def test_safe_text_escapes_ampersand_lt_gt(self):
        from jen.services.alerts import safe_text

        assert safe_text("AT&T-Hotspot") == "AT&amp;T-Hotspot"
        assert safe_text("<script>alert(1)</script>") == "&lt;script&gt;alert(1)&lt;/script&gt;"
        assert safe_text("normal-hostname") == "normal-hostname"

    def test_safe_text_does_not_escape_quotes(self):
        """Telegram/Pushover HTML mode has no attributes to break out of,
        so quotes are harmless as literal text — escaping them would
        just make hostnames like "Laura's iPhone" look wrong for no
        safety benefit."""
        from jen.services.alerts import safe_text

        assert safe_text("Laura's iPhone") == "Laura's iPhone"

    def test_new_lease_message_with_problematic_hostname_is_valid_html(self):
        """The actual bug: a hostname containing '&' used to produce a
        message Telegram would reject outright."""
        from jen.services.alerts import DEFAULT_TEMPLATES, render_template_str, safe_text

        hostname = safe_text("AT&T-Hotspot")
        msg = render_template_str(
            DEFAULT_TEMPLATES["new_lease"], ip="10.10.10.50", mac="aa:bb:cc:dd:ee:ff", hostname=hostname, subnet="IoT"
        )
        assert "AT&amp;T-Hotspot" in msg
        assert "AT&T-Hotspot" not in msg  # the raw, HTML-breaking form must be gone
        assert "<b>" in msg  # the template's own deliberate markup survives

    def test_daily_summary_html_survives_unescaped(self):
        """The fix must NOT touch daily_summary's pre-built <b> tags —
        this is the regression the naive "escape every kwarg" approach
        would have caused."""
        from jen.services.alerts import DEFAULT_TEMPLATES, render_template_str

        summary = "<b>Daily Network Summary</b>\n\n<b>Production</b> (10.10.10.0/23): 65 active"
        msg = render_template_str(DEFAULT_TEMPLATES["daily_summary"], summary=summary)
        assert "<b>Daily Network Summary</b>" in msg
        assert "&lt;b&gt;" not in msg


class TestPacketHealthAlerts:
    """Q42 step 2 — _check_packet_health_alerts, factored out of
    check_alerts()'s snapshot pass (unlike utilization_high/ok, which are
    inline in that loop) specifically so it's testable in isolation:
    fires `packet_health` once when assess() reads warn/fail and
    `packet_health_ok` once when it recovers, mirroring the
    utilization_high/utilization_ok pattern at alerts.py:960-990."""

    def _insert(self, db, minutes_ago, stats):
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO server_stats (server_id, snapshot_time, stats) "
                "VALUES (1, DATE_SUB(NOW(), INTERVAL %s MINUTE), %s)",
                (minutes_ago, json.dumps(stats)),
            )
        db.commit()

    def test_fires_once_on_transition_to_fail_then_ok_on_recovery(self, db, monkeypatch):
        from jen.services import alerts

        with db.cursor() as cur:
            cur.execute("DELETE FROM server_stats")
        db.commit()
        calls = []
        monkeypatch.setattr(alerts, "send_alert", lambda t, *a, **kw: calls.append((t, kw)) or [("test", True, "")])

        self._insert(db, 30, {"pkt4-received": 100, "pkt4-receive-drop": 0})
        self._insert(db, 0, {"pkt4-received": 200, "pkt4-receive-drop": 50})  # 25% drop -> fail
        alerts._check_packet_health_alerts()
        assert (
            alerts.alert_state("packet_health", 1) is True
        )  # v5.68.0-beta.18 (Q153): the state is a settings row, not a set
        assert len(calls) == 1 and calls[0][0] == "packet_health"
        assert calls[0][1]["status"] == "fail"

        # Same bad state again — must not re-fire while already alerted.
        alerts._check_packet_health_alerts()
        assert len(calls) == 1

        with db.cursor() as cur:
            cur.execute("DELETE FROM server_stats")
        db.commit()
        self._insert(db, 30, {"pkt4-received": 100, "pkt4-receive-drop": 0})
        self._insert(db, 0, {"pkt4-received": 200, "pkt4-receive-drop": 0})  # clean -> recovery
        alerts._check_packet_health_alerts()
        assert alerts.alert_state("packet_health", 1) is False
        assert len(calls) == 2 and calls[1][0] == "packet_health_ok"

    def test_no_alert_while_status_stays_ok(self, db, monkeypatch):
        from jen.services import alerts

        with db.cursor() as cur:
            cur.execute("DELETE FROM server_stats")
        db.commit()
        calls = []
        monkeypatch.setattr(alerts, "send_alert", lambda t, *a, **kw: calls.append((t, kw)) or [("test", True, "")])

        self._insert(db, 30, {"pkt4-received": 100, "pkt4-ack-sent": 90})
        self._insert(db, 0, {"pkt4-received": 200, "pkt4-ack-sent": 180})
        alerts._check_packet_health_alerts()
        assert calls == []

"""
tests/test_q282_ha6.py
──────────────────────
Q282 (Q-h, part H) - the HA view for kea-dhcp6, the parts that need Jen's database: the Servers page, `/servers/ha/<id>/status.json?service=dhcp6`,
`GET /api/v1/servers`, the maintenance page, Health's row, and the stored record (both stores) over real loop turns.

Jen SHOWS and ALERTS on kea-dhcp6's own HA state; it does not OPERATE it. The rules each class holds:

  TestTheServersPage          a kea-dhcp6 HA row per card, the panel, the one sentence above the buttons, the degraded banner; nothing of it while IPv6 is off
  TestStatusJson              `?service=dhcp6`: an admin reads it, a viewer is refused, IPv6 off and any other value are a 404
  TestTheRestField            `kea6.ha_state` in `/api/v1/servers` while IPv6 is on, absent (the key itself) while it is off
  TestTheMaintenancePage      the sentence while a kea-dhcp6 HA state is on record
  TestTheStoredRecord         both stores keep both keys of a server that exists over ten loop turns, and drop kea-dhcp6's when IPv6 goes off or the address goes
  TestIpv6Off                 not one command of service dhcp6 is sent by any of it
  TestTheServersPageShowsKeaDhcp6sWriteMode   (Q282, N4) the `Write mode (kea-dhcp6)` row of the Servers page: `data-transport6` api or file while IPv6 is on,
                              none while it is off or a server has no kea-dhcp6 address; a viewer sees the row and has no link to the card

Every Kea answer comes over HTTP from real local servers (`tests/test_q282_ha6_pure.py::FakeKea`). The kea-dhcp6 replies are the recorded ones of a real daemon
(`tests/vectors/q282_ha6_replies.json`, part G of `pass/q282/s2`; the helpers `heartbeat` and `status_get` put a state into the recorded reply).

Run on the Linux box (a database): `bash ~/q275_own_db.sh <tree> jen_test_<tree> tests/test_q282_ha6.py`.
"""

import hashlib
import json

import pytest

from jen import extensions
from jen.models.db import jen_db
from jen.models.user import _invalidate_settings_cache, set_global_setting
from jen.services import alerts, api_auth, kea, kea6
from tests.conftest import restricted_client as _restricted_client
from tests.test_api_key_authorization import _insert_api_key
from tests.test_q282_ha6_pure import NO_HA, FakeKea, heartbeat, status_get

RAW = "jen_q282h_probe_key"


def _ipv6(on):
    set_global_setting("ipv6_enabled", "true" if on else "false")
    _invalidate_settings_cache()


@pytest.fixture
def fake(monkeypatch):
    """Two Kea servers on real local ports, HA mode set, IPv6 off (a test turns it on and probes), nobody probed."""
    f = FakeKea(["kea-a", "kea-b"])
    monkeypatch.setattr(extensions, "KEA_SERVERS", f.servers, raising=False)
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
    monkeypatch.setattr(extensions, "_active_server_cache", {"server": None, "ts": 0, "first_runs_ha": None})
    real_get = extensions.cfg.get
    monkeypatch.setattr(
        extensions.cfg,
        "get",
        lambda section, key, **kw: (
            "hot-standby" if (section, key) == ("kea", "ha_mode") else real_get(section, key, **kw)
        ),
    )
    _ipv6(False)
    kea._HEALTH_CACHE.clear()
    yield f
    f.stop()
    _ipv6(False)
    kea._HEALTH_CACHE.clear()


def _learn(f):
    """One pass of the alert loop's kea-dhcp6 half over every server: probe, ask `ha-heartbeat`, remember (`check_ha6_in_the_loop`, the ONE sender; what the
    pages show is what it remembered). The alert itself is stood down here: the tests of the stored record run it for real."""
    from unittest import mock

    with mock.patch.object(alerts, "ha_state_alert_in_the_loop", lambda *a: "stood-down"):
        for s in f.servers:
            alerts.check_ha6_in_the_loop(s, kea6.probe_kea6_health(s))


def _on_and_probed(f):
    _ipv6(True)
    for s in f.servers:
        kea6.probe_kea6_health(s)
    _learn(f)


def _pair(f, state6=("hot-standby", "hot-standby"), state4=("hot-standby", "hot-standby")):
    for name, s4, s6 in zip(("kea-a", "kea-b"), state4, state6, strict=True):
        f.script[(name, "dhcp4", "ha-heartbeat")] = heartbeat(s4, s4)
        f.script[(name, "dhcp6", "ha-heartbeat")] = heartbeat(s6, s6) if s6 else NO_HA
    f.script[("kea-a", "dhcp4", "status-get")] = status_get(state4[0], state4[1])
    if state6[0]:
        f.script[("kea-a", "dhcp6", "status-get")] = status_get(state6[0], state6[1])


# ── H5. the Servers page ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheServersPage:
    SENTENCE = b"These actions are sent to kea-dhcp4. kea-dhcp6's HA state is shown here and is not operated from Jen."  # (Q283, F7) once for the page

    def test_each_card_has_a_kea_dhcp6_ha_row_with_its_state_and_the_partners(self, logged_in_client, fake):
        _pair(fake, ("load-balancing", "partner-down"))
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data
        assert page.count(b"kea-dhcp6 HA</td>") == 2
        assert b"load-balancing" in page and b"partner-down" in page

    def test_the_partner_comes_from_status_get_because_a_real_heartbeat_carries_no_partner_state(
        self, logged_in_client, fake
    ):
        """The recorded kea-dhcp6 heartbeat (`G-replies-steady`) has no `partner-state`: the row's partner is the panel's `remote.last-state`."""
        _pair(fake)
        for name in ("kea-a", "kea-b"):
            fake.script[(name, "dhcp6", "ha-heartbeat")] = heartbeat("hot-standby")
        fake.script[("kea-a", "dhcp6", "status-get")] = status_get("hot-standby", "unavailable")
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data
        assert b"partner: unavailable" in page

    def test_the_kea_dhcp6_panel_is_read_with_status_get_of_service_dhcp6(self, logged_in_client, fake):
        _pair(fake, ("hot-standby", "hot-standby"), ("waiting", "waiting"))
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data
        assert b"kea-dhcp6 HA Status" in page
        assert page.count(b"kea-dhcp6 HA Status") == 1, "only kea-a has a status block in this world"
        assert ("kea-a", "dhcp6", "status-get") in fake.calls

    def test_the_sentence_stands_above_the_actions_for_an_admin_and_is_once_for_the_page(self, logged_in_client, fake):
        _pair(fake)
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data
        assert page.count(self.SENTENCE) == 1
        assert page.index(self.SENTENCE) < page.index(b"Heartbeat</button>")

    def test_a_viewer_sees_the_state_and_no_action_and_no_sentence(self, client, db, fake):
        _pair(fake)
        _on_and_probed(fake)
        _restricted_client(client, db, allowed_subnets=None, role="viewer", username="q282h_viewer")
        page = client.get("/servers").data
        assert b"kea-dhcp6 HA</td>" in page
        assert b"Heartbeat</button>" not in page and self.SENTENCE not in page

    def test_the_actions_are_kea_dhcp4s_alone(self, logged_in_client, fake):
        _pair(fake)
        _on_and_probed(fake)
        logged_in_client.get("/servers")
        fake.calls.clear()
        logged_in_client.post("/servers/ha/1/heartbeat")
        assert fake.sent(command="ha-heartbeat") == [("kea-a", "dhcp4", "ha-heartbeat")]

    def test_a_kea_dhcp6_with_no_hook_has_no_row_and_no_panel_and_no_sentence(self, logged_in_client, fake):
        _pair(fake, (None, None))
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data
        assert b"kea-dhcp6 HA" not in page and self.SENTENCE not in page
        assert ("kea-a", "dhcp6", "status-get") not in fake.calls

    def test_a_kea_dhcp6_that_was_asked_and_did_not_answer_says_not_read(self, logged_in_client, fake):
        _pair(fake)
        fake.script[("kea-b", "dhcp6", "ha-heartbeat")] = {
            "result": 1,
            "text": "unable to forward command to the dhcp6 service",
        }
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data
        assert page.count(b"kea-dhcp6 HA</td>") == 2 and b"Not read." in page

    def test_a_server_that_was_not_asked_has_no_row(self, logged_in_client, fake):
        _pair(fake)
        fake.servers[1]["api6_url"] = ""
        _on_and_probed(fake)
        assert logged_in_client.get("/servers").data.count(b"kea-dhcp6 HA</td>") == 1

    def test_the_degraded_banner_names_kea_dhcp6_when_no_kea_dhcp6_has_a_working_backup(self, logged_in_client, fake):
        _pair(fake, ("partner-down", "waiting"))
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data
        assert b"This kea-dhcp6 HA pair currently has no working backup." in page
        assert b"This HA pair currently has no working backup." not in page, "kea-dhcp4 is healthy and says nothing"

    def test_no_banner_while_one_kea_dhcp6_is_healthy_or_when_none_is_a_member(self, logged_in_client, fake):
        _pair(fake, ("hot-standby", "waiting"))
        _on_and_probed(fake)
        assert b"currently has no working backup" not in logged_in_client.get("/servers").data
        _pair(fake, (None, None))
        _learn(fake)
        assert b"currently has no working backup" not in logged_in_client.get("/servers").data

    def test_the_kea_dhcp4_banner_is_what_it_was_when_only_kea_dhcp4_is_degraded(self, logged_in_client, fake):
        _pair(fake, ("hot-standby", "hot-standby"), ("partner-down", "waiting"))
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data
        assert b"This HA pair currently has no working backup." in page
        assert b"This kea-dhcp6 HA pair" not in page


@pytest.fixture
def metrics_open(monkeypatch):
    """`/metrics` answers without a token (the fixture of `tests/test_dashboard.py`, here for the scrape)."""
    import configparser

    cfg = configparser.ConfigParser()
    cfg.read_dict({sec: dict(extensions.cfg.items(sec)) for sec in extensions.cfg.sections()})
    if "server" not in cfg:
        cfg["server"] = {}
    cfg["server"]["metrics_open"] = "true"
    monkeypatch.setattr(extensions, "cfg", cfg)


class TestNoPageViewSendsKeaDhcp6AHeartbeat:
    """(H11) The alert loop is the ONE sender of kea-dhcp6's `ha-heartbeat`; every page, poll and scrape reads what it remembered. A kea-dhcp6 that hangs after
    its last probe costs none of them anything."""

    def _world(self, fake):
        _pair(fake)
        _on_and_probed(fake)
        fake.calls.clear()

    def test_the_status_list_the_dashboard_metrics_health_and_the_rest_list_send_none(
        self, logged_in_client, client, key, fake, metrics_open
    ):
        from jen.services import health

        self._world(fake)
        kea.get_all_server_status()
        for path in (
            "/api/dashboard/catalog-data?widgets=attention,readiness,ddns_errors,ha_state",
            "/api/stats",
            "/metrics",
            "/health-center/data",
            "/servers",
            "/servers/ha/maintenance",
        ):
            logged_in_client.get(path)
        client.get("/api/v1/servers", headers=key)
        health.run_checks({"subnet_filter": lambda _s: True})
        health.run_checks({"subnet_filter": lambda _s: True, "probe_kea6": False})
        assert fake.sent(service="dhcp6", command="ha-heartbeat") == []
        assert fake.sent(service="dhcp4", command="ha-heartbeat") != [], "kea-dhcp4's own heartbeat is as it was"

    def test_the_loops_pass_sends_one_heartbeat_per_server(self, fake):
        self._world(fake)
        _learn(fake)
        assert fake.sent(service="dhcp6", command="ha-heartbeat") == [
            ("kea-a", "dhcp6", "ha-heartbeat"),
            ("kea-b", "dhcp6", "ha-heartbeat"),
        ]

    def test_the_page_shows_the_loops_answer_and_not_a_later_one_of_kea(self, logged_in_client, fake):
        _pair(fake, ("load-balancing", "load-balancing"))
        _on_and_probed(fake)
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat(
            "communication-recovery"
        )  # a word the page's own reference does not use
        page = logged_in_client.get("/servers").data
        assert b"load-balancing" in page and b"communication-recovery" not in page

    def test_a_ninety_one_second_old_answer_is_not_shown_and_a_fresh_one_is(self, logged_in_client, fake):
        _pair(fake)
        _on_and_probed(fake)
        assert logged_in_client.get("/servers").data.count(b"kea-dhcp6 HA</td>") == 2
        for entry in kea._LAST_HA6.values():
            entry["at"] -= 91
        page = logged_in_client.get("/servers").data
        assert b"kea-dhcp6 HA</td>" not in page and b"Not read." not in page
        assert b"These actions are sent to kea-dhcp4" not in page, "no kea-dhcp6 state is shown, so no sentence"

    def test_a_kea_dhcp6_that_hangs_after_its_last_probe_costs_the_pages_nothing(self, logged_in_client, fake):
        _pair(fake)
        _on_and_probed(fake)
        for s in fake.servers:
            s["api6_url"] = "http://127.0.0.1:1"  # nothing answers there any more
        fake.calls.clear()
        r = logged_in_client.get("/api/dashboard/catalog-data?widgets=attention")
        assert r.status_code == 200 and logged_in_client.get("/servers").status_code == 200
        assert fake.sent(service="dhcp6", command="ha-heartbeat") == []


# ── H5. status.json ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestStatusJson:
    def test_an_admin_reads_kea_dhcp6s_status_and_it_is_kea_dhcp6s_that_was_asked(self, client, db, fake):
        _pair(fake, ("load-balancing", "load-balancing"), ("hot-standby", "hot-standby"))
        _ipv6(True)
        _restricted_client(client, db, allowed_subnets=None, role="admin", username="q282h_admin")
        body = client.get("/servers/ha/1/status.json?service=dhcp6").get_json()
        assert body["reachable"] is True and body["local"]["state"] == "load-balancing"
        assert fake.sent(command="status-get") == [("kea-a", "dhcp6", "status-get")]

    def test_a_scoped_admin_reads_it_as_the_kea_dhcp4_one_is(self, client, db, fake):
        _pair(fake)
        _ipv6(True)
        _restricted_client(client, db, allowed_subnets=[1], role="admin", username="q282h_scoped")
        assert client.get("/servers/ha/1/status.json?service=dhcp6").status_code == 200
        assert client.get("/servers/ha/1/status.json").status_code == 200

    def test_the_default_is_kea_dhcp4_and_is_what_it_was(self, logged_in_client, fake):
        _pair(fake)
        body = logged_in_client.get("/servers/ha/1/status.json").get_json()
        assert body["reachable"] is True
        assert fake.sent(command="status-get") == [("kea-a", "dhcp4", "status-get")]

    def test_a_viewer_is_refused_and_nothing_is_asked(self, client, db, fake):
        _pair(fake)
        _ipv6(True)
        _restricted_client(client, db, allowed_subnets=None, role="viewer", username="q282h_viewer2")
        refused4 = client.get("/servers/ha/1/status.json")
        refused6 = client.get("/servers/ha/1/status.json?service=dhcp6")
        assert refused6.status_code == refused4.status_code != 200, (
            "refused as the kea-dhcp4 one is (the admin decorator's own answer)"
        )
        assert refused6.headers.get("Location") == refused4.headers.get("Location")
        assert not refused6.is_json
        assert fake.sent(command="status-get") == []

    def test_a_visitor_with_no_login_is_sent_to_the_login(self, client, fake):
        _ipv6(True)
        r = client.get("/servers/ha/1/status.json?service=dhcp6")
        assert r.status_code in (301, 302, 308) and fake.sent(command="status-get") == []

    def test_with_ipv6_off_it_is_a_404_and_nothing_is_asked(self, logged_in_client, fake):
        _pair(fake)
        assert logged_in_client.get("/servers/ha/1/status.json?service=dhcp6").status_code == 404
        assert fake.calls == []

    @pytest.mark.parametrize("value", ["d2", "dhcp", "DHCP6", "dhcp6,dhcp4", ""])
    def test_any_other_service_is_a_404(self, logged_in_client, fake, value):
        _pair(fake)
        _ipv6(True)
        assert logged_in_client.get(f"/servers/ha/1/status.json?service={value}").status_code == 404
        assert fake.calls == []

    def test_a_server_with_no_kea_dhcp6_address_is_not_reachable_and_asks_nothing(self, logged_in_client, fake):
        fake.servers[0]["api6_url"] = ""
        _ipv6(True)
        body = logged_in_client.get("/servers/ha/1/status.json?service=dhcp6").get_json()
        assert body["reachable"] is False and fake.calls == []


# ── H6. REST ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


@pytest.fixture
def key(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM api_keys WHERE name LIKE 'q282h_%%'")
    db.commit()
    key_id = _insert_api_key(db, "q282h_ro", created_by=1)
    with db.cursor() as cur:
        cur.execute("UPDATE api_keys SET key_hash=%s WHERE id=%s", (hashlib.sha256(RAW.encode()).hexdigest(), key_id))
    db.commit()
    api_auth._write_hits.clear()
    yield {"Authorization": f"Bearer {RAW}"}
    with db.cursor() as cur:
        cur.execute("DELETE FROM api_keys WHERE name LIKE 'q282h_%%'")
    db.commit()


class TestTheRestField:
    def test_the_kea6_object_carries_ha_state_while_ipv6_is_on(self, client, key, fake):
        _pair(fake, ("hot-standby", "partner-down"))
        _on_and_probed(fake)
        servers = client.get("/api/v1/servers", headers=key).get_json()["servers"]
        assert [s["kea6"]["ha_state"] for s in servers] == ["hot-standby", "partner-down"]
        assert set(servers[0]["kea6"]) == {
            "configured",
            "up",
            "version",
            "checked_at",
            "ha_state",
            "ha_partner_unreachable",
        }
        assert [s["ha_state"] for s in servers] == ["hot-standby", "hot-standby"], "kea-dhcp4's own field is its own"

    def test_it_is_null_when_not_asked_unanswered_or_not_an_ha_member(self, client, key, fake):
        _pair(fake, (None, "hot-standby"))
        fake.script[("kea-b", "dhcp6", "ha-heartbeat")] = {"result": 1, "text": "unable to forward"}
        _on_and_probed(fake)
        servers = client.get("/api/v1/servers", headers=key).get_json()["servers"]
        assert [s["kea6"]["ha_state"] for s in servers] == [None, None]

    def test_it_is_null_before_anything_has_probed_kea_dhcp6(self, client, key, fake):
        _pair(fake)
        _ipv6(True)
        servers = client.get("/api/v1/servers", headers=key).get_json()["servers"]
        assert [s["kea6"]["ha_state"] for s in servers] == [None, None]
        assert fake.sent(service="dhcp6") == []

    def test_with_ipv6_off_there_is_no_kea6_key_and_nothing_was_asked_of_kea_dhcp6(self, client, key, fake):
        _pair(fake)
        servers = client.get("/api/v1/servers", headers=key).get_json()["servers"]
        assert all("kea6" not in s for s in servers)
        assert set(servers[0]) == {
            "id",
            "name",
            "role",
            "up",
            "ha_state",
            "ha_partner_unreachable",
            "version",
            "packet_health",
        }
        assert fake.sent(service="dhcp6") == []

    def test_a_call_with_no_key_or_a_wrong_one_is_refused_and_nothing_is_asked(self, client, key, fake):
        _pair(fake)
        _on_and_probed(fake)
        fake.calls.clear()
        assert client.get("/api/v1/servers").status_code == 401
        assert client.get("/api/v1/servers", headers={"Authorization": "Bearer not_a_key"}).status_code == 401
        assert fake.calls == []

    def test_the_spec_and_the_docs_say_it(self, client, key):
        spec = client.get("/api/v1/openapi.json", headers=key)
        text = spec.get_data(as_text=True) if spec.status_code == 200 else ""
        if text:
            assert "kea-dhcp6's own HA state" in text
        import pathlib

        docs = (pathlib.Path(__file__).resolve().parent.parent / "templates" / "api_docs.html").read_text(
            encoding="utf-8"
        )
        assert '"ha_state": "hot-standby",\\n        "ha_partner_unreachable": false\\n      }' in docs


# ── H5. the maintenance page ─────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheMaintenancePage:
    SENTENCE = b"These actions are sent to kea-dhcp4. kea-dhcp6's HA state is shown on the Servers page and is not operated from Jen."  # (Q283, F7)

    def _record(self, srv_id, state="hot-standby"):
        with jen_db() as jdb, jdb.cursor() as cur:
            cur.execute("DELETE FROM settings WHERE setting_key='alert_state:event:ha_states'")
            cur.execute(
                "INSERT INTO settings (setting_key, setting_value) VALUES ('alert_state:event:ha_states', %s)",
                (json.dumps({f"{srv_id}:dhcp6": [state, state]}),),
            )
            jdb.commit()
        _invalidate_settings_cache()

    def test_the_sentence_is_there_while_a_kea_dhcp6_state_is_on_record(self, logged_in_client, fake):
        _ipv6(True)
        self._record(1)
        assert self.SENTENCE in logged_in_client.get("/servers/ha/maintenance").data

    def test_it_is_not_there_with_no_record_or_with_ipv6_off(self, logged_in_client, fake):
        _ipv6(True)
        assert self.SENTENCE not in logged_in_client.get("/servers/ha/maintenance").data
        self._record(1)
        _ipv6(False)
        assert self.SENTENCE not in logged_in_client.get("/servers/ha/maintenance").data

    def test_it_asks_no_daemon(self, logged_in_client, fake):
        _ipv6(True)
        self._record(1)
        logged_in_client.get("/servers/ha/maintenance")
        assert fake.calls == []


# ── H4. Health ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestHealth:
    def _ids(self, client):
        body = client.get("/health.json")
        return {c["id"]: c for c in body.get_json()["checks"]} if body.status_code == 200 else {}

    def test_the_run_has_the_row_while_ipv6_is_on_and_not_while_it_is_off(self, fake):
        from jen.services import health

        _pair(fake, ("hot-standby", "partner-down"))
        _on_and_probed(fake)
        rows = {c.id: c for c in health.run_checks({"subnet_filter": lambda _s: True})}
        assert (
            rows["kea6_ha_state"].status == "warn"
            and "kea-dhcp6 on kea-b: partner-down" in rows["kea6_ha_state"].detail
        )
        _ipv6(False)
        rows = {c.id: c for c in health.run_checks({"subnet_filter": lambda _s: True})}
        assert "kea6_ha_state" not in rows and "kea_ha_state" in rows

    def test_a_kea_dhcp6_that_is_no_member_is_skipped_never_a_failure(self, fake):
        from jen.services import health

        _pair(fake, (None, None))
        _on_and_probed(fake)
        rows = {c.id: c for c in health.run_checks({"subnet_filter": lambda _s: True})}
        assert (rows["kea6_ha_state"].status, rows["kea6_ha_state"].detail) == ("skip", "kea-dhcp6 is not an HA member")

    def test_the_run_of_a_caller_that_asks_no_kea_dhcp6_adds_no_probe(self, fake):
        from jen.services import health

        _pair(fake)
        _on_and_probed(fake)
        fake.calls.clear()
        health.run_checks({"subnet_filter": lambda _s: True, "probe_kea6": False})
        assert fake.sent(service="dhcp6", command="version-get") == []


# ── H3. the stored record over real loop turns ───────────────────────────────────────────────────────────────────────────────────────────


def _stored(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT setting_key, setting_value FROM settings WHERE setting_key LIKE 'alert_state:%ha%'")
        return {r["setting_key"]: r["setting_value"] for r in cur.fetchall()}


class TestTheStoredRecord:
    @pytest.fixture
    def loop(self, db, fake, monkeypatch):
        """IPv6 on, a pair in hot-standby for both daemons, the sender recorded, and the loop's own turn as a function."""
        sent = []
        monkeypatch.setattr(
            "jen.services.alerts.__emit_event", lambda *a, **kw: None
        )  # the events table is not this test's to fill
        monkeypatch.setattr(
            alerts, "send_alert", lambda t, *a, **kw: sent.append((t, kw.get("server_name"))) or [("t", True, "")]
        )
        _pair(fake)
        # (Q284, FI) a `status-get` nobody answered is no longer read as "the partner answers": kea-b's kea-dhcp6 answers it here, as a real one does
        fake.script[("kea-b", "dhcp6", "status-get")] = status_get()
        _on_and_probed(fake)
        alerts._unsaved_states.clear()

        def turn():
            for srv in fake.servers:
                alerts.ha_state_alert_in_the_loop(srv, "hot-standby")
            alerts.check_kea6_servers_in_the_loop()
            alerts.clear_orphan_ha_states()

        turn.sent = sent
        yield turn
        alerts._unsaved_states.clear()

    def test_both_keys_of_both_servers_survive_ten_turns(self, db, loop):
        """Each turn is the loop's: kea-dhcp4's check, kea-dhcp6's probe and heartbeat, and the orphan pass over BOTH stores."""
        for _ in range(10):
            loop()
            rec = json.loads(_stored(db)["alert_state:event:ha_states"])
            assert set(rec) == {"1", "2", "1:dhcp6", "2:dhcp6"}
        assert [t for t, _name in loop.sent if t == "ha_failover"] == []

    def test_the_condition_rows_of_a_failover_survive_the_orphan_pass_and_go_with_their_server(self, db, fake, loop):
        loop()
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("partner-down")
        for _ in range(3):
            alerts.check_kea6_servers_in_the_loop()
        assert "alert_state:ha_failover:1:dhcp6" in _stored(db)
        for _ in range(10):
            assert alerts.clear_orphan_ha_states() == 0
        assert "alert_state:ha_failover:1:dhcp6" in _stored(db)
        extensions.KEA_SERVERS[:] = fake.servers[1:]
        assert alerts.clear_orphan_ha_states() == 1
        assert "alert_state:ha_failover:1:dhcp6" not in _stored(db)

    def test_turning_ipv6_off_ends_kea_dhcp6s_rows_and_kea_dhcp4s_stay(self, db, fake, loop):
        loop()
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("partner-down")
        fake.script[("kea-a", "dhcp4", "ha-heartbeat")] = heartbeat("partner-down")
        alerts.check_kea6_servers_in_the_loop()
        alerts.ha_state_alert_in_the_loop(fake.servers[0], "partner-down")
        assert {"alert_state:ha_failover:1", "alert_state:ha_failover:1:dhcp6"} <= set(_stored(db))
        _ipv6(False)
        alerts.clear_orphan_ha_states()
        alerts.ha_state_alert_in_the_loop(fake.servers[0], "partner-down")
        rows = _stored(db)
        assert "alert_state:ha_failover:1" in rows and "alert_state:ha_failover:1:dhcp6" not in rows
        assert set(json.loads(rows["alert_state:event:ha_states"])) == {"1", "2"}

    def test_a_failover_of_one_daemon_is_told_once_with_its_name_and_the_other_is_quiet(self, db, fake, loop):
        loop()
        loop.sent.clear()
        fake.script[("kea-b", "dhcp6", "ha-heartbeat")] = heartbeat("partner-down")
        for _ in range(10):
            alerts.check_kea6_servers_in_the_loop()
        told = [s for s in loop.sent if s[0] == "ha_failover"]
        assert told == [("ha_failover", "kea-b (kea-dhcp6)")]


# ── no kea-dhcp6 command while IPv6 is off ───────────────────────────────────────────────────────────────────────────────────────────────


class TestIpv6Off:
    def test_every_surface_sends_not_one_command_of_service_dhcp6(self, client, db, key, fake, logged_in_client):
        _pair(fake)
        for s in fake.servers:
            kea._HEALTH_CACHE[("dhcp6", s["id"])] = {
                "configured": True,
                "up": True,
                "version": "3.0.5",
                "text": "",
                "at": 10**12,
            }
        from jen.services import health

        logged_in_client.get("/servers")
        logged_in_client.get("/servers/ha/maintenance")
        logged_in_client.get("/servers/ha/1/status.json")
        logged_in_client.get("/servers/ha/1/status.json?service=dhcp6")
        logged_in_client.get("/health")
        client.get("/api/v1/servers", headers=key)
        health.run_checks({"subnet_filter": lambda _s: True})
        kea.get_all_server_status()
        alerts.check_kea6_servers_in_the_loop()
        assert fake.sent(service="dhcp6") == []

    def test_the_servers_page_has_none_of_the_new_words(self, logged_in_client, fake):
        _pair(fake)
        page = logged_in_client.get("/servers").data
        for word in (b"kea-dhcp6 HA", b"kea-dhcp6's HA state", b"This kea-dhcp6 HA pair"):
            assert word not in page


# ── (Q282, N4) the Servers page shows kea-dhcp6's own write mode ─────────────────────────────────────────────────────────────────────────


class TestTheServersPageShowsKeaDhcp6sWriteMode:
    """`jen/routes/servers.py`, the block commented "(Q282, T6)", and `templates/_write_mode_badge.html`: the twin row `Write mode (kea-dhcp6)` is drawn from
    `capabilities.write_gate_for6`, which answers None while IPv6 is off or a server has no kea-dhcp6 address. kea-a has `config_transport6 = api` (and, Q283 F1, a write mode for kea-dhcp4: Live API); kea-b has an
    SSH host and no `config_transport6`, which is the file path (`kea_api_config.declared_transport(server, "dhcp6")`)."""

    @staticmethod
    def _world(f):
        f.servers[0]["config_transport"] = "api"
        f.servers[0]["config_transport6"] = "api"
        f.servers[1]["ssh_host"] = "kea-b.example"
        _pair(f)

    def test_each_server_says_api_or_file_while_ipv6_is_on(self, logged_in_client, fake):
        self._world(fake)
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data
        assert page.count(b'data-transport6="api"') == 1
        assert page.count(b'data-transport6="file"') == 1
        assert page.count(b"Write mode (kea-dhcp6)</td>") == 2
        assert b'data-transport6="off"' not in page

    def test_the_server_with_no_kea_dhcp6_address_has_no_row_for_it(self, logged_in_client, fake):
        self._world(fake)
        fake.servers[1]["api6_url"] = ""
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data
        assert page.count(b'data-transport6="api"') == 1
        assert b'data-transport6="file"' not in page
        assert page.count(b"Write mode (kea-dhcp6)</td>") == 1

    def test_an_admin_has_the_link_to_the_card_of_kea_dhcp6(self, logged_in_client, fake):
        self._world(fake)
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data
        assert b'href="/settings/kea#config-card-1-dhcp6"' in page
        assert b'href="/settings/kea#config-card-2-dhcp6"' in page

    def test_a_viewer_sees_the_row_and_has_no_link_to_the_card(self, client, db, fake):
        self._world(fake)
        _on_and_probed(fake)
        _restricted_client(client, db, allowed_subnets=None, role="viewer", username="q282n_viewer")
        page = client.get("/servers").data
        assert page.count(b'data-transport6="api"') == 1
        assert page.count(b'data-transport6="file"') == 1
        assert b"config-card-" not in page, (
            "the card is an admin's: a viewer's badge is not a link (neither kea-dhcp4's nor kea-dhcp6's)"
        )

    def test_ipv6_off_holds_no_data_transport6_and_no_row(self, logged_in_client, fake):
        self._world(fake)
        _ipv6(False)
        page = logged_in_client.get("/servers").data
        assert b"data-transport6" not in page
        assert b"Write mode (kea-dhcp6)" not in page
        assert b'data-transport="' in page, "kea-dhcp4's own badge is still there"

    def test_a_viewer_with_ipv6_off_holds_none_either(self, client, db, fake):
        self._world(fake)
        _ipv6(False)
        _restricted_client(client, db, allowed_subnets=None, role="viewer", username="q282n_viewer2")
        assert b"data-transport6" not in client.get("/servers").data

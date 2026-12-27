"""Q286, lane S: the Servers page's rows KY, KU and KV of the pass on Q285, through the Flask app (needs the test database).

Each names its control: the same request against what the page did before (the daemon was always kea-dhcp4; the banner said "could not be rolled back cleanly" for a change Kea never
proved; a link into a card did not open it)."""

import json
import pathlib
from datetime import datetime, timezone

import pytest

from jen import extensions
from jen.models import user
from jen.services import kea_changeset as cs
from jen.services import kea_host

ROOT = pathlib.Path(__file__).resolve().parent.parent
SID = 78


@pytest.fixture
def one_server(monkeypatch):
    server = {"id": SID, "name": "kea-q286", "ssh_host": "10.0.0.5", "ssh_user": "kea"}
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    before = user.get_global_setting(cs.ATTENTION_KEY, "")
    yield server
    user.set_global_setting(cs.ATTENTION_KEY, before)


def _restarts(monkeypatch):
    seen = []

    def action(server, service, verb):
        seen.append((service, verb))
        return {"ok": True}

    monkeypatch.setattr(kea_host, "service_action", action)
    return seen


def _note(service="dhcp6"):
    cs.record_attention(SID, service, "restore of revision #1", "config-restart-failed", server_name="kea-q286")


class TestKYTheDaemonIsNamedAndItsOwnButtonRestartsIt:
    def test_ky_the_banner_names_kea_dhcp6(self, logged_in_client, one_server, monkeypatch):
        """Row KY. Control: the banner said "A direct-socket recovery on kea-q286 is not proved" and named no daemon."""
        user.set_global_setting("ipv6_enabled", "true")
        try:
            _note()
            page = logged_in_client.get("/servers").data.decode()
        finally:
            user.set_global_setting("ipv6_enabled", "false")
        assert "kea-dhcp6 on kea-q286 did not restart" in page
        assert "Restart kea-dhcp6" in page and 'name="service" value="dhcp6"' in page

    def test_ky_the_route_restarts_that_daemon_and_settles_its_note(self, logged_in_client, one_server, monkeypatch):
        """Row KY. Control: the route restarted "dhcp4" whatever the form said, and the dhcp6 note stayed."""
        seen = _restarts(monkeypatch)
        user.set_global_setting("ipv6_enabled", "true")
        try:
            _note()
            logged_in_client.post(f"/servers/restart/{SID}", data={"service": "dhcp6"}, follow_redirects=True)
        finally:
            user.set_global_setting("ipv6_enabled", "false")
        assert seen == [("dhcp6", "restart")]
        assert not [i for i in cs.recovery_incidents() if i.get("category") == "config-restart-failed"]

    def test_ky_kea_dhcp6_is_not_restarted_with_ipv6_off(self, logged_in_client, one_server, monkeypatch):
        seen = _restarts(monkeypatch)
        logged_in_client.post(f"/servers/restart/{SID}", data={"service": "dhcp6"}, follow_redirects=True)
        assert seen == []

    def test_ky_a_form_with_no_daemon_restarts_kea_dhcp4(self, logged_in_client, one_server, monkeypatch):
        seen = _restarts(monkeypatch)
        logged_in_client.post(f"/servers/restart/{SID}", follow_redirects=True)
        assert seen == [("dhcp4", "restart")]


class TestKUTheBannerSaysWhatTheFlashSaid:
    def test_ku_not_proved_is_not_called_could_not_be_rolled_back(self, logged_in_client, one_server):
        """Row KU. Control: the same record without `not_proved` draws the old sentence."""
        incident = {
            "status": "rollback_failed",
            "service": "dhcp4",
            "summary": "edit subnet",
            "at": datetime.now(timezone.utc).isoformat(),
            "needs_hands": ["kea-q286"],
            "needs_hands_ids": [SID],
            "unproved": ["kea-q286"],
            "unproved_ids": [SID],
            "not_proved": "NOT PROVED",
            "lines": [],
        }
        user.set_global_setting(cs.ATTENTION_KEY, json.dumps({"incidents": [incident]}))
        page = logged_in_client.get("/servers").data.decode()
        assert "A configuration change is not proved on kea-q286" in page
        assert "could not be rolled back cleanly" not in page
        for key in ("unproved", "unproved_ids", "not_proved"):
            del incident[key]
        user.set_global_setting(cs.ATTENTION_KEY, json.dumps({"incidents": [incident]}))
        assert "could not be rolled back cleanly" in logged_in_client.get("/servers").data.decode()


class TestKVSource:
    def test_kv_a_link_into_a_card_opens_that_card_and_the_notes_wrap(self):
        """Row KV. Control: before Q286 `_card_toc` opened the first card for `#config-card-N`, and the incident lines had no wrap rule."""
        toc = (ROOT / "templates" / "_card_toc.html").read_text(encoding="utf-8")
        assert "card.contains(inside)" in toc
        page = (ROOT / "templates" / "servers.html").read_text(encoding="utf-8")
        assert ".incident-note { overflow-wrap: anywhere" in page

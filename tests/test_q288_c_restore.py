"""Q288, lane C: rows MQ (the restore half), MD 2 and MU 10 of the pass on Q286 (`pass/reports/q286.md`), through the Flask app (needs the test database).

The Kea host is the helper fake; a Live API daemon is the stateful fake of `tests/e2e/_fake_kea_server.py`. Each test names its row and its control: this file run against v7.4.0.
"""

import copy
import json

import pytest

from jen import extensions
from jen.models import user
from jen.models.db import jen_db
from jen.services import config_revisions as rev
from jen.services import kea_api_config as api
from jen.services import kea_changeset as cs
from jen.services import kea_host
from tests import _kea_api_world as world
from tests._kea_host_fakes import FakeHelper
from tests.e2e._fake_kea_server import TWO_SUBNET_DHCP4, StatefulKeaServer

SID = 7288


def _cfg(lifetime):
    out = {"Dhcp4": copy.deepcopy(TWO_SUBNET_DHCP4)}
    out["Dhcp4"]["valid-lifetime"] = lifetime
    return out


def _wipe():
    with jen_db() as db, db.cursor() as cur:
        cur.execute("DELETE FROM kea_config_revisions WHERE server_id=%s", (SID,))


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr("jen.services.investigation_logging.restore_window", lambda server, now=None: "")
    monkeypatch.setattr(cs, "_read_back_sleep", lambda seconds: None, raising=False)
    before = user.get_global_setting(cs.ATTENTION_KEY, "")
    user.set_global_setting(cs.ATTENTION_KEY, "")
    _wipe()
    yield
    _wipe()
    user.set_global_setting(cs.ATTENTION_KEY, before)


@pytest.fixture
def host(monkeypatch):
    """A File over SSH server: the file holds lifetime 1000, the revision to restore says 7000."""
    server = {"id": SID, "name": "kea-q288", "ssh_host": "10.0.0.5", "ssh_user": "kea"}
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    helper = FakeHelper()
    helper.configs[(SID, "dhcp4")] = _cfg(1000)
    helper.shas[(SID, "dhcp4")] = "sha-old"
    helper.responses["test-config"] = {"ok": True}
    helper.responses["service"] = {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}
    monkeypatch.setattr(kea_host, "helper_call", helper.helper_call)
    monkeypatch.setattr(kea_host, "record_helper_status", lambda *a, **k: None)
    target = rev.record(SID, "dhcp4", _cfg(7000), "sha-target", "the one to restore", hash_kind="raw")
    rev.record(SID, "dhcp4", _cfg(1000), "sha-old", "what runs", hash_kind="raw")
    helper.target = target
    return helper


def _lost(helper, lands):
    """The helper's answer to the write is lost; `lands`: "new" the write ran, "no" it did not, "unreadable" the file cannot be read afterward, "else" it holds something else."""

    def apply(server, op, payload):
        if lands == "new":
            helper.configs[(SID, "dhcp4")] = copy.deepcopy(payload["config"])
            helper.shas[(SID, "dhcp4")] = "sha-new"
        elif lands == "unreadable":
            helper.configs.pop((SID, "dhcp4"))
        elif lands == "else":
            helper.configs[(SID, "dhcp4")] = _cfg(2)
        raise kea_host.HelperError("the answer was lost")

    helper.responses["apply-config"] = apply


def _restore(client, rev_id):
    return client.post(f"/servers/{SID}/config-history/{rev_id}/restore", follow_redirects=True).data.decode()


def _restarts(helper):
    return [p["action"] for _s, op, p in helper.calls if op == "service" and p.get("action") == "restart"]


class TestMQARestoreAsksWhatTheFileHolds:
    def test_mq_a_write_that_landed_goes_on_to_the_restart(self, logged_in_client, host):
        """Row MQ. Before Q288: "Restore failed", the file held the revision, the daemon did not, and the next unrelated change put it live without a word."""
        _lost(host, "new")
        page = _restore(logged_in_client, host.target)
        assert "its file holds revision" in page and "Restored revision" in page, page[-3000:]
        assert "Restore failed" not in page
        assert _restarts(host) == ["restart"]
        assert rev.latest(SID, "dhcp4")["source"] == "restore"
        assert cs.attention() is None

    def test_mq_a_write_that_did_not_land_says_the_file_is_unchanged(self, logged_in_client, host):
        _lost(host, "no")
        page = _restore(logged_in_client, host.target)
        assert "its file was read back unchanged" in page, page[-3000:]
        assert _restarts(host) == [] and cs.attention() is None

    @pytest.mark.parametrize("lands, said", [("unreadable", "could not be read back"), ("else", "is neither that")])
    def test_mq_a_file_nobody_can_speak_for_is_a_notice(self, logged_in_client, host, lands, said):
        """Row MQ and MW 2: a notice on Servers and in Health, never "was not restored"."""
        _lost(host, lands)
        page = _restore(logged_in_client, host.target)
        assert "NOT KNOWN for kea-q288" in page and said in page, page[-3000:]
        assert _restarts(host) == []
        (incident,) = cs.attention()["incidents"]
        assert incident["file_unknown"] == ["kea-q288"]
        servers = logged_in_client.get("/servers").data.decode()
        assert "Jen does not know what the configuration file on kea-q288 holds" in servers
        assert "could not be rolled back cleanly" not in servers


class TestMD2TheNoticeOfAnUnansweredRestore:
    def test_md2_the_route_stores_that_the_file_is_untouched(self, logged_in_client, monkeypatch):
        """Row MD 2: a restore over the API that Kea never answered. Its notice says nothing reached the file, so the settlement that finds the daemon without it ends it. Control: before
        Q288 the notice stayed until a superadmin acknowledged it."""
        fake = StatefulKeaServer(_cfg(1000)["Dhcp4"])
        fake.hang_seconds = 1.2
        fake.start()
        try:
            server = {"id": SID, "name": "kea-q288", "api_url": fake.url, "config_transport": "api"}
            monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
            monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
            world.install_wait(monkeypatch, fake)
            world.install_probes(monkeypatch)
            target = rev.record(SID, "dhcp4", _cfg(7000), "0" * 64, "the one to restore", hash_kind="kea")
            fake.hang = {"config-set": "before"}
            _restore(logged_in_client, target)
            (note,) = cs.attention()["incidents"]
            assert note["category"] == "config-api-unverified" and note["file_untouched"] is True, note
            fake.hang = {}
            with jen_db() as db, db.cursor() as cur:
                cur.execute(
                    "UPDATE kea_config_revisions SET created_at = created_at - INTERVAL %s SECOND WHERE server_id=%s",
                    (api.PENDING_SETTLE_SECONDS + 60, SID),
                )
            lines, settled = api.settle_pending(server, "dhcp4")
            assert settled, lines
            assert cs.attention() is None, cs.attention()
        finally:
            fake.stop()


class TestMUTheBannerAndTheCard:
    def test_mu10_the_banner_names_the_daemon_and_links_its_card(self, logged_in_client, monkeypatch):
        """Row MU 10: "Settle it now on that server's Write mode card" had no link and did not say which of the two cards."""
        server = {"id": SID, "name": "kea-q288", "ssh_host": "10.0.0.5", "ssh_user": "kea"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        incident = {
            "status": "rollback_failed",
            "service": "dhcp6",
            "summary": "x",
            "at": "2026-01-01T00:00:00+00:00",
            "needs_hands": ["kea-q288"],
            "needs_hands_ids": [SID],
            "unproved": ["kea-q288"],
            "unproved_ids": [SID],
            "not_proved": "NOT PROVED",
            "lines": [],
        }
        user.set_global_setting(cs.ATTENTION_KEY, json.dumps({"incidents": [incident]}))
        page = logged_in_client.get("/servers").data.decode()
        # (Q290, PZ) IPv6 is switched off here, so there is no kea-dhcp6 card to link to: the notice says why (the page's Write mode badge still links the kea-dhcp4 card)
        notice = " ".join(
            page.split("A configuration change is not proved on", 1)[1].split('class="u-bd72d7"', 1)[0].split()
        )
        assert "config-card-" not in notice and "kea-dhcp6 Write mode card of kea-q288 says" in notice, notice
        assert "only while IPv6 is switched on and the server has a kea-dhcp6 address" in notice
        assert "its file may or may not hold it" in page
        # the control: with the card there, the name is its link and the sentence is gone
        user.set_global_setting("ipv6_enabled", "true")
        try:
            server["api6_url"] = "http://127.0.0.1:9/"
            page = logged_in_client.get("/servers").data.decode()
            assert f'href="/settings/kea#config-card-{SID}-dhcp6">kea-q288</a>' in page, page[-4000:]
            assert "only while IPv6 is switched on" not in page
        finally:
            user.set_global_setting("ipv6_enabled", "false")

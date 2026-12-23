"""
tests/test_q283_history6.py
───────────────────────────
Q283 (R2) - a kea-dhcp6 configuration revision is not there while IPv6 is off.

The rule is ONE definition (`servers._service_is_here`, `servers._revision_is_here`) used by the history list, its detail, both downloads and the restore. The restore is the only one of them that sends
a command: with kea-dhcp6 on Live API (`config_transport6` survives IPv6 being turned off) it reached `config-set` and `config-write` on a daemon the page says is not there.
"""

import copy
import json
import re
from pathlib import Path

import pytest

from jen.models.user import _invalidate_settings_cache, set_global_setting
from tests._page import without_the_clock
from tests.test_q282_transport6_routes import (  # noqa: F401  (the Q282 fixture of a server whose kea-dhcp6 is on Live API)
    aw,
    base6,
)


def _ipv6(on):
    set_global_setting("ipv6_enabled", "true" if on else "false")
    _invalidate_settings_cache()


def _row(service):
    cfg = {"Dhcp6" if service == "dhcp6" else "Dhcp4": copy.deepcopy(base6())}
    cfg["Dhcp6" if service == "dhcp6" else "Dhcp4"]["valid-lifetime"] = 4321
    return {
        "id": 77,
        "server_id": 1,
        "service": service,
        "config": json.dumps(cfg),
        "sha256": "e" * 64,
        "hash_kind": "kea",
        "source": "jen",
        "summary": "an earlier configuration",
        "created_at": "2026-12-01 00:00:00",
        "created_by": "x",
    }


@pytest.fixture
def stored(monkeypatch):
    """The revision store answers with a kea-dhcp6 row, whatever the id."""
    monkeypatch.setattr("jen.services.config_revisions.get", lambda rev_id: _row("dhcp6"))
    monkeypatch.setattr("jen.services.config_revisions.previous", lambda *a, **k: None)
    monkeypatch.setattr("jen.services.config_revisions.list_revisions", lambda *a, **k: [])


class TestAKeaDhcp6RevisionIsNotThereWhileIpv6IsOff:
    def test_the_restore_sends_nothing_to_kea_dhcp6(self, logged_in_client, aw, stored):  # noqa: F811
        _ipv6(False)
        try:
            before = len(aw.daemon.commands)
            logged_in_client.post("/servers/1/config-history/77/restore", follow_redirects=False)
            assert aw.daemon.commands[before:] == []
            assert aw.daemon.running.get("valid-lifetime") != 4321
        finally:
            _ipv6(True)

    @pytest.mark.parametrize("suffix", ["", "/download", "/download-raw"])
    def test_the_detail_and_both_downloads_do_not_serve_it(self, logged_in_client, aw, stored, suffix):  # noqa: F811
        _ipv6(False)
        try:
            r = logged_in_client.get(f"/servers/1/config-history/77{suffix}", follow_redirects=False)
            assert r.status_code in (302, 404)
            assert b"4321" not in without_the_clock(r.data)
            if r.status_code == 302:
                assert "config-history/77" not in r.headers["Location"]
        finally:
            _ipv6(True)

    def test_the_list_of_kea_dhcp6_is_a_404(self, logged_in_client, aw, stored):  # noqa: F811
        _ipv6(False)
        try:
            assert logged_in_client.get("/servers/1/config-history?service=dhcp6").status_code == 404
            assert logged_in_client.get("/servers/1/config-history?service=dhcp4").status_code == 200
        finally:
            _ipv6(True)

    def test_with_ipv6_on_the_list_and_the_detail_are_there(self, logged_in_client, aw, stored):  # noqa: F811
        assert logged_in_client.get("/servers/1/config-history?service=dhcp6").status_code == 200
        assert logged_in_client.get("/servers/1/config-history/77").status_code == 200


class TestEveryRouteThatTakesARevisionAsksTheOneDefinition:
    def test_no_route_reads_a_revisions_server_without_the_definition(self):
        src = (Path(__file__).resolve().parent.parent / "jen" / "routes" / "servers.py").read_text(encoding="utf-8")
        assert 'rev["server_id"] != server_id' not in src
        assert len(re.findall(r"if not _revision_is_here\(rev, server_id\)", src)) == 3
        # the whole tree: no other route module opens a stored revision
        for path in (Path(__file__).resolve().parent.parent / "jen" / "routes").rglob("*.py"):
            if path.name == "servers.py":
                continue
            text = path.read_text(encoding="utf-8")
            assert "config_revisions" not in text or "__rev.get(" not in text, path

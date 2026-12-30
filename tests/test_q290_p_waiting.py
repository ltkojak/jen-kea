"""Q290, lane P: row PZ of the pass on 7.4.2 (`pass/reports/q289.md`), "the Updates line and its neighbors tell different stories".

Five states, and what the Updates card (Settings, System), Health's row and the Servers page say in each. `config_revisions.waiting_changes` answers all three; the last test holds that nothing
else lists the waiting rows. The records are the real ones (these tests need the test database). Control run on 28e19074: every state below but the plain ones fails there.
"""

import ast
import pathlib

import pytest

from jen import extensions
from jen.models.db import jen_db
from jen.models.user import _invalidate_settings_cache, set_global_setting
from jen.services import config_revisions as rev
from jen.services import health
from jen.services import kea_changeset as cs
from tests.conftest import restricted_client

ROOT = pathlib.Path(__file__).resolve().parent.parent
SID = 7291
GONE = 7299
LINE = 'id="update-waiting-change"'
UNREADABLE = "The record of configuration changes cannot be read, so Jen cannot tell whether a change is waiting on kea-z (kea-dhcp4)."
WAITS = "A configuration change is waiting to be settled on kea-z (kea-dhcp4)."
REMOVED = f"A configuration change is waiting to be settled on a server that is no longer configured (id {GONE}); dismiss the notice on the Servers page."
SUPERADMIN = "A superadmin settles it on the server&#39;s Write mode card."
LINK = f'href="/settings/kea#config-card-{SID}'


def _wipe():
    with jen_db() as db, db.cursor() as cur:
        cur.execute("DELETE FROM kea_config_revisions WHERE server_id=%s", (SID,))


@pytest.fixture(autouse=True)
def world(monkeypatch):
    monkeypatch.setattr(
        extensions,
        "KEA_SERVERS",
        [{"id": SID, "name": "kea-z", "api_url": "http://127.0.0.1:9/", "api6_url": "http://127.0.0.1:9/"}],
    )
    cs.clear_attention()
    _wipe()
    yield
    cs.clear_attention()
    _wipe()
    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()


def waiting_row(service="dhcp4"):
    top = "Dhcp6" if service == "dhcp6" else "Dhcp4"
    assert rev.record(SID, service, {top: {}}, "d" * 64, "in flight", hash_kind="kea", source="pending")


def unreadable_row():
    """A row that is there and cannot be decrypted, as after a restore under another key."""
    waiting_row()
    with jen_db() as db, db.cursor() as cur:
        cur.execute("UPDATE kea_config_revisions SET config='v1:not-a-token' WHERE server_id=%s", (SID,))


def not_proved(sid=SID, name="kea-z", service="dhcp4"):
    result = cs.ChangeSetResult(
        "rollback_failed",
        "ok",
        needs_hands=[name],
        needs_hands_ids=[sid],
        unproved=[name],
        unproved_ids=[sid],
        not_proved_line=f"{name} is not proved",
    )
    assert cs.record_outcome(result, service, "a pool edit")


def line_of(client):
    r = client.get("/settings/system")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    return html.split(LINE, 1)[1].split("</div>", 1)[0] if LINE in html else ""


def servers_page(client):
    r = client.get("/servers")
    assert r.status_code == 200
    return r.get_data(as_text=True)


def banner_of(page):
    """The Servers notice of a change that is not proved, up to the end of its own lines (the page's Write mode badges link the cards too)."""
    assert "A configuration change is not proved on" in page
    return " ".join(page.split("A configuration change is not proved on", 1)[1].split('class="u-bd72d7"', 1)[0].split())


def health_row(app, role="superadmin"):
    with app.test_request_context("/health"):
        return health._links_for_caller([health._direct_socket_recovery({"role": role})], {"role": role})[0]


def test_pz_control_nothing_waits(logged_in_client, app):
    assert line_of(logged_in_client) == ""
    row = health_row(app)
    assert (row.status, row.detail) == ("ok", "no direct-socket change is waiting to be proved")
    page = servers_page(logged_in_client)
    assert 'id="waiting-unread"' not in page and "no longer configured" not in page
    assert rev.waiting_changes() == []


def test_pz_a_record_that_cannot_be_read_is_never_none_waiting(logged_in_client, app):
    """Row PZ, state 1. Before: no line, Servers silent, Health green."""
    unreadable_row()
    line = line_of(logged_in_client)
    assert UNREADABLE in line and "<a " not in line, line
    row = health_row(app)
    assert row.status == "fail" and UNREADABLE in row.detail, row.detail
    assert row.fix_url == "" and row.fix_hint == ""
    page = servers_page(logged_in_client)
    assert 'id="waiting-unread"' in page and UNREADABLE in page


def test_pz_the_whole_store_unreadable_says_it_once_per_daemon_that_has_a_card(logged_in_client, monkeypatch):
    def broken(sid, service):
        raise rev.RevisionStoreUnreadable("no")

    monkeypatch.setattr(rev, "pending", broken)
    assert [(e["service"], e["state"]) for e in rev.waiting_changes()] == [("dhcp4", "unreadable")]
    set_global_setting("ipv6_enabled", "true")
    _invalidate_settings_cache()
    assert [e["service"] for e in rev.waiting_changes()] == ["dhcp4", "dhcp6"]


def test_pz_with_the_database_down_health_says_unknown_and_never_nothing_waits(logged_in_client, app, monkeypatch):
    """PZ: neither the notes nor the record of changes can be read. The row stays unknown (Q188) and says the sentence of the Updates line."""
    from jen.models import db as db_mod

    def down():
        raise RuntimeError("connection refused")

    monkeypatch.setattr(db_mod, "jen_db", down)
    with app.app_context():
        row = health._direct_socket_recovery({})
    assert row.status == "skip" and UNREADABLE in row.detail and "no direct-socket change" not in row.detail, row.detail


def test_pz_a_kea_dhcp6_change_waits_with_ipv6_off(logged_in_client, app):
    """Row PZ, state 2. Before: no line, while Health and Servers said it waits."""
    waiting_row("dhcp6")
    line = line_of(logged_in_client)
    assert "waiting to be settled on" in line and "kea-z (kea-dhcp6)." in line, line
    assert "<a " not in line and "has a kea-dhcp6 card only while IPv6 is switched on" in line
    row = health_row(app)
    assert row.status == "fail" and "kea-z (kea-dhcp6)" in row.detail and row.fix_url == "", row.detail
    set_global_setting("ipv6_enabled", "true")
    _invalidate_settings_cache()
    line = line_of(logged_in_client)
    assert f'{LINK}-dhcp6">kea-z (kea-dhcp6)</a>' in line and "only while IPv6" not in line, line


def test_pz_the_servers_notice_links_no_kea_dhcp6_card_that_is_not_shown(logged_in_client):
    """Row PZ, state 2 on the Servers page. Before: with IPv6 switched off the notice linked a kea-dhcp6 card that the settings page does not draw."""
    not_proved(service="dhcp6")
    banner = banner_of(servers_page(logged_in_client))
    assert "config-card-" not in banner and rev.NO_DHCP6_CARD in banner, banner
    set_global_setting("ipv6_enabled", "true")
    _invalidate_settings_cache()
    banner = banner_of(servers_page(logged_in_client))
    assert f'{LINK}-dhcp6">kea-z</a>' in banner and rev.NO_DHCP6_CARD not in banner, banner


def test_pz_a_dismissed_notice_leaves_health_failing(logged_in_client, app):
    """Row PZ, state 3. Before: Health said "no direct-socket change is waiting to be proved"."""
    waiting_row()
    not_proved()
    assert cs.dismiss_rollback_notes() and not cs.unsettled_changes()
    row = health_row(app)
    assert (row.status, row.detail) == ("fail", WAITS)
    assert row.fix_url == "/settings/kea" and row.fix_hint == "Settle it on the server's Write mode card."
    assert rev.discard_pending(SID, "dhcp4") == 1
    assert health_row(app).status == "ok", "the control: the row gone, nothing waits"


def test_pz_a_notice_and_its_row_are_one_change_in_health(logged_in_client, app):
    waiting_row()
    not_proved()
    row = health_row(app)
    assert row.status == "fail" and "could not be proved or put back on kea-z" in row.detail
    assert "waiting to be settled" not in row.detail, "the notice already says it"


def test_pz_a_server_that_was_removed(logged_in_client, app):
    """Row PZ, state 4. Before: the line named it and linked a card that is not there."""
    not_proved(GONE, "kea-gone")
    line = line_of(logged_in_client)
    assert REMOVED in line and "<a " not in line and "kea-gone" not in line, line
    row = health_row(app)
    assert row.status == "fail" and REMOVED in row.detail
    page = servers_page(logged_in_client)
    assert f"a server that is no longer configured (id {GONE})" in page
    assert f"config-card-{GONE}" not in page


def test_pz_control_a_configured_server_is_linked(logged_in_client):
    not_proved()
    assert f'{LINK}">kea-z (kea-dhcp4)</a>' in line_of(logged_in_client)
    page = servers_page(logged_in_client)
    assert f'{LINK}">kea-z</a>' in page and SUPERADMIN not in page


def test_pz_an_admin_is_told_a_superadmin_settles_it(client, db, app):
    """Row PZ, state 5. Before: the line led to a card with no change and no button, and said nothing of who settles it."""
    with db.cursor() as cur:
        cur.execute("DELETE FROM users WHERE username='q290p_admin'")
    db.commit()
    restricted_client(client, db, allowed_subnets=None, role="admin", username="q290p_admin")
    try:
        waiting_row()
        not_proved()
        line = line_of(client)
        assert "kea-z (kea-dhcp4)." in line and SUPERADMIN in line and "<a " not in line, line
        banner = banner_of(servers_page(client))
        assert SUPERADMIN in banner and "config-card-" not in banner and "kea-z" in banner, banner
        cs.dismiss_rollback_notes()
        row = health_row(app, "admin")
        assert row.status == "fail" and row.fix_url == "" and row.detail.endswith("Write mode card."), row.detail
    finally:
        with db.cursor() as cur:
            cur.execute("DELETE FROM users WHERE username='q290p_admin'")
        db.commit()


def _sources():
    for top in ("jen", "plugins"):
        for path in sorted((ROOT / top).rglob("*.py")):
            yield path.relative_to(ROOT).as_posix(), ast.parse(path.read_text(encoding="utf-8"))


def test_pz_one_function_answers_what_waits():
    """Row PZ. Who reads a `pending` row: the store, the two writers that settle one, and the Write mode card for its own server. The Updates line, Health and the Servers page ask
    `waiting_changes`; a new place that lists waiting rows for a page fails here."""
    readers, askers = set(), set()
    for path, tree in _sources():
        aliases = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "jen.services":
                aliases |= {a.asname or a.name for a in node.names if a.name == "config_revisions"}
            if isinstance(node, ast.Import):
                aliases |= {a.asname for a in node.names if a.name == "jen.services.config_revisions" and a.asname}
        for node in ast.walk(tree):
            func = node.func if isinstance(node, ast.Call) else None
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in aliases:
                if func.attr == "pending":
                    readers.add(path)
                if func.attr == "waiting_changes":
                    askers.add(path)
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and "source='pending'" in node.value:
                assert path == "jen/services/config_revisions.py", path
    assert readers == {
        "jen/services/kea_api_config.py",
        "jen/services/kea_transport_switch.py",
        "jen/routes/settings/infrastructure.py",
    }
    assert askers == {"jen/routes/servers.py", "jen/routes/settings/__init__.py", "jen/services/health.py"}

"""
tests/test_q289_u_updates_line.py
─────────────────────────────────
(Q289, D14) Settings -> System prints one line on the Updates card while a change Jen sent and Kea never proved is
waiting: the server, its daemon and a link to that Write mode card. It is the Servers banner's own reading
(`kea_changeset.unsettled_changes`) and its own condition (`not_proved`), so what these tests record is recorded with
the change set's own writers, and nothing of that reading is stood in.

The line also reads the Write mode card's own record (`config_revisions.pending`), so a notice an admin dismissed on
Servers and a change left by a Jen that was stopped in the middle of sending it still show (`TestAPendingRow`).
"""

import pytest
import requests

from jen.models.user import _invalidate_settings_cache, set_global_setting
from jen.services import kea_changeset as cs

LINE = 'id="update-waiting-change"'


@pytest.fixture(autouse=True)
def no_incidents():
    cs.clear_attention()
    yield
    cs.clear_attention()


def _not_proved(sid=1, name="kea-a", service="dhcp4"):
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


def _page(client):
    r = client.get("/settings/system")
    assert r.status_code == 200
    return r.get_data(as_text=True)


def _line(html):
    assert html.count(LINE) == 1
    return html.split(LINE, 1)[1].split("</div>", 1)[0]


class TestTheLine:
    """D14."""

    def test_nothing_is_printed_when_nothing_waits(self, logged_in_client):
        html = _page(logged_in_client)
        assert LINE not in html and "waiting to be settled" not in html

    def test_a_change_not_proved_names_the_server_and_links_its_card(self, logged_in_client):
        _not_proved()
        line = _line(_page(logged_in_client))
        assert "A configuration change is waiting to be settled on" in line
        assert '<a href="/settings/kea#config-card-1">kea-a (kea-dhcp4)</a>' in line, line
        assert line.count("<a ") == 1

    def test_it_is_inside_the_updates_card(self, logged_in_client):
        _not_proved()
        card = _page(logged_in_client).split('id="sys-updates"', 1)[1].split('id="update-overlay"', 1)[0]
        assert LINE in card

    def test_two_servers_are_one_line_and_the_same_one_twice_is_named_once(self, logged_in_client, monkeypatch):
        from jen import extensions

        # (Q290, PZ) both are configured: a server Jen no longer has is named as such and not linked
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a"}, {"id": 2, "name": "kea-b"}])
        _not_proved(1, "kea-a")
        _not_proved(2, "kea-b")
        both = cs.ChangeSetResult(
            "rollback_failed",
            "ok",
            needs_hands=["kea-a", "kea-b"],
            needs_hands_ids=[1, 2],
            unproved=["kea-a", "kea-b"],
            unproved_ids=[1, 2],
            not_proved_line="both",
        )
        assert cs.record_outcome(both, "dhcp4", "a pool edit")
        line = _line(_page(logged_in_client))
        assert line.count("kea-a (kea-dhcp4)") == 1 and line.count("kea-b (kea-dhcp4)") == 1
        assert line.count("<a ") == 2

    def test_a_settled_change_takes_the_line_with_it(self, logged_in_client):
        _not_proved()
        assert LINE in _page(logged_in_client)
        cs.settled({"id": 1, "name": "kea-a"}, "dhcp4", None)
        assert LINE not in _page(logged_in_client)

    @pytest.mark.parametrize(
        "status,extra",
        [
            ("rolled_back", {}),
            ("rollback_failed", {"needs_hands": ["kea-a"], "needs_hands_ids": [1]}),
            ("rollback_failed", {"unproved": ["kea-a"], "unproved_ids": [1]}),
        ],
        ids=[
            "rolled back",
            "a rollback that failed over SSH: nothing to settle",
            "no NOT PROVED line: the banner offers no Settle it now",
        ],
    )
    def test_an_incident_with_nothing_to_settle_prints_nothing(self, logged_in_client, status, extra):
        assert cs.record_outcome(cs.ChangeSetResult(status, "ok", **extra), "dhcp4", "a pool edit")
        assert cs.attention(), "the incident is on record"
        assert LINE not in _page(logged_in_client)

    @pytest.mark.parametrize("on", [True, False])
    def test_a_kea_dhcp6_change_is_linked_to_its_own_card_and_only_with_ipv6_on(
        self, logged_in_client, monkeypatch, on
    ):
        from jen import extensions

        server = {"id": 1, "name": "kea-a", "api_url": "http://k:8000/", "api6_url": "http://k:8001/"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        _not_proved(service="dhcp6")
        set_global_setting("ipv6_enabled", "true" if on else "false")
        _invalidate_settings_cache()
        try:
            html = _page(logged_in_client)
        finally:
            set_global_setting("ipv6_enabled", "false")
            _invalidate_settings_cache()
        line = _line(html)
        if not on:
            # (Q290, PZ) it waits with IPv6 off too, as Health and Servers say: named, with no card to link
            assert "kea-a (kea-dhcp6)" in line and "<a " not in line, line
            assert "has a kea-dhcp6 card only while IPv6 is switched on" in line
            return
        assert "#config-card-1-dhcp6" in line and "kea-a (kea-dhcp6)" in line

    def test_the_line_sends_nothing_to_kea(self, logged_in_client, monkeypatch):
        """D14: the page with a waiting change asks over HTTP exactly what the page without one asks."""
        sent = []
        real = requests.Session.request

        def watch(self, method, url, *a, **kw):
            sent.append((method, url))
            return real(self, method, url, *a, **kw)

        monkeypatch.setattr(requests.Session, "request", watch)
        _page(logged_in_client)
        without = list(sent)
        sent.clear()
        _not_proved()
        assert LINE in _page(logged_in_client)
        assert sent == without


class TestAPendingRow:
    """D14, the maintainer's word: the Updates card shows a waiting change. The row a change over the API wrote before
    it sent `config-set` is one, whether or not a notice of it is on the Servers page."""

    @pytest.fixture
    def server(self, monkeypatch):
        from jen import extensions
        from jen.services import config_revisions as rev

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 7, "name": "kea-p"}])
        rev.discard_pending(7, "dhcp4")
        rev.discard_pending(7, "dhcp6")
        yield rev
        rev.discard_pending(7, "dhcp4")
        rev.discard_pending(7, "dhcp6")

    def test_a_pending_row_alone_prints_the_line(self, logged_in_client, server):
        assert LINE not in _page(logged_in_client)
        assert server.record(7, "dhcp4", {"Dhcp4": {}}, "p", "in flight", hash_kind="kea", source="pending")
        line = _line(_page(logged_in_client))
        assert "#config-card-7" in line and "kea-p (kea-dhcp4)" in line and line.count("<a ") == 1

    def test_dismissing_the_notice_on_servers_leaves_the_line(self, logged_in_client, server):
        assert server.record(7, "dhcp4", {"Dhcp4": {}}, "p", "in flight", hash_kind="kea", source="pending")
        _not_proved(sid=7, name="kea-p")
        assert cs.dismiss_rollback_notes()
        assert not cs.unsettled_changes(), "the control: the banner's reading is empty after Dismiss"
        line = _line(_page(logged_in_client))
        assert line.count("kea-p (kea-dhcp4)") == 1

    def test_a_row_and_a_notice_of_the_same_server_are_named_once(self, logged_in_client, server):
        assert server.record(7, "dhcp4", {"Dhcp4": {}}, "p", "in flight", hash_kind="kea", source="pending")
        _not_proved(sid=7, name="kea-p")
        line = _line(_page(logged_in_client))
        assert line.count("kea-p (kea-dhcp4)") == 1 and line.count("<a ") == 1

    def test_the_row_gone_takes_the_line_with_it(self, logged_in_client, server):
        assert server.record(7, "dhcp4", {"Dhcp4": {}}, "p", "in flight", hash_kind="kea", source="pending")
        assert LINE in _page(logged_in_client)
        assert server.discard_pending(7, "dhcp4") == 1
        assert LINE not in _page(logged_in_client)

    def test_a_kea_dhcp6_row_is_named_with_ipv6_off_and_not_linked(self, logged_in_client, server):
        """(Q290, PZ) a change that waits still waits with IPv6 off."""
        assert server.record(7, "dhcp6", {"Dhcp6": {}}, "p", "in flight", hash_kind="kea", source="pending")
        line = _line(_page(logged_in_client))
        assert "kea-p (kea-dhcp6)" in line and "<a " not in line, line

# ruff: noqa: F811 - the fixtures `plugin_app`, `seeded`, `pclient` and `target` are imported and asked for by name
"""
tests/test_q280_plugins_dns_sync_pages.py
─────────────────────────────────────────
Q280 (7.4.0-beta.3), the pages of DNS Sync 1.3.1 in a real app with every bundled plugin loaded:

  TestAStaleClickOnTheSwitch   (R8) the form posts the state its button was drawn to produce; a click from a stale page, or a post with no field, changes nothing
  TestThePhoneCardKeepsAaaa    (DD) the cell that says AAAA is one the phone card keeps
  TestTheAddFormUntickedBox    (DH 14dF) IPv6 on in Jen and the box left unticked: the switch stays off
"""

import inspect
import re

import pytest

from tests.test_authz_matrix import _caller, seeded  # noqa: F401
from tests.test_authz_matrix_plugins import plugin_app  # noqa: F401
from tests.test_q279_plugins_dns_sync_pages import TID, _row, _set, pclient, target  # noqa: F401

pytestmark = pytest.mark.usefixtures("seeded")

URL = f"/network/dns-sync/targets/{TID}/ipv6"


@pytest.fixture
def touched(plugin_app, monkeypatch):
    """A spy on the plugin's `_touch_target` (what asks for the sync that removes AAAA records)."""
    calls = []
    view = inspect.unwrap(
        plugin_app.view_functions["dns_sync.toggle_ipv6"]
    )  # the route's own module, under its decorators
    monkeypatch.setitem(view.__globals__, "_touch_target", lambda tid: calls.append(tid))
    return calls


class TestAStaleClickOnTheSwitch:
    def test_a_click_that_asks_for_on_when_it_is_on_changes_nothing(self, pclient, db, target, ipv6_flag_on, touched):
        _set(db, publish_ipv6=1)  # someone turned it on; this page still shows the button that turns it on
        _caller(pclient, db, "superadmin")
        pclient.post(URL, data={"publish_ipv6": "1"})
        row = _row(db)
        assert row["publish_ipv6"] == 1 and row["previewed_at"] is not None
        assert touched == []

    def test_a_click_that_asks_for_off_when_it_is_off_changes_nothing(self, pclient, db, target, ipv6_flag_on, touched):
        _caller(pclient, db, "superadmin")
        pclient.post(URL, data={"publish_ipv6": "0"})
        row = _row(db)
        assert row["publish_ipv6"] == 0 and row["previewed_at"] is not None

    def test_a_post_with_no_field_changes_nothing(self, pclient, db, target, ipv6_flag_on, touched):
        _set(db, publish_ipv6=1)
        _caller(pclient, db, "superadmin")
        for data in (None, {"publish_ipv6": "yes"}, {"publish_ipv6": ""}):
            pclient.post(URL, data=data)
            assert _row(db)["publish_ipv6"] == 1 and touched == [], data

    def test_the_wanted_state_is_done(self, pclient, db, target, ipv6_flag_on, touched):
        _caller(pclient, db, "superadmin")
        pclient.post(URL, data={"publish_ipv6": "1"})
        assert _row(db)["publish_ipv6"] == 1
        _set(db, previewed_at="2026-12-20 00:00:00")  # turning it on cleared the preview; the operator previews again
        pclient.post(URL, data={"publish_ipv6": "0"})
        assert _row(db)["publish_ipv6"] == 0 and touched == [TID]

    def test_the_page_draws_the_state_each_button_produces(self, pclient, db, target, ipv6_flag_on):
        _caller(pclient, db, "superadmin")
        form = rf"<form[^>]*{re.escape(URL)}.*?</form>"
        page = pclient.get("/network/dns-sync/").data.decode()
        assert 'name="publish_ipv6" value="1"' in re.search(form, page, re.S).group(0)
        _set(db, publish_ipv6=1)
        page = pclient.get("/network/dns-sync/").data.decode()
        assert 'name="publish_ipv6" value="0"' in re.search(form, page, re.S).group(0)


class TestThePhoneCardKeepsAaaa:
    def test_the_cell_that_says_aaaa_is_not_one_the_phone_hides(self, pclient, db, target, ipv6_flag_on):
        _set(db, publish_ipv6=1)
        _caller(pclient, db, "superadmin")
        page = pclient.get("/network/dns-sync/").data.decode()
        cell = re.search(r'<td data-m="(\w+)"[^>]*>[^<]*, AAAA', page)
        assert cell is not None and cell.group(1) == "third", cell and cell.group(0)


class TestTheAddFormUntickedBox:
    def test_an_unticked_box_leaves_the_switch_off_while_ipv6_is_on(self, pclient, db, target, ipv6_flag_on):
        _caller(pclient, db, "superadmin")
        body = {
            "name": "q280d-form",
            "kind": "pihole",
            "url": "http://192.0.2.10",
            "domain": "lan",
            "sources": "leases",
            "scope_all": "on",
        }
        try:
            pclient.post("/network/dns-sync/targets/add", data=body)
            with db.cursor() as cur:
                db.commit()
                cur.execute("SELECT publish_ipv6 FROM ds_targets WHERE name='q280d-form'")
                row = cur.fetchone()
            assert row is not None, "the form was not accepted: the test proves nothing"
            assert row["publish_ipv6"] == 0, "an unticked box turned the switch on"
        finally:
            with db.cursor() as cur:
                cur.execute("DELETE FROM ds_targets WHERE name='q280d-form'")
            db.commit()

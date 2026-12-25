"""
tests/e2e/test_q281_classes6.py
───────────────────────────────
Q281 (lane C) - a client class of kea-dhcp6, used the way an operator uses it, in a real browser with the CSP on: open the classes page, switch to IPv6, press New class,
build a rule with the rule builder, watch the preview, save, tick the Guard checkbox of an IPv6 subnet (the checkbox's own value is what is posted), see it attached,
untick it, and delete the class through the confirm dialog.

The Kea hosts are `tests/_author_world.World` standing in for `kea_host.helper_call` in this same process (as `tests/e2e/test_q281_options6.py`); kea-dhcp6's `config-get`
answers from host 1's file. What the browser's clicks caused is read from the HOSTS' files, not from a call count.
"""

import copy
import re

import pytest
from playwright.sync_api import expect

from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login

pytestmark = pytest.mark.e2e

V6 = {7: {"name": "Q281 Lab", "cidr": "2001:db8:281::/64", "paired_subnet4_id": None}}
BASE = {
    "Dhcp6": {
        "interfaces-config": {"interfaces": []},
        "client-classes": [{"name": "keepme", "test": "member('KNOWN')"}],
        "subnet6": [
            {"id": 7, "subnet": "2001:db8:281::/64", "pools": [{"pool": "2001:db8:281::100-2001:db8:281::1ff"}]}
        ],
    }
}


@pytest.fixture
def v6_world(monkeypatch, live_server):
    """IPv6 on, two Kea hosts whose kea-dhcp6.conf is the BASE above, one IPv6 subnet in Jen's map. Put back after."""
    from jen import extensions
    from jen.models.user import _invalidate_settings_cache, set_global_setting
    from tests._author_world import World

    world = World(monkeypatch)
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    # (Q284) the question a kea-dhcp6 write asks is the second name: stand in for both, or the stub above answers nothing here
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    world.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp6-server", "state": "active"}
    for sid in (1, 2):
        world.put(sid, copy.deepcopy(BASE), f"sha-{sid}")
    monkeypatch.setattr(extensions, "SUBNET6_MAP", copy.deepcopy(V6))
    monkeypatch.setattr(
        "jen.services.kea6.kea6_command",
        lambda command, arguments=None, server=None: {
            "result": 0,
            "arguments": {"Dhcp6": world.fake.configs[(1, "dhcp6")]["Dhcp6"]},
        },
    )
    set_global_setting("ipv6_enabled", "true")
    _invalidate_settings_cache()
    yield world
    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()


@pytest.fixture
def desk(browser, base_url):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    page.script_errors = []
    page.on("pageerror", lambda e: page.script_errors.append(str(e)))
    login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
    yield page
    ctx.close()


def _classes(world, sid):
    return world.fake.configs[(sid, "dhcp6")]["Dhcp6"]["client-classes"]


def _subnet(world, sid):
    return world.fake.configs[(sid, "dhcp6")]["Dhcp6"]["subnet6"][0]


class TestABuiltClassIsPreviewedSavedAttachedAndDeleted:
    def test_the_whole_journey(self, desk, base_url, v6_world):
        page = desk
        page.goto(f"{base_url}/subnets/classes")
        page.locator(".segmented-control a", has_text="IPv6").click()
        page.wait_for_url(re.compile(r"/subnets/classes\?family=v6$"))
        expect(page.locator("td", has_text="keepme")).to_be_visible()
        page.locator("a", has_text="+ New class").click()
        page.wait_for_url(re.compile(r"/subnets/classes/new\?family=v6$"))

        # the IPv6 rule builder: the IPv6 fields, no IPv4 one, and no boot fields
        page.fill("input[name=name]", "edge")
        field = page.locator("select[name=rule_field]").first
        expect(field.locator("option", has_text="Relay interface-id")).to_have_count(1)
        expect(field.locator("option", has_text="MAC address")).to_have_count(0)
        expect(page.locator("input[name=next_server]")).to_have_count(0)
        field.select_option("vendor_class_ent")
        page.locator("input[name=rule_value]").first.fill("4491")
        preview = page.locator("#class-preview")
        expect(preview).to_contain_text("vendor-class[4491].exists")
        expect(preview).to_contain_text("Kea accepted this config with the class inserted")
        for sid in (1, 2):
            assert [c["name"] for c in _classes(v6_world, sid)] == ["keepme"]  # a preview writes nothing

        with page.expect_navigation():
            page.locator("button", has_text="Save class").click()
        assert "name=edge" in page.url and "family=v6" in page.url, page.url
        for sid in (1, 2):
            assert [c["name"] for c in _classes(v6_world, sid)] == ["keepme", "edge"]
            assert _classes(v6_world, sid)[1]["test"] == "vendor-class[4491].exists"

        # attach it to the subnet as a guard with the checkbox: its own value is what is posted
        guard = page.locator("input[aria-label='Guard: Q281 Lab']")
        expect(guard).not_to_be_checked()
        with page.expect_navigation():
            guard.click()
        expect(page.locator("input[aria-label='Guard: Q281 Lab']")).to_be_checked()
        for sid in (1, 2):
            holder = _subnet(v6_world, sid)
            assert [v for k, v in holder.items() if k in ("client-classes", "client-class")] == [
                ["edge"]
            ] or holder.get("client-class") == "edge", holder

        # it is referenced now: the list says one reference, and a delete is refused until it is detached
        page.goto(f"{base_url}/subnets/classes?family=v6")
        expect(page.locator("tr", has_text="edge").locator("span[title]")).to_have_text("1")
        row = page.locator("tr", has_text="edge")
        row.locator("button", has_text="Delete").click()
        expect(page.locator("#jen-confirm-overlay")).to_be_visible()
        with page.expect_navigation():
            page.locator("#jen-confirm-ok").click()
        for sid in (1, 2):
            assert [c["name"] for c in _classes(v6_world, sid)] == ["keepme", "edge"]

        # detach with the same checkbox, then delete through the confirm dialog
        page.goto(f"{base_url}/subnets/classes/edit?family=v6&name=edge")
        with page.expect_navigation():
            page.locator("input[aria-label='Guard: Q281 Lab']").click()
        expect(page.locator("input[aria-label='Guard: Q281 Lab']")).not_to_be_checked()
        for sid in (1, 2):
            holder = _subnet(v6_world, sid)
            assert "client-classes" not in holder and "client-class" not in holder, holder

        page.goto(f"{base_url}/subnets/classes?family=v6")
        row = page.locator("tr", has_text="edge")
        row.locator("button", has_text="Delete").click()
        expect(page.locator("#jen-confirm-overlay")).to_be_visible()
        expect(page.locator("#jen-confirm-ok")).to_have_text("Delete")
        with page.expect_navigation():
            page.locator("#jen-confirm-ok").click()
        expect(page.locator("td", has_text="keepme")).to_be_visible()
        expect(page.locator("td.mono", has_text="edge")).to_have_count(0)
        for sid in (1, 2):
            assert [c["name"] for c in _classes(v6_world, sid)] == ["keepme"]
        assert page.script_errors == [], page.script_errors

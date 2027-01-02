"""
tests/e2e/test_q281_options6.py
───────────────────────────────
Q281 (lane O) - DHCP options of kea-dhcp6, used the way an operator uses them, in a real browser with the CSP on: open the options page, switch to IPv6, pick a
subnet, choose domain-search in the Add option form, type a value, press Set option, see the row, then remove it through the confirm dialog.

The Kea hosts are `tests/_author_world.World` standing in for `kea_host.helper_call` in this same process (the Flask app and the browser's server are one
process), as `tests/e2e/test_q249_a.py` does; kea-dhcp6's `config-get` answers from host 1's file. What the browser's clicks caused is read from the HOSTS' files,
not from a call count.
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


class TestSetAndRemoveAnIpv6Option:
    def test_pick_a_subnet_add_domain_search_see_it_listed_and_remove_it(self, desk, base_url, v6_world):
        page = desk
        page.goto(f"{base_url}/subnets/options")
        page.locator(".segmented-control a", has_text="IPv6").click()
        page.wait_for_url(re.compile(r"/subnets/options\?family=v6$"))
        page.locator("a", has_text="Q281 Lab").first.click()
        page.wait_for_url(re.compile(r"level=subnet"))
        expect(page.locator(".card-title", has_text="subnet options")).to_be_visible()

        # the Add option form of the IPv6 half offers the IPv6 catalog and no IPv4 option
        select = page.locator("#opt-select")
        expect(select.locator("option", has_text="domain-search")).to_have_count(1)
        expect(select.locator("option", has_text="routers")).to_have_count(0)
        select.select_option("24")
        expect(page.locator("#opt-hint")).to_contain_text("fqdn-list")
        page.fill("#f-data", "lab.example.com, example.org")
        page.locator("form[action$='/subnets/options/set'] button[type=submit]").click()

        row = page.locator("table tr", has_text="domain-search").first
        expect(row).to_be_visible()
        expect(row).to_contain_text("lab.example.com,example.org")
        assert "family=v6" in page.url, page.url
        for sid in (1, 2):
            assert v6_world.fake.configs[(sid, "dhcp6")]["Dhcp6"]["subnet6"][0]["option-data"] == [
                {
                    "name": "domain-search",
                    "code": 24,
                    "space": "dhcp6",
                    "csv-format": True,
                    "data": "lab.example.com,example.org",
                }
            ]

        # remove it through the confirm dialog
        row.locator("button", has_text="Delete").click()
        expect(page.locator("#jen-confirm-overlay")).to_be_visible()
        expect(page.locator("#jen-confirm-ok")).to_have_text("Remove")
        with page.expect_navigation():
            page.locator("#jen-confirm-ok").click()
        expect(page.locator("p", has_text="No options set at this level.")).to_be_visible()
        for sid in (1, 2):
            assert v6_world.fake.configs[(sid, "dhcp6")]["Dhcp6"]["subnet6"][0].get("option-data") == []
        assert page.script_errors == [], page.script_errors

    def test_a_value_the_page_refuses_is_said_and_nothing_is_written(self, desk, base_url, v6_world):
        page = desk
        page.goto(f"{base_url}/subnets/options?family=v6&level=global")
        page.locator("#opt-select").select_option("23")
        page.fill("#f-data", "192.0.2.53")
        page.locator("form[action$='/subnets/options/set'] button[type=submit]").click()
        # the refusal's sentence is the route test's (a flash is a toast here); the browser's part is that the form came back to the page and nothing was written
        page.wait_for_url(re.compile(r"/subnets/options\?level=global&key=&family=v6$"))
        expect(page.locator("table tr", has_text="dns-servers")).to_have_count(0)
        for sid in (1, 2):
            assert v6_world.fake.configs[(sid, "dhcp6")] == BASE


class TestATabFromBeforeTheUpdate:
    """(Q291, A5-6) The Options page Jen 7.4.3 drew has no `space` in its two forms, and it stood open while Jen was updated."""

    TAGGED = {"code": 24, "data": "phones.example", "client-classes": ["phones"]}
    MINE = {"code": 24, "data": "lab.example", "always-send": True}

    def _held(self, world):
        return [world.fake.configs[(sid, "dhcp6")]["Dhcp6"]["subnet6"][0]["option-data"] for sid in (1, 2)]

    def _remove(self, page, text):
        page.locator("table tr", has_text=text).first.locator("button", has_text="Delete").click()
        with page.expect_navigation():
            page.locator("#jen-confirm-ok").click()

    def test_its_delete_is_refused_and_after_a_reload_the_row_that_was_meant_goes(self, desk, base_url, v6_world):
        base = copy.deepcopy(BASE)
        base["Dhcp6"]["subnet6"][0]["option-data"] = [dict(self.TAGGED), dict(self.MINE)]
        for sid in (1, 2):
            v6_world.put(sid, copy.deepcopy(base), f"sha-{sid}")
        page, url = desk, f"{base_url}/subnets/options?family=v6&level=subnet&key=7"

        def as_7_4_3_drew_it(route):
            answer = route.fetch()
            route.fulfill(response=answer, body=re.sub(r'<input type="hidden" name="space"[^>]*>', "", answer.text()))

        page.route(url, as_7_4_3_drew_it, times=1)
        page.goto(url)
        assert page.locator("input[name=space]").count() == 0
        self._remove(page, "lab.example")
        expect(page.locator("body")).to_contain_text(
            "This page was opened before Jen was updated; reload it and try again."
        )
        assert self._held(v6_world) == [[self.TAGGED, self.MINE]] * 2

        page.goto(url)
        expect(page.locator("table tr", has_text="lab.example").first).to_contain_text("always sent")
        self._remove(page, "lab.example")
        expect(page.locator("table tr", has_text="phones.example").first).to_be_visible()
        assert self._held(v6_world) == [[self.TAGGED]] * 2
        assert page.script_errors == [], page.script_errors

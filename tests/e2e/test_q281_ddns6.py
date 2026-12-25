"""
tests/e2e/test_q281_ddns6.py
────────────────────────────
Q281 (lane N) - the IPv6 half of the DDNS Naming tab in a real browser with the CSP on. The page is the IPv4 page with a switch: an admin opens Network, DDNS, Naming, follows
the IPv6 link, changes the qualifying suffix, saves, reloads and reads the new suffix back, and kea-dhcp6.conf on both hosts holds it while kea-dhcp4.conf does not.

The Kea hosts are `tests/_author_world.World`, standing in for `kea_host.helper_call` in this same process (the Flask app and the browser's server are one process).
"""

import copy

import pytest
from playwright.sync_api import expect

from tests._author_world import A, World
from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login

pytestmark = pytest.mark.e2e

SUFFIX = "browser6.example.com"


def _dhcp4():
    return {"Dhcp4": {"ddns-qualifying-suffix": "v4.example.com", "dhcp-ddns": {"enable-updates": False}}}


def _dhcp6():
    return {
        "Dhcp6": {
            "interfaces-config": {"interfaces": []},
            "ddns-qualifying-suffix": "v6.example.com",
            "dhcp-ddns": {"enable-updates": False, "server-ip": "127.0.0.1", "server-port": 53001},
        }
    }


@pytest.fixture
def two_hosts(monkeypatch, live_server):
    """IPv6 on the way an operator turns it on, and two Kea hosts whose files really change. Put back after."""
    from jen import extensions
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    world = World(monkeypatch)
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    # (Q284) the question a kea-dhcp6 write asks is the second name: stand in for both, or the stub above answers nothing here
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    world.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp6-server", "state": "active"}
    for sid in (1, 2):
        world.put(sid, _dhcp6(), f"sha6-{sid}")
        world.fake.configs[(sid, "dhcp4")] = _dhcp4()
        world.fake.shas[(sid, "dhcp4")] = f"sha4-{sid}"
    monkeypatch.setattr(
        extensions, "SUBNET6_MAP", {5: {"name": "V6Lab", "cidr": "2001:db8:5::/64", "paired_subnet4_id": None}}
    )
    monkeypatch.setattr("jen.services.kea.get_active_kea_server", lambda: dict(A))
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


class TestTheIpv6NamingJourney:
    def test_an_admin_switches_to_ipv6_changes_the_suffix_saves_and_reads_it_back(self, desk, base_url, two_hosts):
        page = desk
        before4 = copy.deepcopy(two_hosts.fake.configs[(1, "dhcp4")])
        page.goto(f"{base_url}/ddns?tab=naming")
        expect(page.locator("#f-ddns-qualifying-suffix")).to_have_value("v4.example.com")

        # the switch is two links: IPv6 opens the same page for kea-dhcp6, whose own value is in the field
        page.locator(".segmented-control a", has_text="IPv6").click()
        page.wait_for_url("**/ddns?tab=naming&family=v6")
        expect(page.locator("#f-ddns-qualifying-suffix")).to_have_value("v6.example.com")

        page.locator("#f-ddns-qualifying-suffix").fill(SUFFIX)
        page.get_by_role("button", name="Save DDNS Naming").click()
        page.wait_for_url("**/ddns?tab=naming&family=v6")
        expect(page.locator(".alert").first).to_be_visible()

        # reload: the value is what kea-dhcp6.conf holds now, on both hosts, and kea-dhcp4.conf is as it was
        page.reload()
        expect(page.locator("#f-ddns-qualifying-suffix")).to_have_value(SUFFIX)
        for sid in (1, 2):
            assert two_hosts.fake.configs[(sid, "dhcp6")]["Dhcp6"]["ddns-qualifying-suffix"] == SUFFIX
        assert two_hosts.fake.configs[(1, "dhcp4")] == before4
        assert page.script_errors == [], page.script_errors

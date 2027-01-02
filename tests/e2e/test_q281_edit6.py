"""
tests/e2e/test_q281_edit6.py
────────────────────────────
Q281 (lane F2) - the IPv6 subnet edit page in a real browser with the CSP on. The page's script (`_orig`, the change summary, the preview, the confirm
panel) runs between the page and the POST, and no unit test runs it: a user opens the page, changes one field, reads what the panel says, applies, and the
two servers hold what the page said it would write.

The two Kea hosts are `tests/_author_world.World` standing in for `kea_host.helper_call` in this same process (the Flask app and the browser's server are
one process), as in the Q277 and Q280 journeys. The hosts hold DIFFERENT address pools and prefix delegation pools of one subnet, and the subnet sets no
lifetime of its own (the global section does). kea-dhcp6's `config-get` answers host 1's file, which is what the page reads.
"""

import copy

import pytest
from playwright.sync_api import expect

from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login

pytestmark = pytest.mark.e2e

V6 = {5: {"name": "V6-Five", "cidr": "2001:db8:5::/64", "paired_subnet4_id": None}}
LIFETIME_KEYS = ("valid-lifetime", "preferred-lifetime", "renew-timer", "rebind-timer")


def _cfg(host):
    s5 = {"id": 5, "subnet": "2001:db8:5::/64", "pools": [{"pool": "2001:db8:5::100-2001:db8:5::1ff"}]}
    s5["pd-pools"] = [{"prefix": "2001:db8:6000::", "prefix-len": 48, "delegated-len": 56, "pool-id": 4}]
    if host == 2:
        s5["pools"] = [{"pool": "2001:db8:5::200-2001:db8:5::2ff"}]
        s5["pd-pools"].append({"prefix": "2001:db8:6100::", "prefix-len": 48, "delegated-len": 60, "pool-id": 9})
    return {"Dhcp6": {"interfaces-config": {"interfaces": []}, "valid-lifetime": 4000, "subnet6": [s5]}}


@pytest.fixture
def world(live_server, monkeypatch):
    from jen import extensions
    from jen.config import app_config
    from jen.models.user import _invalidate_settings_cache, set_global_setting
    from tests._author_world import World

    before = dict(extensions.SUBNET6_MAP)
    app_config.write_subnets6({k: dict(v) for k, v in V6.items()})
    w = World(monkeypatch)
    monkeypatch.setattr(extensions, "SUBNET6_MAP", copy.deepcopy(V6))
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    # (Q284) the question a kea-dhcp6 write asks is the second name: stand in for both, or the stub above answers nothing here
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    monkeypatch.setattr("jen.services.kea_host._sleep", lambda s: None)
    w.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp6-server", "state": "active"}
    for sid in (1, 2):
        w.put(sid, _cfg(sid), f"sha-{sid}")
    monkeypatch.setattr(
        "jen.services.kea6.kea6_command",
        lambda command, arguments=None, server=None: {
            "result": 0,
            "arguments": {"Dhcp6": w.fake.configs[(1, "dhcp6")]["Dhcp6"]},
        },
    )
    set_global_setting("ipv6_enabled", "true")
    _invalidate_settings_cache()
    yield w
    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()
    app_config.write_subnets6(before)


@pytest.fixture
def desk(browser, base_url, world):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    page.script_errors = []
    page.on("pageerror", lambda e: page.script_errors.append(str(e)))
    login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
    page.goto(f"{base_url}/subnets/edit6/5")
    expect(page.locator("#edit-subnet-form")).to_be_visible()
    yield page
    ctx.close()


def _subnet(w, host):
    return w.fake.configs[(host, "dhcp6")]["Dhcp6"]["subnet6"][0]


def _preview_then_apply(page):
    """What a user does: Apply & Restart opens the panel, the panel runs the preview, Yes, apply and restart posts the form."""
    page.click("#show-confirm-btn")
    expect(page.locator("#confirm-panel")).to_be_visible()
    expect(page.locator("#apply-btn")).to_be_enabled()
    summary = page.locator("#change-summary").inner_text()
    checks = page.locator("#validation-summary").inner_text()
    with page.expect_navigation():
        page.click("#apply-btn")
    return summary, checks


class TestTheIpv6EditPage:
    def test_a_lifetime_is_the_only_thing_the_preview_lists_and_the_only_thing_written(self, desk, world):
        page = desk
        # an inherited lifetime is a placeholder, not the input's value
        expect(page.locator("#f-valid")).to_have_value("")
        assert page.locator("#f-valid").get_attribute("placeholder") == "inherited: 4000"
        before2 = copy.deepcopy(_subnet(world, 2))

        page.fill("#f-valid", "7200")
        summary, checks = _preview_then_apply(page)

        assert "Valid Lifetime" in summary and "7200" in summary, summary
        assert "Address Pool" not in summary and "Prefix Delegation" not in summary and "Primary Pool" not in summary, (
            summary
        )
        assert "kea-a" in checks and "kea-b" in checks, checks
        h1, h2 = _subnet(world, 1), _subnet(world, 2)
        assert h1["valid-lifetime"] == 7200 and h2["valid-lifetime"] == 7200
        for h in (h1, h2):
            assert [k for k in h if k in LIFETIME_KEYS] == ["valid-lifetime"]
        # host 2 keeps its own address pool and both its PD pools, byte for byte
        assert {k: v for k, v in h2.items() if k != "valid-lifetime"} == before2
        assert page.script_errors == [], page.script_errors

    def test_changing_nothing_writes_nothing_and_asks_for_no_restart(self, desk, world):
        page = desk
        page.click("#show-confirm-btn")
        expect(page.locator("#confirm-panel")).to_be_visible()
        expect(page.locator("#change-summary")).to_contain_text("No changes detected")
        expect(page.locator("#apply-btn")).to_be_disabled()
        # the page's own script makes no preview call: the form is not posted, nothing is written, no restart
        assert world.calls("apply-config") == [] and world.calls("test-config") == []
        assert world.calls("service") == [] and world.calls("restart") == []
        assert world.fake.configs[(1, "dhcp6")] == _cfg(1) and world.fake.configs[(2, "dhcp6")] == _cfg(2)
        assert page.script_errors == [], page.script_errors

    def test_an_emptied_field_is_said_to_change_nothing(self, desk, world, base_url):
        """(Q291, B2-F13) it read "No changes detected", and the DNS servers could be removed nowhere"""
        page = desk
        for host in (1, 2):
            _subnet(world, host)["option-data"] = [{"code": 23, "data": "2001:db8::53"}]
        page.goto(f"{base_url}/subnets/edit6/5")
        page.fill("#f-dns", "")
        page.click("#show-confirm-btn")
        summary = page.locator("#change-summary")
        expect(summary).to_contain_text("DNS Servers is empty: that changes nothing.")
        expect(summary).not_to_contain_text("No changes detected")
        expect(page.locator("#apply-btn")).to_be_disabled()
        page.click("#confirm-cancel-btn")
        # beside a change the note stays, under the list the server answers
        page.fill("#f-valid", "7200")
        page.click("#show-confirm-btn")
        expect(page.locator("#apply-btn")).to_be_enabled()
        expect(summary).to_contain_text("7200")
        expect(summary).to_contain_text("DNS Servers is empty: that changes nothing.")
        summary.get_by_role("link", name="Options page").click()
        expect(page).to_have_url(f"{base_url}/subnets/options?level=subnet&key=5&family=v6")
        with page.expect_navigation():
            page.get_by_role("button", name="Delete").click()
            page.locator("#jen-confirm-ok").click()
        assert [_subnet(world, host)["option-data"] for host in (1, 2)] == [[], []]
        assert page.script_errors == [], page.script_errors

    def test_one_added_prefix_delegation_row_reaches_both_servers_and_pins_no_lifetime(self, desk, world):
        page = desk
        page.click("#pd-add")
        row = page.locator("#pd-rows .pd-row").last
        row.locator("[name=pd_prefix]").fill("2001:db8:7000::")
        row.locator("[name=pd_prefix_len]").fill("48")
        row.locator("[name=pd_delegated_len]").fill("56")
        summary, _checks = _preview_then_apply(page)

        assert "Prefix Delegation Pools" in summary and "2001:db8:7000::" in summary, summary
        assert "Valid Lifetime" not in summary and "Address Pool" not in summary, summary
        for host in (1, 2):
            s = _subnet(world, host)
            assert {"prefix": "2001:db8:7000::", "prefix-len": 48, "delegated-len": 56} in s["pd-pools"], host
            assert not [k for k in s if k in LIFETIME_KEYS], (host, s)
        # the address pool was not touched on either server
        assert _subnet(world, 1)["pools"] == _cfg(1)["Dhcp6"]["subnet6"][0]["pools"]
        assert _subnet(world, 2)["pools"] == _cfg(2)["Dhcp6"]["subnet6"][0]["pools"]
        assert page.script_errors == [], page.script_errors

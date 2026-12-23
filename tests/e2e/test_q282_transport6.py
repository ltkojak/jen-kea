"""
tests/e2e/test_q282_transport6.py
─────────────────────────────────
Q282 (T9) - kea-dhcp6 gets its own block on the Write mode card, and a superadmin uses it in a real browser with the CSP on: opens Settings -> Kea, sees the block headed with the server and
`(kea-dhcp6)`, selects Live API in IT (and not in kea-dhcp4's), runs ITS readiness check, ticks what it accepts, switches, and the block says Live API while kea-dhcp4's says what it said.

The daemons are two STATEFUL fakes (`tests/e2e/_fake_kea_server.py`): a kea-dhcp6 at `[kea6] api_url` and a kea-dhcp4 at `[kea] api_url`. What the clicks caused is read from them and from the config
file's own key (`config_transport6`), not from a call count. The server has no SSH host, so the three consents of a server with no file are the ones asked.
"""

import copy

import pytest

from tests.e2e._fake_kea_server import TWO_SUBNET_DHCP4, StatefulKeaServer

pytestmark = pytest.mark.e2e

DHCP6 = {
    "interfaces-config": {"interfaces": []},
    "valid-lifetime": 4000,
    "subnet6": [{"id": 7, "subnet": "2001:db8:282::/64", "pools": [{"pool": "2001:db8:282::100-2001:db8:282::1ff"}]}],
}


@pytest.fixture
def v6_primary(monkeypatch, live_server):
    """The primary server (id 1) with a kea-dhcp4 and a kea-dhcp6 of its own and no SSH host, kea-dhcp4 on Live API (Q283, F1: a server with no write path for kea-dhcp4 is Read-only for
    both daemons, and kea-dhcp6's block offers no mode there), IPv6 on. Put back after."""
    from jen.config import app_config
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    d4 = StatefulKeaServer(copy.deepcopy(TWO_SUBNET_DHCP4))
    d6 = StatefulKeaServer(copy.deepcopy(DHCP6), key="Dhcp6")
    d4.start()
    d6.start()
    parser = app_config._read_parser()
    keys = [
        ("kea", "api_url"),
        ("kea", "config_transport"),
        ("kea", "config_transport6"),
        ("kea6", "api_url"),
        ("kea_ssh", "host"),
    ]
    before = {
        k: (parser.get(*k) if parser.has_option(*k) else None) for k in keys
    }  # None: the key was not there, and is not there after
    app_config.write_values(
        [
            ("kea", "api_url", d4.url),
            ("kea6", "api_url", d6.url),
            ("kea_ssh", "host", ""),
            ("kea", "config_transport", "api"),
        ],
        typed={"kea", "kea6", "kea_ssh"},
    )
    app_config.mutate(
        lambda p: p.remove_option("kea", "config_transport6") if p.has_option("kea", "config_transport6") else None
    )
    set_global_setting("ipv6_enabled", "true")
    _invalidate_settings_cache()
    yield d4, d6
    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()

    def put_back(p):
        for (section, key), value in before.items():
            if value is None:
                if p.has_section(section):
                    p.remove_option(section, key)
                continue
            if not p.has_section(section):
                p.add_section(section)
            p.set(section, key, value)

    app_config.mutate(put_back, typed={"kea", "kea6", "kea_ssh"})
    d4.stop()
    d6.stop()


def test_a_superadmin_switches_kea_dhcp6_to_live_api_from_its_own_block(logged_in_page, base_url, v6_primary):
    from jen.config import app_config

    d4, d6 = v6_primary
    page = logged_in_page
    page.goto(f"{base_url}/settings/kea")
    card4 = page.locator("#config-card-1")
    card6 = page.locator("#config-card-1-dhcp6")

    # the block is there, named for the daemon, beside kea-dhcp4's card, and offers two modes (Live API and File over SSH), none of them Read-only
    assert card6.count() == 1 and "(kea-dhcp6)" in card6.locator(".wm-head strong").inner_text()
    assert card6.locator("[data-wm-radio]").count() == 2 and card4.locator("[data-wm-radio]").count() == 3
    assert "Current: Read-only" in card6.locator("[data-wm-chip]").inner_text()

    # Live API in kea-dhcp6's block: step 2 has not run; its own check
    card6.locator('input[type="radio"][value="api"]').check()
    assert (
        card6.locator('[data-mode-panel="api"]').is_visible()
        and card6.locator('[data-wm-row="2"]').get_attribute("data-state") == "idle"
    )
    switch = card6.locator('[data-wm-switch="1-dhcp6"][data-wm-target="api"]')
    assert switch.is_disabled() and "Waiting on step 2" in card6.locator('[data-wm-holding="1-dhcp6"]').inner_text()
    with page.expect_navigation():
        card6.locator('[data-wm-check="1-dhcp6"]').click()
    card6 = page.locator("#config-card-1-dhcp6")
    assert d6.commands.count("config-get") >= 1 and "config-test" in d6.commands, (
        "the check asked kea-dhcp6's own daemon"
    )
    assert "config-test" not in d4.commands, "and kea-dhcp4's check was not run"
    # the page comes back on the panel the check was pressed in (the note is `1-dhcp6:api`)
    assert card6.locator('input[type="radio"][value="api"]').is_checked()
    assert card6.locator('[data-wm-row="2"]').get_attribute("data-state") == "ok"

    # step 3: the boxes the facts call for (a server with no SSH host has no file: it confirms there is no include; an endpoint with no authentication would add its own), every one
    # of them kea-dhcp6's own; the button waits until every one is ticked
    switch = card6.locator('[data-wm-switch="1-dhcp6"][data-wm-target="api"]')
    assert switch.is_disabled()
    boxes = card6.locator('input[data-wm-consent="1-dhcp6"]')
    names = [boxes.nth(i).get_attribute("name") for i in range(boxes.count())]
    assert "consent_rendering" in names and "confirm_no_include" in names, names
    for i in range(boxes.count()):
        boxes.nth(i).check()
    assert switch.is_enabled()
    switch.click()
    page.get_by_role("button", name="Confirm").click()
    page.wait_for_load_state("load")

    # kea-dhcp6's block says Live API; kea-dhcp4's block says what it said; the key is on file; kea-dhcp6 was written, kea-dhcp4 was not
    assert "Current: Live API" in page.locator("#config-card-1-dhcp6 [data-wm-chip]").inner_text()
    assert "Current: Live API" in page.locator("#config-card-1 [data-wm-chip]").inner_text()
    assert app_config._read_parser().get("kea", "config_transport6", fallback="") == "api"
    assert app_config._read_parser().get("kea", "config_transport", fallback="") == "api"
    assert d6.commands.count("config-write") == 1 and d6.file == d6.running
    assert "config-write" not in d4.commands and "config-set" not in d4.commands

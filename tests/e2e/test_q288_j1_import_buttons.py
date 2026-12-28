"""Q288 row MU item 10 (d): on the import's result page and on the waiting-imports page no button touches the text above it.

The import is taken through the browser with a kea-dhcp4 that does not restart, which is what leaves reservations waiting and draws both pages."""

import copy

import pytest
from playwright.sync_api import expect

from tests._author_world import World

pytestmark = pytest.mark.e2e

CONF = b"""default-lease-time 600;
subnet 10.20.0.0 netmask 255.255.255.0 {
    range 10.20.0.50 10.20.0.60;
    host one { hardware ethernet 02:88:00:00:10:01; fixed-address 10.20.0.10; }
}
"""

# the space between a button's top and the lowest text, table or card that stands above it in the same column
SPACE_ABOVE = """(label) => {
    const button = [...document.querySelectorAll('main .btn')].find(b => b.textContent.trim() === label);
    const r = button.getBoundingClientRect();
    let lowest = null;
    for (const el of document.querySelectorAll('main p, main ul, main table, main .card, main .alert')) {
        if (el.contains(button)) continue;
        const b = el.getBoundingClientRect();
        if (b.height && b.top < r.top && b.left < r.right && b.right > r.left) lowest = Math.max(lowest ?? b.bottom, b.bottom);
    }
    return lowest === null ? null : r.top - lowest;
}"""


@pytest.fixture
def failing_restart(monkeypatch):
    from jen import extensions
    from jen.routes import subnets as routes
    from jen.services.kea_store import host_writes

    server = {**extensions.KEA_SERVERS[0], "ssh_host": "10.0.0.5", "ssh_user": "jen", "ssh_key": "/tmp/e2e-fake-key"}
    world = World(monkeypatch)
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    monkeypatch.setattr(routes, "_WIN_IMPORT_PLANS", {})
    monkeypatch.setattr("jen.config.write_subnets_config", lambda m: None)
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(host_writes, "new_goes_to", lambda: host_writes.DATABASE)
    config = {"Dhcp4": {"subnet4": [], "client-classes": [], "shared-networks": []}}
    world.fake.configs[(server.get("id", 1), "dhcp4")] = copy.deepcopy(config)
    world.fake.shas[(server.get("id", 1), "dhcp4")] = "sha-e2e"
    world.fake.responses["service"] = lambda server, op, payload: (
        {"ok": False, "error": "restart-failed", "detail": "boom"}
        if payload.get("action") == "restart"
        else {"ok": True, "unit": "kea", "state": "active"}
    )
    return world


@pytest.mark.parametrize("width", [390, 1440])
def test_no_button_touches_the_text_above_it(logged_in_page, base_url, failing_restart, tmp_path, width):
    page = logged_in_page
    page.set_viewport_size({"width": width, "height": 900})
    source = tmp_path / "dhcpd.conf"
    source.write_bytes(CONF)
    page.goto(f"{base_url}/subnets/import-isc")
    page.set_input_files('input[name="conf_file"]', str(source))
    page.get_by_role("button", name="Upload & Review").click()
    page.wait_for_url("**/subnets/import-isc/review?plan=*", timeout=10000)
    page.get_by_role("button", name="Preview Changes").click()
    page.wait_for_url("**/subnets/import-isc/preview", timeout=10000)
    page.get_by_role("button", name="Confirm & Apply").click()
    page.click("#jen-confirm-ok")
    expect(page.locator("main h1")).to_contain_text("Import Not Complete", timeout=15000)

    result = {label: page.evaluate(SPACE_ABOVE, label) for label in ("Add the reservations now", "← Back to Subnets")}
    page.goto(f"{base_url}/subnets/import-waiting")
    waiting = {label: page.evaluate(SPACE_ABOVE, label) for label in ("Add the reservations now", "← Back to Subnets")}

    for where, spaces in (("result", result), ("waiting", waiting)):
        for label, space in spaces.items():
            assert space is not None and space >= 8, (width, where, label, result, waiting)

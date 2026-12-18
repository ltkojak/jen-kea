"""
tests/e2e/test_q278_monitoring6.py
──────────────────────────────────
Q278 - IPv6 monitoring in a real browser with the CSP on. Two pieces of page script and markup no unit test runs:

* the dashboard's IPv6 card draws a use bar for a subnet with a finite pool, and the poll (`updateStats` -> `renderPools6`) redraws it with the
  next figures, in the warning color at 75 percent;
* the Devices page offers the device a DUID-LL names, the Link button writes the link, and the row's menu unlinks it through the confirm dialog.

The stand-in: this suite has no kea-dhcp6, so the one door function that asks it for the pools (`kea_store.pool6_use`) answers from a dict here.
Everything after it is the product: the cards, `/api/stats`, the macro, the script. The DUID half fakes nothing: a real `lease6` row and a real
`devices` row of the test database.
"""

import copy

import pymysql
import pymysql.cursors
import pytest
from playwright.sync_api import expect

from tests.conftest import TEST_DB
from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login

pytestmark = pytest.mark.e2e

V6_ID = 12
MAC = "aa:bb:cc:27:80:01"
DUID = "00030001" + "aabbcc278001"  # a DUID-LL that names MAC
ADDRESS = "2001:db8:278:a::21"


def _db():
    return pymysql.connect(**TEST_DB, cursorclass=pymysql.cursors.DictCursor, autocommit=True)


def _clear(cur):
    cur.execute("DELETE FROM lease6 WHERE subnet_id = %s", (V6_ID,))
    cur.execute("DELETE FROM device_duids WHERE duid = %s", (DUID,))
    cur.execute("DELETE FROM devices WHERE mac = %s", (MAC,))


def _link(cur):
    cur.execute("SELECT mac, source FROM device_duids WHERE duid = %s", (DUID,))
    row = cur.fetchone()
    return (row["mac"], row["source"]) if row else None


@pytest.fixture
def v6_on(live_server):
    """IPv6 on the way an operator turns it on, one IPv6 subnet, and the pool figures this test gives the door. Put back after."""
    from jen import extensions
    from jen.config import app_config
    from jen.models.user import set_global_setting
    from jen.services import kea_store

    before = copy.deepcopy(extensions.SUBNET6_MAP)
    use = {"na_used": 50}
    patch = pytest.MonkeyPatch()
    patch.setattr(
        kea_store,
        "pool6_use",
        lambda *, scope: (
            {V6_ID: {"na": 200, "pd": None, "na_used": use["na_used"], "pd_used": 0}} if scope.allows(V6_ID) else {}
        ),
    )
    set_global_setting("ipv6_enabled", "true")
    app_config.write_subnets6({V6_ID: {"name": "V6Mon", "cidr": "2001:db8:278:a::/64"}})
    conn = _db()
    try:
        with conn.cursor() as cur:
            _clear(cur)
        yield use, conn
        with conn.cursor() as cur:
            _clear(cur)
    finally:
        conn.close()
        patch.undo()
        app_config.write_subnets6(before)
        set_global_setting("ipv6_enabled", "false")


@pytest.fixture
def desk(browser, base_url):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    page.script_errors = []
    page.on("pageerror", lambda e: page.script_errors.append(str(e)))
    login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
    yield page
    ctx.close()


class TestTheDashboardDrawsAnIpv6PoolsUse:
    def test_the_bar_is_drawn_and_the_poll_redraws_it(self, desk, base_url, v6_on):
        use, _conn = v6_on
        page = desk
        page.goto(f"{base_url}/")
        text = page.locator(f"#stat6-pools-{V6_ID} [data-v6-pool-text]").first
        fill = page.locator(f"#stat6-pools-{V6_ID} [data-v6-pool-fill]").first
        expect(text).to_have_text("25% of pool (50/200)")
        assert "25%" in fill.get_attribute("style"), fill.get_attribute("style")

        # the next reading: the poll's own function builds the bar again, at the warning threshold
        use["na_used"] = 150
        for _ in range(10):
            page.evaluate("updateStats()")
            try:
                expect(text).to_have_text("75% of pool (150/200)", timeout=3000)
                break
            except AssertionError:
                continue
        expect(text).to_have_text("75% of pool (150/200)")
        style = fill.get_attribute("style")
        assert "75%" in style and "var(--warning)" in style, style
        # one address pool only: no label line, and one bar
        expect(page.locator(f"#stat6-pools-{V6_ID} [data-v6-pool]")).to_have_count(1)
        expect(page.locator(f"#stat6-pools-{V6_ID} [data-v6-pool-label]")).to_have_count(0)
        assert page.script_errors == [], page.script_errors


class TestADuidIsLinkedToItsDevice:
    def test_the_offer_links_it_and_the_menu_unlinks_it(self, desk, base_url, v6_on):
        _use, conn = v6_on
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO devices (mac, last_ip, last_subnet_id, device_name) VALUES (%s, '192.168.1.5', 1, 'printer-q278')",
                (MAC,),
            )
            cur.execute(
                "INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid, prefix_len, hostname, hwaddr, state) "
                "VALUES (INET6_ATON(%s), %s, 3600, '2037-01-01 00:00:00', %s, 1800, 0, 1, 128, 'printer6', NULL, 0)",
                (ADDRESS, bytes.fromhex(DUID), V6_ID),
            )
            assert _link(cur) is None

        page = desk
        page.goto(f"{base_url}/devices?view=v6")
        offer = page.locator(".duid-offer")
        expect(offer).to_have_count(1)
        expect(offer).to_contain_text(f"This DUID names {MAC}, which is printer-q278.")
        # nothing is written until the button is clicked
        with conn.cursor() as cur:
            assert _link(cur) is None
        with page.expect_navigation():
            offer.locator("button", has_text="Link").click()
        with conn.cursor() as cur:
            assert _link(cur) == (MAC, "manual")
        assert "view=v6" in page.url, page.url

        # linked by hand: the row's menu offers Unlink, behind the confirm dialog
        page.locator(f"label[for='am-duid-{DUID}']").click()
        page.locator(".action-menu-dropdown button", has_text="Unlink").click()
        expect(page.locator("#jen-confirm-overlay")).to_be_visible()
        expect(page.locator("#jen-confirm-ok")).to_have_text("Unlink")
        with page.expect_navigation():
            page.locator("#jen-confirm-ok").click()
        with conn.cursor() as cur:
            assert _link(cur) is None
        assert page.script_errors == [], page.script_errors

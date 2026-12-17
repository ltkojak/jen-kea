"""
tests/e2e/test_q277_reservations6.py
────────────────────────────────────
Q277 - the IPv6 Reservations list in a real browser with the CSP on. The list's bulk bar is the IPv4 list's script with this list's own routes
(`data-export-action`, `data-delete-action`) and its own field (`keys`), and no unit test runs that script: an admin opens the list, selects one row,
the bar shows, Export Selected downloads that one reservation and not its neighbor, and the row's menu opens the reservation's own edit page.
"""

import copy
import ipaddress

import pymysql
import pymysql.cursors
import pytest
from playwright.sync_api import expect

from tests.conftest import TEST_DB
from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login

pytestmark = pytest.mark.e2e

V6_ID = 10
#: (DUID hex, hostname, address)
HOSTS = [
    ("000300010000000277a1", "alpha-q277", "2001:db8:277:a::11"),
    ("000300010000000277b2", "bravo-q277", "2001:db8:277:a::12"),
]


def _db():
    return pymysql.connect(**TEST_DB, cursorclass=pymysql.cursors.DictCursor, autocommit=True)


def _clear(cur):
    cur.execute(
        "DELETE FROM ipv6_reservations WHERE host_id IN (SELECT host_id FROM hosts WHERE dhcp6_subnet_id = %s)",
        (V6_ID,),
    )
    cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id = %s", (V6_ID,))


@pytest.fixture
def v6_reservations(live_server):
    """IPv6 on the way an operator turns it on, and two reservations of one subnet in Kea's own tables. Put back after."""
    from jen import extensions
    from jen.config import app_config
    from jen.models.user import set_global_setting
    from jen.services import kea_store

    before = copy.deepcopy(extensions.SUBNET6_MAP)
    set_global_setting("ipv6_enabled", "true")
    app_config.write_subnets6({V6_ID: {"name": "V6Lab", "cidr": "2001:db8:277:a::/64"}})
    conn = _db()
    try:
        with conn.cursor() as cur:
            _clear(cur)
            for duid, hostname, address in HOSTS:
                cur.execute(
                    "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id, hostname) VALUES (%s, 1, %s, %s)",
                    (bytes.fromhex(duid), V6_ID, hostname),
                )
                cur.execute(
                    "INSERT INTO ipv6_reservations (address, prefix_len, type, dhcp6_iaid, host_id) VALUES (%s, 128, 0, NULL, %s)",
                    (ipaddress.IPv6Address(address).packed, cur.lastrowid),
                )
        kea_store.drop_reservations6()
        yield
        with conn.cursor() as cur:
            _clear(cur)
    finally:
        conn.close()
    kea_store.drop_reservations6()
    app_config.write_subnets6(before)
    set_global_setting("ipv6_enabled", "false")


@pytest.fixture
def desk(browser, base_url):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
    page = ctx.new_page()
    page.script_errors = []
    page.on("pageerror", lambda e: page.script_errors.append(str(e)))
    login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
    yield page
    ctx.close()


class TestTheIpv6ReservationsJourney:
    def test_an_admin_selects_one_row_exports_it_and_opens_its_edit_page(self, desk, base_url, v6_reservations):
        page = desk
        page.goto(f"{base_url}/reservations?view=v6")
        alpha = page.locator("tr", has_text="alpha-q277")
        bravo = page.locator("tr", has_text="bravo-q277")
        expect(alpha).to_have_count(1)
        expect(bravo).to_have_count(1)
        expect(alpha).to_contain_text("2001:db8:277:a::11")

        # the bar is hidden until a row is selected, and counts what is selected
        bar = page.locator("#reservations-bulk-bar")
        expect(bar).to_be_hidden()
        alpha.locator("input.row-checkbox").check()
        expect(bar).to_be_visible()
        expect(page.locator("#selectedCount")).to_have_text("1 selected")

        # Export Selected posts this list's own field to this list's own route: the file holds the selected reservation and not its neighbor
        with page.expect_download() as got:
            page.locator("#reservations-bulk-export-btn").click()
        with open(got.value.path(), encoding="utf-8") as fh:
            text = fh.read()
        assert "alpha-q277" in text and "2001:db8:277:a::11" in text, text
        assert "bravo-q277" not in text, text
        assert text.splitlines()[0].startswith("subnet_id,"), text.splitlines()[0]

        # the row's menu opens the edit page of that reservation, by its key
        alpha.locator(".action-menu-btn").click()
        with page.expect_navigation():
            alpha.locator(".action-menu-dropdown a", has_text="Edit reservation").click()
        assert "/reservations/edit6/6~10~duid~000300010000000277a1" in page.url, page.url
        expect(page.locator("form textarea[name='addresses']")).to_have_value("2001:db8:277:a::11")
        assert page.script_errors == [], page.script_errors

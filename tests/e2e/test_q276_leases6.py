"""
tests/e2e/test_q276_leases6.py
──────────────────────────────
Q276, lane P - the IPv6 Leases list in a real browser with the CSP on: an admin opens it, sorts by hostname, releases one lease through the row's menu and its
confirmation, and the row is gone.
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
#: (address, hostname): the address order is the reverse of the hostname order, so a sort by hostname is seen to move the rows
LEASES = [
    ("2001:db8:276:a::1", "zulu-q276"),
    ("2001:db8:276:a::2", "mike-q276"),
    ("2001:db8:276:a::3", "alpha-q276"),
]


def _db():
    return pymysql.connect(**TEST_DB, cursorclass=pymysql.cursors.DictCursor, autocommit=True)


@pytest.fixture
def v6_leases(live_server):
    """IPv6 on the way an operator turns it on (the setting and `[subnets6]` through the config's own writer), and three leases of it in `lease6`. Put back after."""
    from jen import extensions
    from jen.config import app_config
    from jen.models.user import set_global_setting

    before = copy.deepcopy(extensions.SUBNET6_MAP)
    set_global_setting("ipv6_enabled", "true")
    app_config.write_subnets6({V6_ID: {"name": "V6Lab", "cidr": "2001:db8:276:a::/64"}})
    conn = _db()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM lease6")
            for n, (address, host) in enumerate(LEASES, start=1):
                cur.execute(
                    """INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid,
                           prefix_len, hostname, hwaddr, state)
                       VALUES (%s, %s, 3600, NOW() + INTERVAL 5 HOUR, %s, 1800, 0, %s, 128, %s, NULL, 0)""",
                    (
                        ipaddress.IPv6Address(address).packed,
                        bytes.fromhex(f"000300010000000000{n:02x}"),
                        V6_ID,
                        n,
                        host,
                    ),
                )
        yield
        with conn.cursor() as cur:
            cur.execute("DELETE FROM lease6")
    finally:
        conn.close()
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


class TestTheIpv6LeasesJourney:
    def test_an_admin_sorts_by_hostname_and_releases_one_lease_from_the_row_menu(self, desk, base_url, v6_leases):
        page = desk
        page.goto(f"{base_url}/leases?view=v6")
        rows = page.locator("#leases-table-body tr")
        expect(rows).to_have_count(3)
        expect(rows.first).to_contain_text("2001:db8:276:a::1")  # the default: the address, ascending

        # the header link sorts the table in place (htmx) and marks the column
        page.locator("th a.th-link", has_text="Hostname").click()
        expect(page.locator("th[aria-sort='ascending'] a.th-link")).to_contain_text("Hostname")
        expect(rows.first).to_contain_text("alpha-q276")
        expect(rows.last).to_contain_text("zulu-q276")

        # the row's menu, then the confirmation that names the address
        row = page.locator("#leases-table-body tr", has_text="mike-q276")
        row.locator(".action-menu-btn").click()
        row.locator(".action-menu-dropdown button", has_text="Release lease").click()
        expect(page.locator("#jen-confirm-overlay")).to_be_visible()
        expect(page.locator("#jen-confirm-message")).to_have_text("Release the lease for 2001:db8:276:a::2?")
        with page.expect_navigation():
            page.locator("#jen-confirm-ok").click()

        expect(page.locator(".alert-success")).to_contain_text("Lease for 2001:db8:276:a::2 released.")
        expect(page.locator("#leases-table-body tr")).to_have_count(2)
        expect(page.locator("#leases-table-body tr", has_text="mike-q276")).to_have_count(0)
        assert "view=v6" in page.url
        assert page.script_errors == [], page.script_errors
        conn = _db()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS n FROM lease6")
                assert cur.fetchone()["n"] == 2
        finally:
            conn.close()

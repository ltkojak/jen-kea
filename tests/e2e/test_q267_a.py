"""
tests/e2e/test_q267_a.py
────────────────────────
Q267, in a browser: a reservation named by its key.

The row of the list has an id made from the key (a `~` would be a combinator in the selector htmx finds its target with), its Edit link and
its Delete button carry the key, a URL by row id lands on the key's page, and a note written before the upgrade is on the page. The delete
is the real htmx swap: the row leaves the table, which it does only if the target selector made from the key finds it.
"""

import pymysql
import pymysql.cursors
import pytest
from playwright.sync_api import expect

from tests.conftest import TEST_DB
from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login

pytestmark = pytest.mark.e2e

DESKTOP = {"width": 1440, "height": 900}
NAME = "q267-e2e-res"
MAC = "aabbcc267e01"
KEY = f"1~hw-address~{MAC}"
ROW = f"#reservation-1-hw-address-{MAC}"


@pytest.fixture(scope="module")
def admin(browser, base_url):
    ctx = browser.new_context(viewport=DESKTOP)
    page = ctx.new_page()
    login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
    yield page
    ctx.close()


def _clean(cur):
    cur.execute("DELETE FROM hosts WHERE hostname=%s", (NAME,))
    cur.execute("DELETE FROM reservation_notes WHERE notes LIKE 'q267 e2e%%'")


@pytest.fixture
def a_reservation():
    """One reservation with a note as every release before 7.3.0-beta.3 wrote it: a row id and no key."""
    conn = pymysql.connect(**TEST_DB, cursorclass=pymysql.cursors.DictCursor)
    with conn.cursor() as cur:
        _clean(cur)
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
            "VALUES (UNHEX(%s), 0, 1, INET_ATON('10.99.0.231'), %s)",
            (MAC, NAME),
        )
        host_id = cur.lastrowid
        cur.execute(
            "INSERT INTO reservation_notes (host_id, notes) VALUES (%s, 'q267 e2e note from before')", (host_id,)
        )
    conn.commit()
    yield host_id, conn
    with conn.cursor() as cur:
        _clean(cur)
    conn.commit()
    conn.close()


class TestAReservationIsNamedByItsKey:
    def test_the_row_the_note_and_the_edit_page(self, admin, base_url, a_reservation):
        host_id, conn = a_reservation
        admin.goto(f"{base_url}/reservations?search={NAME}")
        row = admin.locator(ROW)
        expect(row).to_be_visible()
        expect(row).to_contain_text("q267 e2e note from before")
        with conn.cursor() as cur:
            cur.execute("SELECT res_key FROM reservation_notes WHERE host_id=%s", (host_id,))
            assert cur.fetchone()["res_key"] == KEY, "the list gave the old note its key"
        conn.commit()
        row.locator(".action-menu-btn").click()
        row.locator(".action-menu-item", has_text="Edit reservation").click()
        admin.wait_for_url(f"**/reservations/edit/{KEY}")
        expect(admin.locator("#f-notes")).to_have_value("q267 e2e note from before")

    def test_a_url_by_row_id_lands_on_the_keys_page(self, admin, base_url, a_reservation):
        host_id, _conn = a_reservation
        admin.goto(f"{base_url}/reservations/edit/{host_id}")
        assert admin.url == f"{base_url}/reservations/edit/{KEY}"
        expect(admin.locator("#f-hostname")).to_have_value(NAME)

    def test_the_delete_takes_the_row_out_of_the_table(self, admin, base_url, a_reservation):
        admin.goto(f"{base_url}/reservations?search={NAME}")
        row = admin.locator(ROW)
        expect(row).to_be_visible()
        row.locator(".action-menu-btn").click()
        with admin.expect_response(
            lambda r: f"/reservations/delete/{KEY}" in r.url and r.request.method == "POST"
        ) as answered:
            row.locator(".action-menu-item", has_text="Delete reservation").click()
            expect(admin.locator("#jen-confirm-ok")).to_have_text("Delete")
            admin.locator("#jen-confirm-ok").click()
        assert answered.value.status == 200
        expect(admin.locator(ROW)).to_have_count(0)

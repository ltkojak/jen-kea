"""
tests/e2e/test_q258.py
──────────────────────
Q258, what only a browser can show (the rest is tests/test_q258.py):

* "Use next free" on Add Reservation is pressed and its answer lands in the address field.
* The audit log's "Export CSV" link downloads a file and leaves the page as it was.
* The Users list shows the moment of the sign-in this very browser made.
"""

import csv
import re

import pytest
from playwright.sync_api import expect

from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login

pytestmark = pytest.mark.e2e

DESKTOP = {"width": 1440, "height": 900}


@pytest.fixture(scope="module")
def admin(browser, base_url):
    ctx = browser.new_context(viewport=DESKTOP, accept_downloads=True)
    page = ctx.new_page()
    login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
    yield page
    ctx.close()


class TestUseNextFree:
    def test_the_button_comes_with_a_subnet_and_fills_in_an_address_of_its_pool(self, admin, base_url):
        admin.goto(f"{base_url}/reservations/add")
        button = admin.locator("#f-ip-next")
        expect(button).to_be_hidden()
        value, cidr = admin.evaluate(
            """() => {
                const o = document.querySelectorAll('#f-subnet_id option:not([disabled])')[0];
                return [o.value, o.textContent.split('—')[1].trim()];
            }"""
        )
        admin.select_option("#f-subnet_id", value)
        expect(button).to_be_visible()
        button.click()
        field = admin.locator("#f-ip")
        expect(field).not_to_have_value("")
        address = field.input_value()
        # the fake Kea of this suite gives every subnet one pool inside its own range
        pool = admin.locator("#f-ip-range").inner_text().split("pool")[1]
        first, last = (int(n) for n in re.findall(r"\d+\.\d+\.\d+\.(\d+)", pool))
        assert address.startswith(cidr.rsplit(".", 1)[0] + ".") and first <= int(address.rsplit(".", 1)[1]) <= last, (
            address,
            pool,
        )
        expect(admin.locator("#f-ip-next-msg")).to_be_hidden()
        expect(admin.locator("#f-subnet_id-hint")).to_be_hidden()
        expect(button).to_be_enabled()
        expect(admin.locator("#f-subnet_id")).to_have_value(value)


class TestTheAuditLogExport:
    def test_the_link_downloads_the_file_and_the_page_stays(self, admin, base_url, tmp_path):
        admin.goto(f"{base_url}/settings/logs?tab=audit&action=LOGIN")
        with admin.expect_download() as got:
            admin.click("#audit-export")
        download = got.value
        assert download.suggested_filename == "jen-audit-log.csv"
        target = tmp_path / "audit.csv"
        download.save_as(str(target))
        with open(target, newline="", encoding="utf-8") as handle:
            table = list(csv.reader(handle))
        assert table[0] == ["timestamp_utc", "user", "action", "entity", "details", "ip"]
        assert len(table) >= 2 and {row[2] for row in table[1:]} == {"LOGIN"}, "the page's filter is the file's"
        assert admin.url.endswith("/settings/logs?tab=audit&action=LOGIN")
        expect(admin.locator("#audit-filters select[name=action]")).to_have_value("LOGIN")


class TestTheUsersListShowsThisSignIn:
    def test_the_account_that_just_signed_in_has_a_moment(self, admin, base_url):
        admin.goto(f"{base_url}/settings/users")
        expect(admin.locator("th", has_text="Last sign-in")).to_be_visible()
        row = admin.locator("table.rowlist tbody tr", has=admin.locator("strong", has_text=ADMIN_USERNAME)).first
        cell = row.locator("td.last-sign-in")
        expect(cell.locator("time")).to_have_count(1)
        assert cell.locator("time").get_attribute("datetime").startswith("20")

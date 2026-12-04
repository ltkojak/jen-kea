"""
tests/e2e/test_q268_b.py
────────────────────────
Q268 lane B, in a browser: a reservation that Kea keeps in its CONFIGURATION FILE.

The e2e Kea is the stand-in Control Agent (`tests/e2e/_fake_kea_server.py`); its `config-get` is given one reservation in a subnet. The list shows it with its
"config file" badge, and its Edit page says what saving does to a reservation kept in the file (the change set applies Kea's whole configuration).
"""

import copy

import pytest
from playwright.sync_api import expect

from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login

pytestmark = pytest.mark.e2e

DESKTOP = {"width": 1440, "height": 900}
NAME = "q268b-e2e-cfg"
MAC = "aabbcc680e01"
KEY = f"1~hw-address~{MAC}"
ROW = f"#reservation-1-hw-address-{MAC}"


@pytest.fixture(scope="module")
def admin(browser, base_url):
    ctx = browser.new_context(viewport=DESKTOP)
    page = ctx.new_page()
    login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
    yield page
    ctx.close()


@pytest.fixture
def a_reservation_in_keas_file(fake_kea, real_config_reservations):
    """The stand-in Kea serves its configuration with one reservation in subnet 1. Put back after, and what Jen read of it is forgotten both times."""
    from jen.services.kea_store import host_set

    saved = fake_kea.responses["config-get"]
    answer = copy.deepcopy(saved)
    subnet = next(s for s in answer["arguments"]["Dhcp4"]["subnet4"] if s["id"] == 1)
    subnet["reservations"] = [{"hw-address": "aa:bb:cc:68:0e:01", "ip-address": "10.99.0.81", "hostname": NAME}]
    fake_kea.responses["config-get"] = answer
    host_set.drop()
    yield
    fake_kea.responses["config-get"] = saved
    host_set.drop()


class TestAReservationInKeasFile:
    def test_the_list_shows_it_with_its_badge(self, admin, base_url, a_reservation_in_keas_file):
        admin.goto(f"{base_url}/reservations?search={NAME}")
        row = admin.locator(ROW)
        expect(row).to_be_visible()
        expect(row.locator('[data-source="config"]')).to_have_text("config file")
        expect(row).to_contain_text("10.99.0.81")

    def test_its_edit_page_says_what_saving_does(self, admin, base_url, a_reservation_in_keas_file):
        admin.goto(f"{base_url}/reservations?search={NAME}")
        row = admin.locator(ROW)
        row.locator(".action-menu-btn").click()
        row.locator(".action-menu-item", has_text="Edit reservation").click()
        admin.wait_for_url(f"**/reservations/edit/{KEY}")
        notice = admin.locator("[data-config-notice]")
        expect(notice).to_be_visible()
        expect(notice).to_contain_text("configuration file")
        expect(admin.locator("#f-hostname")).to_have_value(NAME)

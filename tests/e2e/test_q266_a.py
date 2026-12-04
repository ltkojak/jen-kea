"""
tests/e2e/test_q266_a.py
────────────────────────
Q266, in a browser: the pages of an install that reads Kea's leases from Kea itself.

The suite's fake Kea is given the lease commands (`FakeKeaServer.serve_leases`, as `test_q265_a.py` does) and Jen's own server is the suite's
real one. Two things are changed for these tests, both where `jen.config` would say them: `[kea_db] leases = no`, and for the second class a
blank `[kea_db] host`.

* the card under Settings, Kea says where leases are read, and a change to "Kea's database" that Kea's own answer does not support is
  refused on the page with the reason, and nothing is saved;
* with no Kea database the Reservations page says why it shows none and leads to that card; the Leases page still lists Kea's leases.
"""

import pymysql
import pymysql.cursors
import pytest
from playwright.sync_api import expect

from tests.conftest import TEST_DB
from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login

pytestmark = pytest.mark.e2e

DESKTOP = {"width": 1440, "height": 900}
NAME = "q266-kea-alpha"


@pytest.fixture(scope="module")
def admin(browser, base_url):
    ctx = browser.new_context(viewport=DESKTOP)
    page = ctx.new_page()
    login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
    yield page
    ctx.close()


@pytest.fixture
def leases_from_kea(fake_kea, monkeypatch):
    from jen import extensions
    from jen.services.kea_store import api_engine
    from tests._kea_leases_standin import KeaWithLeases

    conn = pymysql.connect(**TEST_DB, cursorclass=pymysql.cursors.DictCursor)
    with conn.cursor() as cur:
        cur.execute("DELETE FROM lease4 WHERE hostname LIKE 'q266-kea-%%'")
        cur.execute(
            "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, hostname, state) VALUES "
            "(INET_ATON('10.99.0.211'), UNHEX('AABBCC266011'), 86400, NOW() + INTERVAL 5 HOUR, 1, %s, 0)",
            (NAME,),
        )
    conn.commit()
    kea = KeaWithLeases(conn)
    fake_kea.serve_leases(kea)
    monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
    api_engine.SNAPSHOT.drop()
    yield kea
    fake_kea.serve_leases(None)
    api_engine.SNAPSHOT.drop()
    with conn.cursor() as cur:
        cur.execute("DELETE FROM lease4 WHERE hostname LIKE 'q266-kea-%%'")
    conn.commit()
    conn.close()


class TestTheCardUnderSettingsKea:
    def test_it_says_where_leases_are_read_and_what_is_checked(self, admin, base_url, leases_from_kea):
        admin.goto(f"{base_url}/settings/kea#kea-store")
        card = admin.locator("#kea-store")
        expect(card).to_be_visible()
        expect(card.locator('[data-store-leases="kea"]')).to_be_visible()
        expect(card.locator('input[name="leases"][value="kea"]')).to_be_checked()
        expect(card.locator("#kea-store-form").get_by_role("button", name="Check and save")).to_be_visible()

    def test_a_change_kea_does_not_support_is_refused_on_the_page_and_nothing_is_saved(
        self, admin, base_url, leases_from_kea
    ):
        from jen import extensions
        from jen.services.kea_store import facts

        admin.goto(f"{base_url}/settings/kea#kea-store")
        card = admin.locator("#kea-store")
        card.locator('input[name="leases"][value="database"]').check()
        card.locator("#kea-store-form").get_by_role("button", name="Check and save").click()
        admin.wait_for_load_state("load")
        text = admin.content().replace("&#39;", "'")
        # the fake Kea names no lease database, which is Kea's lease file
        assert facts.KEA_NOT_MYSQL.format(store=facts.store_name("memfile")) in text
        assert extensions.KEA_DB_HOLDS_LEASES is False
        expect(admin.locator('#kea-store input[name="leases"][value="kea"]')).to_be_checked()
        assert "Traceback" not in text


class TestAnInstallWithNoKeaDatabase:
    @pytest.fixture
    def no_database(self, leases_from_kea, monkeypatch):
        from jen import extensions

        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        return leases_from_kea

    def test_the_reservations_page_says_why_and_leads_to_the_card(self, admin, base_url, no_database, monkeypatch):
        from jen import extensions
        from jen.services import kea_store

        # (Q268) with a Kea server to ask, reservations are read from Kea itself; the page says why only where there is no source at all
        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        response = admin.goto(f"{base_url}/reservations")
        assert response.status == 200
        box = admin.locator("#store-unavailable")
        expect(box).to_be_visible()
        expect(box.locator("[data-store-sentence]")).to_have_text(kea_store.reservations_readable()[1])
        box.get_by_role("link", name="Where Kea keeps its data").click()
        admin.wait_for_load_state("load")
        expect(admin.locator("#kea-store")).to_be_visible()
        expect(admin.locator('#kea-store [data-store-hosts="kea"]')).to_be_visible()

    def test_the_leases_page_lists_keas_leases(self, admin, base_url, no_database):
        admin.goto(f"{base_url}/leases?search=q266-kea")
        expect(admin.get_by_text(NAME, exact=True).first).to_be_visible()
        text = admin.content()
        assert "Could not load" not in text and "Traceback" not in text

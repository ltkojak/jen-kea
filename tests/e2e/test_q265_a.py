"""
tests/e2e/test_q265_a.py
────────────────────────
Q265, in a browser: Jen's pages with Kea's leases read from Kea itself (`[kea_db] leases = no`), not from Kea's database.

The suite's fake Kea is given the lease commands (`FakeKeaServer.serve_leases`): it answers `lease4-get-page` and the lookups by key from the
`lease4` table of the test database, as a real kea-dhcp4 with its MySQL lease backend and the `lease_cmds` hook does. Jen's own server is the
suite's real one; the one thing changed for these tests is the switch that says where leases are read.

* the Leases page lists what Kea answered, sorts it and searches it;
* the dashboard's numbers count the same leases;
* a Kea without the hook: the page says which hook is not loaded and shows nothing else, and no page of the journey shows a traceback.
"""

import pymysql
import pymysql.cursors
import pytest
from playwright.sync_api import expect

from tests.conftest import TEST_DB
from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login

pytestmark = pytest.mark.e2e

DESKTOP = {"width": 1440, "height": 900}
NAMES = ("q265-kea-alpha", "q265-kea-bravo", "q265-kea-charlie")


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
        cur.execute("DELETE FROM lease4 WHERE hostname LIKE 'q265-kea-%%'")
        for last, name in zip((201, 202, 203), NAMES, strict=True):
            cur.execute(
                "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, hostname, state) VALUES "
                "(INET_ATON(%s), UNHEX(%s), 86400, NOW() + INTERVAL %s HOUR, 1, %s, 0)",
                (f"10.99.0.{last}", f"AABBCC2650{last:02X}", last - 190, name),
            )
        # a lease past its end that Kea has not reclaimed: listed by Kea, and not a current lease
        cur.execute(
            "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, hostname, state) VALUES "
            "(INET_ATON('10.99.0.204'), UNHEX('AABBCC2650CC'), 3600, NOW() - INTERVAL 1 HOUR, 1, 'q265-kea-gone', 0)"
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
        cur.execute("DELETE FROM lease4 WHERE hostname LIKE 'q265-kea-%%'")
    conn.commit()
    conn.close()


def _order(page):
    text = page.content()
    return sorted((name for name in NAMES if name in text), key=text.index)


class TestTheLeasesPageFromKea:
    def test_it_lists_what_kea_answered_and_asked_in_pages_of_the_one_limit(self, admin, base_url, leases_from_kea):
        admin.goto(f"{base_url}/leases?search=q265-kea")
        for name in NAMES:
            expect(admin.get_by_text(name, exact=True).first).to_be_visible()
        assert "q265-kea-gone" not in admin.content(), (
            "a lease past its end is not a current lease, though Kea still lists it"
        )
        assert "Could not load" not in admin.content()
        assert leases_from_kea.limits() == {1000}

    def test_it_sorts_and_searches_what_kea_answered(self, admin, base_url, leases_from_kea):
        admin.goto(f"{base_url}/leases?search=q265-kea&sort=hostname&dir=asc")
        assert _order(admin) == list(NAMES)
        admin.goto(f"{base_url}/leases?search=q265-kea&sort=hostname&dir=desc")
        assert _order(admin) == list(reversed(NAMES))
        admin.goto(f"{base_url}/leases?search=q265-kea&sort=expires&dir=desc")
        assert _order(admin) == list(reversed(NAMES)), "the later the address, the later its end in this data set"
        admin.goto(f"{base_url}/leases?search=q265-kea-bravo")
        assert _order(admin) == ["q265-kea-bravo"]
        admin.goto(f"{base_url}/leases?search=q265-kea&expired=1")
        assert "q265-kea-gone" in admin.content()

    def test_the_dashboard_counts_the_same_leases(self, admin, base_url, leases_from_kea):
        before = len(leases_from_kea.calls)
        stats = admin.request.get(f"{base_url}/api/stats")
        assert stats.ok
        body = stats.json()
        assert body["subnets"]["1"]["active"] >= 3
        assert len(leases_from_kea.calls) > before or leases_from_kea.limits() == {1000}


class TestAKeaWithoutTheLeaseCommands:
    def test_the_page_says_which_hook_and_shows_no_traceback(self, admin, base_url, leases_from_kea):
        from jen.services.kea_store import api_engine

        leases_from_kea.fail["lease4-get-page"] = {"result": 2, "text": "'lease4-get-page' command not supported."}
        api_engine.SNAPSHOT.drop()
        response = admin.goto(f"{base_url}/leases?search=q265-kea")
        assert response.status == 200
        text = admin.content().replace("&#39;", "'")
        # (Q266, BO5) the page says which hook, where it said "Could not load leases. Check server logs for details."
        assert "Kea's lease commands are not loaded on " in text and "libdhcp_lease_cmds.so" in text
        assert "Check server logs" not in text
        assert not any(name in text for name in NAMES)
        assert "Traceback" not in text and "StoreUnavailable" not in text
        home = admin.goto(f"{base_url}/")
        assert home.status == 200 and "Traceback" not in admin.content()

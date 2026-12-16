"""Q275 (the first step of 7.4.0-beta.1): an IPv6 page says WHY on an install with no database for IPv6.

Until 7.4.0 the IPv6 Leases, Reservations and Devices lists said "Could not load IPv6 leases. Check server logs for details." over an empty table on
an install whose Kea keeps its data anywhere but a MySQL database Jen reads; the Subnets page and the dashboard showed IPv6 cards of zeros; search
found nothing and said nothing. The store now refuses the IPv6 reads with a sentence before a connection is tried (`kea_store.NO_IPV6_DATABASE`), and
the pages show it. What an install WITH a database for IPv6 answers is unchanged: `tests/test_q275.py` is the record of that.

`supports("ipv6")` is the one question a page asks; its answer follows `[kea6_db]` (which falls back to `[kea_db]` when it is left blank), never either
half of the IPv4 store.
"""

import pytest

from jen import extensions
from jen.services import kea_store
from jen.services.kea_store import sql_engine
from jen.services.kea_store.model import Scope

#: a stretch of the sentence with no apostrophe in it, so it reads the same in a page's escaped HTML
SAID = b"this install has none configured for IPv6"
OLD = b"Check server logs"

V6_MAP = {1: {"name": "V6LAN", "cidr": "2001:db8:275::/64"}}


class TestTheStoreSaysWhy:
    def test_no_host_for_ipv6_is_the_sentence(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
        assert kea_store.supports("ipv6") == (False, kea_store.NO_IPV6_DATABASE)

    def test_a_withheld_password_is_its_own_sentence(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db6.example")
        monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "db6.example")
        assert kea_store.supports("ipv6") == (False, kea_store.IPV6_DATABASE_WITHHELD)

    @pytest.mark.parametrize("leases,hosts", [(True, True), (False, True), (True, False), (False, False)])
    def test_a_host_for_ipv6_is_yes_whatever_the_ipv4_store_reads(self, leases, hosts, monkeypatch):
        """(Q275) recorded as it is, not settled: with `leases = no` the IPv6 lists still read whatever `lease6` holds. Q-b gives IPv6 an engine."""
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db6.example")
        monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "")
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", leases)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", hosts)
        assert kea_store.supports("ipv6") == (True, "")

    @pytest.mark.parametrize(
        "name,args",
        [("lease6_rows", ("1=1", [])), ("active_lease6_counts", ())],
    )
    def test_a_lease_read_is_refused_before_the_engine(self, name, args, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
        monkeypatch.setattr(sql_engine, name, lambda *a, **kw: pytest.fail("the engine was reached"))
        with pytest.raises(kea_store.NotOnThisStore) as refused:
            getattr(kea_store, name)(*args, scope=Scope.ALL)
        assert refused.value.sentence == kea_store.NO_IPV6_DATABASE

    def test_the_reservation_statements_are_refused_before_the_engine(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
        monkeypatch.setattr(sql_engine, "statements6", lambda: pytest.fail("the engine was reached"))
        with pytest.raises(kea_store.NotOnThisStore) as refused:
            kea_store.statements6()
        assert refused.value.sentence == kea_store.NO_IPV6_DATABASE

    def test_the_refusal_is_one_the_pages_catch(self):
        assert kea_store.NotOnThisStore in kea_store.SAID_WHY

    def test_the_sentences_name_no_host_and_no_account(self):
        for sentence in (kea_store.NO_IPV6_DATABASE, kea_store.IPV6_DATABASE_WITHHELD):
            assert "@" not in sentence and "password=" not in sentence and "://" not in sentence


@pytest.fixture
def no_ipv6_database(monkeypatch, ipv6_flag_on):
    monkeypatch.setattr(extensions, "SUBNET6_MAP", dict(V6_MAP))
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")


@pytest.fixture
def an_ipv6_database(monkeypatch, ipv6_flag_on):
    """The control: the unit suite's own database, which holds Kea's IPv6 tables."""
    monkeypatch.setattr(extensions, "SUBNET6_MAP", dict(V6_MAP))


class TestTheIpv6PagesSayWhy:
    @pytest.mark.parametrize("url", ["/leases?view=v6", "/reservations?view=v6", "/devices?view=v6"])
    def test_a_list_says_the_sentence_and_not_check_the_logs(self, url, logged_in_client, no_ipv6_database):
        resp = logged_in_client.get(url)
        assert resp.status_code == 200
        assert SAID in resp.data
        assert OLD not in resp.data

    @pytest.mark.parametrize("url", ["/leases?view=v6", "/reservations?view=v6", "/devices?view=v6"])
    def test_a_list_with_a_database_says_neither(self, url, logged_in_client, an_ipv6_database):
        resp = logged_in_client.get(url)
        assert resp.status_code == 200
        assert SAID not in resp.data
        assert OLD not in resp.data

    def test_the_subnets_page_says_it_once_and_shows_no_card_of_zeros(self, logged_in_client, no_ipv6_database):
        resp = logged_in_client.get("/subnets")
        assert resp.status_code == 200
        assert resp.data.count(SAID) == 1
        assert b"2001:db8:275::/64" not in resp.data

    def test_the_subnets_page_with_a_database_shows_the_card(self, logged_in_client, an_ipv6_database):
        resp = logged_in_client.get("/subnets")
        assert resp.status_code == 200
        assert SAID not in resp.data
        assert b"2001:db8:275::/64" in resp.data

    def test_the_dashboards_poll_has_no_ipv6_card(self, logged_in_client, no_ipv6_database):
        assert logged_in_client.get("/api/stats").get_json()["subnets6"] == {}

    def test_the_dashboards_poll_with_a_database_has_the_card(self, logged_in_client, an_ipv6_database):
        assert list(logged_in_client.get("/api/stats").get_json()["subnets6"]) == ["1"]

    def test_search_says_it_once(self, logged_in_client, no_ipv6_database):
        resp = logged_in_client.get("/search?q=host275&list=1")
        assert resp.status_code == 200
        assert resp.data.count(SAID) == 1

    def test_search_with_a_database_does_not(self, logged_in_client, an_ipv6_database):
        resp = logged_in_client.get("/search?q=host275&list=1")
        assert resp.status_code == 200
        assert SAID not in resp.data

    def test_the_ipv6_switch_says_it_before_it_is_turned_on(self, logged_in_client, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
        resp = logged_in_client.get("/settings/kea")
        assert resp.status_code == 200
        assert b"data-ipv6-store-note" in resp.data and SAID in resp.data

    def test_the_ipv6_switch_with_a_database_says_nothing(self, logged_in_client):
        resp = logged_in_client.get("/settings/kea")
        assert resp.status_code == 200
        assert b"data-ipv6-store-note" not in resp.data


class TestWhoAsks:
    def test_every_page_asks_the_store_and_never_the_configuration(self):
        """A page asks `supports("ipv6")` or catches the store's refusal; `KEA6_DB_HOST` is read by the store, the settings pages and the connection alone."""
        import pathlib

        root = pathlib.Path(__file__).resolve().parent.parent
        readers = sorted(
            str(path.relative_to(root)).replace("\\", "/")
            for sub in ("jen", "plugins")
            for path in (root / sub).rglob("*.py")
            if "KEA6_DB_HOST" in path.read_text(encoding="utf-8")
        )
        assert readers == [
            "jen/config.py",
            "jen/extensions.py",
            "jen/models/db.py",
            "jen/routes/settings/authoring.py",
            "jen/services/kea_store/__init__.py",
        ]

"""Q275 (the first step of 7.4.0-beta.1): an IPv6 page says WHY on an install with no database for IPv6.

Until 7.4.0 the IPv6 Leases, Reservations and Devices lists said "Could not load IPv6 leases. Check server logs for details." over an empty table on
an install whose Kea keeps its data anywhere but a MySQL database Jen reads; the Subnets page and the dashboard showed IPv6 cards of zeros; search
found nothing and said nothing. Q275 made the store refuse the IPv6 reads with a sentence before a connection is tried, and the pages show it. What
an install WITH a database for IPv6 answers is unchanged: `tests/test_q275.py` is the record of that.

(Q276, Q277) An install with no database for IPv6 is no longer refused: its leases (Q276) and its reservations (Q277) are asked of kea-dhcp6
itself, so `NO_IPV6_DATABASE` and `supports("ipv6")` are gone. What is left of the gate is the withheld password; what these tests hold now is
that such an install's pages name kea-dhcp6 and why it could not be read, never "Check server logs", never a zero and never the old sentence.
"""

import pytest

from jen import extensions
from jen.services import kea as kea_service
from jen.services import kea_store
from jen.services.kea_store import sql_engine
from jen.services.kea_store.model import Scope

#: a stretch of the sentence with no apostrophe in it, so it reads the same in a page's escaped HTML
SAID = b"this install has none configured for IPv6"  # the sentence of Q275 and Q276, said by nothing since Q277
#: what the IPv6 reservation read says in this file: no Kea answers (the fixture below)
RESERVATIONS_NOT_READ = b"did not answer when Jen asked it for its reservations"
#: (Q278) and what a page that asked kea-dhcp6 for its leases FIRST says for both figures: the daemon did not answer, so the reservations are not asked
LEASES_NOT_READ = b"did not answer when Jen asked it for its leases"
OLD = b"Check server logs"

V6_MAP = {1: {"name": "V6LAN", "cidr": "2001:db8:275::/64"}}


@pytest.fixture(autouse=True)
def a_kea_dhcp6_that_does_not_answer(monkeypatch):
    """(Q276) The IPv6 leases of an install with no database for IPv6 are asked of kea-dhcp6. The suite's server has no IPv6 endpoint set, and
    what another test left behind decided which sentence these tests read. Here the endpoint is an address nothing listens on, so the answer is
    always "did not answer"."""
    server = dict(extensions.KEA_SERVERS[0], api6_url="http://127.0.0.1:1")
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    monkeypatch.setattr(kea_service, "get_active_kea_server", lambda: server)


class TestTheStoreSaysWhy:
    def test_no_host_for_ipv6_is_readable_from_kea_dhcp6(self, monkeypatch):
        """(Q277) Was `(False, NO_IPV6_DATABASE)`: the reservations of such an install are asked of kea-dhcp6."""
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
        assert kea_store.engine6_hosts() == kea_store.API
        assert kea_store.reservations6_readable() == (True, "")
        assert not hasattr(kea_store, "NO_IPV6_DATABASE") and "ipv6" not in kea_store.FEATURES

    def test_no_host_and_no_kea_server_is_not_readable(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        readable, sentence = kea_store.reservations6_readable()
        assert readable is False and "kea-dhcp6" in sentence

    def test_a_withheld_password_is_its_own_sentence(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db6.example")
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
        monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "db6.example")
        assert kea_store.reservations6_readable() == (False, kea_store.IPV6_DATABASE_WITHHELD)
        with pytest.raises(kea_store.NotOnThisStore) as refused:
            kea_store.reservations6(scope=Scope.ALL)
        assert refused.value.sentence == kea_store.IPV6_DATABASE_WITHHELD

    @pytest.mark.parametrize("leases,hosts", [(True, True), (False, True), (True, False), (False, False)])
    def test_a_host_for_ipv6_is_the_database_whatever_the_ipv4_store_reads(self, leases, hosts, monkeypatch):
        """(Q275, Q277) Where IPv6 reservations are read follows `[kea6_db]`, never either half of the IPv4 store."""
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db6.example")
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
        monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "")
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", leases)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", hosts)
        assert kea_store.engine6_hosts() == kea_store.SQL
        assert kea_store.reservations6_readable() == (True, "")

    @pytest.mark.parametrize(
        "name,args",
        [("lease6_page", (kea_store.Lease6Query(),)), ("active_lease6_counts", ())],
    )
    def test_a_lease_read_is_not_answered_from_a_database_there_is_not(self, name, args, monkeypatch):
        """(Q276) Was `test_a_lease_read_is_refused_before_the_engine`: with no host for IPv6 the read was refused with `NO_IPV6_DATABASE`. It is now asked of
        kea-dhcp6 (`engine6()` is `API`), so the SQL engine is still never reached, and with no Kea to answer the read raises `StoreUnavailable` with a sentence that names kea-dhcp6."""
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
        monkeypatch.setattr(sql_engine, name, lambda *a, **kw: pytest.fail("the engine was reached"))
        assert kea_store.engine6() == kea_store.API
        with pytest.raises(kea_store.StoreUnavailable) as refused:
            getattr(kea_store, name)(*args, scope=Scope.ALL)
        assert "kea-dhcp6" in refused.value.sentence

    def test_the_reservation_statements_are_refused_before_the_engine(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
        monkeypatch.setattr(sql_engine, "statements6", lambda: pytest.fail("the engine was reached"))
        with pytest.raises(kea_store.NotOnThisStore) as refused:
            kea_store.statements6()
        assert "kea-dhcp6" in refused.value.sentence

    def test_a_reservation_read_is_asked_of_kea_dhcp6_and_says_why(self, monkeypatch):
        """(Q277) With no host for IPv6 the read goes to kea-dhcp6; nothing answers here, and that is an error with a sentence, not an empty list."""
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
        monkeypatch.setattr(sql_engine, "statements6", lambda: pytest.fail("the engine was reached"))
        for read in (kea_store.reservations6, kea_store.reservation6_counts, kea_store.reserved6_clients):
            with pytest.raises(kea_store.StoreUnavailable) as refused:
                read(scope=Scope.ALL)
            assert RESERVATIONS_NOT_READ.decode() in refused.value.sentence

    def test_the_refusal_is_one_the_pages_catch(self):
        assert kea_store.NotOnThisStore in kea_store.SAID_WHY and kea_store.StoreUnavailable in kea_store.SAID_WHY

    def test_the_sentences_name_no_host_and_no_account(self):
        for sentence in (kea_store.IPV6_DATABASE_WITHHELD, kea_store.CONFIG6_NOT_SHOWN):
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
    def test_the_reservations_list_says_the_sentence_and_not_check_the_logs(self, logged_in_client, no_ipv6_database):
        """(Q277) It said the sentence of an install with no IPv6 database; it asks kea-dhcp6 now, and with no Kea to answer says so."""
        resp = logged_in_client.get("/reservations?view=v6")
        assert resp.status_code == 200
        assert SAID not in resp.data and OLD not in resp.data
        assert RESERVATIONS_NOT_READ in resp.data and b"Not read." in resp.data

    @pytest.mark.parametrize("url", ["/leases?view=v6", "/devices?view=v6"])
    def test_a_lease_list_asks_kea_dhcp6_and_says_so_and_not_check_the_logs(
        self, url, logged_in_client, no_ipv6_database
    ):
        """(Q276) Was one test with the reservations list: the sentence of an install with no database for IPv6 is about reservations only now,
        because the leases are read from kea-dhcp6 there. With no Kea to answer, the list says that kea-dhcp6 did not."""
        resp = logged_in_client.get(url)
        assert resp.status_code == 200
        assert SAID not in resp.data
        assert b"kea-dhcp6" in resp.data and b"did not answer" in resp.data
        assert OLD not in resp.data

    @pytest.mark.parametrize("url", ["/leases?view=v6", "/reservations?view=v6", "/devices?view=v6"])
    def test_a_list_with_a_database_says_neither(self, url, logged_in_client, an_ipv6_database):
        resp = logged_in_client.get(url)
        assert resp.status_code == 200
        assert SAID not in resp.data
        assert OLD not in resp.data

    def test_the_subnets_page_says_it_once_and_shows_no_card_of_zeros(self, logged_in_client, no_ipv6_database):
        """(Q276) the card is shown, since its leases are kea-dhcp6's to answer; a figure that was not read is said so, never a zero.
        (Q277) So are its reservations: the Reserved figure carries kea-dhcp6's sentence, and the old sentence is said nowhere.
        (Q278, H5) The lease read got no answer from kea-dhcp6, so the reservations were not asked of it a second time (ten more seconds):
        both figures carry the lease read's sentence."""
        resp = logged_in_client.get("/subnets")
        assert resp.status_code == 200
        assert SAID not in resp.data and LEASES_NOT_READ in resp.data and RESERVATIONS_NOT_READ not in resp.data
        assert b"2001:db8:275::/64" in resp.data
        assert b"data-ipv6-not-read" in resp.data and b"data-ipv6-reserved-unread" in resp.data

    def test_the_subnets_page_with_a_database_shows_the_card(self, logged_in_client, an_ipv6_database):
        resp = logged_in_client.get("/subnets")
        assert resp.status_code == 200
        assert SAID not in resp.data
        assert b"2001:db8:275::/64" in resp.data

    def test_the_dashboards_poll_has_a_card_of_figures_not_read(self, logged_in_client, no_ipv6_database):
        """(Q276) it was no card at all. (Q277) The leases and the reservations are both kea-dhcp6's to answer (no Kea answers in this
        file): both figures are null with the reason, never a zero. (Q278, H5) The reason of both is the lease read's: kea-dhcp6 was not
        asked a second question."""
        cards = logged_in_client.get("/api/stats").get_json()["subnets6"]
        assert list(cards) == ["1"]
        card = cards["1"]
        assert card["active"] is None and card["reserved"] is None
        assert "kea-dhcp6" in card["active_why"]
        assert LEASES_NOT_READ.decode() in card["reserved_why"] and card["reserved_why"] == card["active_why"]

    def test_the_dashboards_poll_with_a_database_has_the_card(self, logged_in_client, an_ipv6_database):
        assert list(logged_in_client.get("/api/stats").get_json()["subnets6"]) == ["1"]

    def test_search_says_it_once(self, logged_in_client, no_ipv6_database):
        resp = logged_in_client.get("/search?q=host275&list=1")
        assert resp.status_code == 200
        # (Q278, H5) the lease read said it; the reservation read was not made, so there is no second flash
        assert (
            SAID not in resp.data and resp.data.count(LEASES_NOT_READ) == 1 and RESERVATIONS_NOT_READ not in resp.data
        )

    def test_search_with_a_database_does_not(self, logged_in_client, an_ipv6_database):
        resp = logged_in_client.get("/search?q=host275&list=1")
        assert resp.status_code == 200
        assert SAID not in resp.data

    def test_the_ipv6_switch_says_nothing_with_no_database_for_ipv6(self, logged_in_client, monkeypatch):
        """(Q277) It carried the sentence of an install with no IPv6 database; such an install reads kea-dhcp6 now."""
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
        resp = logged_in_client.get("/settings/kea")
        assert resp.status_code == 200
        assert b"data-ipv6-store-note" not in resp.data and SAID not in resp.data

    def test_the_ipv6_switch_says_a_withheld_password_before_it_is_turned_on(self, logged_in_client, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db6.example")
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
        monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "db6.example")
        resp = logged_in_client.get("/settings/kea")
        assert resp.status_code == 200
        assert b"data-ipv6-store-note" in resp.data

    def test_the_ipv6_switch_with_a_database_says_nothing(self, logged_in_client):
        resp = logged_in_client.get("/settings/kea")
        assert resp.status_code == 200
        assert b"data-ipv6-store-note" not in resp.data


class TestWhoAsks:
    def test_every_page_asks_the_store_and_never_the_configuration(self):
        """A page asks the store (`reservations6_readable`) or catches its refusal; `KEA6_DB_HOST` is read by the store, the settings pages and the connection alone."""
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

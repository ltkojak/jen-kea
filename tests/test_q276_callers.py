"""
tests/test_q276_callers.py
──────────────────────────
Q276 (lane C): the callers of the IPv6 lease reads - the dashboard, `/api/stats`, Subnets, `/metrics`, global search, the IPv6 Devices and
Reservations lists, the lease history snapshot and the timeline API.

  TestCountsAreOneRead                          the active figure of each IPv6 subnet is ONE `active_lease6_counts` read, never `lease6_page`
  TestMetricsOutputIsUnchanged                  the IPv6 lease lines of `/metrics` are the lines the tree before Q276 printed for the same rows
  TestARestrictedAccountCountsOnlyItsSubnets    a hidden IPv6 subnet's leases are never counted or listed
  TestNotRead                                   a read that could not be made is "Not read" / null / no line / no row, never a 0 or an empty list
  TestReservationsNotReadableLeasesReadable     an install with no IPv6 database: kea-dhcp6's leases are shown, Reserved is an em dash
  TestTheApiTimelineReadsNoIpv6Lease            `GET /api/v1/timeline/<mac>` returns no IPv6 address, so it reads no IPv6 lease
"""

import configparser
import time

import pytest

from jen import extensions
from jen.services import kea as kea_svc
from jen.services import kea_store
from jen.services.kea_store import api_engine6
from jen.services.kea_store.model import StoreUnavailable

V4 = {
    1: {"name": "C-LAN-A", "cidr": "192.168.1.0/24"},
    2: {"name": "C-LAN-B", "cidr": "192.168.2.0/24"},
    3: {"name": "C-LAN-C", "cidr": "192.168.3.0/24"},
}
V6 = {
    10: {"name": "C-V6-TEN", "cidr": "2001:db8:276:c10::/64", "paired_subnet4_id": 1},
    11: {"name": "C-V6-ELEVEN", "cidr": "2001:db8:276:c11::/64", "paired_subnet4_id": 2},
    12: {"name": "C-V6-HIDDEN", "cidr": "2001:db8:276:c12::/64", "paired_subnet4_id": 3},
}
SCOPE = [1, 2]
CURRENT, PAST = "2037-01-01 00:00:00", "2001-01-01 00:00:00"
SAY = "kea-dhcp6 says no"

#: (address, type, prefix_len, subnet, expire, hostname): subnet 10 has two current addresses, one delegated prefix and one expired row; subnet
#: 11 one address and one temporary address; subnet 12 (hidden from SCOPE) three addresses
ROWS = [
    ("2001:db8:276:c10::1", 0, 128, 10, CURRENT, "c-ten-one"),
    ("2001:db8:276:c10::2", 0, 128, 10, CURRENT, "c-ten-two"),
    ("2001:db8:276:c10::3", 0, 128, 10, PAST, "c-ten-expired"),
    ("2001:db8:276:c10:100::", 2, 64, 10, CURRENT, "c-ten-prefix"),
    ("2001:db8:276:c11::1", 0, 128, 11, CURRENT, "c-eleven-one"),
    ("2001:db8:276:c11::2", 1, 128, 11, CURRENT, "c-eleven-temp"),
    ("2001:db8:276:c12::1", 0, 128, 12, CURRENT, "c-hidden-one"),
    ("2001:db8:276:c12::2", 0, 128, 12, CURRENT, "c-hidden-two"),
    ("2001:db8:276:c12::3", 0, 128, 12, CURRENT, "c-hidden-three"),
]
ACTIVE = {10: 3, 11: 2, 12: 3}


@pytest.fixture
def world(db, monkeypatch):
    """IPv6 on, the topology, ROWS in `lease6`."""
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    set_global_setting("ipv6_enabled", "true")
    _invalidate_settings_cache()
    monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
    _wipe(db)
    with db.cursor() as cur:
        for n, (address, lease_type, plen, sid, expire, hostname) in enumerate(ROWS):
            cur.execute(
                """INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid,
                       prefix_len, hostname, hwaddr, state)
                   VALUES (INET6_ATON(%s), %s, 3600, %s, %s, 1800, %s, 1, %s, %s, NULL, 0)""",
                (address, bytes.fromhex("00030001" + f"02000000{n:04x}"), expire, sid, lease_type, plen, hostname),
            )
    db.commit()
    yield
    _wipe(db)
    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()


def _wipe(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease6")
        cur.execute("DELETE FROM lease6_history")
    db.commit()


@pytest.fixture
def metrics_opened(monkeypatch):
    cfg = configparser.ConfigParser()
    cfg.read_dict({s: dict(extensions.cfg.items(s)) for s in extensions.cfg.sections()})
    if "server" not in cfg:
        cfg["server"] = {}
    cfg["server"]["metrics_open"] = "true"
    monkeypatch.setattr(extensions, "cfg", cfg)


@pytest.fixture
def calls(monkeypatch):
    """How many times each of the two reads of the door was called."""
    seen = {"counts": [], "page": 0}
    real_counts, real_page = kea_store.active_lease6_counts, kea_store.lease6_page

    def counts(*, scope):
        seen["counts"].append(scope)
        return real_counts(scope=scope)

    def page(query, *, scope):
        seen["page"] += 1
        return real_page(query, scope=scope)

    monkeypatch.setattr(kea_store, "active_lease6_counts", counts)
    monkeypatch.setattr(kea_store, "lease6_page", page)
    return seen


@pytest.fixture
def kea_subnets(mock_kea, monkeypatch):
    """The subnets page reads Kea's configuration: the three IPv4 subnets of the topology are in it, so the paired IPv6 cards are drawn."""
    mocked = kea_svc.kea_command

    def ask(command, *a, **kw):
        # (Q277) kea-dhcp4's configuration only: kea-dhcp6 is asked for its own now (its reservations), and is not answered with a Dhcp4 body
        if command == "config-get" and (a[0] if a else kw.get("service", "dhcp4")) != "dhcp6":
            subnets = [
                {
                    "id": i,
                    "subnet": v["cidr"],
                    "pools": [{"pool": v["cidr"].replace("0/24", "10-") + v["cidr"].replace("0/24", "20")}],
                }
                for i, v in V4.items()
            ]
            return {"result": 0, "arguments": {"Dhcp4": {"subnet4": subnets}}}
        return mocked(command, *a, **kw)

    monkeypatch.setattr(kea_svc, "kea_command", ask)


def _refuse(monkeypatch):
    def refuse(*a, **kw):
        raise StoreUnavailable(SAY)

    monkeypatch.setattr(kea_store, "active_lease6_counts", refuse)
    monkeypatch.setattr(kea_store, "lease6_page", refuse)


def _as(client, db, scope, role="admin", name="_q276c"):
    from tests.conftest import restricted_client

    restricted_client(client, db, allowed_subnets=scope, role=role, username=name)
    return client


class TestCountsAreOneRead:
    def test_the_dashboard_page(self, logged_in_client, world, mock_kea, calls):
        html = logged_in_client.get("/").get_data(as_text=True)
        assert "3 active" in html and "2 active" in html
        # the summary of every subnet: 3 + 2 + 3
        assert ">8<" in html.replace(" ", "")
        assert calls["counts"] and calls["page"] == 0

    def test_the_stats_poll(self, logged_in_client, world, mock_kea, calls):
        body = logged_in_client.get("/api/stats").get_json()["subnets6"]
        assert {int(k): v["active"] for k, v in body.items()} == ACTIVE
        assert calls["counts"] and calls["page"] == 0

    def test_the_subnets_page(self, logged_in_client, world, kea_subnets, calls):
        html = logged_in_client.get("/subnets").get_data(as_text=True)
        assert "2001:db8:276:c10::/64" in html and "2001:db8:276:c11::/64" in html
        assert calls["counts"] and calls["page"] == 0

    def test_the_cards_ask_for_exactly_the_subnets_they_show(self, logged_in_client, world, mock_kea, calls):
        logged_in_client.get("/api/stats")
        assert all(set(scope.subnets) == set(V6) for scope in calls["counts"])

    def test_metrics(self, client, world, mock_kea, metrics_opened, calls):
        text = client.get("/metrics").get_data(as_text=True)
        assert 'jen_subnet6_active_leases{subnet="C-V6-TEN",cidr="2001:db8:276:c10::/64",type="IA_NA"} 2' in text
        assert 'jen_subnet6_active_leases{subnet="C-V6-TEN",cidr="2001:db8:276:c10::/64",type="IA_PD"} 1' in text
        assert calls["counts"] and calls["page"] == 0


#: what the tree before Q276 printed for ROWS (recorded by pass/q276/c/record_metrics.py on `337d80a5`, sorted: the order of a type's lines was
#: the order a lease happened to come in)
RECORDED_BEFORE = [
    'jen_subnet6_active_leases{subnet="C-V6-ELEVEN",cidr="2001:db8:276:c11::/64",type="IA_NA"} 1',
    'jen_subnet6_active_leases{subnet="C-V6-ELEVEN",cidr="2001:db8:276:c11::/64",type="IA_TA"} 1',
    'jen_subnet6_active_leases{subnet="C-V6-HIDDEN",cidr="2001:db8:276:c12::/64",type="IA_NA"} 3',
    'jen_subnet6_active_leases{subnet="C-V6-TEN",cidr="2001:db8:276:c10::/64",type="IA_NA"} 2',
    'jen_subnet6_active_leases{subnet="C-V6-TEN",cidr="2001:db8:276:c10::/64",type="IA_PD"} 1',
]


class TestMetricsOutputIsUnchanged:
    def test_the_lease_lines_are_the_ones_the_tree_before_printed(self, client, world, mock_kea, metrics_opened):
        text = client.get("/metrics").get_data(as_text=True)
        got = sorted(x for x in text.splitlines() if x.startswith("jen_subnet6_active_leases{"))
        # (Q277, BY9) the lines the tree before printed are all still there with the same numbers; a count that was read and is zero now prints
        # a `0` line too (IA_NA and IA_PD of every subnet), so a missing series means "not read"
        assert [line for line in got if not line.endswith(" 0")] == sorted(RECORDED_BEFORE)
        assert all(line.endswith(" 0") for line in got if line not in RECORDED_BEFORE)

    def test_the_help_and_type_lines_and_the_other_series_are_kept(self, client, world, mock_kea, metrics_opened):
        text = client.get("/metrics").get_data(as_text=True)
        for name in ("jen_subnet6_active_leases", "jen_subnet6_reserved_hosts", "jen_kea6_up"):
            assert f"# HELP {name} " in text and f"# TYPE {name} gauge" in text


class TestARestrictedAccountCountsOnlyItsSubnets:
    def test_the_dashboard_page(self, client, db, world, mock_kea, calls):
        html = _as(client, db, SCOPE).get("/").get_data(as_text=True)
        for hidden in ("C-V6-HIDDEN", "2001:db8:276:c12"):
            assert hidden not in html
        # the summary counts the two visible subnets (3 + 2), never the hidden three
        assert ">5<" in html.replace(" ", "") and ">8<" not in html.replace(" ", "")
        assert all(set(scope.subnets) == {10, 11} for scope in calls["counts"])

    def test_the_stats_poll(self, client, db, world, mock_kea):
        body = _as(client, db, SCOPE).get("/api/stats").get_json()["subnets6"]
        assert {int(k): v["active"] for k, v in body.items()} == {10: 3, 11: 2}

    def test_subnets(self, client, db, world, kea_subnets, calls):
        html = _as(client, db, SCOPE).get("/subnets").get_data(as_text=True)
        assert "C-V6-HIDDEN" not in html and "2001:db8:276:c12" not in html
        assert all(set(scope.subnets) == {10, 11} for scope in calls["counts"])

    def test_search(self, client, db, world, mock_kea):
        # (the search text is echoed in the page, so the hidden rows are told by what only a row prints)
        html = _as(client, db, SCOPE).get("/search?q=den-two&list=1").get_data(as_text=True)
        assert "c-hidden-two" not in html and "2001:db8:276:c12::2" not in html
        html = _as(client, db, SCOPE, name="_q276c2").get("/search?q=2001:db8:276&list=1").get_data(as_text=True)
        assert "2001:db8:276:c10::1" in html and "2001:db8:276:c12::1" not in html and "c-hidden-one" not in html

    def test_an_account_with_no_ipv6_subnet_is_asked_about_none(self, client, db, world, mock_kea, calls):
        html = _as(client, db, [3, 99]).get("/search?q=ten-one&list=1").get_data(as_text=True)
        assert "c-ten-one" not in html and "2001:db8:276:c10::1" not in html


class TestSearchIsOneCall:
    def test_one_search_over_the_callers_subnets_in_address_order(self, logged_in_client, world, mock_kea, monkeypatch):
        seen = []
        real = kea_store.lease6_page

        def page(query, *, scope):
            seen.append((query.subnet_id, scope))
            return real(query, scope=scope)

        monkeypatch.setattr(kea_store, "lease6_page", page)
        html = logged_in_client.get("/search?q=2001:db8:276:c1&list=1").get_data(as_text=True)
        assert len(seen) == 1 and seen[0][0] is None
        assert html.index("2001:db8:276:c10::1") < html.index("2001:db8:276:c11::1")


class TestNotRead:
    def test_the_dashboard_cards_say_not_read_and_carry_no_zero(self, logged_in_client, world, mock_kea, monkeypatch):
        _refuse(monkeypatch)
        html = logged_in_client.get("/").get_data(as_text=True)
        assert html.count("data-ipv6-not-read") >= 1 and html.count("data-v6-active") >= 2
        assert f'title="{SAY}"' in html
        assert "0 active" not in html and " 0 reservation" not in html

    def test_the_stats_poll_is_null(self, logged_in_client, world, mock_kea, monkeypatch):
        _refuse(monkeypatch)
        body = logged_in_client.get("/api/stats").get_json()["subnets6"]
        assert set(body) == {"10", "11", "12"}
        assert all(v["active"] is None and v["active_why"] == SAY for v in body.values())

    def test_the_subnets_page_says_not_read(self, logged_in_client, world, kea_subnets, monkeypatch):
        _refuse(monkeypatch)
        html = logged_in_client.get("/subnets").get_data(as_text=True)
        assert html.count("data-ipv6-not-read") == 3 and f'title="{SAY}"' in html
        assert html.count("data-ipv6-reserved-unread") == 0

    def test_metrics_has_no_lease_line_and_keeps_the_up_gauge(
        self, client, world, mock_kea, metrics_opened, monkeypatch
    ):
        _refuse(monkeypatch)
        text = client.get("/metrics").get_data(as_text=True)
        assert "jen_subnet6_active_leases{" not in text
        assert "jen_kea6_up " in text

    def test_ipv6_devices_says_not_read(self, logged_in_client, world, mock_kea, monkeypatch):
        _refuse(monkeypatch)
        html = logged_in_client.get("/devices?view=v6").get_data(as_text=True)
        assert "Not read." in html and "No IPv6 devices found" not in html and "0 devices" not in html
        assert SAY in html

    def test_ipv6_devices_with_no_device_still_says_none(self, logged_in_client, db, world, mock_kea):
        html = logged_in_client.get("/devices?view=v6&search=nothing-matches-this").get_data(as_text=True)
        assert "No IPv6 devices found" in html and "Not read." not in html

    def test_ipv6_reservations_says_not_read(self, logged_in_client, world, mock_kea, monkeypatch):
        def refuse(*a, **kw):
            raise kea_store.StoreUnavailable(SAY)

        # (Q277) the list is one call of the door's `reservation6_page`; it was `kea6.get_ipv6_reservations`
        monkeypatch.setattr(kea_store, "reservation6_page", refuse)
        html = logged_in_client.get("/reservations?view=v6").get_data(as_text=True)
        assert "Not read." in html and SAY in html
        assert "No IPv6 reservations found" not in html and "0 reservations" not in html

    def test_search_flashes_the_sentence_once(self, logged_in_client, world, mock_kea, monkeypatch):
        _refuse(monkeypatch)
        html = logged_in_client.get("/search?q=c-ten&list=1").get_data(as_text=True)
        assert html.count(SAY) == 1

    def test_the_history_gets_no_row(self, db, world, mock_kea, monkeypatch):
        from jen.services import alerts

        _refuse(monkeypatch)
        alerts.take_lease6_snapshot()
        with db.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM lease6_history")
            assert cur.fetchone()["n"] == 0

    def test_the_history_gets_its_rows_when_the_read_works(self, db, world, mock_kea):
        from jen.services import alerts

        alerts.take_lease6_snapshot()
        with db.cursor() as cur:
            cur.execute("SELECT subnet_id, active_na, active_ta, active_pd FROM lease6_history ORDER BY subnet_id")
            rows = cur.fetchall()
        assert [(r["subnet_id"], r["active_na"], r["active_ta"], r["active_pd"]) for r in rows] == [
            (10, 2, 0, 1),
            (11, 1, 1, 0),
            (12, 3, 0, 0),
        ]


# ── an install with no IPv6 database: kea-dhcp6's own answers ─────────────────────────────────────────────────────────────────────

SERVER = {"id": 1, "name": "kea-one", "api_url": "http://k:8000"}


def _lease6(address, subnet, hostname):
    now = int(time.time())
    return {
        "ip-address": address,
        "type": "IA_NA",
        "subnet-id": subnet,
        "duid": "00:03:00:01:02:00:00:00:00:99",
        "iaid": 1,
        "hostname": hostname,
        "cltt": now - 100,
        "valid-lft": 3600,
        "preferred-lft": 1800,
        "state": 0,
        "fqdn-fwd": False,
        "fqdn-rev": False,
    }


@pytest.fixture
def kea6_only(monkeypatch, mock_kea):
    """No database for IPv6; kea-dhcp6 answers `lease6-get-page` with two leases and (Q277) `config-get` with one reservation in its file."""
    leases = [_lease6("2001:db8:276:c10::1", 10, "c-api-one"), _lease6("2001:db8:276:c11::1", 11, "c-api-two")]
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
    monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: SERVER)
    other = kea_svc.kea_command

    def ask(command, service="dhcp4", arguments=None, server=None, timeout=10):
        if command == "lease6-get-page":
            start = (arguments or {}).get("from")
            return {"result": 0 if start == "start" else 3, "text": "ok", "arguments": {"leases": leases, "count": 2}}
        if command == "config-get" and service == "dhcp6":
            reserved = {
                "duid": "00:03:00:01:02:00:00:00:00:99",
                "ip-addresses": ["2001:db8:276:c10::99"],
                "hostname": "c-res",
            }
            subnets = [{"id": 10, "reservations": [reserved]}, {"id": 11}, {"id": 12}]
            return {"result": 0, "text": "ok", "arguments": {"Dhcp6": {"subnet6": subnets}}}
        return other(command, service, arguments, server)

    monkeypatch.setattr(kea_svc, "kea_command", ask)
    api_engine6.SNAPSHOT6.drop()
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    set_global_setting("ipv6_enabled", "true")
    _invalidate_settings_cache()
    yield
    api_engine6.SNAPSHOT6.drop()
    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()


class TestReservationsNotReadableLeasesReadable:
    """(Q276) On an install with no database for IPv6 the leases were read from kea-dhcp6 and the Reserved figure was a dash with the
    sentence "IPv6 reservations need Kea's MySQL database in this release". (Q277) The reservations are read from kea-dhcp6 too: the
    class keeps its name and now holds that the figure is a number and the sentence is said nowhere. A read that fails is
    `tests/test_q275_why.py`."""

    def test_the_dashboard_shows_the_leases_and_the_reserved_figure(self, logged_in_client, kea6_only):
        html = logged_in_client.get("/").get_data(as_text=True)
        assert "2001:db8:276:c10::/64" in html and "1 active" in html
        assert "IPv6 reservations need Kea" not in html and "data-ipv6-reserved-unread" not in html

    def test_the_stats_poll_has_the_leases_and_the_reservations(self, logged_in_client, kea6_only):
        body = logged_in_client.get("/api/stats").get_json()["subnets6"]
        assert body["10"]["active"] == 1 and body["11"]["active"] == 1 and body["12"]["active"] == 0
        assert (body["10"]["reserved"], body["11"]["reserved"], body["12"]["reserved"]) == (1, 0, 0)
        assert "reserved_why" not in body["10"]

    def test_subnets_shows_them_with_no_figure_unread(self, logged_in_client, kea6_only, kea_subnets):
        html = logged_in_client.get("/subnets").get_data(as_text=True)
        assert "2001:db8:276:c10::/64" in html and html.count("data-ipv6-reserved-unread") == 0
        assert "IPv6 reservations need Kea" not in html

    def test_settings_kea_shows_the_lease_note_alone(self, logged_in_client, kea6_only):
        html = logged_in_client.get("/settings/kea").get_data(as_text=True)
        assert "data-ipv6-store-note" not in html and "IPv6 reservations need Kea" not in html
        assert "data-ipv6-lease-note" in html and "lease_cmds hook library in kea-dhcp6" in html

    def test_settings_kea_with_a_database_has_no_lease_note(self, logged_in_client):
        html = logged_in_client.get("/settings/kea").get_data(as_text=True)
        assert "data-ipv6-lease-note" not in html

    def test_search_finds_the_lease(self, logged_in_client, kea6_only):
        html = logged_in_client.get("/search?q=c-api&list=1").get_data(as_text=True)
        assert "2001:db8:276:c10::1" in html


class TestTheApiTimelineReadsNoIpv6Lease:
    MAC = "aa:bb:cc:dd:ee:27"

    def _key(self, db):
        from jen.services import api_auth

        return api_auth

    def test_the_service_reads_none_with_v6_off_and_the_page_still_does(self, world, mock_kea, monkeypatch):
        from jen.services import client_subject
        from jen.services.timeline import build_timeline

        asked = []
        monkeypatch.setattr(client_subject, "load_leases6", lambda mac, ids=None: asked.append(mac) or [])
        build_timeline(mac=self.MAC, with_v6=False)
        assert asked == []
        build_timeline(mac=self.MAC)
        assert asked == [self.MAC]

    def test_the_route_reads_no_ipv6_lease(self, client, db, world, mock_kea, monkeypatch):
        from jen.services import client_subject

        asked = []
        monkeypatch.setattr(client_subject, "load_leases6", lambda mac, ids=None: asked.append(mac) or [])
        monkeypatch.setattr(
            "jen.routes.api._api_auth", lambda: {"id": 1, "name": "k", "subnet_access": None, "scopes": ["read"]}
        )
        monkeypatch.setattr("jen.routes.api._api_key_subnet_ids", lambda key: None)
        r = client.get(f"/api/v1/timeline/{self.MAC}")
        assert r.status_code == 200 and "v6_addresses" not in r.get_json().get("data", r.get_json())
        assert asked == []


class TestACardOfFiguresThatWereReadKeepsItsKeys:
    def test_no_sentence_key_where_nothing_was_unread(self, world, mock_kea):
        from jen.services import ipv6_cards

        cards = ipv6_cards.subnet6_cards({k: dict(v) for k, v in V6.items()})
        assert {c["id"]: c["active"] for c in cards} == ACTIVE
        assert all(set(c) == {"id", "name", "cidr", "paired_v4_id", "active", "reserved"} for c in cards)
        assert set(ipv6_cards.totals(cards)) == {"active", "reserved", "subnet_count"}

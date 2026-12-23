"""
tests/test_investigate_links.py
────────────────────────────────
v5.68.0-beta.1 (Q134 a, d) — the Investigation page (`/client`) is the front door, so every row that names a client
carries the same "Investigate" action, from ONE macro (templates/_investigate.html) the next page cannot forget:

* a scan of every core template that prints a MAC (it must import the macro, or be a page that is itself part of the
  investigation, with the reason written down); since Q283 the same scan for a template that prints a DUID or an
  address the way the IPv6 rows name theirs (`.duid`, `.duid_hex`, `.address`): a DHCPv6 client is a client;
* the macro and the pure text rule behind the Alerts log and the dashboard's alert strip;
* route tests against real subnets — a subnet-restricted admin never gets an Investigate link for a client outside
  their subnets (the pages' own queries already filter the rows; these prove the new links add no way round that);
* the search box: one whole MAC or IPv4 address goes straight to /client, anything else still searches;
* the alert strip on /client is judged on the CLIENT (docs/ARCHITECTURE.md §2).

The first three groups are pure and run without a database (`pytest --noconftest -k "not Route"`).
"""

import pathlib
import re
from urllib.parse import quote, unquote

import pytest

from jen import extensions
from jen.services.client_subject import identifier_in_text

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_TEMPLATES = _ROOT / "templates"

_PRINTS_A_MAC = re.compile(r"\{\{[^}]*\b[A-Za-z_]+\.mac\b")

# Core templates that print a MAC and are NOT a row naming a client to investigate — each with its reason.
_NOT_A_ROW = {
    "client.html": "the Investigation page itself",
    "setup_investigate.html": "the first-hour wizard's own step: its button records the step, then opens /client",
    "explain.html": "the Explain tool's own page for ONE client — a tab of the Investigation page, one click from it",
    "_explain_result.html": "the Explain result for ONE client, embedded in the Investigation page's Explain tab",
    "add_reservation.html": "a form: the MAC is an input being typed, not a row",
    "edit_reservation.html": "a form editing ONE reservation: the MAC is the field being edited",
}


# (Q283) A DHCPv6 client is named by its DUID or by its address. A template prints one as an attribute of a row: `.duid`, `.duid_hex`, `.duid_text`, or
# `.address` (what the door's IPv6 rows call theirs; an IPv4 row's is `.ip` or `.ip_address`, so the name finds the IPv6 pages and little else).
_PRINTS_A_DUID_OR_AN_IPV6_ADDRESS = re.compile(r"\{\{[^}]*\b[A-Za-z_0-9]+\.(?:duid(?:_hex|_text)?|address)\b")

# Core templates that print one and are NOT a row naming a client to investigate - each with its reason.
_NOT_A_ROW6 = {
    "client.html": "the Investigation page itself",
    "database_kea_identifiers.html": "the superadmin check of how Kea's database stores identifiers: the address names the IPv4 LEASE a sample was "
    "read from, as evidence beside its raw bytes, and the page lists no client",
}


class TestEveryRowThatNamesADhcpv6ClientCarriesTheLink:
    def _printers(self, paths):
        return [p for p in paths if _PRINTS_A_DUID_OR_AN_IPV6_ADDRESS.search(p.read_text(encoding="utf-8"))]

    def test_every_template_that_prints_a_duid_or_an_ipv6_address_imports_the_macro_or_says_why_not(self):
        printers = self._printers(sorted(_TEMPLATES.glob("*.html")))
        missing = [
            p.name
            for p in printers
            if p.name not in _NOT_A_ROW6 and "import investigate_link" not in p.read_text(encoding="utf-8")
        ]
        assert not missing, (
            f"{missing} print a DUID or an IPv6 address but do not import templates/_investigate.html's investigate_link: add the link, "
            "or add the template to _NOT_A_ROW6 with its reason"
        )
        # the scan sees the pages it is for: were the pattern to stop matching, this would pass with nothing scanned
        assert {
            "_leases6_results.html",
            "_reservation6_row.html",
            "_devices6_results.html",
            "_duid_link.html",
            "_trace_results6.html",
            "problems.html",
            "search_results.html",
        } <= {p.name for p in printers}

    def test_the_list_of_exceptions_has_no_stale_entries(self):
        for name in _NOT_A_ROW6:
            path = _TEMPLATES / name
            assert path.is_file(), f"{name} is on the list but no longer exists"
            assert _PRINTS_A_DUID_OR_AN_IPV6_ADDRESS.search(path.read_text(encoding="utf-8")), (
                f"{name} no longer prints a DUID or an address: drop it from _NOT_A_ROW6"
            )

    def test_the_bundled_plugins_too(self):
        missing = [
            p.relative_to(_ROOT).as_posix()
            for p in self._printers(sorted((_ROOT / "plugins").glob("*/templates/**/*.html")))
            if "import investigate_link" not in p.read_text(encoding="utf-8")
        ]
        assert not missing, f"{missing} print a DUID or an IPv6 address and carry no Investigate link"

    def test_the_problems_row_links_a_dhcpv6_client_by_what_the_client_page_takes(self):
        """The row's identifier is `client_problems.client_who`: `duid:<hex>` for a DUID, else the address. Both are what `/client?q=` reads."""
        from jen.services import client_problems
        from jen.services.client_subject import detect_kind

        text = (_TEMPLATES / "problems.html").read_text(encoding="utf-8")
        assert 'investigate_link(c.who, "button")' in text and "{{ c.duid }}" in text
        assert detect_kind(client_problems.client_who("", "00030001028306000008", "2001:db8::5")) == (
            "duid",
            "00030001028306000008",
        )
        assert detect_kind(client_problems.client_who("", "", "2001:db8::5")) == ("ipv6", "2001:db8::5")

    def test_the_dashboard_widget_names_a_dhcpv6_client_too(self):
        text = (_TEMPLATES / "dashboard.html").read_text(encoding="utf-8")
        assert "escapeHtml(r.mac || r.duid || r.ip) + ' ' + investigateLink(r.who || r.mac || r.ip)" in text


class TestEveryRowThatNamesAClientCarriesTheLink:
    def test_every_template_that_prints_a_mac_imports_the_macro_or_says_why_not(self):
        missing = []
        for path in sorted(_TEMPLATES.glob("*.html")):
            text = path.read_text(encoding="utf-8")
            if not _PRINTS_A_MAC.search(text) or path.name in _NOT_A_ROW:
                continue
            if "import investigate_link" not in text:
                missing.append(path.name)
        assert not missing, (
            f"{missing} print a MAC but do not import templates/_investigate.html's investigate_link — add the link "
            "(one macro, so the next page cannot forget it), or add the template to _NOT_A_ROW with its reason"
        )

    def test_the_list_of_exceptions_has_no_stale_entries(self):
        for name in _NOT_A_ROW:
            path = _TEMPLATES / name
            assert path.is_file(), f"{name} is on the not-a-row list but no longer exists"
            assert _PRINTS_A_MAC.search(path.read_text(encoding="utf-8")), (
                f"{name} no longer prints a MAC — drop it from _NOT_A_ROW"
            )

    def test_no_template_hand_writes_the_link_the_macro_is_for(self):
        """A hand-written `<a href="/client?q=`` is the copy that drifts (a changed class, a forgotten label)."""
        allowed = {
            "_investigate.html",
            "client.html",
            "dashboard.html",
        }  # the macro; the page's own tab strip; the JS twin
        offenders = [
            p.name
            for p in sorted(_TEMPLATES.glob("*.html"))
            if p.name not in allowed and 'href="/client?q=' in p.read_text(encoding="utf-8")
        ]
        assert not offenders, f"{offenders} write the Investigate link by hand — use investigate_link()"

    def test_the_three_javascript_widgets_carry_it_too(self):
        text = (_TEMPLATES / "dashboard.html").read_text(encoding="utf-8")
        assert "function investigateLink(who)" in text
        for call in ("investigateLink(a.client)", "investigateLink(r.mac || r.ip)", "investigateLink(d.mac)"):
            assert call in text, f"the dashboard no longer calls {call}"
        # the link's value is URL-encoded and its title escaped, whatever the server sent
        assert "encodeURIComponent(who)" in text and "escapeHtml(who)" in text

    @pytest.mark.parametrize(
        "name",
        [
            "_lease_rows.html",
            "_reservation_row.html",
            "_device_rows.html",
            "_recent_leases.html",
            "_recent_leases_rows.html",
        ],
    )
    def test_the_row_partials_import_the_macro(self, name):
        assert "import investigate_link" in (_TEMPLATES / name).read_text(encoding="utf-8")


@pytest.fixture
def macro_env():
    from jinja2 import Environment, FileSystemLoader

    from jen.services.icons import icon

    env = Environment(loader=FileSystemLoader(str(_TEMPLATES)), autoescape=True)
    env.globals["icon"] = icon
    return env


# Bundled-plugin templates that print a MAC and are not a row naming a client to investigate - each with its reason (v5.69.0-beta.5, Q174: the scan above covered core templates only).
_PLUGIN_NOT_A_ROW: dict = {}


class TestEveryBundledPluginRowThatNamesAClientCarriesTheLinkToo:
    def test_every_plugin_template_that_prints_a_mac_imports_the_macro_or_says_why_not(self):
        missing = []
        for path in sorted((_ROOT / "plugins").glob("*/templates/**/*.html")):
            rel = path.relative_to(_ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            if not _PRINTS_A_MAC.search(text) or rel in _PLUGIN_NOT_A_ROW:
                continue
            if "import investigate_link" not in text:
                missing.append(rel)
        assert not missing, (
            f"{missing} print a MAC but do not import templates/_investigate.html's investigate_link: add the link, "
            "or add the template to _PLUGIN_NOT_A_ROW with its reason"
        )

    def test_the_plugin_list_of_exceptions_has_no_stale_entries(self):
        for rel in _PLUGIN_NOT_A_ROW:
            path = _ROOT / rel
            assert path.is_file() and _PRINTS_A_MAC.search(path.read_text(encoding="utf-8")), rel


class TestTheMacro:
    def _render(self, env, call):
        return env.from_string("{% from '_investigate.html' import investigate_link %}" + call).render().strip()

    def test_the_three_kinds(self, macro_env):
        menu = self._render(macro_env, "{{ investigate_link('aa:bb:cc:dd:ee:ff') }}")
        assert menu.startswith(
            '<a href="/client?q=aa%3Abb%3Acc%3Add%3Aee%3Aff" class="action-menu-item" role="menuitem">'
        )
        assert "Investigate</a>" in menu
        button = self._render(macro_env, "{{ investigate_link('10.0.0.5', 'button') }}")
        assert 'class="btn btn-sm btn-secondary"' in button and "Investigate</a>" in button
        icon_only = self._render(macro_env, "{{ investigate_link('10.0.0.5', 'icon') }}")
        assert 'title="Investigate 10.0.0.5"' in icon_only and 'aria-label="Investigate"' in icon_only

    def test_nothing_is_rendered_without_an_identifier(self, macro_env):
        for who in ("''", "none", "undefined"):
            assert self._render(macro_env, "{{ investigate_link(" + who + ") }}") == ""

    def test_the_identifier_is_encoded_and_escaped(self, macro_env):
        out = self._render(macro_env, "{{ investigate_link('x\"><script>alert(1)</script>', 'icon') }}")
        assert "<script>" not in out
        assert "%3Cscript%3E" in out

    def test_an_ipv6_address_and_a_duid_survive_the_url(self, macro_env):
        assert "q=2001%3Adb8%3A%3A10" in self._render(macro_env, "{{ investigate_link('2001:db8::10') }}")
        assert "q=duid%3A00030001" in self._render(macro_env, "{{ investigate_link('duid:00030001') }}")


class TestIdentifierInText:
    """The Alerts log and the alert strip read the client out of the message an alert rendered."""

    @pytest.mark.parametrize(
        "text,expected",
        [
            ("IP: 10.0.0.5\nMAC: AA:BB:CC:DD:EE:FF\nHostname: x", "aa:bb:cc:dd:ee:ff"),
            ("new device aa-bb-cc-dd-ee-ff at 10.0.0.5", "aa:bb:cc:dd:ee:ff"),
            ("lease for 10.0.0.5 (printer) on Subnet1", "10.0.0.5"),
            ("Kea at 10.0.0.5. is down", "10.0.0.5"),
            ("10.0.0.50 and 10.0.0.5", "10.0.0.50"),
            ("subnet 10.0.0.0/24 is 91% full", ""),
            ("version 1.2.3.4.5 released", ""),
            ("999.1.1.1 is not an address", ""),
            ("mac aa:bb:cc:dd:ee is short", ""),
            ("aa:bb:cc:dd:ee:ff:00 is longer than a MAC", ""),
            ("mixed aa:bb-cc:dd-ee:ff separators", ""),
            ("", ""),
            (None, ""),
        ],
    )
    def test_the_first_client_the_text_names(self, text, expected):
        assert identifier_in_text(text) == expected

    def test_a_mac_wins_over_an_address(self):
        assert identifier_in_text("10.0.0.5 aa:bb:cc:dd:ee:ff") == "aa:bb:cc:dd:ee:ff"

    @pytest.mark.parametrize(
        "text,expected",
        [
            # (Q283) the IPv6 new-lease alert as `alerts.check_new_lease6` renders it: the client is the DUID, not the address beside it
            (
                "IPv6 lease: 2001:db8:1::1000\nDUID: 00030001028306000008\nHostname: x\nSubnet: LAN6",
                "duid:00030001028306000008",
            ),
            # the Problems alert for a DHCPv6 client
            (
                "Client (DHCPv6): duid:00030001028306000008\nServer: kea-a (kea-dhcp6)",
                "duid:00030001028306000008",
            ),
            ("duid: 00:03:00:01:02:83:06:00:00:08 asked again", "duid:00030001028306000008"),
            ("DUID:00-03-00-01-02-83-06-00-00-08.", "duid:00030001028306000008"),
            ("DUID: " + "AB" * 130, "duid:" + "ab" * 130),
            ("the DUID: is missing", ""),
            ("DUID: aabbccddeeff is a MAC's length", ""),
            ("DUID: 0003000102830600000 has half an octet", ""),
            ("DUID: " + "ab" * 131 + " is longer than a DUID", ""),
            ("myduid:00030001028306000008", ""),
            ("lease for 2001:db8:1::1000 (printer)", "2001:db8:1::1000"),
            ("Address 2001:DB8::A. is declined", "2001:db8::a"),
            ("fe80::83:6ff:fe00:d and 2001:db8::1", "fe80::83:6ff:fe00:d"),
            ("2001:db8:0:0:0:0:0:5 in full", "2001:db8:0:0:0:0:0:5"),
            ("subnet 2001:db8:1::/64 is 91% full", ""),
            ("prefix 2001:db8:d00::/56 was delegated", ""),
            ("at 12:30:45 the server restarted", ""),
            ("2026-12-22 17:28:37 kea-a", ""),
            ("00:03:00:01:02:83:06:00 is eight octets, not an address", ""),
            ("the unspecified :: is nobody", ""),
            ("2001:db8::1::2 is not an address", ""),
            ("x2001:db8::1", ""),
        ],
    )
    def test_a_duid_and_an_ipv6_address(self, text, expected):
        assert identifier_in_text(text) == expected

    def test_what_wins(self):
        """A MAC first, as it was; then a DUID that is named as one; an IPv4 address before an IPv6 one."""
        assert identifier_in_text("DUID: 00030001028306000008 aa:bb:cc:dd:ee:ff") == "aa:bb:cc:dd:ee:ff"
        assert identifier_in_text("2001:db8::1 duid:00030001028306000008") == "duid:00030001028306000008"
        assert identifier_in_text("2001:db8::1 and 10.0.0.5") == "10.0.0.5"

    def test_what_it_finds_is_what_the_client_page_takes(self):
        from jen.services.client_subject import detect_kind

        assert detect_kind(identifier_in_text("DUID: 00030001028306000008")) == ("duid", "00030001028306000008")
        assert detect_kind(identifier_in_text("lease for 2001:db8:1::1000")) == ("ipv6", "2001:db8:1::1000")


class TestTheSearchBoxRule:
    def test_only_a_whole_mac_or_ipv4_address_goes_to_the_client_page(self):
        from jen.routes import search

        assert frozenset({"mac", "ipv4"}) == search._GOES_TO_CLIENT_PAGE


# ── Route tests (need the unit suite's database) ────────────────────────────────

A_MAC, A_HEX, A_IP = "de:ad:be:ef:11:aa", "DEADBEEF11AA", "10.98.1.10"
B_MAC, B_HEX, B_IP = "de:ad:be:ef:11:bb", "DEADBEEF11BB", "10.77.0.77"


def _href(who):
    """The href the macro writes (Jinja's urlencode: everything but `/` is percent-encoded)."""
    return f'href="/client?q={quote(who, safe="/")}"'


@pytest.fixture
def two_clients(db, monkeypatch):
    """One client in subnet 1 (A) and one in subnet 2 (B), each with a lease and a device row."""
    monkeypatch.setattr(
        extensions,
        "SUBNET_MAP",
        {1: {"name": "Alpha-A", "cidr": "10.98.1.0/24"}, 2: {"name": "Bravo-B", "cidr": "10.77.0.0/24"}},
    )
    _remove(db)
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, state, hostname) VALUES "
            "(INET_ATON(%s), UNHEX(%s), 3600, DATE_ADD(NOW(), INTERVAL 1 HOUR), 1, 0, 'alpha-host'), "
            "(INET_ATON(%s), UNHEX(%s), 3600, DATE_ADD(NOW(), INTERVAL 1 HOUR), 2, 0, 'bravo-host')",
            (A_IP, A_HEX, B_IP, B_HEX),
        )
        cur.execute(
            "INSERT INTO devices (mac, last_ip, last_hostname, last_subnet_id, device_name, first_seen, last_seen) "
            "VALUES (%s, %s, 'alpha-host', 1, 'Alpha device', NOW(), NOW()), "
            "(%s, %s, 'bravo-host', 2, 'Bravo device', NOW(), NOW())",
            (A_MAC, A_IP, B_MAC, B_IP),
        )
    db.commit()
    yield
    _remove(db)


def _remove(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease4 WHERE HEX(hwaddr) IN (%s, %s)", (A_HEX, B_HEX))
        cur.execute("DELETE FROM devices WHERE mac IN (%s, %s)", (A_MAC, B_MAC))
    db.commit()


def _restricted_admin(client, db, name):
    from tests.conftest import restricted_client

    restricted_client(client, db, allowed_subnets=[1], role="admin", username=name)
    return client


class TestRouteRecentLeasesWidget:
    def test_an_unrestricted_caller_gets_a_link_for_every_row(self, logged_in_client, two_clients):
        body = logged_in_client.get("/api/recent-leases?hours=1").data.decode()
        # the widget prints Kea's own HEX() of the address, upper case; the Investigation page accepts either
        assert _href(A_MAC.upper()) in body and _href(B_MAC.upper()) in body

    def test_a_restricted_admin_gets_a_link_only_for_a_client_in_their_subnets(self, client, db, two_clients):
        c = _restricted_admin(client, db, "_inv_recent")
        body = c.get("/api/recent-leases?hours=1").data.decode()
        assert _href(A_MAC.upper()) in body
        assert B_MAC.upper() not in body.upper() and B_IP not in body


class TestRouteTimelineHeader:
    def test_the_timeline_page_links_to_the_investigation_of_its_subject(self, logged_in_client, two_clients):
        body = logged_in_client.get(f"/timeline?mac={A_MAC}").data.decode()
        assert _href(A_MAC) in body

    def test_a_restricted_admin_gets_no_link_for_a_client_they_may_not_see(self, client, db, two_clients):
        c = _restricted_admin(client, db, "_inv_timeline")
        body = c.get(f"/timeline?mac={B_MAC}").data.decode()
        assert _href(B_MAC) not in body and "Bravo" not in body


class TestRouteAlertLinks:
    @pytest.fixture
    def alert(self, db):
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO alert_log (channel_type, alert_type, message, status) VALUES ('telegram', 'new_lease', %s, 'ok')",
                (f"IP: {A_IP}\nMAC: {A_MAC}\nHostname: alpha-host",),
            )
        db.commit()

    def test_the_strip_names_the_client_to_an_unrestricted_caller_only(self, logged_in_client, client, db, alert):
        rows = logged_in_client.get("/api/alert-summary").get_json()["alerts"]
        assert rows[0]["client"] == A_MAC
        c = _restricted_admin(client, db, "_inv_strip")
        scoped = c.get("/api/alert-summary").get_json()["alerts"]
        assert scoped[0]["client"] == "" and scoped[0]["message"] == ""

    def test_the_alerts_log_links_the_client_for_an_unrestricted_caller_only(self, logged_in_client, client, db, alert):
        assert _href(A_MAC) in logged_in_client.get("/settings/logs?tab=alerts").data.decode()
        c = _restricted_admin(client, db, "_inv_log")
        r = c.get("/settings/logs?tab=alerts")
        assert r.status_code in (200, 302, 403)
        assert _href(A_MAC) not in r.data.decode()


class TestRouteSearchGoesStraightToTheClient:
    @pytest.mark.parametrize("typed", ["aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "aabbccddeeff", "10.0.0.5"])
    def test_one_whole_identifier_redirects(self, logged_in_client, typed):
        r = logged_in_client.get("/search", query_string={"q": typed})
        assert r.status_code == 302
        location = unquote(r.headers["Location"])
        assert "/client" in location and f"q={typed}" in location

    @pytest.mark.parametrize("typed", ["printer-1", "aa:bb:cc", "10.0.0", "10.0", "findme"])
    def test_anything_else_still_searches(self, logged_in_client, typed):
        assert logged_in_client.get("/search", query_string={"q": typed}).status_code == 200

    def test_list_1_is_the_way_back_to_the_results_page(self, logged_in_client):
        r = logged_in_client.get("/search", query_string={"q": "aa:bb:cc:dd:ee:ff", "list": "1"})
        assert r.status_code == 200 and b"Search Results" in r.data

    def test_the_client_page_links_back_to_the_list(self, logged_in_client, two_clients):
        body = logged_in_client.get(f"/client?q={A_MAC}").data.decode()
        assert "list=1" in body and "Search results for this" in body

    def test_a_restricted_caller_is_redirected_too_and_the_client_page_does_the_judging(self, client, db, two_clients):
        c = _restricted_admin(client, db, "_inv_search")
        assert c.get("/search", query_string={"q": B_MAC}).status_code == 302
        page = c.get("/client", query_string={"q": B_MAC}).data.decode()
        assert "No client matched" in page and B_IP not in page


class TestRouteTheClientPageAlertStrip:
    """docs/ARCHITECTURE.md §2 (Q134 d): alert_log rows carry no subnet, so the strip is judged on the CLIENT —
    unrestricted callers always, a restricted one when the view names a subnet they may see — and shows type,
    status and time, never the message."""

    SENTINEL = "SENTINEL-ALERT-MESSAGE-TEXT"

    @pytest.fixture
    def alerts(self, db):
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO alert_log (channel_type, alert_type, message, status) VALUES "
                "('telegram', 'stale_reservation', %s, 'ok'), ('telegram', 'new_device', %s, 'ok')",
                (f"{self.SENTINEL} {A_MAC} {A_IP} moved from Bravo-B", f"{self.SENTINEL} {B_MAC} {B_IP} Bravo-B"),
            )
        db.commit()

    def test_an_unrestricted_caller_sees_the_alert_for_either_client(self, logged_in_client, two_clients, alerts):
        for mac, kind in ((A_MAC, "stale_reservation"), (B_MAC, "new_device")):
            body = logged_in_client.get(f"/client?q={mac}").data.decode()
            assert "Last alert" in body and kind in body
            assert self.SENTINEL not in body

    def test_a_restricted_admin_sees_the_alert_about_their_own_client(self, client, db, two_clients, alerts):
        c = _restricted_admin(client, db, "_inv_alert_own")
        body = c.get(f"/client?q={A_MAC}").data.decode()
        assert "Last alert" in body and "stale_reservation" in body
        assert self.SENTINEL not in body and "Bravo-B" not in body

    def test_a_restricted_admin_sees_nothing_of_the_alert_about_a_client_in_another_subnet(
        self, client, db, two_clients, alerts
    ):
        c = _restricted_admin(client, db, "_inv_alert_other")
        body = c.get(f"/client?q={B_MAC}").data.decode()
        assert "Last alert" not in body and "new_device" not in body
        assert "No client matched" in body

    def test_a_restricted_viewer_is_judged_the_same_way(self, client, db, two_clients, alerts):
        from tests.conftest import restricted_client

        restricted_client(client, db, allowed_subnets=[1], role="viewer", username="_inv_alert_viewer")
        assert "Last alert" in client.get(f"/client?q={A_MAC}").data.decode()

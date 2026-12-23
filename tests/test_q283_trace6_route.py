"""
tests/test_q283_trace6_route.py
────────────────────────────────
Q283 (lane T) - GET /tools/trace and the Investigation page's Trace tab for a DHCPv6 client (a DUID or an IPv6 address): kea-dhcp6's log through the same tail the
IPv4 trace reads (stubbed here - no SSH, no helper), the lines of the client's DUID grouped by packet, each family under its own heading, and nothing of it while IPv6
is off. The parsing is covered without a DB in tests/test_q283_trace6_pure.py, on lines kea-dhcp6 itself logged (tests/vectors/q283_trace6/).
"""

import difflib
import ipaddress
import re

import pytest

from jen import extensions
from tests.test_kea_log_trace import EXCHANGE, MAC
from tests.test_q283_trace6_pure import _lines
from tests.test_trace_route import _clean, _lease, _ok, _servers, _stub_tail

LLT = "00:01:00:01:2b:28:30:06:02:83:06:00:00:01"  # c1-plain of the m6 scenario
NO_SUBNET = "00:03:00:01:02:83:06:00:00:09"  # c9-no-subnet
EN = "00:02:00:00:ab:0c:11:22:33:44:55"  # a DUID-EN: no link-layer address inside, so no MAC for the IPv4 trace
LOG6 = "/var/log/kea/kea-dhcp6.log"


def _stable(data):
    """A page without what changes between two requests (the CSP nonce, the CSRF token, the session clock)."""
    text = data.decode() if isinstance(data, bytes) else data
    text = re.sub(r'nonce="[^"]*"', 'nonce=""', text)
    text = re.sub(r'(csrf_token" value=|X-CSRFToken": )"[^"]*"', r'\1""', text)
    text = re.sub(r'var CSRF = "[^"]*"', 'var CSRF = ""', text)
    text = re.sub(r"<time datetime=\"[^\"]*\"[^>]*>[^<]*</time>", "<time></time>", text)
    return re.sub(r'data-session-(now|expires|login|active)="[^"]*"', "", text)


def _packed(text):
    return ipaddress.IPv6Address(text).packed


@pytest.fixture
def v6_on(db):
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    set_global_setting("ipv6_enabled", "true")
    _invalidate_settings_cache()
    yield
    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()


def _tails(monkeypatch, by_path):
    """Stub the tail by the path asked for: kea-dhcp4's file and kea-dhcp6's file answer with their own lines, as on a host with two logs."""
    from jen.services import kea_host

    calls = []

    def fake(server, path, lines=200, **kw):
        calls.append(path)
        return by_path.get(path, {"ok": False, "code": "missing", "detail": "log file not found"})

    monkeypatch.setattr(kea_host, "tail_log", fake)
    return calls


class TestWithIpv6OffTheTracePageIsWhatItWas:
    def test_the_duid_parameter_is_not_read_and_the_page_is_byte_for_byte_the_same(self, logged_in_client, monkeypatch):
        _servers(monkeypatch)
        calls = _stub_tail(monkeypatch, _ok(_lines("3.3.4", "full-INFO")))
        plain = _stable(logged_in_client.get("/tools/trace").data)
        asked = _stable(logged_in_client.get("/tools/trace", query_string={"duid": LLT}).data)
        assert plain == asked, list(difflib.unified_diff(plain.split("\n"), asked.split("\n"), lineterm="", n=0))[:6]
        assert calls == []
        text = plain
        assert "f-duid" not in text and "DHCPv6" not in text and "kea-dhcp6" not in text and "DUID" not in text

    def test_a_mac_trace_is_byte_for_byte_the_same_with_a_duid_in_the_query(self, logged_in_client, db, monkeypatch):
        _servers(monkeypatch)
        _stub_tail(monkeypatch, _ok(EXCHANGE))
        _clean(db)
        a = _stable(logged_in_client.get("/tools/trace", query_string={"mac": MAC}).data)
        b = _stable(logged_in_client.get("/tools/trace", query_string={"mac": MAC, "duid": LLT}).data)
        assert a == b and "DHCPv6" not in a

    def test_the_partial_names_no_second_family(self, logged_in_client, db, monkeypatch):
        _servers(monkeypatch)
        _stub_tail(monkeypatch, _ok(EXCHANGE))
        _clean(db)
        body = logged_in_client.get(
            "/tools/trace", query_string={"mac": MAC, "watch": 1}, headers={"HX-Request": "true"}
        ).data.decode()
        assert "(DHCPv4" not in body and "&duid=" not in body and "trace-results-v6" not in body


class TestTheDhcp6Trace:
    def test_a_duid_shows_its_packets_from_kea_dhcp6_s_own_log(self, logged_in_client, v6_on, monkeypatch):
        _servers(monkeypatch)
        calls = _tails(monkeypatch, {LOG6: _ok(_lines("3.3.4", "full-INFO"))})
        r = logged_in_client.get("/tools/trace", query_string={"duid": LLT})
        body = r.data.decode()
        assert r.status_code == 200 and calls == [LOG6]
        assert "What Kea logged (DHCPv6, kea-dhcp6)" in body
        assert "SOLICIT &rarr; ADVERTISE" in body and "advertised address 2001:db8:1::1000" in body
        assert "DHCP6_LEASE_ADVERT" in body and "allocated 2001:db8:1::1000 for 4000 s" in body
        assert "2001:db8:8000::/56" in body, "the delegated prefix of the same packet is a line of its own"
        assert "logs at DEBUG" not in body and "No DEBUG-level lines" in body, "INFO says what it cannot show"

    def test_every_spelling_of_the_duid_is_the_same_client(self, logged_in_client, v6_on, monkeypatch):
        _servers(monkeypatch)
        _tails(monkeypatch, {LOG6: _ok(_lines("3.3.4", "full-INFO"))})
        bodies = {
            _stable(logged_in_client.get("/tools/trace", query_string={"duid": spelling}).data).split(
                '<div id="trace-results"'
            )[1]
            for spelling in (LLT, LLT.upper(), "duid:" + LLT.replace(":", ""), LLT.replace(":", "-"))
        }
        assert len(bodies) == 1 and "advertised address" in next(iter(bodies))

    def test_an_ipv6_address_finds_the_client_it_was_given_to_and_links_to_it(
        self, logged_in_client, v6_on, monkeypatch
    ):
        _servers(monkeypatch)
        _tails(monkeypatch, {LOG6: _ok(_lines("3.3.4", "full-INFO"))})
        body = logged_in_client.get("/tools/trace", query_string={"duid": "2001:db8:1::1000"}).data.decode()
        assert "advertised address 2001:db8:1::1000" in body
        assert LLT in body
        assert 'href="/client?q=duid%3A000100012b283006028306000001"' in body, (
            "a row that names a client carries the Investigate link, from the macro"
        )

    def test_a_mac_and_a_duid_show_both_traces_each_under_its_own_heading(
        self, logged_in_client, db, v6_on, monkeypatch
    ):
        _servers(monkeypatch)
        calls = _tails(
            monkeypatch,
            {"/var/log/kea/kea-dhcp4.log": _ok(EXCHANGE), LOG6: _ok(_lines("3.3.4", "full-INFO"))},
        )
        _clean(db)
        body = logged_in_client.get("/tools/trace", query_string={"mac": MAC, "duid": LLT}).data.decode()
        assert sorted(calls) == ["/var/log/kea/kea-dhcp4.log", LOG6]
        assert body.index("What Kea logged (DHCPv4, kea-dhcp4)") < body.index("What Kea logged (DHCPv6, kea-dhcp6)")
        assert "offered 10.0.1.55" in body and "advertised address 2001:db8:1::1000" in body

    def test_a_duid_the_log_does_not_name_says_so(self, logged_in_client, v6_on, monkeypatch):
        _servers(monkeypatch)
        _tails(monkeypatch, {LOG6: _ok(_lines("3.3.4", "full-INFO"))})
        body = logged_in_client.get(
            "/tools/trace", query_string={"duid": "00:03:00:01:ff:ff:ff:ff:ff:ff"}
        ).data.decode()
        assert "No lines in the scanned window name 00030001ffffffffffff" in body

    def test_a_client_with_no_subnet_is_not_shown_as_a_clean_exchange_at_info(
        self, logged_in_client, v6_on, monkeypatch
    ):
        _servers(monkeypatch)
        _tails(monkeypatch, {LOG6: _ok(_lines("3.3.4", "full-INFO"))})
        body = logged_in_client.get("/tools/trace", query_string={"duid": NO_SUBNET}).data.decode()
        assert "this log level shows no lease and no reason" in body and "debuglevel 55" in body

    def test_at_debuglevel_55_the_refusal_and_its_status_code_are_shown(self, logged_in_client, v6_on, monkeypatch):
        _servers(monkeypatch)
        _tails(monkeypatch, {LOG6: _ok(_lines("3.3.4", "full-D55"))})
        body = logged_in_client.get("/tools/trace", query_string={"duid": NO_SUBNET}).data.decode()
        assert "this log level shows no lease and no reason" not in body
        assert "refused" in body and "NoAddrsAvail" in body or "Server could not select subnet for this client" in body
        assert "packet dump (debuglevel 55)" in body

    def test_the_detail_lines_are_folded_away_not_dropped(self, logged_in_client, v6_on, monkeypatch):
        _servers(monkeypatch)
        _tails(monkeypatch, {LOG6: _ok(_lines("3.3.4", "full-D55"))})
        body = logged_in_client.get("/tools/trace", query_string={"duid": LLT}).data.decode()
        assert "<details" in body and "of detail" in body and "DHCP6_QUERY_DATA" in body

    def test_an_input_that_is_neither_is_refused_without_reading_the_log(self, logged_in_client, v6_on, monkeypatch):
        _servers(monkeypatch)
        calls = _tails(monkeypatch, {})
        body = logged_in_client.get("/tools/trace", query_string={"duid": "printer-7"}).data.decode()
        assert "neither a DUID" in body and calls == []

    def test_a_missing_log_names_the_field_to_set(self, logged_in_client, v6_on, monkeypatch):
        _servers(monkeypatch)
        _tails(monkeypatch, {})
        body = logged_in_client.get("/tools/trace", query_string={"duid": LLT}).data.decode()
        assert LOG6 in body and "dhcp6_log_path" in body and "dhcp4_log_path" not in body

    def test_a_log_with_no_kea_dhcp6_line_says_so(self, logged_in_client, v6_on, monkeypatch):
        _servers(monkeypatch)
        _tails(monkeypatch, {LOG6: _ok(EXCHANGE)})
        body = logged_in_client.get("/tools/trace", query_string={"duid": LLT}).data.decode()
        assert "is a kea-dhcp6 log line" in body and "no timestamp" in body

    def test_watching_asks_for_both_families_again(self, logged_in_client, db, v6_on, monkeypatch):
        _servers(monkeypatch)
        _tails(monkeypatch, {"/var/log/kea/kea-dhcp4.log": _ok(EXCHANGE), LOG6: _ok(_lines("3.3.4", "full-INFO"))})
        _clean(db)
        body = logged_in_client.get(
            "/tools/trace", query_string={"mac": MAC, "duid": LLT, "watch": 1}, headers={"HX-Request": "true"}
        ).data.decode()
        assert "hx-get=" in body and "&amp;duid=000100012b283006028306000001&server=" in body

    def test_the_partial_carries_no_script_and_no_unescaped_value(self):
        from pathlib import Path

        src = (Path(__file__).resolve().parent.parent / "templates" / "_trace_results6.html").read_text(
            encoding="utf-8"
        )
        assert "<script" not in src.lower() and "|safe" not in src and "onclick" not in src.lower()


class TestWhoMayReadTheDhcp6Trace:
    """Kea's log has no per-line subnet boundary Jen can trust, so the IPv4 trace needs every subnet (docs/ARCHITECTURE.md §2); the DHCPv6 trace is the same page and the same rule."""

    def test_a_restricted_admin_is_refused_and_the_log_is_never_read(self, client, db, v6_on, monkeypatch):
        from tests.conftest import restricted_client

        _servers(monkeypatch)
        calls = _tails(monkeypatch, {LOG6: _ok(_lines("3.3.4", "full-INFO"))})
        restricted_client(client, db, allowed_subnets=[1], role="admin", username="q283t_restricted_admin")
        r = client.get("/tools/trace", query_string={"duid": LLT})
        assert r.status_code == 403 and calls == []
        assert LLT.encode() not in r.data and b"2001:db8" not in r.data

    def test_a_restricted_admin_with_an_ipv6_scope_is_refused_too(self, client, db, v6_on, monkeypatch):
        from tests.conftest import restricted_client

        _servers(monkeypatch)
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "One6", "cidr": "2001:db8:1::/64", "paired_subnet4_id": None}}
        )
        calls = _tails(monkeypatch, {LOG6: _ok(_lines("3.3.4", "full-INFO"))})
        restricted_client(client, db, allowed_subnets=[1], role="admin", username="q283t_restricted_admin6")
        r = client.get("/tools/trace", query_string={"duid": "2001:db8:1::1000"})
        assert r.status_code == 403 and calls == []

    def test_a_viewer_is_turned_away(self, client, db, v6_on, monkeypatch):
        from tests.conftest import restricted_client

        _servers(monkeypatch)
        calls = _tails(monkeypatch, {LOG6: _ok(_lines("3.3.4", "full-INFO"))})
        restricted_client(client, db, allowed_subnets=None, role="viewer", username="q283t_viewer")
        r = client.get("/tools/trace", query_string={"duid": LLT}, follow_redirects=True)
        assert b"Admin access required for /tools/trace." in r.data and calls == []
        assert LLT.encode() not in r.data


EN_HEX = EN.replace(":", "")
LLT_HEX = LLT.replace(":", "")


@pytest.fixture
def v6_client(db, monkeypatch, v6_on):
    """Two IPv6 leases in an unpaired subnet: one held by a DUID-LL (so Jen reads a MAC out of it), one by a DUID-EN (no MAC at all). Nothing of either in IPv4."""
    monkeypatch.setattr("jen.routes.client.dhcp4_config", lambda force=False: None)
    monkeypatch.setattr(
        extensions, "SUBNET6_MAP", {9: {"name": "Nine6", "cidr": "2001:db8:1::/64", "paired_subnet4_id": None}}
    )
    held = ((LLT_HEX, "2001:db8:1::1000", "c1"), (EN_HEX, "2001:db8:1::2000", "c-en"))
    with db.cursor() as cur:
        for duid_hex, address, host in held:
            cur.execute("DELETE FROM lease6 WHERE duid=%s", (bytes.fromhex(duid_hex),))
            cur.execute(
                "INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid, "
                "prefix_len, hostname, hwaddr, state) VALUES (%s, %s, 4000, DATE_ADD(NOW(), INTERVAL 1 HOUR), 9, 3000, 0, 1, 128, %s, NULL, 0)",
                (_packed(address), bytes.fromhex(duid_hex), host),
            )
    db.commit()
    yield
    with db.cursor() as cur:
        for duid_hex, _address, _host in held:
            cur.execute("DELETE FROM lease6 WHERE duid=%s", (bytes.fromhex(duid_hex),))
    db.commit()


class TestTheInvestigationPagesTraceTab:
    def test_a_dhcpv6_client_with_no_mac_gets_the_dhcp6_trace_alone(self, logged_in_client, v6_client):
        body = logged_in_client.get("/client", query_string={"q": "2001:db8:1::2000", "tab": "trace"}).data.decode()
        assert f'hx-get="/tools/trace?duid={EN_HEX}"' in body
        assert "kea-dhcp6 by the DUID or the IPv6 address" in body and "(none Jen can see for this client)" in body
        assert "Trace needs a MAC" not in body

    def test_a_duid_typed_into_the_page_asks_for_that_duid(self, logged_in_client, v6_client):
        body = logged_in_client.get("/client", query_string={"q": "duid:" + EN_HEX, "tab": "trace"}).data.decode()
        assert f'hx-get="/tools/trace?duid={EN_HEX}"' in body

    def test_a_client_with_a_mac_read_from_its_duid_asks_for_both_families(self, logged_in_client, v6_client):
        body = logged_in_client.get("/client", query_string={"q": "2001:db8:1::1000", "tab": "trace"}).data.decode()
        assert f'hx-get="/tools/trace?mac=02%3A83%3A06%3A00%3A00%3A01&amp;duid={LLT_HEX}"' in body

    def test_a_plain_mac_client_asks_for_the_ipv4_trace_only_as_before(self, logged_in_client, v6_client, db):
        _lease(db)
        body = logged_in_client.get("/client", query_string={"q": MAC, "tab": "trace"}).data.decode()
        _clean(db)
        assert 'hx-get="/tools/trace?mac=aa%3Abb%3Acc%3Add%3Aee%3A01"' in body and "kea-dhcp6" not in body

    def test_with_ipv6_off_the_tab_is_what_it_was(self, logged_in_client, v6_client, db):
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        _lease(db)
        set_global_setting("ipv6_enabled", "false")
        _invalidate_settings_cache()
        body = logged_in_client.get("/client", query_string={"q": MAC, "tab": "trace"}).data.decode()
        _clean(db)
        assert (
            'hx-get="/tools/trace?mac=aa%3Abb%3Acc%3Add%3Aee%3A01"' in body
            and "kea-dhcp6" not in body
            and "duid=" not in body
        )

    def test_a_restricted_admin_is_told_what_the_ipv4_trace_tells_them(self, client, db, v6_client):
        from tests.conftest import restricted_client

        _lease(db, 1)
        restricted_client(client, db, allowed_subnets=[1], role="admin", username="q283t_tab_admin")
        body = client.get("/client", query_string={"q": MAC, "tab": "trace"}).data.decode()
        _clean(db)
        assert "Trace needs admin access to every subnet" in body and "/tools/trace" not in body

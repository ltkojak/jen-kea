"""
tests/test_q279_d9.py
─────────────────────
Q279, decision D9: the four things the grade of the pass on Q278 (`pass/q278/grade.md`) sent to this Q beyond its three P2.

  CJ (b)  the dashboard's Needs attention data asks no kea-dhcp6: it reads what the alert loop last learned; Health itself still asks
  CG / R7 while IPv6 is off Health has no kea-dhcp6 row at all (an IPv4-only install's page is the one it had)
  CK      the Investigation page offers the link the Devices page offers, and the click returns to the Investigation page
  CA      is in `.github/workflows/kea-compat.yml` (the guard reads the daemon's own `config-get`); the last class reads the step

The daemon is a REAL local HTTP server (`tests/test_q278_health_dash.py`'s). These need a database:
`bash ~/q275_own_db.sh <tree> jen_test_<tree> tests/test_q279_d9.py`.
"""

# ruff: noqa: F811, F401 - the fixtures of the files this one builds on are imported by name (as tests/test_q279_b_rows.py does)

import pathlib

from jen import extensions
from jen.services import health, kea6
from tests.test_q278_devices import (
    DUID_EN,
    DUID_LL_A,
    MAC_A,
    MAC_HIDDEN,
    add_device,
    add_lease,
    links,
    page,
    post,
    world,
)
from tests.test_q278_health_dash import _closed_port, _server, _version, daemon, direct, ipv6_off, ipv6_on

ROOT = pathlib.Path(__file__).resolve().parent.parent

V6_ONE = {1: {"name": "v6-one", "cidr": "2001:db8:1::/64", "paired_subnet4_id": None}}


def _health_ids(client):
    return [c["id"] for c in client.get("/health-center/data").get_json()["checks"]]


# ── CG / R7 ──────────────────────────────────────────────────────────────


class TestHealthHasNoKea6RowWhileIpv6IsOff:
    def test_the_check_has_no_row_and_asks_nothing(self, direct, ipv6_off, daemon):
        up = daemon(_version)
        extensions.KEA_SERVERS[:] = [_server(1, up.url)]
        assert health._kea6_reachable({}) is None
        assert up.seen == []

    def test_the_health_page_data_carries_no_such_row(self, logged_in_client, direct, ipv6_off):
        assert "kea6_reachable" not in _health_ids(logged_in_client)

    def test_with_ipv6_on_the_row_is_there(self, logged_in_client, direct, ipv6_on):
        assert "kea6_reachable" in _health_ids(logged_in_client)


# ── CJ (b) ───────────────────────────────────────────────────────────────


class TestTheDashboardAsksNoKea6:
    def test_a_run_told_not_to_probe_asks_no_daemon_and_says_it_was_not_checked(self, direct, ipv6_on, daemon):
        up = daemon(_version)
        extensions.KEA_SERVERS[:] = [_server(1, up.url)]
        found = health._kea6_reachable({"probe_kea6": False})
        assert (found.status, found.detail) == ("skip", "Not checked yet.")
        assert up.seen == []

    def test_it_reads_the_remembered_answer_up_and_down(self, direct, ipv6_on, daemon):
        up = daemon(_version)
        extensions.KEA_SERVERS[:] = [_server(1, up.url, "kea-a"), _server(2, _closed_port(), "kea-b")]
        for server in extensions.KEA_SERVERS:
            kea6.probe_kea6_health(server)  # what the alert loop does
        asked = len(up.seen)
        found = health._kea6_reachable({"probe_kea6": False})
        assert found.status == "fail"
        assert "kea-b: not answering" in found.detail and "kea-a: 3.0.5" in found.detail
        assert len(up.seen) == asked  # the reading asked nothing

    def test_a_server_with_no_address_is_still_no_row_of_its_own(self, direct, ipv6_on):
        extensions.KEA_SERVERS[:] = [_server(1, "")]
        kea6.probe_kea6_health(extensions.KEA_SERVERS[0])
        found = health._kea6_reachable({"probe_kea6": False})
        assert (found.status, found.detail) == ("skip", "No Kea server has a kea-dhcp6 address (Settings, Kea).")

    def test_health_itself_still_asks(self, direct, ipv6_on, daemon):
        up = daemon(_version)
        extensions.KEA_SERVERS[:] = [_server(1, up.url)]
        assert health._kea6_reachable({}).status == "ok"
        assert len(up.seen) == 1

    def test_the_needs_attention_request_asks_no_kea_dhcp6(
        self, logged_in_client, direct, ipv6_on, daemon, monkeypatch
    ):
        # (Q280) The server is in the shape an install has: kea-dhcp6's address is the global the drift check asks, and Jen has an IPv6 subnet.
        up = daemon(_version)
        extensions.KEA_SERVERS[:] = [_server(1, up.url)]
        monkeypatch.setattr(extensions, "KEA6_API_URL", up.url)
        monkeypatch.setattr(extensions, "SUBNET6_MAP", V6_ONE)
        resp = logged_in_client.get("/api/dashboard/catalog-data?widgets=attention")
        assert resp.status_code == 200
        assert up.seen == []

    def test_health_itself_still_asks_the_drift_check(self, direct, ipv6_on, daemon, monkeypatch):
        # (Q280) The control of the test above: this setup does reach the daemon, so the green above means something.
        up = daemon(_version)
        extensions.KEA_SERVERS[:] = [_server(1, up.url)]
        monkeypatch.setattr(extensions, "KEA6_API_URL", up.url)
        monkeypatch.setattr(extensions, "SUBNET6_MAP", V6_ONE)
        health._kea_config_drift({"unrestricted": True})
        assert any(body.get("command") == "config-get" for body in up.seen)

    def test_the_health_page_request_asks_it(self, logged_in_client, direct, ipv6_on, daemon):
        up = daemon(_version)
        extensions.KEA_SERVERS[:] = [_server(1, up.url)]
        assert "kea6_reachable" in _health_ids(logged_in_client)
        assert len(up.seen) >= 1


# ── CK ───────────────────────────────────────────────────────────────────


class TestTheInvestigationPageOffersTheLink:
    URL = f"/client?q=duid:{DUID_LL_A}"

    def test_a_duid_that_names_a_device_is_offered_with_the_form_that_returns_here(self, logged_in_client, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        add_lease(world, "2001:db8:1::e0", DUID_LL_A)
        html = page(logged_in_client, self.URL)
        assert f"This DUID names {MAC_A}, which is Kitchen Tablet." in html
        assert 'action="/devices/duid/link"' in html and 'name="back" value="client"' in html
        assert links(world) == {}  # the visit wrote nothing: only a click does

    def test_the_click_links_and_returns_to_the_investigation_page(self, logged_in_client, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        add_lease(world, "2001:db8:1::e0", DUID_LL_A)
        resp = logged_in_client.post("/devices/duid/link", data={"duid": DUID_LL_A, "mac": MAC_A, "back": "client"})
        assert resp.status_code == 302
        assert resp.headers["Location"].endswith("/client?q=duid%3A" + DUID_LL_A)
        assert links(world) == {DUID_LL_A: (MAC_A, "manual")}
        html = page(logged_in_client, self.URL)
        assert "This DUID names" not in html  # linked now: nothing left to offer

    def test_no_offer_for_a_mac_that_is_no_device(self, logged_in_client, world):
        add_lease(world, "2001:db8:1::e1", DUID_LL_A)
        html = page(logged_in_client, self.URL)
        assert "2001:db8:1::e1" in html and "This DUID names" not in html

    def test_no_offer_for_a_duid_that_holds_no_mac(self, logged_in_client, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        add_lease(world, "2001:db8:1::e2", DUID_EN)
        html = page(logged_in_client, f"/client?q=duid:{DUID_EN}")
        assert "2001:db8:1::e2" in html and "This DUID names" not in html

    def test_a_viewer_reads_the_sentence_and_gets_no_button(self, client, world):
        from tests.conftest import restricted_client

        add_device(world, MAC_A, "Kitchen Tablet")
        add_lease(world, "2001:db8:1::e3", DUID_LL_A)
        restricted_client(client, world, [1], role="viewer")
        html = page(client, self.URL)
        assert f"This DUID names {MAC_A}, which is Kitchen Tablet." in html
        assert "/devices/duid/link" not in html

    def test_an_offer_never_names_a_device_the_caller_cannot_see(self, client, world):
        from tests.conftest import restricted_client

        hidden_duid = "00030001" + MAC_HIDDEN.replace(":", "")
        add_device(world, MAC_HIDDEN, "Boiler Controller", subnet=2)
        add_lease(world, "2001:db8:1::e4", hidden_duid, subnet=1)
        restricted_client(client, world, [1])
        html = page(client, f"/client?q=duid:{hidden_duid}")
        assert "2001:db8:1::e4" in html
        assert "This DUID names" not in html and "Boiler Controller" not in html


# ── CA ───────────────────────────────────────────────────────────────────


class TestTheNoHookGuardReadsTheDaemonsOwnConfiguration:
    def test_the_step_asks_config_get_and_judges_hooks_libraries(self):
        text = (ROOT / ".github" / "workflows" / "kea-compat.yml").read_text(encoding="utf-8")
        step = text[text.index("- name: Start kea-dhcp6 with no hook libraries") :]
        step = step[: step.index("- name: Run the compatibility suite")]
        assert '{"command":"config-get"}' in step and "http://127.0.0.1:8026/" in step
        assert '.get("hooks-libraries", []) == []' in step
        assert step.index("lease6-get-all") < step.index("config-get") < step.index("KEA_COMPAT_URL6N=")

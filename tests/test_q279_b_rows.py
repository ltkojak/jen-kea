"""
tests/test_q279_b_rows.py
─────────────────────────
Q279, lane B: the rows of the pass on Q278 (`pass/reports/q278.md`, `q278-R.md`), one class per row.

  CJ-1 / R3   a Control Agent that has no forwarding socket for kea-dhcp6 means the server runs none: not configured, never down
  CH-1 / R2   Link judges the link a DUID holds NOW as Unlink does (one function, `_link_the_caller_may_change`); CH-2 a device row in upper case
  CD-1 / CM-2 the Investigation page's no-match card says the file part was not read, and the found-client branch never says "No IPv6 reservation." then
  CN-R10      the kea-dhcp6 down alert names the server and carries nothing of Kea's text
  `_reserved6` a zone is no part of a reserved address

The probe is asked against a REAL local HTTP server. The classes that need a database run on the Linux box:
`bash ~/q275_own_db.sh <tree> jen_test_<tree> tests/test_q279_b_rows.py`; the probe's own tests need none (`py -m pytest --noconftest tests/test_q279_b_rows.py -k Probe`).
"""

# ruff: noqa: F811, F401 - the fixtures of the files this one builds on are imported by name (as tests/test_ipam_import_through_the_app.py does)

import http.server
import logging
import threading

import pytest

from jen import extensions
from jen.services import alerts, kea_config_edit, kea_store
from jen.services import kea as kea_svc
from jen.services import kea6 as kea6_service
from tests.test_dashboard import metrics_open
from tests.test_q278_devices import (
    DUID_EN,
    DUID_EN2,
    MAC_A,
    MAC_HIDDEN,
    NO_DEVICE,
    add_device,
    add_lease,
    links,
    page,
    post,
    world,
)
from tests.test_q278_door import SILENT, kea6
from tests.test_q278_probe import _Kea6

NO_FORWARDING = "forwarding socket is not configured for the server type dhcp6"
STOPPED = (
    "unable to forward command to the dhcp6 service: No such file or directory. The server is likely to be offline"
)


@pytest.fixture
def agent():
    """A Control Agent stand-in: `agent(reply)` starts a real local HTTP server whose answer is `reply(body)`; `.seen` is every request body."""
    started = []

    def start(reply):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Kea6)
        server.reply, server.seen = reply, []
        server.url = f"http://127.0.0.1:{server.server_address[1]}"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        started.append(server)
        return server

    yield start
    for server in started:
        server.shutdown()
        server.server_close()


@pytest.fixture
def ca_mode(monkeypatch):
    """Control Agent mode: every server has an address for kea-dhcp6, its own `api_url`, and the request carries `service`."""
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
    monkeypatch.setattr(extensions, "KEA_SERVERS", [])
    kea_svc._HEALTH_CACHE.clear()
    yield
    kea_svc._HEALTH_CACHE.clear()


def _server(server_id, url, name=None):
    return {"id": server_id, "name": name or f"kea-{server_id}", "api_url": url, "api6_url": url}


def _says(text):
    return lambda body: (200, [{"result": 1, "text": text}])


def _version(body):
    return 200, [{"result": 0, "text": "3.0.5", "arguments": {"extended": "3.0.5 (isc20260101)\nlinked with: x"}}]


# ── decision (a) of Q278: the probe names the daemon it asks ─


@pytest.fixture
def direct_mode(monkeypatch):
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
    monkeypatch.setattr(extensions, "KEA_SERVERS", [])
    kea_svc._HEALTH_CACHE.clear()
    yield
    kea_svc._HEALTH_CACHE.clear()


WRONG_DAEMON = "unsupported service 'dhcp6', expected 'dhcp4'"


def _a_kea_dhcp4_of_3_2(body):
    """What kea-dhcp4 3.2.1 and 3.3.4 answer on their own socket (the pass on Q278, row CJ): a request that names another daemon is refused."""
    if body.get("service") == ["dhcp6"]:
        return 200, [{"result": 1, "text": WRONG_DAEMON}]
    return _version(body)


class TestTheProbeNamesTheDaemonItAsks:
    def test_in_direct_mode_the_probe_sends_the_service_and_a_kea_dhcp4_at_the_address_is_down(
        self, agent, direct_mode
    ):
        wrong = agent(_a_kea_dhcp4_of_3_2)
        found = kea6_service.probe_kea6_health(_server(1, wrong.url))
        assert wrong.seen[0] == {"command": "version-get", "service": ["dhcp6"]}
        assert (found["configured"], found["up"], found["version"]) == (True, False, None)
        assert found["text"] == WRONG_DAEMON

    def test_a_kea_dhcp6_at_the_address_is_up(self, agent, direct_mode):
        right = agent(_version)
        found = kea6_service.probe_kea6_health(_server(1, right.url))
        assert (found["configured"], found["up"]) == (True, True) and found["version"].startswith("3.0.5")

    def test_no_other_request_in_direct_mode_carries_the_key(self, agent, direct_mode):
        daemon = agent(_version)
        kea_svc.kea_command("version-get", service="dhcp6", server=_server(1, daemon.url))
        kea_svc.kea_command("version-get", server=_server(1, daemon.url))
        assert daemon.seen == [{"command": "version-get"}, {"command": "version-get"}]

    def test_only_the_probe_passes_it(self):
        import ast
        import pathlib

        root = pathlib.Path(__file__).resolve().parent.parent
        found = []
        for folder in ("jen", "plugins"):
            for path in sorted((root / folder).rglob("*.py")):
                for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                    if isinstance(node, ast.Call) and any(kw.arg == "name_the_daemon" for kw in node.keywords):
                        found.append(path.relative_to(root).as_posix())
        assert found == ["jen/services/kea6.py"]


# ── CJ-1: a Control Agent that forwards nothing to kea-dhcp6 ──────────────────────────────────────────────────────────────────────────


class TestAnAgentThatForwardsNothingToDhcp6IsNotADownDaemon:
    def test_the_probe_reads_it_as_not_configured_and_says_so(self, agent, ca_mode):
        silent = agent(_says(NO_FORWARDING))
        found = kea6_service.probe_kea6_health(_server(1, silent.url, "kea-a"))
        assert (found["configured"], found["up"], found["version"]) == (False, None, None)
        assert found["text"] == "The Control Agent on kea-a forwards nothing to kea-dhcp6."
        assert silent.seen[0]["service"] == ["dhcp6"], "the agent was asked for kea-dhcp6, as it is for every server"

    def test_the_phrase_is_compared_without_regard_to_case_and_inside_the_text(self, agent, ca_mode):
        shouted = agent(_says("Error: Forwarding Socket Is Not Configured For The Server Type DHCP6 (agent)"))
        assert kea6_service.probe_kea6_health(_server(1, shouted.url))["configured"] is False

    def test_the_cache_a_page_reads_holds_the_same_answer(self, agent, ca_mode):
        silent = agent(_says(NO_FORWARDING))
        server = _server(1, silent.url)
        kea6_service.probe_kea6_health(server)
        cached = kea6_service.cached_kea6_health(server)
        assert (cached["configured"], cached["up"]) == (False, None)

    @pytest.mark.parametrize(
        "text",
        [
            STOPPED,
            "forwarding socket is not configured for the server type dhcp4",
            "forwarding socket is not configured",
            "no answer",
        ],
        ids=["a daemon that stopped", "the dhcp4 sentence", "the sentence cut short", "anything else"],
    )
    def test_every_other_failure_is_still_down(self, agent, ca_mode, text):
        refusing = agent(_says(text))
        found = kea6_service.probe_kea6_health(_server(1, refusing.url))
        assert (found["configured"], found["up"]) == (True, False)
        assert found["text"] == text

    def test_an_answer_that_is_not_the_agents_sentence_and_a_closed_port_are_down(self, agent, ca_mode):
        broken = agent(lambda body: (500, {"error": "x"}))
        assert kea6_service.probe_kea6_health(_server(1, broken.url))["up"] is False

    def test_the_constant_is_one_phrase_in_one_place(self):
        assert kea6_service._AGENT_HAS_NO_DHCP6 == NO_FORWARDING

    # the four consumers of the remembered answer, and the state one of them may hold

    def test_health_skips_a_server_that_runs_none_and_keeps_its_old_sentence_when_every_server_is_so(
        self, agent, ca_mode, monkeypatch, db, ipv6_flag_on
    ):
        from jen.services import health

        silent = agent(_says(NO_FORWARDING))
        monkeypatch.setattr(extensions, "KEA_SERVERS", [_server(1, silent.url, "kea-a")])
        check = health._kea6_reachable({})
        assert check.status == "skip"
        assert check.detail == "No Kea server has a kea-dhcp6 address (Settings, Kea)."

    def test_health_lists_only_the_servers_that_run_it(self, agent, ca_mode, monkeypatch, db, ipv6_flag_on):
        from jen.services import health

        silent, running = agent(_says(NO_FORWARDING)), agent(_version)
        monkeypatch.setattr(
            extensions,
            "KEA_SERVERS",
            [_server(1, silent.url, "kea-a"), _server(2, running.url, "kea-b")],
        )
        check = health._kea6_reachable({})
        assert check.status == "ok"
        assert "kea-b" in check.detail and "kea-a" not in check.detail

    def test_the_attention_line_and_the_metric_have_nothing_for_it(
        self, agent, ca_mode, monkeypatch, db, ipv6_flag_on, client, metrics_open
    ):
        from jen.services import dashboard_catalog

        silent, stopped = agent(_says(NO_FORWARDING)), agent(_says(STOPPED))
        servers = [_server(1, silent.url, "kea-a"), _server(2, stopped.url, "kea-b")]
        monkeypatch.setattr(extensions, "KEA_SERVERS", servers)
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {601: {"name": "LAN6", "cidr": "2001:db8:601::/64", "paired_subnet4_id": None}}
        )
        for server in servers:
            kea6_service.probe_kea6_health(server)
        assert dashboard_catalog._dhcp6_not_answering() == ["kea-b"], (
            "the daemon that stopped is a line; the server that runs none is not"
        )
        text = client.get("/metrics").data.decode()
        assert 'jen_kea6_server_up{server="kea-b"} 0' in text
        assert "kea-a" not in "".join(line for line in text.splitlines() if line.startswith("jen_kea6_server_up"))

    def test_a_down_state_open_from_such_an_answer_ends_quietly_with_no_recovery_alert(
        self, agent, ca_mode, monkeypatch, db, ipv6_flag_on
    ):
        from tests.test_q278_alerts import OK, _wipe_state

        sent = []
        monkeypatch.setattr(alerts, "send_alert", lambda t, *a, **kw: sent.append((t, kw)) or OK)
        _wipe_state()
        try:
            answers = [STOPPED]
            speaking = agent(lambda body: (200, [{"result": 1, "text": answers[0]}]))
            server = _server(1, speaking.url, "kea-a")
            # an earlier release (or a stopped daemon) opened the condition ...
            assert alerts.check_kea6_status_alert(server, kea6_service.probe_kea6_health(server)) == "sent"
            assert alerts.alert_state("kea_down", "1:dhcp6") is True
            # ... and the agent now says it forwards nothing to kea-dhcp6: no daemon was ever there to come back
            answers[0] = NO_FORWARDING
            assert alerts.check_kea6_status_alert(server, kea6_service.probe_kea6_health(server)) == "not-configured"
            assert alerts.alert_state("kea_down", "1:dhcp6") is False
            assert [t for t, _kw in sent] == ["kea_down"], "no kea_up for a daemon that never existed"
            assert alerts.check_kea6_status_alert(server, kea6_service.probe_kea6_health(server)) == "not-configured"
            assert [t for t, _kw in sent] == ["kea_down"]
        finally:
            _wipe_state()

    def test_such_an_answer_opens_no_condition_at_all(self, agent, ca_mode, monkeypatch, db, ipv6_flag_on):
        from tests.test_q278_alerts import OK, _wipe_state

        sent = []
        monkeypatch.setattr(alerts, "send_alert", lambda t, *a, **kw: sent.append((t, kw)) or OK)
        _wipe_state()
        try:
            silent = agent(_says(NO_FORWARDING))
            server = _server(1, silent.url, "kea-a")
            for _ in range(3):
                assert (
                    alerts.check_kea6_status_alert(server, kea6_service.probe_kea6_health(server)) == "not-configured"
                )
            assert sent == [] and alerts.alert_state("kea_down", "1:dhcp6") is False
        finally:
            _wipe_state()


# ── CH-1 / CH-2: Link makes the check Unlink makes ────────────────────────────────────────────────────────────────────────────────────


class TestLinkMakesTheCheckUnlinkMakes:
    """A restricted account (IPv4 subnet 1 only) may not re-point, by Link, a link that names a device in subnet 2: the sentence is Unlink's."""

    def _setup(self, world):
        add_device(world, MAC_A, "Kitchen Tablet", subnet=1)
        add_device(world, MAC_HIDDEN, "Boiler Controller", subnet=2)
        add_lease(world, "2001:db8:1::b0", DUID_EN, subnet=1)

    def test_a_link_to_a_device_the_caller_cannot_see_is_not_re_pointed_by_link(self, client, world):
        from jen.services import device_duids
        from tests.conftest import restricted_client

        self._setup(world)
        device_duids.link(DUID_EN, MAC_HIDDEN)  # a visible DUID, linked to a device in subnet 2
        restricted_client(client, world, [1])
        shown = post(client, "/devices/duid/link", duid=DUID_EN, mac=MAC_A).data.decode()
        assert NO_DEVICE in shown and "Linked." not in shown
        assert links(world) == {DUID_EN: (MAC_HIDDEN, "manual")}

    def test_link_and_unlink_answer_with_the_same_sentence(self, client, world):
        from jen.services import device_duids
        from tests.conftest import restricted_client

        self._setup(world)
        device_duids.link(DUID_EN, MAC_HIDDEN)
        restricted_client(client, world, [1])
        by_link = post(client, "/devices/duid/link", duid=DUID_EN, mac=MAC_A).data.decode()
        by_unlink = post(client, "/devices/duid/unlink", duid=DUID_EN).data.decode()
        assert NO_DEVICE in by_link and NO_DEVICE in by_unlink
        assert links(world) == {DUID_EN: (MAC_HIDDEN, "manual")}

    def test_the_account_that_may_touch_both_devices_re_points_the_link(self, logged_in_client, world):
        from jen.services import device_duids

        self._setup(world)
        device_duids.link(DUID_EN, MAC_HIDDEN)
        assert "Linked." in post(logged_in_client, "/devices/duid/link", duid=DUID_EN, mac=MAC_A).data.decode()
        assert links(world) == {DUID_EN: (MAC_A, "manual")}

    def test_a_restricted_account_links_a_duid_that_holds_no_link(self, client, world):
        from tests.conftest import restricted_client

        self._setup(world)
        restricted_client(client, world, [1])
        assert "Linked." in post(client, "/devices/duid/link", duid=DUID_EN, mac=MAC_A).data.decode()
        assert links(world) == {DUID_EN: (MAC_A, "manual")}

    def test_a_restricted_account_re_points_a_link_that_names_a_device_it_may_touch(self, client, world):
        from jen.services import device_duids
        from tests.conftest import restricted_client

        self._setup(world)
        add_device(world, "aa:bb:cc:dd:ee:02", "Hall Speaker", subnet=1)
        device_duids.link(DUID_EN, "aa:bb:cc:dd:ee:02")
        restricted_client(client, world, [1])
        assert "Linked." in post(client, "/devices/duid/link", duid=DUID_EN, mac=MAC_A).data.decode()
        assert links(world) == {DUID_EN: (MAC_A, "manual")}

    def test_a_device_whose_mac_is_stored_in_upper_case_keeps_its_address_on_the_devices_page(
        self, logged_in_client, world
    ):
        """CH-2: a link names its MAC in lower case, as Jen writes every MAC; the device row that holds the same MAC in upper case is that device."""
        from jen.services import device_duids

        add_device(world, MAC_A.upper(), "Kitchen Tablet", subnet=1)
        device_duids.link(DUID_EN2, MAC_A)
        add_lease(world, "2001:db8:1::cc", DUID_EN2, subnet=1)
        html = page(logged_in_client)
        row = html[html.index("Kitchen Tablet") :].split("</tr>")[0]
        assert "2001:db8:1::cc" in row
        assert "DUID only" not in html


# ── CD-1 / CM-2: the Investigation page says the file part was not read ─────────────────────────────────────────────────────────────────


class TestInvestigationSaysTheFileWasNotRead:
    UNMATCHED = "00030001ffffffffff99"  # no lease, no device and no reservation in Kea's tables: only kea-dhcp6's file could hold it

    def test_the_no_match_card_carries_the_sentence_when_the_file_was_not_read(self, logged_in_client, world, kea6):
        kea6.fail["config-get"] = SILENT
        html = page(logged_in_client, f"/client?q=duid:{self.UNMATCHED}")
        assert "No client matched that identifier" in html
        assert kea_store.CONFIG6_NOT_SHOWN in html and 'id="client-reservations6-not-read"' in html

    def test_with_the_file_read_the_card_has_no_such_sentence(self, logged_in_client, world, kea6):
        html = page(logged_in_client, f"/client?q=duid:{self.UNMATCHED}")
        assert "No client matched that identifier" in html
        assert kea_store.CONFIG6_NOT_SHOWN not in html and "client-reservations6-not-read" not in html

    def test_a_client_that_is_found_with_the_file_unread_is_never_told_it_has_no_reservation(
        self, logged_in_client, world, kea6
    ):
        add_lease(world, "2001:db8:1::d0", DUID_EN, subnet=1)
        kea6.fail["config-get"] = SILENT
        html = page(logged_in_client, f"/client?q=duid:{DUID_EN}")
        assert "2001:db8:1::d0" in html and "No client matched" not in html
        assert "No IPv6 reservation." not in html
        assert kea_store.CONFIG6_NOT_SHOWN in html and 'id="client-reservations6-not-read"' in html

    def test_the_same_client_with_the_file_read_is_told_it_has_none(self, logged_in_client, world, kea6):
        add_lease(world, "2001:db8:1::d0", DUID_EN, subnet=1)
        html = page(logged_in_client, f"/client?q=duid:{DUID_EN}")
        assert "No IPv6 reservation." in html and kea_store.CONFIG6_NOT_SHOWN not in html


# ── CN-R10: the down alert carries no socket address ──────────────────────────────────────────────────────────────────────────────────


class TestTheDownAlertCarriesNoSocketAddress:
    PROBE = {
        "configured": True,
        "up": False,
        "version": None,
        "text": "Cannot connect to Kea API at http://10.20.30.40:8006",
        "at": 0,
    }
    SERVER = {"id": 1, "name": "kea-a"}

    @pytest.fixture
    def sent(self, db, ipv6_flag_on, monkeypatch):
        from tests.test_q278_alerts import OK, _wipe_state

        out = []
        monkeypatch.setattr(alerts, "send_alert", lambda t, *a, **kw: out.append((t, kw)) or OK)
        _wipe_state()
        yield out
        _wipe_state()

    def test_what_a_channel_receives_is_the_sentence_and_nothing_after_it(self, sent):
        alerts.check_kea6_status_alert(self.SERVER, self.PROBE)
        body = sent[0][1]["body"]
        assert body == "kea-dhcp6 on kea-a is not answering."
        assert "http" not in body and "10.20.30.40" not in body and "8006" not in body

    def test_kea_s_own_text_goes_to_jens_log_once_for_the_outage(self, sent, caplog):
        with caplog.at_level(logging.WARNING):
            for _ in range(4):
                alerts.check_kea6_status_alert(self.SERVER, self.PROBE)
        said = [r.getMessage() for r in caplog.records if "kea-dhcp6 on kea-a is not answering" in r.getMessage()]
        assert len(said) == 1 and "10.20.30.40:8006" in said[0]
        assert [t for t, _kw in sent] == ["kea_down"]

    def test_a_second_outage_is_logged_again(self, sent, caplog):
        up = {**self.PROBE, "up": True, "text": ""}
        with caplog.at_level(logging.WARNING):
            alerts.check_kea6_status_alert(self.SERVER, self.PROBE)
            alerts.check_kea6_status_alert(self.SERVER, up)
            alerts.check_kea6_status_alert(self.SERVER, self.PROBE)
        said = [r for r in caplog.records if "kea-dhcp6 on kea-a is not answering" in r.getMessage()]
        assert len(said) == 2
        assert [t for t, _kw in sent] == ["kea_down", "kea_up", "kea_down"]

    def test_the_recovery_sentence_is_unchanged(self, sent):
        alerts.check_kea6_status_alert(self.SERVER, self.PROBE)
        alerts.check_kea6_status_alert(self.SERVER, {**self.PROBE, "up": True, "text": ""})
        assert sent[1][1]["body"] == "kea-dhcp6 on kea-a is answering again."
        assert sent[1][1]["server_name"] == "kea-dhcp6 on kea-a"


# ── `_reserved6` keeps no zone ────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestAZoneIsNoPartOfAReservedAddress:
    def test_the_canonical_set_holds_the_address_alone(self):
        assert kea_config_edit._reserved6({"ip-addresses": ["fe80::1%eth0", "2001:DB8::10"]}) == {
            "fe80::1",
            "2001:db8::10",
        }

    def test_a_reservation_that_differs_only_by_a_zone_is_the_one_already_there(self):
        cfg = {
            "Dhcp6": {
                "subnet6": [
                    {
                        "id": 1,
                        "subnet": "fe80::/64",
                        "reservations": [{"duid": "00:03:00:01:aa:aa:aa:aa:aa:01", "ip-addresses": ["fe80::1"]}],
                    }
                ]
            }
        }
        _cfg, code = kea_config_edit.add_reservations6(
            cfg, [(1, {"duid": "00:03:00:01:bb:bb:bb:bb:bb:02", "ip-addresses": ["fe80::1%eth0"]})]
        )
        assert code == "exists"

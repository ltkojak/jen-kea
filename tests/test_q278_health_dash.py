"""
tests/test_q278_health_dash.py
──────────────────────────────
Q278 (lane H) - IPv6 in Health, the Dashboard, Reports and `/metrics`:

  H1  Health: `kea6_reachable` asks each server's kea-dhcp6 `version-get` (real local servers, nothing faked between Jen's Kea client and the socket)
  H2  Dashboard: "Needs attention" says a kea-dhcp6 that does not answer; the cards carry the use of a FINITE pool; the poll follows; the reason is printed
  H3  Reports: the peak use of a pool with its percent, "Scale to Pool", and nothing new for a subnet whose rows have no pool
  H4  `/metrics`: pool size and use per finite pool, `jen_kea6_server_up`, and the IPv4 reserved-hosts series that prints no sample from a partial count (D6)
  H5  two reads of one page that each wait ten seconds: when kea-dhcp6 did not answer the first, the second is not sent
  BZ14 a wrong `[kea6_db]` password gives its reason, never the driver's text

The pure parts run without a database (`py -m pytest --noconftest tests/test_q278_health_dash.py -k "Health or Attention"`); the rest runs on the Linux test
machine like the pages' other tests.
"""

import http.server
import json
import logging
import re
import socket
import threading
import time

import markupsafe
import pymysql
import pytest

from jen import extensions
from jen.models.db import jen_db
from jen.services import dashboard_catalog, health, ipv6_cards, kea6, kea_store
from jen.services import kea as kea_svc

# fixtures of the pages' own tests: the topology (three IPv4 subnets, three IPv6 subnets 10, 11, 12) and the leases in `lease6`
from tests.test_q276_callers import V4, V6
from tests.test_q276_callers import metrics_opened as q276_metrics_opened  # noqa: F401
from tests.test_q276_callers import world as q276_world  # noqa: F401

# ── a real kea-dhcp6 (and kea-dhcp4) on a local port ────────────────────────────────────────────────────────────────────────────


class _Kea(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        self.server.seen.append(body)
        if self.server.delay:
            time.sleep(self.server.delay)
        status, payload = self.server.reply(body)
        raw = json.dumps(payload).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except OSError:
            pass  # the caller gave up waiting: that is the point of a hung daemon

    def log_message(self, *args):
        pass


@pytest.fixture
def daemon():
    started = []

    def start(reply, delay=0.0):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Kea)
        server.daemon_threads = True
        server.reply, server.seen, server.delay = reply, [], delay
        server.url = f"http://127.0.0.1:{server.server_address[1]}"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        started.append(server)
        return server

    yield start
    for server in started:
        server.shutdown()
        server.server_close()


def _version(body):
    return 200, [{"result": 0, "text": "3.0.5", "arguments": {"extended": "3.0.5 (isc20260101)\nlinked with: x"}}]


def _closed_port() -> str:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{probe.getsockname()[1]}"


def _server(server_id, url6, name=None):
    return {
        "id": server_id,
        "name": name or f"kea-{server_id}",
        "api_url": "http://127.0.0.1:9",
        "api6_url": url6,
    }


@pytest.fixture
def world6(request):
    """IPv6 on, the topology and the leases of `tests/test_q276_callers.py` (its fixture, imported under its own name)."""
    request.getfixturevalue("q276_world")


@pytest.fixture
def metrics_open(request):
    request.getfixturevalue("q276_metrics_opened")


@pytest.fixture
def direct(monkeypatch):
    """Direct mode (each daemon has its own URL), no servers yet, the health cache clean before and after."""
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
    monkeypatch.setattr(extensions, "KEA_SERVERS", [])
    kea_svc._HEALTH_CACHE.clear()
    yield
    kea_svc._HEALTH_CACHE.clear()


@pytest.fixture
def ipv6_on(monkeypatch):
    monkeypatch.setattr(kea6, "is_ipv6_enabled", lambda: True)


@pytest.fixture
def ipv6_off(monkeypatch):
    monkeypatch.setattr(kea6, "is_ipv6_enabled", lambda: False)


# ── H1: Health ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestHealthKea6Reachable:
    def test_it_is_registered_directly_after_the_kea_dhcp4_check(self):
        ids = health.CHECK_IDS
        assert ids[ids.index("kea_reachable") + 1] == "kea6_reachable"
        assert health._CHECKS[ids.index("kea6_reachable")] is health._kea6_reachable
        assert health._CHECK_META["kea6_reachable"] == ("kea-dhcp6 reachable", "kea")
        assert len(health._CHECKS) == len(ids)

    def test_with_ipv6_off_there_is_no_row_and_nothing_is_asked(self, direct, ipv6_off, daemon):
        # (Q279, row CG of the pass on Q278) it was a skipped row "IPv6 is off."; an IPv4-only install's Health page is now the one it had
        up = daemon(_version)
        extensions.KEA_SERVERS[:] = [_server(1, up.url)]
        assert health._kea6_reachable({}) is None
        assert up.seen == []

    def test_no_server_with_a_kea_dhcp6_address_is_skipped(self, direct, ipv6_on):
        extensions.KEA_SERVERS[:] = [_server(1, ""), _server(2, "")]
        found = health._kea6_reachable({})
        assert (found.status, found.detail) == ("skip", "No Kea server has a kea-dhcp6 address (Settings, Kea).")

    def test_every_configured_one_up_is_ok_with_its_version_per_server(self, direct, ipv6_on, daemon):
        one, two = daemon(_version), daemon(_version)
        extensions.KEA_SERVERS[:] = [_server(1, one.url), _server(2, two.url), _server(3, "")]
        found = health._kea6_reachable({})
        assert found.status == "ok"
        assert found.detail == "kea-1: 3.0.5 (isc20260101); kea-2: 3.0.5 (isc20260101)"
        assert [len(one.seen), len(two.seen)] == [1, 1]

    def test_one_down_fails_and_names_it_first_then_the_ones_that_answer(self, direct, ipv6_on, daemon):
        up = daemon(_version)
        extensions.KEA_SERVERS[:] = [_server(1, up.url), _server(2, _closed_port())]
        found = health._kea6_reachable({})
        assert found.status == "fail"
        assert found.detail.startswith("kea-2: not answering (")
        assert found.detail.endswith("; kea-1: 3.0.5 (isc20260101)")

    def test_a_viewer_is_not_told_the_address_that_was_asked(self, direct, ipv6_on):
        extensions.KEA_SERVERS[:] = [_server(1, _closed_port())]
        admin = health._kea6_reachable({"admin": True})
        viewer = health._kea6_reachable({"admin": False})
        assert "127.0.0.1" in admin.detail  # Kea's own text: "Cannot connect to Kea API at ..."
        assert (viewer.status, viewer.detail) == ("fail", "kea-1: not answering")

    def test_a_server_without_an_address_is_not_down(self, direct, ipv6_on, daemon):
        up = daemon(_version)
        extensions.KEA_SERVERS[:] = [_server(1, up.url), _server(2, "")]
        assert health._kea6_reachable({}).status == "ok"

    def test_it_is_a_row_of_the_whole_run(self, direct, ipv6_on, daemon, monkeypatch):
        up = daemon(_version)
        extensions.KEA_SERVERS[:] = [_server(1, up.url)]
        checks = health.run_checks(
            {"server_status": [], "active_server": None, "dhcp4_config": None, "unrestricted": True}
        )
        row = next(c for c in checks if c.id == "kea6_reachable")
        assert row.status == "ok" and row.group == "kea" and row.title == "kea-dhcp6 reachable"


# ── H2: the dashboard's "Needs attention" ──────────────────────────────────────────────────────────────────────────────────────


class TestAttentionCard:
    def _lines(self, checks=None):
        return dashboard_catalog.attention_widget(checks or [], [], {})

    def test_a_kea_dhcp6_that_was_found_down_is_a_line_beside_the_kea_dhcp4_ones(self, direct, ipv6_on):
        extensions.KEA_SERVERS[:] = [_server(1, _closed_port(), "alpha")]
        kea6.probe_kea6_health(extensions.KEA_SERVERS[0])
        assert self._lines() == [
            {"kind": "server", "level": "fail", "text": "kea-dhcp6 on alpha is not answering.", "url": "/servers"}
        ]

    def test_a_page_render_asks_nothing(self, direct, ipv6_on, daemon):
        up = daemon(_version)
        extensions.KEA_SERVERS[:] = [_server(1, up.url)]
        self._lines()
        assert up.seen == []

    @pytest.mark.parametrize("state", ["up", "not known", "no address"])
    def test_a_daemon_that_answers_or_is_not_known_or_has_no_address_is_no_line(self, direct, ipv6_on, daemon, state):
        up = daemon(_version)
        extensions.KEA_SERVERS[:] = [_server(1, "" if state == "no address" else up.url)]
        if state != "not known":
            kea6.probe_kea6_health(extensions.KEA_SERVERS[0])
        assert self._lines() == []

    def test_with_ipv6_off_a_down_daemon_is_no_line(self, direct, ipv6_off):
        extensions.KEA_SERVERS[:] = [_server(1, _closed_port())]
        kea6.probe_kea6_health(extensions.KEA_SERVERS[0])
        assert self._lines() == []

    def test_the_health_row_for_the_same_fact_is_not_drawn_beside_it(self, direct, ipv6_on):
        extensions.KEA_SERVERS[:] = [_server(1, _closed_port(), "alpha")]
        kea6.probe_kea6_health(extensions.KEA_SERVERS[0])
        row = health.Check("kea6_reachable", "kea-dhcp6 reachable", "kea", "fail", "alpha: not answering (x)")
        lines = self._lines([row])
        assert [line["text"] for line in lines] == ["kea-dhcp6 on alpha is not answering."]

    def test_a_failing_health_row_with_no_known_state_is_still_drawn(self, direct, ipv6_on):
        extensions.KEA_SERVERS[:] = [_server(1, _closed_port(), "alpha")]
        row = health.Check("kea6_reachable", "kea-dhcp6 reachable", "kea", "fail", "alpha: not answering (x)")
        lines = self._lines([row])
        assert [line["kind"] for line in lines] == ["health"]


# ── the cards, on the pages' own world ───────────────────────────────────────────────────────────────────────────────────────────

CONFIG6 = {
    "subnet6": [
        {
            "id": 10,
            "subnet": "2001:db8:276:c10::/64",
            "pools": [{"pool": "2001:db8:276:c10::1 - 2001:db8:276:c10::a"}],
            "pd-pools": [{"prefix": "2001:db8:276:c10:100::", "prefix-len": 56, "delegated-len": 64}],
            "reservations": [{"duid": "00:03:00:01:aa:aa:aa:aa:aa:01", "ip-addresses": ["2001:db8:276:c10::5"]}],
        },
        {"id": 11, "subnet": "2001:db8:276:c11::/64", "pools": [{"pool": "2001:db8:276:c11::/64"}]},
    ]
}


def _kea6_reply(body):
    """What a kea-dhcp6 with no lease commands says: its version and configuration, and result 2 for a lease command."""
    command = body["command"]
    if command == "version-get":
        return _version(body)
    if command == "config-get":
        return 200, [{"result": 0, "arguments": {"Dhcp6": CONFIG6}}]
    return 200, [{"result": 2, "text": f"'{command}' command not supported."}]


def _kea4_reply(body):
    return 200, [{"result": 0, "text": "mocked", "arguments": {"subnet4": [], "Dhcp4": {}, "hosts": []}}]


@pytest.fixture
def kea_pair(direct, daemon, monkeypatch):
    """A kea-dhcp4 and a kea-dhcp6 on their own ports, the one Kea server of the install, kea-dhcp6's reservations read from kea-dhcp6 itself
    (`[kea6_db]` holds the leases only). Returns `(dhcp6, dhcp4, server)`."""
    from jen.services.kea_store import host6

    six, four = daemon(_kea6_reply), daemon(_kea4_reply)
    server = {"id": 1, "name": "kea-1", "api_url": four.url, "api6_url": six.url}
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: server)
    monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", False)
    host6.drop6()
    yield six, four, server
    host6.drop6()


class TestCardsCarryPoolUse:
    def test_a_subnet_with_a_finite_pool_has_its_use_and_the_others_have_no_key(self, world6, kea_pair):
        cards = {c["id"]: c for c in ipv6_cards.subnet6_cards({10: V6[10], 11: V6[11]})}
        ten, eleven = cards[10], cards[11]
        # addresses ::1 and ::2 sit in the pool of ten (::1 - ::a); the one delegated prefix is in the /56 pool of /64s
        assert (ten["na_capacity"], ten["na_used"], ten["na_pct"]) == (10, 2, 20.0)
        assert (ten["pd_capacity"], ten["pd_used"], ten["pd_pct"]) == (256, 1, 0.4)
        assert ten["active"] == 3 and ten["reserved"] == 1
        # a /64 pool is not finite: the count stays and no pool key is there
        assert eleven["active"] == 2
        assert not any(key.startswith(("na_", "pd_")) for key in eleven)

    def test_a_subnet_the_caller_does_not_see_is_neither_read_nor_returned(self, world6, kea_pair):
        (card,) = ipv6_cards.subnet6_cards({10: V6[10]})
        assert card["id"] == 10 and card["active"] == 3

    def test_the_pools_are_one_read_of_the_visible_subnets(self, world6, kea_pair, monkeypatch):
        seen = []
        real = kea_store.pool6_use

        def spy(*, scope):
            seen.append(scope)
            return real(scope=scope)

        monkeypatch.setattr(kea_store, "pool6_use", spy)
        ipv6_cards.subnet6_cards({10: V6[10], 11: V6[11]})
        assert len(seen) == 1 and seen[0].allows(10) and seen[0].allows(11) and not seen[0].allows(12)

    def test_a_refused_read_has_no_pool_key_one_warning_and_the_counts_stay(
        self, world6, kea_pair, monkeypatch, caplog
    ):
        def refuse(*, scope):
            raise kea_store.StoreUnavailable("kea-dhcp6 said no.")

        monkeypatch.setattr(kea_store, "pool6_use", refuse)
        with caplog.at_level(logging.WARNING):
            cards = ipv6_cards.subnet6_cards({10: V6[10], 11: V6[11]})
        assert [c["active"] for c in cards] == [3, 2]
        assert not any(key.startswith(("na_", "pd_")) for card in cards for key in card)
        assert sum("pool use not read" in record.getMessage() for record in caplog.records) == 1

    def test_totals_are_the_cards_figures_alone(self, world6, kea_pair):
        cards = ipv6_cards.subnet6_cards({10: V6[10], 11: V6[11]})
        assert ipv6_cards.totals(cards) == {"active": 5, "reserved": 1, "subnet_count": 2}

    def test_the_stats_poll_carries_the_pool_keys(self, world6, kea_pair, logged_in_client):
        body = logged_in_client.get("/api/stats").get_json()["subnets6"]
        assert body["10"]["na_capacity"] == 10 and body["10"]["pd_capacity"] == 256
        assert body["10"]["na_used"] == 2 and body["10"]["pd_used"] == 1
        assert "na_capacity" not in body["11"] and body["11"]["active"] == 2


class TestTheDashboardDrawsThem:
    def test_a_card_with_both_kinds_has_two_bars_labeled_addresses_and_prefixes(
        self, world6, kea_pair, logged_in_client
    ):
        html = logged_in_client.get("/").get_data(as_text=True)
        box = html[html.index('id="stat6-pools-10"') :]
        box = box[: box.index("</div></div></div>") + 20] if "</div></div></div>" in box else box[:3000]
        assert 'data-v6-pool="na"' in box and 'data-v6-pool="pd"' in box
        assert ">Addresses<" in box and ">Prefixes<" in box
        assert "20% of pool (2/10)" in box and "0% of pool (1/256)" in box

    def test_a_card_with_no_finite_pool_draws_no_bar(self, world6, kea_pair, logged_in_client):
        html = logged_in_client.get("/").get_data(as_text=True)
        box = html[html.index('id="stat6-pools-11"') :][:400]
        assert "data-v6-pool=" not in box

    def test_the_total_tiles_have_ids_the_poll_writes(self, world6, kea_pair, logged_in_client):
        html = logged_in_client.get("/").get_data(as_text=True)
        assert 'id="total6-active"' in html and 'id="total6-reserved"' in html

    def test_the_script_updates_the_tiles_and_the_bars_from_the_poll(self):
        import pathlib

        source = (pathlib.Path(__file__).resolve().parent.parent / "templates" / "dashboard.html").read_text(
            encoding="utf-8"
        )
        for needle in (
            "function renderPools6",
            "function setTotal6",
            "'total6-active'",
            "'total6-reserved'",
            "data-v6-why",
        ):
            assert needle in source, needle
        # the thresholds of the IPv4 bar
        flat = re.sub(r"\s+", " ", source)
        assert flat.count("pct >= 90 ? 'var(--danger)' : pct >= 75 ? 'var(--warning)' : 'var(--primary)'") >= 2


class TestTheReasonIsPrinted:
    SAY = "kea-dhcp6 says no."

    @pytest.fixture
    def refused(self, world6, kea_pair, monkeypatch):
        def refuse(*, scope):
            raise kea_store.StoreUnavailable(self.SAY)

        monkeypatch.setattr(kea_store, "active_lease6_counts", refuse)

    def test_the_card_prints_the_sentence_once_and_keeps_the_title(self, refused, logged_in_client):
        html = logged_in_client.get("/").get_data(as_text=True)
        assert f'title="{self.SAY}"' in html
        # printed in the muted style of a reason (data-v6-why), not only as a tooltip; both figures have the one sentence
        printed = re.findall(r'<div class="u-749148" data-v6-why>([^<]*)</div>', html)
        assert printed and all(text == self.SAY or text == "" for text in printed)
        assert self.SAY in printed

    def test_the_summary_tile_prints_it(self, refused, logged_in_client):
        html = logged_in_client.get("/").get_data(as_text=True)
        tile = html[html.index('id="total6-active"') :][:600]
        assert "Not read" in tile and f"data-ipv6-why>{self.SAY}<" in tile

    def test_the_subnets_page_prints_it(self, refused, logged_in_client, kea_pair, monkeypatch):
        html = logged_in_client.get("/subnets").get_data(as_text=True)
        assert f"data-ipv6-why>{self.SAY}<" in html and f'title="{self.SAY}"' in html


# ── H4: /metrics ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _metrics(client):
    return client.get("/metrics").get_data(as_text=True).splitlines()


class TestMetrics:
    def test_one_sample_per_finite_pool_of_each_kind(self, world6, kea_pair, metrics_open, client):
        lines = _metrics(client)
        want_size = (
            'jen_subnet6_pool_size{subnet="C-V6-TEN",cidr="2001:db8:276:c10::/64",kind="na"} 10',
            'jen_subnet6_pool_size{subnet="C-V6-TEN",cidr="2001:db8:276:c10::/64",kind="pd"} 256',
        )
        want_used = (
            'jen_subnet6_pool_used{subnet="C-V6-TEN",cidr="2001:db8:276:c10::/64",kind="na"} 2',
            'jen_subnet6_pool_used{subnet="C-V6-TEN",cidr="2001:db8:276:c10::/64",kind="pd"} 1',
        )
        for line in want_size + want_used:
            assert line in lines, line
        # the subnet with a /64 pool has no sample, and neither has one the config does not name
        assert not [line for line in lines if line.startswith("jen_subnet6_pool_") and "C-V6-ELEVEN" in line]
        assert not [line for line in lines if line.startswith("jen_subnet6_pool_") and "C-V6-HIDDEN" in line]

    def test_help_and_type_print_whatever_the_read_does(self, world6, kea_pair, metrics_open, client, monkeypatch):
        def refuse(*, scope):
            raise kea_store.StoreUnavailable("no.")

        monkeypatch.setattr(kea_store, "pool6_use", refuse)
        lines = _metrics(client)
        for name in ("jen_subnet6_pool_size", "jen_subnet6_pool_used"):
            assert any(line.startswith(f"# HELP {name} ") for line in lines)
            assert f"# TYPE {name} gauge" in lines
            assert not [line for line in lines if line.startswith(name + "{")]

    def test_each_server_with_a_kea_dhcp6_address_is_up_or_down_by_what_was_learned(
        self, world6, kea_pair, metrics_open, client, monkeypatch, daemon
    ):
        up = daemon(_version)
        servers = [
            _server(1, up.url, "alpha"),
            _server(2, _closed_port(), "beta"),
            _server(3, "", "gamma"),
            _server(4, up.url, "delta"),
        ]
        monkeypatch.setattr(extensions, "KEA_SERVERS", servers)
        for server in servers[:3]:
            kea6.probe_kea6_health(server)  # delta was never probed: not known, no sample
        lines = _metrics(client)
        assert 'jen_kea6_server_up{server="alpha"} 1' in lines
        assert 'jen_kea6_server_up{server="beta"} 0' in lines
        assert not [
            line for line in lines if line.startswith("jen_kea6_server_up") and ("gamma" in line or "delta" in line)
        ]
        assert "# TYPE jen_kea6_server_up gauge" in lines

    def test_the_unlabeled_up_gauge_is_as_it_was(self, world6, kea_pair, metrics_open, client):
        lines = _metrics(client)
        assert "# HELP jen_kea6_up Whether kea-dhcp6 is reachable" in lines
        assert sum(1 for line in lines if re.fullmatch(r"jen_kea6_up [01]", line)) == 1

    def test_no_ipv6_no_new_series(self, metrics_open, client, monkeypatch):
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {})
        text = "\n".join(_metrics(client))
        assert "jen_subnet6_pool" not in text and "jen_kea6_server_up" not in text


class TestIpv4ReservedHostsFromAPartialCount:
    """(Q278, D6) the IPv4 twin of BZ10: Kea's configuration file also holds reservations and it could not be read, so the table's count is not
    the number."""

    @pytest.fixture
    def v4_map(self, monkeypatch):
        monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))

    def test_with_the_file_read_each_subnet_has_a_sample(self, v4_map, metrics_open, client):
        lines = _metrics(client)
        assert len([line for line in lines if line.startswith("jen_subnet_reserved_hosts{")]) == 3

    def test_with_the_file_unread_help_and_type_print_and_no_sample_does(
        self, v4_map, metrics_open, client, monkeypatch
    ):
        monkeypatch.setattr(kea_store, "_config_unreadable", lambda whole=False: kea_store.CONFIG_NOT_SHOWN)
        lines = _metrics(client)
        assert "# TYPE jen_subnet_reserved_hosts gauge" in lines
        assert any(line.startswith("# HELP jen_subnet_reserved_hosts ") for line in lines)
        assert not [line for line in lines if line.startswith("jen_subnet_reserved_hosts{")]


# ── H5: two reads in a row that each wait ten seconds ───────────────────────────────────────────────────────────────────────────


def _kea6_commands(daemon6):
    return [body["command"] for body in daemon6.seen if body["command"] != "version-get"]


@pytest.fixture
def quick_timeouts(monkeypatch):
    """A kea-dhcp6 that hangs is waited for 0.5 s, not ten: the request, the transport and the failure are the real ones."""
    real = kea_svc.kea_command
    monkeypatch.setattr(kea_svc, "kea_command", lambda *a, **kw: real(*a, **{**kw, "timeout": 0.5}))


@pytest.fixture
def api_leases(monkeypatch):
    """Leases are asked of kea-dhcp6 itself (no `[kea6_db]` for them)."""
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")


@pytest.fixture
def hung(world6, direct, daemon, monkeypatch, quick_timeouts, api_leases):
    """A kea-dhcp6 that takes longer than the timeout to answer anything, and a kea-dhcp4 that answers."""
    from jen.services.kea_store import host6

    six, four = daemon(_kea6_reply, delay=2.0), daemon(_kea4_reply)
    server = {"id": 1, "name": "kea-1", "api_url": four.url, "api6_url": six.url}
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: server)
    monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", False)
    host6.drop6()
    yield six
    host6.drop6()


class TestAKea6ThatDoesNotAnswerIsAskedOnce:
    @pytest.mark.parametrize("url", ["/", "/subnets", "/api/stats", "/search?q=host"])
    def test_the_second_read_of_the_page_is_not_sent(self, hung, logged_in_client, url):
        began = time.monotonic()
        resp = logged_in_client.get(url)
        assert resp.status_code == 200
        sent = _kea6_commands(hung)
        assert len(sent) == 1 and sent[0].startswith("lease6"), sent
        assert time.monotonic() - began < 3.5

    def test_the_cards_say_why_for_both_figures_and_have_no_pool(self, hung):
        cards = ipv6_cards.subnet6_cards({10: V6[10]})
        (card,) = cards
        assert card["active"] is None and card["reserved"] is None
        assert card["reserved_why"] == card["active_why"] and "kea-dhcp6" in card["active_why"]
        assert not any(key.startswith(("na_", "pd_")) for key in card)
        assert len(_kea6_commands(hung)) == 1

    def test_search_says_it_once(self, hung, logged_in_client):
        html = logged_in_client.get("/search?q=host").get_data(as_text=True)
        assert html.count("did not answer when Jen asked it for its leases") == 1
        assert "its reservations" not in html

    def test_metrics_asks_once_too(self, hung, metrics_open, client):
        lines = _metrics(client)
        assert len(_kea6_commands(hung)) == 1
        assert not [
            line for line in lines if line.startswith(("jen_subnet6_active_leases{", "jen_subnet6_reserved_hosts{"))
        ]


class TestEveryOtherCombinationReadsAsItDid:
    def test_a_kea_dhcp6_that_answers_but_has_no_lease_commands_is_still_asked_for_its_reservations(
        self, world6, kea_pair, api_leases, logged_in_client
    ):
        six, _four, _server = kea_pair
        (card,) = ipv6_cards.subnet6_cards({10: V6[10]})
        assert card["active"] is None and "lease" in card["active_why"].lower()
        assert (
            card["reserved"] == 1
        )  # the lease read was refused by the hook, the daemon is there: reservations are read
        assert "config-get" in _kea6_commands(six)

    def test_a_silent_database_engine_never_skips_the_reservations(self, world6, kea_pair):
        six, _four, _server = kea_pair
        (card,) = ipv6_cards.subnet6_cards({10: V6[10]})
        assert card["active"] == 3 and card["reserved"] == 1

    def test_the_door_names_only_the_refusal_of_a_daemon_that_did_not_answer(self, kea_pair, api_leases):
        from jen.services.kea_store.model import StoreUnavailable

        assert kea_store.kea6_did_not_answer(StoreUnavailable("x")) is False
        assert kea_store.kea6_did_not_answer(ValueError("x")) is False


# ── BZ14: a wrong [kea6_db] password ─────────────────────────────────────────────────────────────────────────────────────────────


class TestTheDatabasesRefusalHasItsOwnSentence:
    DRIVER = "Access denied for user 'kea6'@'10.9.9.9' (using password: YES)"

    @pytest.fixture
    def wrong_password(self, world6, monkeypatch):
        import jen.models.db as db_mod

        def refuse():
            raise pymysql.err.OperationalError(1045, self.DRIVER)

        monkeypatch.setattr(db_mod, "get_kea6_db", refuse)

    def test_the_lease_figure_says_why_and_never_the_drivers_text(self, wrong_password):
        counts, why = ipv6_cards.read_lease_counts([10, 11])
        assert counts is None and why == ipv6_cards.DATABASE_NOT_READ
        assert "Access denied" not in why and "10.9.9.9" not in why and "kea6" not in why.replace("[kea6_db]", "")

    def test_the_reservation_figure_says_why_too(self, wrong_password, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
        counts, why = ipv6_cards.read_reserved_counts([10, 11])
        assert counts is None and why == ipv6_cards.DATABASE_NOT_READ

    def test_the_page_prints_it_and_not_the_driver(self, wrong_password, logged_in_client, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
        html = logged_in_client.get("/").get_data(as_text=True)
        assert str(markupsafe.escape(ipv6_cards.DATABASE_NOT_READ)) in html
        assert "Access denied" not in html and "10.9.9.9" not in html

    def test_a_failure_of_any_other_kind_still_says_nothing(self, world6, monkeypatch):
        def explode(subnet_ids=None):
            raise RuntimeError("boom")

        monkeypatch.setattr(kea6, "count_lease6_by_subnet", explode)
        assert ipv6_cards.read_lease_counts([10]) == (None, "")


# ── H3: Reports ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────


@pytest.fixture
def history(world6):
    """lease6_history rows: subnet 10 recorded its pools (peak 40 of 250 addresses, 6 of 16 prefixes), 11 recorded none (rows from before Q278)."""
    with jen_db() as db, db.cursor() as cur:
        cur.execute("DELETE FROM lease6_history")
        # (Q288) and the IPv4 history: an earlier file's rows put the IPv4 "Scale to Pool" box on the page two of these tests say has none
        cur.execute("DELETE FROM lease_history")
        for used_na, used_pd in ((10, 2), (40, 6), (25, 3)):
            cur.execute(
                "INSERT INTO lease6_history (subnet_id, active_na, active_ta, active_pd, reserved_na, reserved_pd, pool_na, pool_pd, used_na, used_pd) "
                "VALUES (10, %s, 0, %s, 1, 0, 250, 16, %s, %s)",
                (used_na + 3, used_pd + 1, used_na, used_pd),
            )
        for n in (4, 5):
            cur.execute(
                "INSERT INTO lease6_history (subnet_id, active_na, active_ta, active_pd, reserved_na, reserved_pd) VALUES (11, %s, 0, 1, 0, 0)",
                (n,),
            )
        db.commit()
    yield
    with jen_db() as db, db.cursor() as cur:
        cur.execute("DELETE FROM lease6_history")
        db.commit()


class TestReportsIpv6Pools:
    def _page(self, client, days=7):
        return client.get(f"/reports?days={days}").get_data(as_text=True)

    def test_a_subnet_with_a_pool_has_its_peak_and_the_percent_of_it(self, history, logged_in_client):
        page = self._page(logged_in_client)
        card = page[page.index('data-summary6="10"') :]
        card = card[: card.index("</div>\n</div>") + 20] if "</div>\n</div>" in card else card[:2500]
        assert "Peak addresses in use (7d): <strong" in card and ">40<" in card
        assert "16% of the address pool used at the peak (40 of 250)" in card
        assert "Peak prefixes in use (7d)" in card and "38% of the prefix pool used at the peak (6 of 16)" in card

    def test_a_subnet_whose_rows_have_no_pool_shows_what_it_showed(self, history, logged_in_client):
        page = self._page(logged_in_client)
        assert 'data-summary6="11"' not in page
        assert 'id="chart6-11"' in page  # its chart is there as before

    def test_a_page_with_no_pool_figure_at_all_is_the_page_it_was(self, history, logged_in_client):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("UPDATE lease6_history SET pool_na=NULL, pool_pd=NULL, used_na=NULL, used_pd=NULL")
            db.commit()
        page = self._page(logged_in_client)
        assert "data-summary6=" not in page and 'id="summary6"' not in page
        assert "has no finite pool to project against" in page
        assert 'id="scale-pool"' not in page  # no IPv4 history in this world either

    def test_scale_to_pool_is_offered_for_a_subnet_whose_newest_row_has_a_pool(self, history, logged_in_client):
        page = self._page(logged_in_client)
        assert 'id="scale-pool"' in page
        assert '"pool": {"na": 250, "pd": 16}' in page  # what the chart draws its pool lines and its axis from
        assert "Address pool size" in page

    def test_the_newest_rows_pool_is_the_one_scaled_to(self, history, logged_in_client):
        with jen_db() as db, db.cursor() as cur:
            cur.execute(
                "UPDATE lease6_history SET pool_na=NULL, pool_pd=NULL WHERE subnet_id=10 ORDER BY id DESC LIMIT 1"
            )
            db.commit()
        page = self._page(logged_in_client)
        assert '"pool": {"na": null, "pd": null}' in page and 'id="scale-pool"' not in page
        assert 'data-summary6="10"' in page  # the peak still counts the rows that have one

    def test_the_peak_is_taken_with_the_pool_of_its_own_row(self):
        from jen.routes.reports import _pool_peak6

        rows = [
            {"used_na": 90, "pool_na": 100},
            {"used_na": 120, "pool_na": 500},
            {"used_na": 5, "pool_na": None},
            {"used_na": None, "pool_na": 100},
        ]
        assert _pool_peak6(rows, "na") == {"peak": 120, "pool": 500, "pct": 24.0}
        assert _pool_peak6(rows, "pd") is None

    def test_the_forecast_is_not_built(self, history, logged_in_client):
        page = self._page(logged_in_client)
        assert "There is no IPv6 forecast." in page and "FORECAST6" not in page


# ── the macros, rendered strictly ────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheMacrosRenderStrictly:
    @pytest.fixture
    def env(self, app):
        import jinja2

        return app.jinja_env.overlay(undefined=jinja2.StrictUndefined)

    def _render(self, env, source, **context):
        return env.from_string(source).render(**context)

    def test_pool_bars_draw_one_bar_without_a_label_where_there_is_one_kind(self, env):
        card = {"id": 1, "active": 1, "reserved": 0, "na_capacity": 200, "na_used": 160, "na_pct": 80.0}
        html = self._render(env, "{% from '_ipv6_figures.html' import pool_bars %}{{ pool_bars(s6) }}", s6=card)
        assert html.count("data-v6-pool=") == 1 and "data-v6-pool-label" not in html
        assert "80% of pool (160/200)" in html and "var(--warning)" in html

    def test_the_thresholds_are_the_ipv4_bars(self, env):
        def bar(used):
            card = {"na_capacity": 100, "na_used": used, "na_pct": float(used)}
            return self._render(env, "{% from '_ipv6_figures.html' import pool_bars %}{{ pool_bars(s6) }}", s6=card)

        assert "var(--primary)" in bar(74) and "var(--warning)" in bar(75) and "var(--danger)" in bar(90)
        assert "width:100%" in bar(100)

    def test_no_pool_key_no_bar(self, env):
        html = self._render(
            env, "{% from '_ipv6_figures.html' import pool_bars %}{{ pool_bars(s6) }}", s6={"id": 1, "active": 1}
        )
        assert "data-v6-pool=" not in html

    def test_not_read_prints_the_sentence_beside_the_figure(self, env):
        card = {"id": 1, "active": None, "reserved": None, "active_why": "A why.", "reserved_why": "B why."}
        src = "{% from '_ipv6_figures.html' import active_figure, reserved_figure, meta_line %}"
        assert "data-ipv6-why>A why.<" in self._render(env, src + "{{ active_figure(s6) }}", s6=card)
        assert "data-ipv6-why>B why.<" in self._render(env, src + "{{ reserved_figure(s6) }}", s6=card)
        assert "data-ipv6-why" not in self._render(env, src + "{{ active_figure(s6, false) }}", s6=card)
        line = self._render(env, src + "{{ meta_line(s6) }}", s6=card)
        assert "A why. B why.</div>" in line and 'title="A why."' in line

    def test_a_figure_that_was_read_prints_no_sentence(self, env):
        card = {"id": 1, "active": 4, "reserved": 2}
        src = "{% from '_ipv6_figures.html' import active_figure, meta_line %}"
        assert "data-ipv6-why" not in self._render(env, src + "{{ active_figure(s6) }}{{ meta_line(s6) }}", s6=card)

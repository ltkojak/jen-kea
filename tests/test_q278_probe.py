"""
tests/test_q278_probe.py
────────────────────────
Q278 - `kea6.probe_kea6_health`: ONE server's kea-dhcp6 asked `version-get`, against REAL local HTTP servers (nothing between Jen's
Kea client and the socket is faked): a daemon that answers, one that answers an error, one that is not there, one that hangs, and a
server Jen has no kea-dhcp6 address for, which is "not configured" and never "down".

No database: `py -m pytest --noconftest tests/test_q278_probe.py`.
"""

import http.server
import json
import socket
import threading
import time

import pytest

from jen import extensions
from jen.services import kea as kea_svc
from jen.services import kea6


class _Kea6(http.server.BaseHTTPRequestHandler):
    """A kea-dhcp6 control socket over HTTP: the reply is the server object's `reply` (a callable of the request body)."""

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        self.server.seen.append(body)
        status, payload = self.server.reply(body)
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


@pytest.fixture
def daemon():
    """Start a local kea-dhcp6 stand-in; `daemon(reply)` returns its server object (`.url`, `.seen`)."""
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


@pytest.fixture(autouse=True)
def direct_mode(monkeypatch):
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
    monkeypatch.setattr(extensions, "KEA_SERVERS", [])
    kea_svc._HEALTH_CACHE.clear()
    yield
    kea_svc._HEALTH_CACHE.clear()


def _server(server_id, url):
    return {"id": server_id, "name": f"kea-{server_id}", "api_url": "http://127.0.0.1:9", "api6_url": url}


def _version(body):
    assert body["command"] == "version-get"
    return 200, [{"result": 0, "text": "3.0.5", "arguments": {"extended": "3.0.5 (isc20260101)\nlinked with: x"}}]


def _closed_port() -> str:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{probe.getsockname()[1]}"


class TestOneServersKeaDhcp6:
    def test_a_daemon_that_answers_is_up_with_its_version(self, daemon):
        up = daemon(_version)
        found = kea6.probe_kea6_health(_server(1, up.url))
        assert (found["configured"], found["up"], found["version"], found["text"]) == (
            True,
            True,
            "3.0.5 (isc20260101)",
            "",
        )
        assert [body["command"] for body in up.seen] == ["version-get"]

    def test_the_command_is_sent_to_that_servers_own_address(self, daemon):
        one, two = daemon(_version), daemon(_version)
        kea6.probe_kea6_health(_server(2, two.url))
        assert one.seen == [] and len(two.seen) == 1

    def test_a_daemon_that_is_not_there_is_down_and_says_what_happened(self):
        found = kea6.probe_kea6_health(_server(1, _closed_port()))
        assert (found["configured"], found["up"], found["version"]) == (True, False, None)
        assert found["text"]

    def test_an_error_answer_is_down_with_keas_own_text(self, daemon):
        refusing = daemon(lambda body: (200, [{"result": 1, "text": "unable to forward command to the dhcp6 service"}]))
        found = kea6.probe_kea6_health(_server(1, refusing.url))
        assert (found["up"], found["text"]) == (False, "unable to forward command to the dhcp6 service")

    def test_an_http_500_is_down(self, daemon):
        broken = daemon(lambda body: (500, {"error": "x"}))
        assert kea6.probe_kea6_health(_server(1, broken.url))["up"] is False

    def test_a_daemon_that_hangs_is_down_within_the_probes_own_limit(self, daemon, monkeypatch):
        def slow(body):
            time.sleep(3)
            return _version(body)

        monkeypatch.setattr(kea_svc, "_PROBE_TIMEOUT_S", 1)
        hanging = daemon(slow)
        began = time.monotonic()
        found = kea6.probe_kea6_health(_server(1, hanging.url))
        assert found["up"] is False and time.monotonic() - began < 2.5

    def test_a_server_with_no_kea_dhcp6_address_is_not_configured_and_never_down(self):
        found = kea6.probe_kea6_health(_server(1, ""))
        assert (found["configured"], found["up"], found["version"]) == (False, None, None)
        assert "kea-dhcp6" in found["text"]


class TestWhatAPageReads:
    def test_nothing_is_known_before_a_probe(self):
        assert kea6.cached_kea6_health(_server(1, "http://127.0.0.1:9")) == {
            "configured": None,
            "up": None,
            "version": None,
            "text": "",
            "checked_at": None,
        }

    def test_it_reads_the_last_probe_of_that_server_and_asks_nothing(self, daemon):
        up = daemon(_version)
        one, two = _server(1, up.url), _server(2, _closed_port())
        kea6.probe_kea6_health(one)
        kea6.probe_kea6_health(two)
        asked = len(up.seen)
        first, second = kea6.cached_kea6_health(one), kea6.cached_kea6_health(two)
        assert (first["up"], first["version"]) == (True, "3.0.5 (isc20260101)") and first["checked_at"]
        assert (second["configured"], second["up"]) == (True, False) and second["text"]
        assert len(up.seen) == asked

    def test_an_old_answer_is_not_known(self, daemon):
        one = _server(1, daemon(_version).url)
        kea6.probe_kea6_health(one)
        assert kea6.cached_kea6_health(one, max_age=-1)["up"] is None

    def test_the_ipv4_probes_answer_for_the_same_server_is_another_entry(self, daemon):
        up = daemon(_version)
        one = _server(1, up.url)
        kea6.probe_kea6_health(one)
        assert kea_svc.cached_kea_health(one)["up"] is None  # kea-dhcp4 of that server was never probed

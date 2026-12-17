# ruff: noqa: F811 - the fixtures `v6world` and `six_subnets` are imported from an earlier test and asked for by name
"""
tests/test_q277_rows.py
───────────────────────
Q277 (lane B): the rows of the pass on Q276 (BY4, BY6, BY7, BY8, BY9, BY11, R9, R13).
"""

import http.server
import json
import threading
import time

import pytest

from jen import extensions
from jen.services import kea, kea_store
from tests.test_client_v6 import A_MAC, DUID_LL, six_subnets, v6world  # noqa: F401

# ── BY4: a silence never forgets "no HA", through the real HTTP transport ──────────────────────────


class _StandIn:
    """A loopback stand-in for one Kea daemon: `version-get` always answers; `ha-heartbeat` answers by `mode`."""

    def __init__(self, mode):
        self.mode = mode  # "nohook" (Kea's own result 2), "slow" (held past the probe timeout, then result 2), "pair" (HA, hot-standby)
        stand_in = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                command = body.get("command")
                if command == "ha-heartbeat":
                    if stand_in.mode == "pair":
                        reply = [
                            {
                                "result": 0,
                                "arguments": {
                                    "state": "hot-standby",
                                    "date-time": "x",
                                    "scopes": [],
                                    "unsent-update-count": 0,
                                },
                                "text": "HA peer status returned.",
                            }
                        ]
                    else:
                        if stand_in.mode == "slow":
                            time.sleep(1.5)
                        reply = [{"result": 2, "text": "'ha-heartbeat' command not supported."}]
                else:
                    reply = [{"result": 0, "arguments": {"extended": "3.0.5"}, "text": "3.0.5"}]
                data = json.dumps(reply).encode()
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def port(self):
        return self.server.server_port

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class TestBy4WithNothingOfJensFaked:
    """BY4 of the pass on Q276 (cell `bx2_window.py`): the real `get_active_kea_server()`, the real `kea_is_up` and `kea_command` over HTTP to
    three stand-in daemons, the probe timeout 0.5 s and the slow heartbeat 1.5 s. On 51de5061 rounds 2 and 4 answered the pair's primary."""

    def test_rounds_one_to_four_answer_the_first_server_and_remember_no_ha(self, monkeypatch):
        s1, s2, s3 = _StandIn("nohook"), _StandIn("pair"), _StandIn("pair")
        try:
            servers = [
                {
                    "id": 1,
                    "name": "s1",
                    "role": "primary",
                    "api_url": f"http://127.0.0.1:{s1.port}/",
                    "api_user": "",
                    "api_pass": "",
                },
                {
                    "id": 2,
                    "name": "s2",
                    "role": "primary",
                    "api_url": f"http://127.0.0.1:{s2.port}/",
                    "api_user": "",
                    "api_pass": "",
                },
                {
                    "id": 3,
                    "name": "s3",
                    "role": "standby",
                    "api_url": f"http://127.0.0.1:{s3.port}/",
                    "api_user": "",
                    "api_pass": "",
                },
            ]
            monkeypatch.setattr(extensions, "KEA_SERVERS", servers)
            monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
            monkeypatch.setattr(extensions, "_active_server_cache", {"server": None, "ts": 0, "first_runs_ha": None})
            monkeypatch.setattr(kea, "_HEALTH_CACHE", {})
            monkeypatch.setattr(kea, "_PROBE_TIMEOUT_S", 0.5)

            for round_no, mode in ((1, "nohook"), (2, "slow"), (3, "nohook"), (4, "slow")):
                s1.mode = mode
                extensions._active_server_cache["ts"] = 0
                got = kea.get_active_kea_server()
                assert got is servers[0], f"round {round_no} ({mode}): {got['name'] if got else None} was read"
                assert extensions._active_server_cache["first_runs_ha"] is False, f"round {round_no}"
        finally:
            for s in (s1, s2, s3):
                s.stop()


# ── BY6: the Investigation page says Not read. when kea-dhcp6 could not be read ──────────────────────

THE_SENTENCE = "kea-dhcp6 did not answer: connection refused (Q277 stand-in sentence)."


def _door_that_says_why(monkeypatch):
    def refuse(*args, **kwargs):
        raise kea_store.StoreUnavailable(THE_SENTENCE)

    monkeypatch.setattr("jen.services.kea_store.lease6_page", refuse)


class TestTheInvestigationPageSaysNotRead:
    @pytest.mark.parametrize("typed", ["2001:db8:a::10", DUID_LL])
    def test_an_address_or_a_duid_is_not_called_unknown_when_kea_dhcp6_could_not_be_read(
        self, logged_in_client, v6world, monkeypatch, typed
    ):
        _door_that_says_why(monkeypatch)
        response = logged_in_client.get("/client", query_string={"q": typed})
        body = response.data.decode()
        assert response.status_code == 200
        assert "Not read." in body
        assert THE_SENTENCE in body, "the store's sentence is flashed"
        assert "No client matched" not in body

    def test_a_client_found_by_its_ipv4_identity_says_not_read_for_its_ipv6_block(
        self, logged_in_client, v6world, monkeypatch
    ):
        _door_that_says_why(monkeypatch)
        body = logged_in_client.get("/client", query_string={"q": A_MAC}).data.decode()
        assert "Not read." in body and THE_SENTENCE in body
        assert "No client matched" not in body
        assert "No active IPv6 lease." not in body

    def test_a_read_that_was_made_still_says_there_is_no_lease(self, logged_in_client, v6world):
        body = logged_in_client.get("/client", query_string={"q": "2001:db8:a::99"}).data.decode()
        assert "No client matched" in body
        assert "Not read." not in body

    def test_a_failure_the_store_did_not_name_stays_an_empty_answer_with_its_log_line(
        self, logged_in_client, v6world, monkeypatch, caplog
    ):
        def boom(*args, **kwargs):
            raise RuntimeError("something else broke")

        monkeypatch.setattr("jen.services.kea_store.lease6_page", boom)
        body = logged_in_client.get("/client", query_string={"q": "2001:db8:a::10"}).data.decode()
        assert "Not read." not in body
        assert "v6 lease lookup failed" in caplog.text


# ── BY7: the release warning says what happened ─────────────────────────────────────────────────────

from jen.services.kea_store import api_engine6  # noqa: E402
from tests._kea_leases6_standin import Kea6InMemory  # noqa: E402
from tests.test_q276_engine import EVERY, LEASES, OTHER, SERVER, _on_kea  # noqa: E402


def _release_with_the_second_server_saying(monkeypatch, second):
    """Release 2001:db8:276::10 on two servers: kea-one (active) holds it, kea-two answers `second(name, found, arguments)`."""
    found = Kea6InMemory(LEASES)

    def command(name, service="dhcp4", arguments=None, server=None, timeout=10):
        if name == "lease6-del" and server is OTHER:
            return second
        return found(name, service, arguments)

    _on_kea(monkeypatch, command, servers=(SERVER, OTHER))
    return kea_store.release_lease6("2001:db8:276::10", scope=EVERY)


class TestAReleaseSaysWhatTheSecondServerDid:
    def test_a_server_with_no_kea_dhcp6_address_is_not_asked_counted_or_named(self, monkeypatch):
        done = _release_with_the_second_server_saying(
            monkeypatch,
            {
                "result": 1,
                "said_by_jen": True,
                "no_address": True,
                "text": "kea-two has no kea-dhcp6 address to send to.",
            },
        )
        assert done == 1
        assert done.servers == [{"name": "kea-one", "result": 0}]
        assert done.warning == ""

    def test_a_server_whose_kea_dhcp6_credential_jen_was_not_given_is_named(self, monkeypatch):
        """It has a kea-dhcp6 and may hold the lease: Jen's own sentence (`kea._no_credential`) is shown, never a silent skip."""
        sentence = "kea-dhcp6 on kea-two has no credential: set its own under Settings, Kea"
        done = _release_with_the_second_server_saying(monkeypatch, {"result": 1, "said_by_jen": True, "text": sentence})
        assert done.servers == [{"name": "kea-one", "result": 0}, {"name": "kea-two", "result": None}]
        assert done.warning == "The lease was deleted on kea-one. kea-two: " + sentence

    def test_the_reply_for_a_missing_address_is_the_only_one_marked_so(self):
        """`kea_command` marks `no_address` on exactly one of the replies it makes up itself."""
        import pathlib

        source = pathlib.Path(kea_store.__file__).parents[1].joinpath("kea.py").read_text(encoding="utf-8")
        assert source.count('"no_address": True') == 1 and source.count('"said_by_jen": True') == 3

    def test_a_server_that_refused_is_named_with_the_stores_sentence(self, monkeypatch):
        done = _release_with_the_second_server_saying(monkeypatch, {"result": 2, "text": "'lease6-del' not supported."})
        assert done == 1
        assert done.warning == (
            "The lease was deleted on kea-one. kea-two: " + api_engine6.NO_HOOK.format(server="kea-two")
        )
        assert "did not answer" not in done.warning and "still holds" not in done.warning

    def test_a_server_that_answered_with_something_jen_cannot_read_is_named_the_same_way(self, monkeypatch):
        done = _release_with_the_second_server_saying(monkeypatch, {"result": 1, "text": "garbage"})
        assert done.warning == (
            "The lease was deleted on kea-one. kea-two: "
            + api_engine6.WRITE_REFUSED.format(server="kea-two", command="lease6-del")
        )
        assert "did not answer" not in done.warning

    def test_a_server_that_did_not_answer_keeps_todays_sentence(self, monkeypatch):
        done = _release_with_the_second_server_saying(
            monkeypatch, {"result": 1, "text": "Cannot connect to Kea API at http://kea-two", "transport": "connect"}
        )
        assert done.servers == [{"name": "kea-one", "result": 0}, {"name": "kea-two", "result": None}]
        assert done.warning.startswith("The lease was deleted on kea-one. kea-two did not answer, and still holds it")


# ── BY8: one count read per dashboard render; BY9: /metrics prints a zero for a count that was read ──────

import configparser  # noqa: E402

V6_MAP = {
    1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None},
    2: {"name": "V6Two", "cidr": "2001:db8:2::/64", "paired_subnet4_id": None},
}


@pytest.fixture
def ipv6_on(monkeypatch, db):
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    set_global_setting("ipv6_enabled", "true")
    monkeypatch.setattr(extensions, "SUBNET6_MAP", dict(V6_MAP))
    _invalidate_settings_cache()
    yield
    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()


@pytest.fixture
def metrics_open(monkeypatch):
    test_cfg = configparser.ConfigParser()
    test_cfg.read_dict({s: dict(extensions.cfg.items(s)) for s in extensions.cfg.sections()})
    if "server" not in test_cfg:
        test_cfg["server"] = {}
    test_cfg["server"]["metrics_open"] = "true"
    monkeypatch.setattr(extensions, "cfg", test_cfg)


class TestTheDashboardReadsTheCountsOncePerRender:
    def test_one_get_of_the_dashboard_is_one_count_read(self, logged_in_client, ipv6_on, monkeypatch):
        asked = []

        def counted(*, scope):
            asked.append(scope)
            return []

        monkeypatch.setattr("jen.services.kea_store.active_lease6_counts", counted)
        response = logged_in_client.get("/")
        assert response.status_code == 200
        assert b"V6LAN" in response.data
        assert len(asked) == 1


class TestMetricsPrintAZeroForACountThatWasRead:
    LINES = (
        'jen_subnet6_active_leases{subnet="V6LAN",cidr="2001:db8::/64",type="IA_NA"} 0',
        'jen_subnet6_active_leases{subnet="V6LAN",cidr="2001:db8::/64",type="IA_PD"} 0',
        'jen_subnet6_active_leases{subnet="V6Two",cidr="2001:db8:2::/64",type="IA_NA"} 0',
        'jen_subnet6_active_leases{subnet="V6Two",cidr="2001:db8:2::/64",type="IA_PD"} 0',
    )

    def test_read_and_empty_prints_the_zero_lines_and_no_ia_ta(
        self, client, mock_kea, ipv6_on, metrics_open, monkeypatch
    ):
        monkeypatch.setattr("jen.services.kea_store.active_lease6_counts", lambda *, scope: [])
        text = client.get("/metrics").data.decode()
        for line in self.LINES:
            assert line in text
        assert 'type="IA_TA"' not in text

    def test_a_lease_of_each_type_prints_its_count_and_a_zero_for_the_other(
        self, client, mock_kea, ipv6_on, metrics_open, monkeypatch
    ):
        monkeypatch.setattr(
            "jen.services.kea_store.active_lease6_counts",
            lambda *, scope: [{"subnet_id": 1, "lease_type": 0, "cnt": 3}, {"subnet_id": 1, "lease_type": 1, "cnt": 2}],
        )
        text = client.get("/metrics").data.decode()
        assert 'jen_subnet6_active_leases{subnet="V6LAN",cidr="2001:db8::/64",type="IA_NA"} 3' in text
        assert 'jen_subnet6_active_leases{subnet="V6LAN",cidr="2001:db8::/64",type="IA_TA"} 2' in text
        assert 'jen_subnet6_active_leases{subnet="V6LAN",cidr="2001:db8::/64",type="IA_PD"} 0' in text

    def test_not_read_prints_no_line(self, client, mock_kea, ipv6_on, metrics_open, monkeypatch):
        def refuse(*, scope):
            raise kea_store.StoreUnavailable(THE_SENTENCE)

        monkeypatch.setattr("jen.services.kea_store.active_lease6_counts", refuse)
        text = client.get("/metrics").data.decode()
        assert "# TYPE jen_subnet6_active_leases gauge" in text
        assert "jen_subnet6_active_leases{" not in text


# ── BY11 (b) and (c): the two places that forget a kept IPv6 reading beside the IPv4 one ──────────────────


def _a_kept_ipv6_reading(monkeypatch):
    """A snapshot in place of the IPv6 one whose walk is counted, read once so that a reading is kept. Returns the list of walks."""
    from jen.services.kea_store import snapshot

    walks = []

    def walk():
        walks.append(1)
        return ()

    held = snapshot.LeaseSnapshot(walk)
    monkeypatch.setattr(api_engine6, "SNAPSHOT6", held)
    held.leases()
    held.leases()
    assert len(walks) == 1, "the reading is kept"
    return walks, held


class TestTheIpv6ReadingIsForgottenWhereTheIpv4OneIs:
    def test_adding_the_lease_hook_forgets_the_kept_ipv6_reading(self, logged_in_client, db, monkeypatch):
        from jen.services import kea_changeset

        class Result:
            lines = [("success", "added")]
            status = "applied"

        monkeypatch.setattr(kea_changeset, "apply_change", lambda *a, **k: Result())
        walks, held = _a_kept_ipv6_reading(monkeypatch)
        logged_in_client.post("/settings/infrastructure/kea-store/add-lease-hook")
        held.leases()
        assert len(walks) == 2, "the next read asks kea-dhcp6 again"

    def test_a_change_set_that_was_not_applied_keeps_the_reading(self, logged_in_client, db, monkeypatch):
        from jen.services import kea_changeset

        class Result:
            lines = [("error", "refused")]
            status = "aborted"

        monkeypatch.setattr(kea_changeset, "apply_change", lambda *a, **k: Result())
        walks, held = _a_kept_ipv6_reading(monkeypatch)
        logged_in_client.post("/settings/infrastructure/kea-store/add-lease-hook")
        held.leases()
        assert len(walks) == 1

    def test_saving_the_stores_switches_in_the_wizard_forgets_the_kept_ipv6_reading(self, monkeypatch):
        import jen.config as config
        from jen.services import setup_wizard
        from jen.services.kea_store import facts

        monkeypatch.setattr(config.app_config, "write_values", lambda items, **_kwargs: None)
        walks, held = _a_kept_ipv6_reading(monkeypatch)
        setup_wizard.save_store_switches(facts.Found("memfile", ("mysql",), frozenset()))
        held.leases()
        assert len(walks) == 2

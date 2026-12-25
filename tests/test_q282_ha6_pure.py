"""
tests/test_q282_ha6_pure.py
───────────────────────────
Q282 (Q-h, part H) - the HA view for kea-dhcp6, the parts that need no database:

  * the readers: `kea_ha.ha_status(server, "dhcp6")` and `ha_config` of a `Dhcp6` map, an answer of another shape ends nothing
  * `kea.get_all_server_status` rows (`ha6_state`, `ha6_partner`, `ha6_asked`, `ha6_member`), asked only where the rule says so
  * the `ha_failover` alert for kea-dhcp6 under the key `<server id>:dhcp6`, the delivery contract of `tests/test_ha_failover_is_delivered.py` for it
  * Health's `kea6_ha_state` and the change set's wait for a kea-dhcp6 pair

Every command goes over HTTP to REAL local servers (`FakeKea`: one `http.server` per Kea server on an ephemeral port); nothing of Jen's client is stood in.
The kea-dhcp6 replies are the RECORDED ones of a real daemon (part G of `pass/q282/s2`, kept in `tests/vectors/q282_ha6_replies.json` for Kea 3.0.5, 3.2.1 and
3.3.4; each entry names its record file and id): the `ha-heartbeat` and `status-get` of a hot-standby pair (`G-replies-steady`), of the survivor 30 s after its partner
stopped (`G-replies-6-s6a-survivor-at-30s`) and of a kea-dhcp6 with no HA hook (`G-replies-6-no-hook-at-3s`). The heartbeat carries no `partner-state`.

Run on Windows: `py -m pytest --noconftest tests/test_q282_ha6_pure.py -q`.
"""

import copy
import datetime
import http.server
import json
import pathlib
import threading

import pytest

from jen import extensions
from jen.services import alerts, health, kea, kea6, kea_changeset, kea_ha

VECTORS = json.loads((pathlib.Path(__file__).parent / "vectors" / "q282_ha6_replies.json").read_text(encoding="utf-8"))[
    "versions"
]
#: the recorded kea-dhcp6 replies, one Kea version each (`pass/q282/s2/out/<version>/G-hot-standby-mua0.jsonl`, the `record` key of each says which record)
RECORDED = VECTORS["3.0.5"]
NO_HA = RECORDED["no-hook"][
    "ha-heartbeat"
]  # `{"result": 2, "text": "'ha-heartbeat' command not supported."}`, record `G-replies-6-no-hook-at-3s`


def heartbeat(state, partner=None):
    """kea-dhcp6's recorded `ha-heartbeat` reply (3.0.5, record `G-replies-steady`) with `state` put in. It carries no `partner-state` (the daemon sends
    none: `partner` adds the key for the tests of a reply that does)."""
    reply = copy.deepcopy(RECORDED["steady"]["ha-heartbeat"])
    reply["arguments"]["state"] = state
    if partner is not None:
        reply["arguments"]["partner-state"] = partner
    return reply


def status_get(state="hot-standby", remote_state="hot-standby"):
    """kea-dhcp6's recorded `status-get` reply (3.0.5, record `G-replies-steady`) with the local and the partner's state put in."""
    reply = copy.deepcopy(RECORDED["steady"]["status-get"])
    ha = reply["arguments"]["high-availability"][0]["ha-servers"]
    ha["local"]["state"] = state
    ha["remote"]["last-state"] = remote_state
    return reply


class FakeKea:
    """One real HTTP server per Kea server. `script[(name, service, command)]` is a reply, or a list of replies answered in turn (the last repeats), or
    the string "hang" (the request is answered after the client's timeout would have gone: it is never answered at all within this test). `calls` is
    every request as `(name, service, command)`, in order. A command nobody scripted answers Kea's own "not supported" (result 2)."""

    def __init__(self, names):
        self.calls = []
        self.script = {}
        self._httpd = []
        self.servers = []
        for at, name in enumerate(names, start=1):
            self._start(at, name)

    def _start(self, at, name):
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            kea_name = name

            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                service = (body.get("service") or ["dhcp4"])[0]
                command = body.get("command")
                fake.calls.append((self.kea_name, service, command))
                reply = fake._reply(self.kea_name, service, command)
                data = json.dumps([reply]).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self._httpd.append(httpd)
        url = f"http://127.0.0.1:{httpd.server_address[1]}"
        self.servers.append(
            {
                "id": at,
                "name": name,
                "role": "primary" if at == 1 else "standby",
                "api_url": url,
                "api_user": "",
                "api_pass": "",
                "api6_url": url,
                "api6_user": "",
                "api6_pass": "",
            }
        )

    def _reply(self, name, service, command):
        got = self.script.get((name, service, command))
        if isinstance(got, list):
            return got.pop(0) if len(got) > 1 else got[0]
        if got is not None:
            return got
        if command == "version-get":
            return {"result": 0, "text": "3.0.5", "arguments": {"extended": "3.0.5\nextended text"}}
        return {"result": 2, "text": f"'{command}' command not supported."}

    def sent(self, service=None, command=None):
        return [c for c in self.calls if (service is None or c[1] == service) and (command is None or c[2] == command)]

    def stop(self):
        for httpd in self._httpd:
            httpd.shutdown()


@pytest.fixture
def fake(monkeypatch):
    """Two Kea servers, `kea-a` and `kea-b`, IPv6 on, nobody probed yet."""
    f = FakeKea(["kea-a", "kea-b"])
    monkeypatch.setattr(extensions, "KEA_SERVERS", f.servers, raising=False)
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
    monkeypatch.setattr(extensions, "_active_server_cache", {"server": None, "ts": 0, "first_runs_ha": None})
    monkeypatch.setattr(kea6, "is_ipv6_enabled", lambda: True)
    monkeypatch.setattr(alerts, "_ipv6_on", lambda: True)
    monkeypatch.setattr(health, "_ipv6_on", lambda: True)
    kea._HEALTH_CACHE.clear()
    kea._LAST_HA6.clear()
    yield f
    f.stop()
    kea._HEALTH_CACHE.clear()
    kea._LAST_HA6.clear()


def probe_both(f):
    return [kea6.probe_kea6_health(s) for s in f.servers]


def learn(f, monkeypatch):
    """One pass of the alert loop's kea-dhcp6 half over every server (`check_ha6_in_the_loop`, the one sender of kea-dhcp6's heartbeat and the one writer of
    what the status list shows), with the alert itself stood down: probe, ask, remember."""
    monkeypatch.setattr(alerts, "ha_state_alert_in_the_loop", lambda *a: "stood-down")
    return [alerts.check_ha6_in_the_loop(srv, kea6.probe_kea6_health(srv)) for srv in f.servers]


# ── H1. the readers ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheReadersAskTheirOwnDaemon:
    def test_status_get_goes_to_the_service_asked_and_dhcp4_is_as_it_was(self, fake):
        fake.script[("kea-a", "dhcp4", "status-get")] = status_get("hot-standby")
        fake.script[("kea-a", "dhcp6", "status-get")] = status_get("load-balancing")
        four = kea_ha.ha_status(fake.servers[0])
        six = kea_ha.ha_status(fake.servers[0], "dhcp6")
        assert four["local"]["state"] == "hot-standby" and six["local"]["state"] == "load-balancing"
        assert fake.sent(command="status-get") == [("kea-a", "dhcp4", "status-get"), ("kea-a", "dhcp6", "status-get")]

    def test_a_kea_dhcp6_without_the_hook_is_no_status(self, fake):
        fake.script[("kea-a", "dhcp6", "status-get")] = {"result": 0, "arguments": {"pid": 1}}
        assert kea_ha.ha_status(fake.servers[0], "dhcp6") is None

    def test_a_kea_dhcp6_that_does_not_answer_is_no_status(self, fake):
        fake.script[("kea-a", "dhcp6", "status-get")] = {
            "result": 1,
            "text": "unable to forward command to the dhcp6 service",
        }
        assert kea_ha.ha_status(fake.servers[0], "dhcp6") is None

    @pytest.mark.parametrize(
        "reply",
        [
            {"result": 0, "arguments": []},
            {"result": 0, "arguments": "x"},
            {"result": 0, "arguments": {"high-availability": "x"}},
            {"result": 0, "arguments": {"high-availability": []}},
            {"result": 0, "arguments": {"high-availability": ["x"]}},
            {"result": 0, "arguments": {"high-availability": [{"ha-servers": []}]}},
            {"result": 0, "arguments": {"high-availability": [{"ha-servers": {"local": "x", "remote": {}}}]}},
            {"result": 0, "arguments": {"high-availability": [{"ha-servers": {"local": {}, "remote": 7}}]}},
        ],
    )
    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_a_status_of_another_shape_ends_nothing(self, fake, reply, service):
        """(H1) The rule of `tests/test_an_ha_answer_of_another_shape_ends_nothing.py`, run for both daemons: no exception, no status."""
        fake.script[("kea-a", service, "status-get")] = reply
        assert kea_ha.ha_status(fake.servers[0], service) is None

    def test_ha_config_reads_the_hook_of_a_dhcp6_map(self):
        cfg6 = {
            "hooks-libraries": [
                {
                    "library": "/usr/lib/kea/hooks/libdhcp_ha.so",
                    "parameters": {
                        "high-availability": [
                            {
                                "this-server-name": "server1-v6",
                                "mode": "hot-standby",
                                "peers": [
                                    {"name": "server1-v6", "role": "primary"},
                                    {"name": "server2-v6", "role": "standby"},
                                ],
                            }
                        ]
                    },
                }
            ]
        }
        cfg = kea_ha.ha_config(cfg6)
        assert cfg["this_server_name"] == "server1-v6" and kea_ha.partner_name(cfg) == "server2-v6"

    @pytest.mark.parametrize(
        "odd",
        [
            None,
            {},
            [],
            "x",
            7,
            {"hooks-libraries": "x"},
            {"hooks-libraries": [7, "x", None]},
            {"hooks-libraries": {"a": 1}},
        ],
    )
    def test_ha_config_of_a_map_of_another_shape_is_none(self, odd):
        assert kea_ha.ha_config(odd) is None


# ── H2. the status rows ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheStatusRows:
    """(H11) `get_all_server_status` sends nothing to kea-dhcp6: its `ha6_*` keys are what the alert loop's pass (`learn`) last remembered."""

    def test_every_row_has_the_four_keys_and_the_dhcp4_keys_are_what_they_were(self, fake):
        fake.script[("kea-a", "dhcp4", "ha-heartbeat")] = heartbeat("hot-standby", "hot-standby")
        fake.script[("kea-b", "dhcp4", "ha-heartbeat")] = heartbeat("hot-standby", "hot-standby")
        rows = kea.get_all_server_status()
        assert [(r["up"], r["ha_state"], r["ha_partner"], r["version"]) for r in rows] == [
            (True, "hot-standby", "hot-standby", "3.0.5")
        ] * 2
        assert [(r["ha6_state"], r["ha6_partner"], r["ha6_asked"], r["ha6_member"]) for r in rows] == [
            (None, None, False, None)
        ] * 2, "the loop has learned nothing of kea-dhcp6"
        assert fake.sent(service="dhcp6") == []

    def test_the_status_list_sends_nothing_to_kea_dhcp6_and_the_loops_pass_sends_one_heartbeat_per_server(
        self, fake, monkeypatch
    ):
        probe_both(fake)
        fake.calls.clear()
        for _ in range(3):
            kea.get_all_server_status()
        assert fake.sent(service="dhcp6") == [], "three reads of the list: not one command of service dhcp6"
        learn(fake, monkeypatch)
        assert fake.sent(service="dhcp6", command="ha-heartbeat") == [
            ("kea-a", "dhcp6", "ha-heartbeat"),
            ("kea-b", "dhcp6", "ha-heartbeat"),
        ]
        fake.calls.clear()
        for _ in range(3):
            kea.get_all_server_status()
        assert fake.sent(service="dhcp6") == [], "and reading what it learned sends nothing either"

    def test_a_kea_dhcp6_that_answered_is_shown_as_the_loop_learned_it(self, fake, monkeypatch):
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("hot-standby", "hot-standby")
        fake.script[("kea-b", "dhcp6", "ha-heartbeat")] = heartbeat("partner-down", "unavailable")
        learn(fake, monkeypatch)
        rows = kea.get_all_server_status()
        assert [(r["ha6_state"], r["ha6_partner"], r["ha6_asked"], r["ha6_member"]) for r in rows] == [
            ("hot-standby", "hot-standby", True, True),
            ("partner-down", "unavailable", True, True),
        ]

    def test_the_row_shows_what_was_learned_not_what_kea_says_now(self, fake, monkeypatch):
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("hot-standby")
        learn(fake, monkeypatch)
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("terminated")
        assert kea.get_all_server_status()[0]["ha6_state"] == "hot-standby"
        learn(fake, monkeypatch)
        assert kea.get_all_server_status()[0]["ha6_state"] == "terminated"

    def test_an_answer_older_than_ninety_seconds_is_not_asked_and_not_shown(self, fake, monkeypatch):
        learn(fake, monkeypatch)
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("hot-standby")
        learn(fake, monkeypatch)
        kea._LAST_HA6[1]["at"] -= 89
        assert kea.get_all_server_status()[0]["ha6_asked"] is True
        kea._LAST_HA6[1]["at"] -= 2  # 91 seconds old
        row = kea.get_all_server_status()[0]
        assert (row["ha6_state"], row["ha6_partner"], row["ha6_asked"], row["ha6_member"]) == (None, None, False, None)
        assert (
            fake.sent(service="dhcp6", command="ha-heartbeat") != []
            and len(fake.sent(service="dhcp6", command="ha-heartbeat")) == 4
        )

    def test_dhcp4_and_dhcp6_states_never_swap(self, fake, monkeypatch):
        fake.script[("kea-a", "dhcp4", "ha-heartbeat")] = heartbeat("load-balancing")
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("waiting")
        learn(fake, monkeypatch)
        row = kea.get_all_server_status()[0]
        assert (row["ha_state"], row["ha6_state"]) == ("load-balancing", "waiting")

    def test_a_kea_dhcp6_with_no_hook_is_asked_and_is_no_member_and_no_failure(self, fake, monkeypatch):
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = NO_HA
        learn(fake, monkeypatch)
        row = kea.get_all_server_status()[0]
        assert (row["ha6_state"], row["ha6_asked"], row["ha6_member"]) == (None, True, False)

    def test_a_kea_dhcp6_that_does_not_answer_is_asked_and_unread(self, fake, monkeypatch):
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = {
            "result": 1,
            "text": "unable to forward command to the dhcp6 service",
        }
        # result 1 is Kea's own refusal to forward: no state, and not "no such command" either
        learn(fake, monkeypatch)
        row = kea.get_all_server_status()[0]
        assert (row["ha6_state"], row["ha6_asked"], row["ha6_member"]) == (None, True, None)

    @pytest.mark.parametrize("odd", [[], ["hot-standby"], "hot-standby", 7, True])
    def test_arguments_of_another_shape_are_no_state_and_do_not_raise(self, fake, monkeypatch, odd):
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = {"result": 0, "arguments": odd}
        learn(fake, monkeypatch)
        row = kea.get_all_server_status()[0]
        assert (row["ha6_state"], row["ha6_partner"], row["ha6_member"]) == ("unknown", "", True)

    def test_a_server_whose_kea_dhcp6_is_down_is_not_asked_and_what_it_had_is_forgotten(self, fake, monkeypatch):
        learn(fake, monkeypatch)
        assert [r["ha6_asked"] for r in kea.get_all_server_status()] == [True, True]
        fake.servers[1]["api6_url"] = "http://127.0.0.1:1"  # nothing listens: kea-b's kea-dhcp6 reads down
        fake.calls.clear()
        learn(fake, monkeypatch)
        assert [r["ha6_asked"] for r in kea.get_all_server_status()] == [True, False]
        assert fake.sent(service="dhcp6", command="ha-heartbeat") == [("kea-a", "dhcp6", "ha-heartbeat")]

    def test_a_server_with_no_kea_dhcp6_address_is_not_asked(self, fake, monkeypatch):
        fake.servers[1]["api6_url"] = ""
        learn(fake, monkeypatch)
        assert [r["ha6_asked"] for r in kea.get_all_server_status()] == [True, False]

    def test_one_server_is_never_asked(self, fake, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", fake.servers[:1], raising=False)
        fake.calls.clear()
        learn(fake, monkeypatch)
        row = kea.get_all_server_status()[0]
        assert row["ha6_asked"] is False and fake.sent(command="ha-heartbeat") == []

    def test_with_ipv6_off_the_record_is_not_read_and_not_one_command_is_sent(self, fake, monkeypatch):
        learn(fake, monkeypatch)
        monkeypatch.setattr(kea6, "is_ipv6_enabled", lambda: False)
        fake.calls.clear()
        rows = kea.get_all_server_status()
        assert [r["ha6_asked"] for r in rows] == [False, False] and [r["ha6_state"] for r in rows] == [None, None]
        assert fake.sent(service="dhcp6") == []

    def test_asking_adds_no_probe(self, fake, monkeypatch):
        learn(fake, monkeypatch)
        fake.calls.clear()
        kea.get_all_server_status()
        assert fake.sent(service="dhcp6") == []

    def test_only_the_loops_function_writes_the_record_and_sends_the_heartbeat(self):
        """Source, whole tree: `remember_ha6` and `forget_ha6` are called from `alerts.check_ha6_in_the_loop` alone, and no module of `jen/` or `plugins/` but
        `alerts.py` sends `ha-heartbeat` to service dhcp6 by name (the change set's wait takes its service as a variable)."""
        import ast

        root = pathlib.Path(__file__).resolve().parent.parent
        callers, senders = set(), []
        for base in ("jen", "plugins"):
            for path in sorted((root / base).rglob("*.py")):
                text = path.read_text(encoding="utf-8")
                tree = ast.parse(text)
                for fn in ast.walk(tree):
                    if not isinstance(fn, ast.FunctionDef):
                        continue
                    for call in ast.walk(fn):
                        if isinstance(call, ast.Call) and getattr(call.func, "attr", getattr(call.func, "id", "")) in (
                            "remember_ha6",
                            "forget_ha6",
                        ):
                            callers.add((path.name, fn.name))
                for at, line in enumerate(text.splitlines()):
                    if '"ha-heartbeat"' in line and 'service="dhcp6"' in line:
                        senders.append((path.name, at + 1))
        assert callers - {("kea.py", "remember_ha6"), ("kea.py", "forget_ha6")} == {
            ("alerts.py", "check_ha6_in_the_loop")
        }
        assert [name for name, _ in senders] == ["alerts.py"], senders


class TestTheRecordedReplies:
    """(H10) Jen's readers over the replies of a real kea-dhcp6, one run per Kea version."""

    @pytest.mark.parametrize("version", sorted(VECTORS))
    def test_the_status_of_a_real_pair_is_read(self, fake, version):
        steady = VECTORS[version]["steady"]["status-get"]
        fake.script[("kea-a", "dhcp6", "status-get")] = steady
        got = kea_ha.ha_status(fake.servers[0], "dhcp6")
        assert got["local"] == {"role": "primary", "scopes": ["s6a"], "state": "hot-standby"}
        assert (got["remote"]["role"], got["remote"]["state"], got["remote"]["in_touch"]) == (
            "standby",
            "hot-standby",
            True,
        )
        assert got["remote"]["unacked_clients_left"] == 0 and got["remote"]["analyzed_packets"] == 0

    @pytest.mark.parametrize("version", sorted(VECTORS))
    def test_the_survivors_status_says_partner_down_and_the_partner_unavailable(self, fake, version):
        fake.script[("kea-a", "dhcp6", "status-get")] = VECTORS[version]["partner-down"]["status-get"]
        got = kea_ha.ha_status(fake.servers[0], "dhcp6")
        assert (got["local"]["state"], got["remote"]["state"]) == ("partner-down", "unavailable")

    @pytest.mark.parametrize("version", sorted(VECTORS))
    def test_a_kea_dhcp6_with_no_hook_has_no_status_and_no_heartbeat(self, fake, version, monkeypatch):
        fake.script[("kea-a", "dhcp6", "status-get")] = VECTORS[version]["no-hook"]["status-get"]
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = VECTORS[version]["no-hook"]["ha-heartbeat"]
        assert kea_ha.ha_status(fake.servers[0], "dhcp6") is None
        learn(fake, monkeypatch)
        row = kea.get_all_server_status()[0]
        assert (row["ha6_state"], row["ha6_partner"], row["ha6_asked"], row["ha6_member"]) == (None, None, True, False)

    @pytest.mark.parametrize("version", sorted(VECTORS))
    def test_the_rows_of_a_real_pair(self, fake, version, monkeypatch):
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = VECTORS[version]["steady"]["ha-heartbeat"]
        fake.script[("kea-b", "dhcp6", "ha-heartbeat")] = VECTORS[version]["partner-down"]["ha-heartbeat"]
        learn(fake, monkeypatch)
        rows = kea.get_all_server_status()
        assert [(r["ha6_state"], r["ha6_partner"], r["ha6_member"]) for r in rows] == [
            ("hot-standby", "", True),
            ("partner-down", "", True),
        ]

    @pytest.mark.parametrize("version", sorted(VECTORS))
    def test_the_health_check_judges_a_real_pair(self, fake, version, monkeypatch):
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = VECTORS[version]["steady"]["ha-heartbeat"]
        fake.script[("kea-b", "dhcp6", "ha-heartbeat")] = VECTORS[version]["partner-down"]["ha-heartbeat"]
        learn(fake, monkeypatch)
        c = health._kea6_ha_state({"server_status": kea.get_all_server_status()})
        assert (c.status, c.detail) == ("warn", "kea-dhcp6 on kea-b: partner-down")


# ── H3. the alert ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class World:
    def __init__(self):
        self.settings: dict = {}
        self.sent: list = []
        self.events: list = []
        self.delivers = True
        self.stores = True
        self.readable = True
        self.now = datetime.datetime(2026, 12, 21, 12, 0, 0)

    def later(self, minutes):
        self.now += datetime.timedelta(minutes=minutes)

    def restart(self):
        alerts._unsaved_states.clear()

    @property
    def record(self):
        return json.loads(self.settings.get("alert_state:event:ha_states", "{}"))


SRV = {"id": 1, "name": "kea-a", "api_url": "http://192.0.2.1:8000", "api6_url": "http://192.0.2.1:8006"}
SRV2 = {"id": 2, "name": "kea-b", "api_url": "http://192.0.2.2:8000", "api6_url": "http://192.0.2.2:8006"}


@pytest.fixture()
def world(monkeypatch):
    w = World()
    state = {"ipv6": True}
    w.ipv6 = state

    def send(alert_type, **kwargs):
        w.sent.append((alert_type, kwargs["old_state"], kwargs["new_state"], kwargs["server_name"]))
        return [("telegram", w.delivers, "")]

    def store(key, value):
        if w.stores:
            w.settings[key] = value
        return w.stores

    def read(key, default=None, strict=False):
        if strict and not w.readable:
            raise RuntimeError("the Jen database is away")
        return w.settings.get(key, default) if w.readable else default

    monkeypatch.setattr("jen.models.user.get_global_setting", read)
    monkeypatch.setattr("jen.models.user.set_global_setting", store)
    monkeypatch.setattr(
        "jen.services.alerts.__emit_event", lambda name, **kw: w.events.append((name, kw["server"], kw["detail"]))
    )
    monkeypatch.setattr(alerts, "send_alert", send)
    monkeypatch.setattr(alerts, "_utcnow", lambda: w.now)
    monkeypatch.setattr(alerts, "_ipv6_on", lambda: state["ipv6"])
    monkeypatch.setattr(extensions, "KEA_SERVERS", [SRV, SRV2], raising=False)
    alerts._unsaved_states.clear()
    yield w
    alerts._unsaved_states.clear()


def _six(state, srv=SRV):
    return alerts.check_ha_state_alert(srv, state, "dhcp6")


def _four(state, srv=SRV):
    return alerts.check_ha_state_alert(srv, state)


class TestKea6FailoverIsAnnouncedOnceAndOnlyWhenSomebodyTookIt:
    """`tests/test_ha_failover_is_delivered.py`'s first class, run for the key `<id>:dhcp6`."""

    def test_the_first_state_ever_seen_announces_nothing_and_is_stored_under_its_own_key(self, world):
        assert _six("hot-standby") == "first"
        assert world.sent == [] and world.events == []
        assert world.record == {"1:dhcp6": ["hot-standby", "hot-standby"]}

    def test_a_change_is_sent_once_names_the_daemon_and_a_quiet_pass_sends_and_writes_nothing(self, world):
        _six("hot-standby")
        assert _six("partner-down") == "sent"
        assert world.sent == [("ha_failover", "hot-standby", "partner-down", "kea-a (kea-dhcp6)")]
        before = dict(world.settings)
        for _ in range(5):
            world.later(1)
            assert _six("partner-down") == "quiet"
        assert len(world.sent) == 1 and world.settings == before
        assert world.events == [("ha.state_changed", "kea-a (kea-dhcp6)", "hot-standby -> partner-down")]

    def test_a_failover_nobody_took_is_tried_again_until_somebody_does(self, world):
        _six("hot-standby")
        world.delivers = False
        assert _six("partner-down") == "pending"
        assert _six("partner-down") == "waiting"
        world.later(2)
        assert _six("partner-down") == "pending"
        world.delivers = True
        world.later(5)
        assert _six("partner-down") == "sent"
        assert [s[1:3] for s in world.sent] == [("hot-standby", "partner-down")] * 3
        world.later(60)
        assert _six("partner-down") == "quiet"
        assert len(world.events) == 1

    def test_two_changes_nobody_was_told_about_are_one_alert_from_the_state_the_operator_knows(self, world):
        _six("hot-standby")
        world.delivers = False
        _six("partner-down")
        world.delivers = True
        world.later(10)
        assert _six("waiting") == "sent"
        assert world.sent[-1][1:3] == ("hot-standby", "waiting")
        assert [e[2] for e in world.events] == ["hot-standby -> partner-down", "partner-down -> waiting"]

    def test_a_state_that_went_back_before_anybody_was_told_ends_with_nothing_sent(self, world):
        _six("hot-standby")
        world.delivers = False
        _six("partner-down")
        world.delivers = True
        world.later(10)
        assert _six("hot-standby") == "cleared"
        world.later(10)
        assert _six("hot-standby") == "quiet"
        assert len(world.sent) == 1 and len(world.events) == 2

    def test_the_condition_row_is_its_own(self, world):
        _six("hot-standby")
        _six("partner-down")
        assert "alert_state:ha_failover:1:dhcp6" in world.settings
        assert "alert_state:ha_failover:1" not in world.settings


class TestKea6ARestartForgetsNothing:
    def test_a_failover_while_jen_was_down_is_announced_at_the_first_observation(self, world):
        _six("hot-standby")
        world.restart()
        assert _six("partner-down") == "sent"
        assert world.sent == [("ha_failover", "hot-standby", "partner-down", "kea-a (kea-dhcp6)")]

    def test_an_alert_still_owed_is_still_owed_after_a_restart(self, world):
        _six("hot-standby")
        world.delivers = False
        _six("partner-down")
        world.restart()
        world.delivers = True
        world.later(10)
        assert _six("partner-down") == "sent"
        assert len(world.events) == 1

    def test_a_delivered_failover_is_not_sent_again_after_a_restart(self, world):
        _six("hot-standby")
        _six("partner-down")
        world.restart()
        world.later(10)
        assert _six("partner-down") == "quiet"
        assert len(world.sent) == 1

    def test_a_record_that_could_not_be_stored_is_kept_for_the_next_pass(self, world):
        _six("hot-standby")
        world.stores = False
        assert _six("partner-down") == "sent"
        for _ in range(3):
            world.later(5)
            assert _six("partner-down") == "quiet"
        assert len(world.sent) == 1
        world.stores = True
        _six("partner-down")
        assert world.record["1:dhcp6"] == ["partner-down", "partner-down"]


class TestKea6ARecordThatCannotBeReadIsNotAFirstState:
    def test_a_failover_seen_while_the_record_cannot_be_read_is_announced_when_it_can(self, world):
        _six("hot-standby")
        before = dict(world.settings)
        world.readable = False
        for _ in range(3):
            assert _six("partner-down") == "unreadable"
        assert world.sent == [] and world.events == [] and world.settings == before
        world.readable = True
        assert _six("partner-down") == "sent"

    def test_a_jen_that_starts_with_its_database_down_decides_nothing_until_it_is_back(self, world):
        _six("hot-standby")
        world.restart()
        world.readable = False
        assert _six("partner-down") == "unreadable"
        world.readable = True
        assert _six("partner-down") == "sent"

    def test_a_mistake_in_the_code_is_raised(self, world, monkeypatch):
        def broken(key, default=None):
            return default

        monkeypatch.setattr("jen.models.user.get_global_setting", broken)
        with pytest.raises(TypeError):
            _six("hot-standby")

    def test_one_damaged_row_starts_that_one_again_and_keeps_the_rest(self, world):
        _six("hot-standby")
        _six("hot-standby", SRV2)
        world.settings["alert_state:event:ha_states"] = (
            '{"1:dhcp6":["hot-standby"],"2:dhcp6":["hot-standby","hot-standby"]}'
        )
        assert _six("partner-down") == "first"
        assert _six("partner-down", SRV2) == "sent"

    def test_an_empty_server_list_drops_nobody(self, world):
        _six("hot-standby")
        _six("hot-standby", SRV2)
        extensions.KEA_SERVERS[:] = []
        _six("partner-down")
        extensions.KEA_SERVERS[:] = [SRV, SRV2]
        assert _six("partner-down", SRV2) == "sent"


class TestEachDaemonHasItsOwnState:
    def test_kea_dhcp6_changing_never_announces_or_clears_kea_dhcp4s(self, world):
        _four("hot-standby")
        _six("hot-standby")
        assert _six("partner-down") == "sent"
        assert [s[3] for s in world.sent] == ["kea-a (kea-dhcp6)"]
        assert _four("hot-standby") == "quiet"
        assert world.record == {"1": ["hot-standby", "hot-standby"], "1:dhcp6": ["partner-down", "partner-down"]}

    def test_kea_dhcp4_changing_never_announces_or_clears_kea_dhcp6s(self, world):
        _four("hot-standby")
        _six("hot-standby")
        assert _four("partner-down") == "sent"
        assert [s[3] for s in world.sent] == ["kea-a"]
        assert _six("hot-standby") == "quiet"
        assert world.record == {"1": ["partner-down", "partner-down"], "1:dhcp6": ["hot-standby", "hot-standby"]}

    def test_an_alert_owed_for_one_is_not_cleared_by_the_other_reading_its_old_state(self, world):
        _four("hot-standby")
        _six("hot-standby")
        world.delivers = False
        assert _six("partner-down") == "pending"
        world.delivers = True
        assert _four("hot-standby") == "quiet"
        world.later(10)
        assert _six("partner-down") == "sent"

    def test_the_kea_dhcp4_message_and_record_are_what_they_were(self, world):
        _four("hot-standby")
        _four("partner-down")
        assert world.sent == [("ha_failover", "hot-standby", "partner-down", "kea-a")]
        assert world.events == [("ha.state_changed", "kea-a", "hot-standby -> partner-down")]
        assert world.record == {"1": ["partner-down", "partner-down"]}
        assert set(world.settings) == {"alert_state:event:ha_states", "alert_state:ha_failover:1"}


class TestTheRowOfAServerThatExists:
    def test_both_rows_of_a_server_that_exists_survive_every_pass(self, world):
        """The loop's turn: kea-dhcp4's pass and kea-dhcp6's pass for each server, ten times: nothing is dropped, nothing is sent."""
        for srv in (SRV, SRV2):
            _four("hot-standby", srv)
            _six("hot-standby", srv)
        want = dict(world.record)
        assert set(want) == {"1", "2", "1:dhcp6", "2:dhcp6"}
        for _ in range(10):
            for srv in (SRV, SRV2):
                assert _four("hot-standby", srv) == "quiet"
                assert _six("hot-standby", srv) == "quiet"
            assert world.record == want
        assert world.sent == []

    def test_a_server_that_was_removed_leaves_both_its_rows(self, world):
        for srv in (SRV, SRV2):
            _four("hot-standby", srv)
            _six("hot-standby", srv)
        extensions.KEA_SERVERS[:] = [SRV]
        _six("hot-standby")
        assert set(world.record) == {"1", "1:dhcp6"}

    def test_kea_dhcp6_leaves_the_record_when_ipv6_is_turned_off_and_kea_dhcp4_stays(self, world):
        _four("hot-standby")
        _six("hot-standby")
        world.ipv6["ipv6"] = False
        assert _four("hot-standby") == "quiet"
        assert world.record == {"1": ["hot-standby", "hot-standby"]}
        assert world.sent == [], "a row that goes sends nothing"

    def test_kea_dhcp6_leaves_the_record_when_the_server_has_no_kea_dhcp6_address(self, world):
        _four("hot-standby")
        _six("hot-standby")
        _six("hot-standby", SRV2)
        extensions.KEA_SERVERS[:] = [dict(SRV, api6_url=""), SRV2]
        _four("hot-standby")
        assert set(world.record) == {"1", "2:dhcp6"}

    def test_a_record_with_no_kea_dhcp6_row_does_not_ask_whether_ipv6_is_on(self, world, monkeypatch):
        """IPv6 off is as it was: a kea-dhcp4 pass over a record with no kea-dhcp6 row reads nothing of IPv6."""
        _four("hot-standby")
        asked = []
        monkeypatch.setattr(alerts, "_ipv6_on", lambda: asked.append(1) or False)
        _four("hot-standby")
        _four("partner-down")
        assert asked == []


class TestHeartbeatStateNamesTheDaemon:
    def test_the_log_line_of_kea_dhcp4_is_what_it_was(self, caplog):
        with caplog.at_level("WARNING"):
            assert alerts.heartbeat_state(SRV, {"result": 0, "arguments": {"state": 7}}) == ""
        assert "ha-heartbeat from kea-a: its state is a int, not what Kea sends" in caplog.text

    def test_the_log_line_of_kea_dhcp6_names_it(self, caplog):
        with caplog.at_level("WARNING"):
            assert alerts.heartbeat_state(SRV, {"result": 0, "arguments": {"state": 7}}, " (kea-dhcp6)") == ""
        assert "ha-heartbeat from kea-a (kea-dhcp6): its state is a int, not what Kea sends" in caplog.text
        assert "7" not in " ".join(caplog.messages).replace(
            "kea-dhcp6", ""
        )  # (Q283) the messages: caplog.text carries the source line number


class TestTheLoopsQuestion:
    def test_it_is_sent_only_where_kea_dhcp6_answered_and_there_is_more_than_one_server(self, world, fake):
        world.settings.clear()
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("hot-standby")
        fake.script[("kea-b", "dhcp6", "ha-heartbeat")] = heartbeat("hot-standby")
        fake.script[("kea-a", "dhcp6", "status-get")] = (
            status_get()
        )  # (Q284) a steady state is told once `status-get` has answered
        up = {"configured": True, "up": True}
        assert alerts.check_ha6_in_the_loop(fake.servers[0], {"configured": False, "up": None}) == "asked-not"
        assert alerts.check_ha6_in_the_loop(fake.servers[0], {"configured": True, "up": False}) == "asked-not"
        assert fake.calls == []
        assert alerts.check_ha6_in_the_loop(fake.servers[0], up) == "first"
        assert fake.sent(service="dhcp6", command="ha-heartbeat") == [("kea-a", "dhcp6", "ha-heartbeat")]
        extensions.KEA_SERVERS[:] = fake.servers[:1]
        fake.calls.clear()
        assert alerts.check_ha6_in_the_loop(fake.servers[0], up) == "asked-not"
        assert fake.calls == []

    def test_a_kea_dhcp6_with_no_hook_or_no_state_checks_and_stores_nothing(self, world, fake):
        up = {"configured": True, "up": True}
        for reply in (
            NO_HA,
            {"result": 0, "arguments": {}},
            {"result": 0, "arguments": {"state": ""}},
            {"result": 1, "text": "x"},
        ):
            fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = reply
            assert alerts.check_ha6_in_the_loop(fake.servers[0], up) == "no-state"
        assert world.settings == {} and world.sent == []

    def test_a_failure_is_one_line_and_ends_this_server_only(self, world, fake, monkeypatch, caplog):
        monkeypatch.setattr(
            alerts, "ha_state_alert_in_the_loop", lambda *a: (_ for _ in ()).throw(RuntimeError("secret detail"))
        )
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("hot-standby")
        fake.script[("kea-a", "dhcp6", "status-get")] = status_get()
        with caplog.at_level("ERROR"):
            assert alerts.check_ha6_in_the_loop(fake.servers[0], {"configured": True, "up": True}) == "failed"
        assert "kea-dhcp6 HA check error (kea-a): RuntimeError" in caplog.text and "secret detail" not in caplog.text

    def test_the_server_loop_runs_it_beside_the_probe(self, world, fake, monkeypatch):
        """`check_kea6_servers_in_the_loop` itself, over the real local servers: both servers are probed and asked; a failover of kea-b's kea-dhcp6 is told."""
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("hot-standby")
        fake.script[("kea-b", "dhcp6", "ha-heartbeat")] = [heartbeat("hot-standby"), heartbeat("partner-down")]
        for name in ("kea-a", "kea-b"):
            fake.script[(name, "dhcp6", "status-get")] = status_get()
        monkeypatch.setattr(kea6, "is_ipv6_enabled", lambda: True)
        alerts.check_kea6_servers_in_the_loop()
        assert world.sent == [] or all(t == "kea_down" for t, *_ in world.sent)
        alerts.check_kea6_servers_in_the_loop()
        told = [s for s in world.sent if s[0] == "ha_failover"]
        assert told == [("ha_failover", "hot-standby", "partner-down", "kea-b (kea-dhcp6)")]
        assert fake.sent(service="dhcp4", command="ha-heartbeat") == [], (
            "kea-dhcp4's question is the loop's own and is not asked here"
        )

    def test_with_ipv6_off_the_server_loop_sends_nothing_to_kea_dhcp6(self, world, fake, monkeypatch):
        monkeypatch.setattr(alerts, "_ipv6_on", lambda: False)
        alerts.check_kea6_servers_in_the_loop()
        assert fake.calls == []


# ── H4. Health ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _ctx(*states):
    rows = []
    for at, st in enumerate(states, start=1):
        rows.append({"server": {"id": at, "name": f"kea-{at}"}, "up": True, "ha6_state": st})
    return {"server_status": rows}


class TestTheHealthCheck:
    def test_it_has_no_row_while_ipv6_is_off(self, monkeypatch):
        monkeypatch.setattr(health, "_ipv6_on", lambda: False)
        assert health._kea6_ha_state(_ctx("hot-standby", "hot-standby")) is None

    def test_it_is_skipped_when_no_server_answered_an_ha_state(self, monkeypatch):
        monkeypatch.setattr(health, "_ipv6_on", lambda: True)
        c = health._kea6_ha_state(_ctx(None, None))
        assert (c.id, c.title, c.status, c.detail) == (
            "kea6_ha_state",
            "kea-dhcp6 HA state healthy",
            "skip",
            "kea-dhcp6 is not an HA member",
        )

    def test_healthy_warn_and_fail_name_the_daemon(self, monkeypatch):
        monkeypatch.setattr(health, "_ipv6_on", lambda: True)
        ok = health._kea6_ha_state(_ctx("hot-standby", "hot-standby"))
        assert (ok.status, ok.detail) == ("ok", "hot-standby")
        warn = health._kea6_ha_state(_ctx("hot-standby", "partner-down"))
        assert (warn.status, warn.detail) == ("warn", "kea-dhcp6 on kea-2: partner-down")
        bad = health._kea6_ha_state(_ctx("terminated", "hot-standby"))
        assert (bad.status, bad.detail) == ("fail", "kea-dhcp6 on kea-1 in 'terminated' — HA has stopped")

    def test_one_server_that_did_not_answer_beside_one_that_did_is_judged_on_the_one(self, monkeypatch):
        monkeypatch.setattr(health, "_ipv6_on", lambda: True)
        assert health._kea6_ha_state(_ctx("load-balancing", None)).status == "ok"

    def test_the_check_is_in_the_run_after_the_two_kea_dhcp4_ones_and_has_its_title(self):
        ids = [fn.__name__.lstrip("_") for fn in health._CHECKS]
        assert ids[ids.index("kea_ha_state") : ids.index("kea_ha_state") + 3] == [
            "kea_ha_state",
            "kea_pair",
            "kea6_ha_state",
        ]
        assert health._CHECK_META["kea6_ha_state"] == ("kea-dhcp6 HA state healthy", "kea")
        assert ids == health.CHECK_IDS, "the run zips the functions with the ids: one order for both"


# ── H7. the change set waits ─────────────────────────────────────────────────────────────────────────────────────────────────────────────


class Clock:
    def __init__(self):
        self.now = 0.0
        self.slept = []

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(kea_changeset, "_ha_clock", c.clock)
    monkeypatch.setattr(kea_changeset, "_ha_sleep", c.sleep)
    return c


class Target:
    def __init__(self, server):
        self.server = server
        self.name = server["name"]


class TestTheChangeWaitsForTheKea6Pair:
    """`tests/test_q269_h.py::TestTheChangeWaitsForTheServer`'s cases for the service `dhcp6`, over a real local server."""

    def test_it_waits_until_kea_dhcp6_is_steady_and_asks_kea_dhcp6(self, fake, clock):
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = [
            heartbeat("waiting"),
            heartbeat("waiting"),
            heartbeat("syncing"),
            heartbeat("hot-standby"),
        ]
        lines = []
        kea_changeset._wait_for_ha(Target(fake.servers[0]), "dhcp6", lines)
        assert [c[1] for c in fake.calls] == ["dhcp6"] * 4
        assert clock.slept == [0.5, 0.5, 0.5] and lines == []

    def test_a_timeout_goes_on_with_one_warning(self, fake, clock):
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("waiting")
        lines = []
        kea_changeset._wait_for_ha(Target(fake.servers[0]), "dhcp6", lines)
        assert lines == [("warning", "⚠️ kea-a had not returned to its HA state after 15 s")]

    def test_partner_down_is_a_state_it_rests_in(self, fake, clock):
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = [heartbeat("waiting"), heartbeat("partner-down")]
        kea_changeset._wait_for_ha(Target(fake.servers[0]), "dhcp6", [])
        assert len(fake.calls) == 2

    def test_a_kea_dhcp6_that_is_not_an_ha_member_returns_at_once(self, fake, clock):
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = NO_HA
        lines = []
        kea_changeset._wait_for_ha(Target(fake.servers[0]), "dhcp6", lines)
        assert len(fake.calls) == 1 and clock.slept == [] and lines == []

    def test_a_server_with_no_kea_dhcp6_address_returns_at_once_and_asks_nothing(self, fake, clock):
        fake.servers[0]["api6_url"] = ""
        kea_changeset._wait_for_ha(Target(fake.servers[0]), "dhcp6", [])
        assert fake.calls == [] and clock.slept == []

    def test_a_kea_dhcp6_that_does_not_answer_is_asked_again_until_the_bound(self, fake, clock, monkeypatch):
        monkeypatch.setattr(
            kea_changeset, "HA_SETTLE_SECONDS", 1.0
        )  # each refused connection costs real time on some hosts
        # nothing listens there: a refused connection is a fault of the transport, not "not in a pair"
        fake.servers[0]["api6_url"] = "http://127.0.0.1:1"
        lines = []
        kea_changeset._wait_for_ha(Target(fake.servers[0]), "dhcp6", lines)
        assert sum(clock.slept) >= 0.5
        assert lines == [("warning", "⚠️ kea-a had not returned to its HA state after 1 s")]

    def test_kea_dhcp4_asks_kea_dhcp4_as_it_did_and_d2_is_not_waited_for(self, fake, clock):
        fake.script[("kea-a", "dhcp4", "ha-heartbeat")] = heartbeat("hot-standby")
        kea_changeset._wait_for_ha(Target(fake.servers[0]), "dhcp4", [])
        kea_changeset._wait_for_ha(Target(fake.servers[0]), "d2", [])
        assert fake.calls == [("kea-a", "dhcp4", "ha-heartbeat")]

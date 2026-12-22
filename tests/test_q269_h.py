# ruff: noqa: F811 - the fixture `fake` is imported from the change set's own tests and asked for by name
"""
tests/test_q269_h.py
────────────────────
Q269 lane H (plan R36): an HA pair of Kea servers whose leases Jen reads from Kea, and BR3's sentence.

  TestADeleteGoesToEveryServer     `lease4-del` to each server, the active one first; a server that did not answer is named, once
  TestOneServerAndTheDatabase      one server, and leases read from MySQL: not one extra command (counted)
  TestTheReleasePages              the single release, the bulk release and "delete stale": the warning, ONE line, the audit row
  TestKeaPairHealth                the "Kea pair" check: steady, a state, both servers partner-down, a server silent, counts
  TestTheChangeWaitsForTheServer   a change to a pair goes one server at a time and waits for each to be steady (a fake clock, no real sleep)
  TestBR3                          Kea 3.0's lease file cleanup refusal says what to do

STAND-IN, named: `Pair` answers `kea_command` for two servers with the replies recorded from a real pair of kea-dhcp4 3.0.5 in
`pass/q269/f5/out/results.jsonl` (hot-standby, `lease4-del` result 0 and 3, `ha-heartbeat`, `status-get`'s `high-availability` part,
`stat-lease4-get`). The run against the real daemons is in `pass/q269/h/`.
"""

import types

import pytest

from jen import extensions
from jen.services import health, kea_ha
from jen.services import kea as kea_svc
from jen.services import kea_changeset as cs
from jen.services import kea_store as store
from jen.services.kea_store import api_engine
from jen.services.kea_store.model import Scope, StoreUnavailable
from tests.test_kea_changeset import (  # noqa: F401 - the fixture and the helpers of that feature's tests
    SERVER_A,
    SERVER_B,
    _mutate_add_pool,
    _no_investigation_guard,
    fake,
)

S1 = {"id": 1, "name": "kea-one"}
S2 = {"id": 2, "name": "kea-two"}

DELETED = {"result": 0, "text": "IPv4 lease deleted."}
NOT_FOUND = {"result": 3, "text": "IPv4 lease not found."}
GONE = {"result": 1, "text": "connection refused", "transport": "connect"}


def _heartbeat(state, scopes):
    return {
        "arguments": {
            "date-time": "Fri, 04 Dec 2026 13:27:18 GMT",
            "scopes": scopes,
            "state": state,
            "unsent-update-count": 0,
        },
        "result": 0,
        "text": "HA peer status returned.",
    }


def _status(local_name, local_role, state, remote_name, remote_role, remote_state, scopes):
    """`status-get` as the real pair answered it (the `high-availability` part, `h1-raw`)."""
    return {
        "arguments": {
            "high-availability": [
                {
                    "ha-mode": "hot-standby",
                    "ha-servers": {
                        "local": {
                            "role": local_role,
                            "scopes": scopes,
                            "server-name": local_name,
                            "state": state,
                            "system-time": "2026-12-04 13:27:16",
                        },
                        "remote": {
                            "age": 1,
                            "analyzed-packets": 0,
                            "clock-skew": 0,
                            "communication-interrupted": False,
                            "connecting-clients": 0,
                            "in-touch": True,
                            "last-scopes": [],
                            "last-state": remote_state,
                            "role": remote_role,
                            "server-name": remote_name,
                            "system-time": "2026-12-04 13:27:16",
                            "unacked-clients": 0,
                            "unacked-clients-left": 0,
                        },
                    },
                }
            ]
        },
        "result": 0,
        "text": "",
    }


def _stat(assigned):
    return {
        "arguments": {
            "result-set": {
                "columns": [
                    "subnet-id",
                    "total-addresses",
                    "cumulative-assigned-addresses",
                    "assigned-addresses",
                    "declined-addresses",
                ],
                "rows": [[1, 4095, assigned, assigned, 0]],
            }
        },
        "result": 0,
        "text": "stat-lease4-get[subnet-id=1]: 1 rows found",
    }


class Pair:
    """`kea_command` for two servers. `held[id]` is the set of addresses a server holds; `states[id]` its HA state; `up[id]` whether it answers."""

    def __init__(self):
        self.sent = []
        self.up = {1: True, 2: True}
        self.states = {1: "hot-standby", 2: "hot-standby"}
        self.held = {1: {"10.50.200.1"}, 2: {"10.50.200.1"}}
        self.assigned = {1: 200, 2: 200}
        self.stale = []

    def __call__(self, command, service="dhcp4", arguments=None, server=None, timeout=10):
        sid = server["id"]
        self.sent.append((sid, command, arguments))
        if not self.up[sid]:
            return dict(GONE)
        if command == "lease4-del":
            ip = arguments["ip-address"]
            if ip in self.held[sid]:
                self.held[sid].discard(ip)
                return dict(DELETED)
            return dict(NOT_FOUND)
        if command == "ha-heartbeat":
            return _heartbeat(self.states[sid], ["server1"] if sid == 1 else [])
        if command == "status-get":
            name, role, rname, rrole = (
                ("server1", "primary", "server2", "standby")
                if sid == 1
                else ("server2", "standby", "server1", "primary")
            )
            return _status(name, role, self.states[sid], rname, rrole, self.states[3 - sid], [])
        if command == "stat-lease4-get":
            return _stat(self.assigned[sid])
        if command == "lease4-get-page":
            return {
                "arguments": {
                    "count": len(self.stale),
                    "leases": [
                        {
                            "ip-address": ip,
                            "hw-address": "aa:bb:cc:00:00:01",
                            "subnet-id": 1,
                            "state": 2,
                            "cltt": 1,
                            "valid-lft": 60,
                        }
                        for ip in self.stale
                    ],
                },
                "result": 0 if self.stale else 3,
                "text": "",
            }
        raise AssertionError(f"Pair: nothing recorded for {command}")

    def commands(self, name):
        return [(sid, args) for sid, command, args in self.sent if command == name]


@pytest.fixture
def pair(monkeypatch):
    kea = Pair()
    monkeypatch.setattr(kea_svc, "kea_command", kea)
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: S1)
    monkeypatch.setattr(extensions, "KEA_SERVERS", [S1, S2])
    monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
    monkeypatch.setattr(api_engine, "refuse_a_lease_kea_stops_on", lambda: None)
    api_engine.SNAPSHOT.drop()
    yield kea
    api_engine.SNAPSHOT.drop()


class TestADeleteGoesToEveryServer:
    def test_both_servers_are_sent_the_delete_the_active_one_first(self, pair):
        released = api_engine.release_lease("10.50.200.1")
        assert released == 1
        assert [sid for sid, _ in pair.commands("lease4-del")] == [1, 2]
        assert released.warning == ""
        assert released.servers == [{"name": "kea-one", "result": 0}, {"name": "kea-two", "result": 0}]
        assert pair.held == {1: set(), 2: set()}

    def test_result_3_from_a_server_is_done_there(self, pair):
        pair.held[2] = set()
        released = api_engine.release_lease("10.50.200.1")
        assert released == 1  # the active server deleted it
        assert [s["result"] for s in released.servers] == [0, 3]
        assert released.warning == ""

    def test_nothing_on_either_server_is_zero(self, pair):
        pair.held = {1: set(), 2: set()}
        released = api_engine.release_lease("10.50.200.1")
        assert released == 0
        assert released.warning == ""

    def test_a_partner_that_does_not_answer_is_named_and_the_release_stands(self, pair):
        pair.up[2] = False
        released = api_engine.release_lease("10.50.200.1")
        assert released == 1
        assert pair.held[1] == set()
        assert released.servers == [{"name": "kea-one", "result": 0}, {"name": "kea-two", "result": None}]
        assert released.warning == (
            "The lease was deleted on kea-one. kea-two did not answer, and still holds it: Kea's servers copy leases to each other, "
            "so it can come back. Release it again when kea-two answers."
        )

    def test_an_active_server_that_does_not_answer_is_the_error_it_was_and_the_partner_is_not_asked(self, pair):
        pair.up[1] = False
        with pytest.raises(StoreUnavailable):
            api_engine.release_lease("10.50.200.1")
        assert [sid for sid, _ in pair.commands("lease4-del")] == [1]
        assert pair.held[2] == {"10.50.200.1"}

    def test_stale_leases_say_one_summary_line_and_a_silent_server_is_asked_once(self, pair):
        pair.stale = ["10.50.200.10", "10.50.200.11", "10.50.200.12"]
        pair.up[2] = False
        deleted = api_engine.delete_stale_leases(Scope.ALL)
        # the active server's answer is a 3 here (the stand-in holds none of them): nothing was deleted, and the silent server is still named once
        assert [sid for sid, _ in pair.commands("lease4-del")] == [1, 2, 1, 1]
        assert deleted == 0
        assert deleted.warning.count("kea-two did not answer") == 1
        assert "Nothing was deleted." in deleted.warning
        # (Q270, BS31 d; reader F's mutation `h_stale_servers_all_zero`: every server reported 0) the per-server answers are what the audit row is written from: the silent server is None
        assert deleted.servers == [{"name": "kea-one", "result": 0}, {"name": "kea-two", "result": None}]

    def test_stale_leases_deleted_on_both(self, pair):
        pair.stale = ["10.50.200.10", "10.50.200.11"]
        pair.held = {1: set(pair.stale), 2: set(pair.stale)}
        deleted = api_engine.delete_stale_leases(Scope.ALL)
        assert deleted == 2
        assert deleted.warning == ""
        assert pair.held == {1: set(), 2: set()}


class TestABulkReleaseWaitsForASilentServerOnce:
    def test_the_engine_does_not_ask_a_server_it_was_told_did_not_answer(self, pair):
        pair.up[2] = False
        first = api_engine.release_lease("10.50.200.1")
        silent = tuple(a["name"] for a in first.servers if a["result"] is None)
        assert len(silent) == 1
        second = api_engine.release_lease("10.50.200.2", silent)
        # three commands in all: both servers for the first lease, the active one alone for the second
        assert [sid for sid, _ in pair.commands("lease4-del")] == [1, 2, 1]
        assert [a["result"] for a in second.servers if a["name"] == silent[0]] == [None]
        assert silent[0] in second.warning

    def test_the_bulk_route_hands_the_door_the_servers_that_did_not_answer(self, logged_in_client, monkeypatch):
        from jen.routes import leases as routes

        seen = []

        def release(ip, scope, skip=()):
            seen.append(tuple(skip))
            return api_engine.Released(1, [{"name": "kea-one", "result": 0}, {"name": "kea-two", "result": None}], "x")

        monkeypatch.setattr(
            store, "active_lease_to_release", lambda ip, scope: {"subnet_id": 1, "mac_hex": "AA", "client_id_hex": ""}
        )
        monkeypatch.setattr(store, "release_lease", release)
        monkeypatch.setattr(routes, "_holder_is_reserved", lambda *a, **k: False)
        logged_in_client.post("/leases/bulk-release", data={"ips[]": ["10.50.200.1", "10.50.200.2", "10.50.200.3"]})
        assert seen == [(), ("kea-two",), ("kea-two",)]
        lines = [text for style, text in _flashes(logged_in_client) if "did not answer" in text]
        assert len(lines) == 1 and "kea-two (3 leases)" in lines[0]


class TestOneServerAndTheDatabase:
    def test_one_server_gets_exactly_one_command(self, pair, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [S1])
        assert api_engine.release_lease("10.50.200.1") == 1
        assert [c for _, c, _ in pair.sent] == ["lease4-del"]

    def test_leases_read_from_mysql_send_no_command_to_any_server(self, pair, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", True)
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "127.0.0.1")
        result = store.release_lease("10.50.200.99", scope=Scope.ALL)
        assert result == 0
        assert not hasattr(result, "servers")
        assert pair.sent == []


def _set_up_release(monkeypatch, released):
    from jen.routes import leases as routes

    monkeypatch.setattr(
        store, "active_lease_to_release", lambda ip, scope: {"subnet_id": 1, "mac_hex": "AA", "client_id_hex": ""}
    )
    monkeypatch.setattr(store, "release_lease", lambda ip, scope, skip=(): released)
    monkeypatch.setattr(routes, "_holder_is_reserved", lambda *a, **k: False)


def _flashes(client):
    with client.session_transaction() as sess:
        return list(sess.get("_flashes", []))


class TestTheReleasePages:
    def test_a_partner_that_did_not_answer_is_a_warning_with_its_sentence_and_the_audit_row_names_the_servers(
        self, logged_in_client, monkeypatch, db
    ):
        sentence = "The lease was deleted on kea-one. kea-two did not answer, and still holds it: x"
        released = api_engine.Released(
            1, [{"name": "kea-one", "result": 0}, {"name": "kea-two", "result": None}], sentence
        )
        _set_up_release(monkeypatch, released)
        logged_in_client.post("/leases/release", data={"ip": "10.50.200.1"})
        assert ("warning", sentence) in _flashes(logged_in_client)
        with db.cursor() as cur:
            cur.execute("SELECT details FROM audit_log WHERE action='RELEASE_LEASE' ORDER BY id DESC LIMIT 1")
            assert "Servers=kea-one:0,kea-two:none" in cur.fetchone()["details"]

    def test_every_server_reached_is_the_success_it_was(self, logged_in_client, monkeypatch):
        released = api_engine.Released(1, [{"name": "kea-one", "result": 0}, {"name": "kea-two", "result": 0}], "")
        _set_up_release(monkeypatch, released)
        logged_in_client.post("/leases/release", data={"ip": "10.50.200.1"})
        assert ("success", "Lease for 10.50.200.1 released.") in _flashes(logged_in_client)

    def test_a_bulk_release_says_one_line_for_a_silent_server(self, logged_in_client, monkeypatch):
        released = api_engine.Released(1, [{"name": "kea-one", "result": 0}, {"name": "kea-two", "result": None}], "x")
        _set_up_release(monkeypatch, released)
        logged_in_client.post("/leases/bulk-release", data={"ips[]": ["10.50.200.1", "10.50.200.2", "10.50.200.3"]})
        lines = [text for style, text in _flashes(logged_in_client) if "did not answer" in text]
        assert len(lines) == 1
        assert "kea-two (3 leases)" in lines[0]

    def test_delete_stale_says_the_summary_once(self, logged_in_client, monkeypatch):
        deleted = api_engine.Released(
            2, [], "The leases were deleted on kea-one. kea-two did not answer, and still hold them: y"
        )
        monkeypatch.setattr(store, "delete_stale_leases", lambda scope: deleted)
        logged_in_client.post("/leases/delete-stale")
        warns = [text for style, text in _flashes(logged_in_client) if style == "warning"]
        assert warns == [deleted.warning]


def _ctx_for(servers):
    return {"server_status": [{"server": s, "up": True, "ha_state": None, "version": ""} for s in servers]}


@pytest.fixture
def api_leases(monkeypatch):
    class Info:
        leases = store.API

    monkeypatch.setattr(store, "engine", lambda: Info)


class TestKeaPairHealth:
    def test_registered_right_after_the_ha_check(self):
        ids = health.CHECK_IDS
        assert ids[ids.index("kea_ha_state") + 1] == "kea_pair"
        assert len(health._CHECKS) == len(ids)

    def test_one_server_is_skipped(self, pair, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [S1])
        c = health._kea_pair(_ctx_for([S1]))
        assert c.status == "skip"
        assert pair.sent == []

    def test_both_steady_is_ok_and_status_get_is_asked_once_each(self, pair, api_leases):
        c = health._kea_pair(_ctx_for([S1, S2]))
        assert c.status == "ok", c.detail
        assert "assigned counts agree" in c.detail
        assert [sid for sid, _ in pair.commands("status-get")] == [1, 2]
        assert [sid for sid, _ in pair.commands("stat-lease4-get")] == [1, 2]
        assert pair.commands("ha-heartbeat") == []

    def test_load_balancing_is_steady_too(self, pair, api_leases):
        pair.states = {1: "load-balancing", 2: "load-balancing"}
        assert health._kea_pair(_ctx_for([S1, S2])).status == "ok"

    def test_leases_read_from_mysql_do_not_ask_for_counts(self, pair, monkeypatch):
        class Info:
            leases = store.SQL

        monkeypatch.setattr(store, "engine", lambda: Info)
        assert health._kea_pair(_ctx_for([S1, S2])).status == "ok"
        assert pair.commands("stat-lease4-get") == []

    def test_a_state_that_is_not_steady_is_named(self, pair, api_leases):
        pair.states[2] = "syncing"
        c = health._kea_pair(_ctx_for([S1, S2]))
        assert c.status == "warn"
        assert "kea-two is in syncing" in c.detail

    def test_one_partner_down_is_a_warning(self, pair, api_leases):
        pair.states[1] = "partner-down"
        c = health._kea_pair(_ctx_for([S1, S2]))
        assert c.status == "warn"
        assert "kea-one is in partner-down" in c.detail

    def test_both_partner_down_says_both_answer_dhcp(self, pair, api_leases):
        pair.states = {1: "partner-down", 2: "partner-down"}
        c = health._kea_pair(_ctx_for([S1, S2]))
        assert c.status == "warn"
        assert (
            "every server that is in partner-down says the others are down and answers DHCP; the lease list Jen shows is one server's"
            in c.detail
        )

    def test_a_silent_server_is_named(self, pair, api_leases):
        pair.up[2] = False
        c = health._kea_pair(_ctx_for([S1, S2]))
        assert c.status == "warn"
        assert "kea-two did not answer with an HA state" in c.detail

    def test_a_server_the_run_found_down_is_not_asked(self, pair, api_leases):
        ctx = _ctx_for([S1, S2])
        ctx["server_status"][1]["up"] = False
        c = health._kea_pair(ctx)
        assert c.status == "warn"
        assert "kea-two does not answer" in c.detail
        assert [sid for sid, _ in pair.commands("status-get")] == [1]

    def test_counts_inside_the_tolerance_are_ok_and_outside_are_not(self, pair, api_leases):
        pair.assigned = {1: 200, 2: 200 - kea_ha.COUNT_TOLERANCE}
        assert health._kea_pair(_ctx_for([S1, S2])).status == "ok"
        pair.assigned = {1: 200, 2: 200 - kea_ha.COUNT_TOLERANCE - 1}
        c = health._kea_pair(_ctx_for([S1, S2]))
        assert c.status == "warn"
        assert "subnet 1 holds different numbers of leases (kea-one 200, kea-two 189)" in c.detail

    def test_the_comparison_is_pure(self):
        assert kea_ha.count_differences({"a": {1: 5000}, "b": {1: 4940}}) == [
            (1, {"a": 5000, "b": 4940})
        ]  # 1% of 5000 is 50
        assert kea_ha.count_differences({"a": {1: 5000}, "b": {1: 4955}}) == []
        assert kea_ha.count_differences({"a": {1: 30}, "b": {}}) == [(1, {"a": 30, "b": 0})]


class Heartbeats:
    """`kea_command` for the change set's polls: each server answers the states of its list in turn, and the last one for ever. `events` is shared with the
    restarts so the ORDER is what a test reads."""

    def __init__(self, events, states):
        self.events = events
        self.states = {sid: list(seq) for sid, seq in states.items()}

    def __call__(self, command, service="dhcp4", arguments=None, server=None, timeout=10):
        assert command == "ha-heartbeat"
        seq = self.states[server["id"]]
        state = seq.pop(0) if len(seq) > 1 else seq[0]
        self.events.append(("poll", server["id"], state))
        if state is None:
            return {"result": 2, "text": "command not supported"}
        if state == "silent":
            return dict(GONE)
        return _heartbeat(state, [])


class FakeClock:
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
    c = FakeClock()
    monkeypatch.setattr(cs, "_ha_clock", c.clock)
    monkeypatch.setattr(cs, "_ha_sleep", c.sleep)
    return c


def _run(fake, monkeypatch, states, servers=(SERVER_A, SERVER_B)):
    events = []
    fake.responses["test-config"] = {"ok": True}
    fake.responses["apply-config"] = {"ok": True, "sha256": "new", "helper_version": 2}
    fake.responses["service"] = lambda server, op, payload: (
        events.append(("restart", server["id"])) or {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}
    )
    monkeypatch.setattr(kea_svc, "kea_command", Heartbeats(events, states))
    result = cs.apply_change("dhcp4", _mutate_add_pool, "test change", servers=list(servers))
    return result, events


class TestTheChangeWaitsForTheServer:
    def test_the_second_restart_waits_until_the_first_server_is_steady(self, fake, monkeypatch, clock):
        result, events = _run(
            fake, monkeypatch, {1: ["waiting", "waiting", "syncing", "hot-standby"], 2: ["hot-standby"]}
        )
        assert result.status == "ok"
        assert events[0] == ("restart", 1)
        assert events.index(("restart", 2)) > events.index(("poll", 1, "hot-standby"))
        assert [e for e in events if e[0] == "poll"] == [
            ("poll", 1, "waiting"),
            ("poll", 1, "waiting"),
            ("poll", 1, "syncing"),
            ("poll", 1, "hot-standby"),
        ]
        assert clock.slept == [0.5, 0.5, 0.5]  # no real sleep, and 0.5 s apart
        assert not [t for t, _ in result.lines if t == "warning"]

    def test_the_last_server_is_not_waited_for(self, fake, monkeypatch, clock):
        _result, events = _run(fake, monkeypatch, {1: ["hot-standby"], 2: ["waiting"]})
        assert not [e for e in events if e[:2] == ("poll", 2)]

    def test_partner_down_is_a_state_it_rests_in(self, fake, monkeypatch, clock):
        _result, events = _run(fake, monkeypatch, {1: ["waiting", "partner-down"], 2: ["hot-standby"]})
        assert events.index(("restart", 2)) > events.index(("poll", 1, "partner-down"))

    def test_a_timeout_goes_on_with_one_warning(self, fake, monkeypatch, clock):
        result, events = _run(fake, monkeypatch, {1: ["waiting"], 2: ["hot-standby"]})
        assert result.status == "ok"
        assert ("restart", 2) in events
        warnings = [text for t, text in result.lines if t == "warning"]
        assert warnings == ["⚠️ kea-a had not returned to its HA state after 15 s"]
        assert sum(clock.slept) == pytest.approx(cs.HA_SETTLE_SECONDS, abs=0.5)

    def test_a_server_with_no_ha_is_not_waited_for(self, fake, monkeypatch, clock):
        result, events = _run(fake, monkeypatch, {1: [None], 2: [None]})
        assert [e for e in events if e[0] == "poll"] == [("poll", 1, None)]
        assert clock.slept == []
        assert not [t for t, _ in result.lines if t == "warning"]

    def test_a_server_that_does_not_answer_yet_is_asked_again(self, fake, monkeypatch, clock):
        result, events = _run(fake, monkeypatch, {1: ["silent", "silent", "hot-standby"], 2: ["hot-standby"]})
        assert clock.slept == [0.5, 0.5]
        assert events.index(("restart", 2)) > events.index(("poll", 1, "hot-standby"))

    def test_a_single_target_never_polls(self, fake, monkeypatch, clock):
        _result, events = _run(fake, monkeypatch, {1: ["waiting"]}, servers=(SERVER_A,))
        assert [e for e in events if e[0] == "poll"] == []
        assert clock.slept == []

    def test_a_rollback_waits_between_the_servers_it_puts_back(self, fake, monkeypatch, clock):
        """The second target's commit fails: the first is put back and restarted. With three servers the put-back of the second and the restart of the
        first are two steps, and the first's server is waited for before the next one is touched."""
        events = []
        fake.responses["test-config"] = {"ok": True}

        def apply(server, op, payload):
            if server["id"] == 3:
                return {"ok": False, "error": "conflict", "helper_version": 2}
            return {"ok": True, "sha256": "new", "helper_version": 2}

        fake.responses["apply-config"] = apply
        fake.responses["service"] = lambda server, op, payload: (
            events.append(("restart", server["id"])) or {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}
        )
        monkeypatch.setattr(
            kea_svc, "kea_command", Heartbeats(events, {1: ["waiting", "hot-standby"], 2: ["hot-standby"]})
        )
        fake.configs[(3, "dhcp4")] = {"Dhcp4": {"subnet4": [{"id": 1}]}}
        fake.shas[(3, "dhcp4")] = "sha-c"
        server_c = {"id": 3, "name": "kea-c", "ssh_host": "10.0.0.3"}
        result = cs.apply_change("dhcp4", _mutate_add_pool, "test change", servers=[SERVER_A, SERVER_B, server_c])
        assert result.status == "aborted"
        # B (second committed) is put back first and restarted, then waited for; A follows
        assert events.index(("restart", 2)) < events.index(("poll", 2, "hot-standby")) < events.index(("restart", 1))

    def test_the_other_services_are_not_polled(self, fake, monkeypatch, clock):
        # (Q282) kea-dhcp6 is polled now (`tests/test_q282_ha6_pure.py::TestTheChangeWaitsForTheKea6Pair`); D2 has no HA and is not
        events = []
        monkeypatch.setattr(kea_svc, "kea_command", Heartbeats(events, {1: ["waiting"]}))
        cs._wait_for_ha(types.SimpleNamespace(server=SERVER_A, name="kea-a"), "d2", [])
        assert events == []
        assert clock.slept == []


class TestBR3:
    def _api(self):
        from jen.services import kea_api_config as api

        return api

    def test_the_recorded_text_adds_the_way_out(self, monkeypatch):
        api = self._api()
        monkeypatch.setattr(api, "hash", lambda server, service: "same")
        text = "unable to load leases from files while the lease file cleanup is in progress"
        out = api._after_a_set_failure(S1, "dhcp4", "same", {"result": 1, "text": text})
        assert out["code"] == "set-failed"
        assert out["detail"].startswith(text)
        assert out["detail"].endswith(
            "Kea 3.0 can stop answering DHCP after this error until its configuration is applied again. "
            "Save the change again in a minute, or restart Kea on that host."
        )

    def test_any_other_text_is_what_it_was(self, monkeypatch):
        api = self._api()
        monkeypatch.setattr(api, "hash", lambda server, service: "same")
        out = api._after_a_set_failure(S1, "dhcp4", "same", {"result": 1, "text": "subnet4[0]: bad pool"})
        assert out["detail"] == "subnet4[0]: bad pool"

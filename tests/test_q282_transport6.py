"""
tests/test_q282_transport6.py
─────────────────────────────
Q282 (T9) - kea-dhcp6 over the API transport takes the SAME path kea-dhcp4 has, by parameter. Every guard class of `tests/test_kea_api_config.py` and of `tests/test_kea_api_probe.py` named below runs here for BOTH
daemons (the `service` fixture), against a stateful fake of THAT daemon (`tests/e2e/_fake_kea_server.py::StatefulKeaServer(key="Dhcp6")`) reached by the REAL `kea_command` over HTTP, and a second fake of the OTHER daemon
stands at the server's other address and must never be asked anything: that is what "kea-dhcp6 writes reach the kea-dhcp6 address and NOT kea-dhcp4's" means here.

    TestApplyInOrder, TestConflictSendsNothing, TestTheApiOnlyGuard, TestTheMarkerIsKeaDhcp4s, TestSetFailedLeavesTheDaemon, TestWriteFailedIsUndone, TestAWriteTimeoutIsNeverOk,
    TestThePendingRecord, TestTheProofIsTheDaemonsOwnAnswer           <- the guard classes of test_kea_api_config.py
    TestTheGate, TestTheProbeIsBoundToItsEndpoint                      <- the classes of test_kea_api_probe.py
    TestTheTwoRecordsNeverReadEachOther, TestTheProbeKeyIsOne          <- (T3) one record per daemon
    TestTheTransportOfKeaDhcp6, TestAnUpgradedServerWritesKeaDhcp6OverSsh, TestTheChangeSetOverTheApi  <- (T1, T7)
    TestARestoreOverTheApi, TestTheSwitchOfKeaDhcp6, TestHealthAndTheDoctorSayKeaDhcp6, TestTheServersBadgeGainsTheTwinAndIsTheBasesWithout, TestTheHelpersBuildReachesTheProof  <- (T5, T6)

What a real kea-dhcp6 does is `pass/q282/s2/FACTS.md` part F; a fake of it is a stand-in, and every class here that rests on one says so in its docstring. Pure: runs under `--noconftest`.
"""

import ast
import copy
import json
import pathlib
from datetime import datetime, timedelta, timezone

import pytest

from jen import extensions
from jen.services import capabilities as caps
from jen.services import kea_api_config as api
from jen.services import kea_changeset as cs
from jen.services import kea_host as host
from tests import _kea_api_world as world
from tests._kea_host_fakes import FakeHelper
from tests.e2e._fake_kea_server import TWO_SUBNET_DHCP4, StatefulKeaServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
REAL_STORED, REAL_STORE = (
    api.stored_probe,
    api.store_probe,
)  # kept before a fixture stands a dict in for the settings table
REAL_READ_PROOF = (
    host.read_config_proof
)  # ... and before `file_proof_follows_the_read` stands the proof of the plain read in for the helper's
SID = 7
SERVICES = ("dhcp4", "dhcp6")
KEY = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6"}
ADDRESS = {"dhcp4": "api_url", "dhcp6": "api6_url"}


def dhcp6_config():
    """A small kea-dhcp6 section: a control socket, one hook, one subnet (the shapes the API-only guard looks at)."""
    return {
        "interfaces-config": {"interfaces": []},
        "valid-lifetime": 4000,
        "lease-database": {"type": "mysql", "user": "kea", "password": "s3cr3t-pw"},
        "control-sockets": [{"socket-type": "unix", "socket-name": "/run/kea/kea6-ctrl.sock"}],
        "hooks-libraries": [{"library": "/usr/lib/kea/hooks/libdhcp_lease_cmds.so"}],
        "subnet6": [{"id": 1, "subnet": "2001:db8:1::/64", "pools": [{"pool": "2001:db8:1::100-2001:db8:1::1ff"}]}],
    }


def section_of(service):
    if service == "dhcp4":
        cfg = copy.deepcopy(TWO_SUBNET_DHCP4)
        cfg["lease-database"] = {"type": "mysql", "user": "kea", "password": "s3cr3t-pw"}
        return cfg
    return dhcp6_config()


def pkey(service, sid=SID):
    """The key of a stored readiness check in `world.install_probes`' dict."""
    return sid if service == "dhcp4" else f"{sid}:{service}"


@pytest.fixture(params=SERVICES)
def service(request):
    return request.param


@pytest.fixture
def store(monkeypatch):
    return world.install_store(monkeypatch)


@pytest.fixture(autouse=True)
def probes(monkeypatch):
    """Every daemon of every server reads as checked, fresh and consented to - the state an operator is in after the card - until a test stores something else for it."""
    return world.install_probes(monkeypatch)


@pytest.fixture
def closed(monkeypatch):
    """... and the state of a server nobody has checked: no record reads as one (`world.install_probes(valid=False)`)."""
    return world.install_probes(monkeypatch, valid=False)


@pytest.fixture(autouse=True)
def file_proof_follows_the_read(monkeypatch):
    world.proof_follows_the_read(monkeypatch)


@pytest.fixture
def refusal(monkeypatch):
    box = {"text": ""}
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: box["text"])
    monkeypatch.setattr("jen.services.investigation_logging.restore_window", lambda server, now=None: "")
    return box


@pytest.fixture
def fake(service, monkeypatch, store, refusal):
    """The daemon under test: a stateful fake of kea-dhcp4 or of kea-dhcp6."""
    f = StatefulKeaServer(section_of(service), key=KEY[service])
    f.start()
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
    world.install_wait(monkeypatch)
    send = api._cmd

    def _cmd(server, service_, command, arguments=None, timeout=None):
        if not timeout and command in f.hang:
            timeout = (
                world.HUNG_WAIT
            )  # only a command a test made hang gets the short wait; `world.install_wait` keys it on `api_url` alone
        return send(server, service_, command, arguments, timeout=timeout)

    monkeypatch.setattr(api, "_cmd", _cmd)
    f.hang_seconds = 1.2
    yield f
    f.stop()


@pytest.fixture
def stranger(service):
    """The OTHER daemon of the same server, at the server's other address: nothing is ever sent to it."""
    other = "dhcp6" if service == "dhcp4" else "dhcp4"
    f = StatefulKeaServer(section_of(other), key=KEY[other])
    f.start()
    yield f
    f.stop()


@pytest.fixture
def server(fake, stranger, service):
    other = "dhcp6" if service == "dhcp4" else "dhcp4"
    return {
        "id": SID,
        "name": "kea-a",
        ADDRESS[service]: fake.url,
        ADDRESS[other]: stranger.url,
        "api_user": "",
        "api_pass": "",
        "api6_user": "",
        "api6_pass": "",
        # (Q283, lane S) both daemons are on Live API: a settlement sends its `config-set` to no other
        "config_transport": "api",
        "config_transport6": "api",
    }


def _candidate(cfg, service, lifetime=7200):
    out = copy.deepcopy(cfg)
    out[KEY[service]]["valid-lifetime"] = lifetime
    return out


def _plan(server, service):
    cfg, digest = api.read(server, service, capture=False)
    assert cfg is not None and digest
    return cfg, digest


def _apply(server, service, summary="a change", **kw):
    cfg, digest = _plan(server, service)
    return api.apply(server, service, _candidate(cfg, service), digest, summary, before_cfg=cfg, **kw), cfg, digest


def _hang_once(fake, command, when):
    """(Q283, D2) The FIRST `command` hangs (`when`: "before" never runs it, "after" runs it and loses the reply); every later one is answered at once."""
    fake.hang = {command: when}

    def stop(f):
        if f.commands.count(command) >= 2:
            f.hang.pop(command, None)

    fake.hooks[command] = stop


class _TheNthHangs(dict):
    """(Q283, D2) `fake.hang` for exactly the N-th `command`: the test's sender reads `command in hang` BEFORE it sends (to pick the short wait) and the stand-in reads `hang.get(command)` when the
    command has ARRIVED, so the two are asked at counts one apart."""

    def __init__(self, fake, command, n, when):
        super().__init__()
        self.fake, self.command, self.n, self.when = fake, command, n, when

    def __contains__(self, key):
        return key == self.command and self.fake.commands.count(key) == self.n - 1

    def get(self, key, default=None):
        return self.when if key == self.command and self.fake.commands.count(key) == self.n else default


class TestApplyInOrder:
    def test_the_exact_sequence_and_nothing_else(self, fake, server, service):
        result, _cfg, _digest = _apply(server, service)
        assert result["ok"] and result["code"] == "ok" and result["via"] == "api"
        assert fake.commands[1:] == [
            "config-hash-get",
            "config-set",
            "config-write",
            "config-get",
        ]  # [0] is the Plan read
        assert result["sha256"] == fake.digest()
        assert fake.file == fake.running and fake.running["valid-lifetime"] == 7200

    def test_only_the_daemons_own_address_is_asked(self, fake, server, stranger, service):
        _apply(server, service)
        assert stranger.commands == [], "the other daemon of the server was sent something"

    def test_the_revision_is_the_daemons_answer_and_of_this_daemon_alone(self, fake, server, store, service):
        result, _cfg, _digest = _apply(server, service, summary="lifetime 7200")
        rows = [r for r in store.rows if r["source"] != "baseline"]
        assert len(rows) == 1 and rows[0]["service"] == service
        assert (rows[0]["hash_kind"], rows[0]["source"], rows[0]["sha256"]) == ("kea", "jen", result["sha256"])
        assert json.loads(rows[0]["config"]) == {KEY[service]: fake.running}
        assert {r["service"] for r in store.rows} == {service}

    def test_a_revert_is_an_apply_with_source_rollback(self, fake, server, store, service):
        result, cfg, _digest = _apply(server, service)
        back = api.revert(
            server, service, cfg, result["sha256"], "rollback: a change", before_cfg=_candidate(cfg, service)
        )
        assert back["ok"] and fake.running == cfg[KEY[service]] and fake.file == cfg[KEY[service]]
        assert [r["source"] for r in store.rows][-1] == "rollback"


class TestConflictSendsNothing:
    def test_a_stranger_changed_it_after_the_plan_read(self, fake, server, store, service):
        cfg, digest = _plan(server, service)
        changed = copy.deepcopy(fake.running)
        changed["valid-lifetime"] = 1
        fake.set_running(changed)
        fake.commands.clear()
        result = api.apply(server, service, _candidate(cfg, service), digest, "x", before_cfg=cfg)
        assert result["code"] == "conflict" and not result["ok"]
        assert fake.commands == ["config-hash-get"]
        assert store.pending(SID, service) is None

    def test_a_daemon_that_does_not_answer_the_digest_question_sends_nothing(self, fake, server, service):
        cfg, digest = _plan(server, service)
        fake.stopped = True
        assert api.apply(server, service, _candidate(cfg, service), digest, "x", before_cfg=cfg)["code"] == "noanswer"


class TestTheApiOnlyGuard:
    @pytest.mark.parametrize("what", ["control-sockets", "hook library", "TLS paths"])
    def test_each_is_refused_before_anything_is_sent(self, fake, server, service, what):
        cfg, digest = _plan(server, service)
        fake.commands.clear()
        cand = copy.deepcopy(cfg)
        body = cand[KEY[service]]
        if what == "control-sockets":
            body["control-sockets"] = [{"socket-type": "http", "socket-port": 9}]
        elif what == "hook library":
            body["hooks-libraries"] = [{"library": "/usr/lib/kea/hooks/libdhcp_x.so"}]
        else:
            body["control-sockets"] = [
                {
                    "socket-type": "https",
                    "cert-file": f"/etc/kea/tls/{service}/server.crt",
                    "key-file": f"/etc/kea/tls/{service}/server.key",
                }
            ]
        result = api.apply(server, service, cand, digest, "x", before_cfg=cfg)
        assert result["code"] == "guard" and "file path" in result["detail"]
        assert fake.commands == []

    def test_a_change_of_values_is_not_a_guard_case(self, fake, server, service):
        assert _apply(server, service)[0]["ok"]


class TestTheMarkerIsKeaDhcp4s:
    """INV-005 and INV-016: the investigation marker is kea-dhcp4's alone. The question is asked of a kea-dhcp4 write and never of a kea-dhcp6 one."""

    def test_the_investigation_question_gates_dhcp4_and_is_not_asked_of_dhcp6(self, fake, server, refusal, service):
        cfg, digest = _plan(server, service)
        fake.commands.clear()
        refusal["text"] = "the investigation marker would be erased"
        result = api.apply(server, service, _candidate(cfg, service), digest, "x", before_cfg=cfg)
        if service == "dhcp4":
            assert result["code"] == "guard" and "investigation marker" in result["detail"] and fake.commands == []
        else:
            assert result["ok"], result


class TestSetFailedLeavesTheDaemon:
    def test_kea_refuses_and_the_old_configuration_serves(self, fake, server, store, service):
        fake.set_fails = "a pool of type V6 does not match the prefix of a subnet"
        before = copy.deepcopy(fake.running)
        result, _c, digest = _apply(server, service)
        assert result["code"] == "set-failed" and "does not match the prefix" in result["detail"]
        assert fake.running == before and fake.digest() == digest
        assert store.pending(SID, service) is None

    def test_a_set_failed_that_stops_answering_needs_hands(self, fake, server, store, service):
        fake.set_fails = "fatal error"
        fake.set_fails_and_stops = True
        result, _c, _d = _apply(server, service)
        assert result["code"] == "noanswer" and result["needs_hands"]
        assert "restart reloads its file" in result["detail"]
        assert store.pending(SID, service) is not None


class TestWriteFailedIsUndone:
    def test_the_set_is_put_back_and_the_file_is_untouched(self, fake, server, store, service):
        fake.write_fails = f"Error during config-write: Unable to open file /etc/kea/kea-{service}.conf for writing"
        before = copy.deepcopy(fake.running)
        result, _c, _d = _apply(server, service)
        assert result["code"] == "write-failed" and "Unable to open file" in result["detail"]
        assert fake.running == before and fake.file == before
        # (Q284, S1) the undo reads the digest its set will be sent over
        assert fake.commands[-4:] == ["config-write", "config-hash-get", "config-set", "config-get"]
        assert store.pending(SID, service) is None and not result.get("needs_hands")

    def test_the_refusal_is_remembered_in_this_daemons_record_only(self, fake, server, probes, service):
        other = "dhcp6" if service == "dhcp4" else "dhcp4"
        fake.write_fails = "denied"
        _apply(server, service)
        assert probes[pkey(service)]["refused"] == "denied"
        assert pkey(other) not in probes, "a refusal of one daemon's file is never written to the other's record"

    def test_an_undo_that_cannot_be_proved_is_needs_hands(self, fake, server, store, service):
        fake.write_fails = "denied"
        original = fake._answer

        def refuse_the_undo(command, arguments):
            if command == "config-set" and fake.commands.count("config-set") >= 2:
                return {"result": 1, "text": "refused"}
            return original(command, arguments)

        fake._answer = refuse_the_undo
        result, _c, _d = _apply(server, service)
        assert result["code"] == "write-failed" and result["needs_hands"]
        assert store.pending(SID, service) is not None


class TestAWriteTimeoutIsNeverOk:
    def test_three_resends_then_unverified(self, fake, server, service):
        fake.hang = {"config-write": "before"}
        result, _c, _d = _apply(server, service)
        assert fake.commands.count("config-write") == api.WRITE_ATTEMPTS
        assert result["code"] == "unverified" and not result["ok"] and result["needs_hands"]
        assert "file may not carry" in result["detail"]

    def test_a_set_that_was_applied_and_then_no_answer_is_asked_with_the_document_the_daemon_shows(
        self, fake, server, store, service
    ):
        """(Q284, S1) It was `..._is_sent_again_and_continues`: the daemon's digest moved between the attempts, and Jen cannot tell its own lost answer from somebody's change by a digest, so the
        CANDIDATE is not sent again. (Q285, HJ) It ended there, `unverified`, and in a change set the servers before this one were rolled back while this one kept the change. The daemon shows
        the change and nothing else, so it is sent the document it shows, and Kea's answer to that set finishes the change in this request."""
        _hang_once(fake, "config-set", "after")
        result, _c, _digest = _apply(server, service)
        assert result["ok"] and not result.get("needs_hands"), result
        assert fake.running["valid-lifetime"] == 7200 and fake.commands.count("config-set") == 2
        assert fake.file == fake.running and store.pending(SID, service) is None


def _clock_world(monkeypatch, fake, store, server, service, build=None):
    """A Kea HOST the proof can be asked about: the stateful fake's file and its daemon's own clock (`world.HostClock`), as `config-loaded` answers them. `build` is the helper's reply envelope."""
    server["ssh_host"] = "10.0.0.9"
    monkeypatch.setattr(host, "guard_kea_write", lambda *a, **k: "")
    seen = world.host_reads_the_fakes_file(monkeypatch, fake, store, server_id=SID)
    clock = seen["clock"]
    clock.helper_build = build
    fake.file = copy.deepcopy(fake.running)
    clock.seen_sha = clock._sha()
    clock.mtime = clock.loaded_at - 100
    return clock


class TestTheProofIsTheDaemonsOwnAnswer:
    """(T4) The file proof of kea-dhcp6 rests on the daemon's own `status-get` from a helper at build 23; a helper below it answers from kea-dhcp4's section only, so for kea-dhcp6 its time is no time.
    The helper's own answer on a real kea-dhcp6 is `tests/test_kea_helper.py::TestConfigLoadedForKeaDhcp6` and the run of the real file on three Kea versions (the Q282 report); this is Jen's side of it."""

    def _build(self, service):
        return 23 if service == "dhcp6" else None

    def test_a_file_the_daemon_has_loaded_is_proved_by_its_own_clock(self, monkeypatch, fake, store, server, service):
        _clock_world(monkeypatch, fake, store, server, service, self._build(service))
        proof = api.file_proof(server, service, capture=False)
        assert proof["ok"] and proof["how"] == "loaded", proof

    def test_a_hand_edit_after_the_load_is_not_proved(self, monkeypatch, fake, store, server, service):
        clock = _clock_world(monkeypatch, fake, store, server, service, self._build(service))
        edited = copy.deepcopy(fake.running)
        edited["valid-lifetime"] = 12
        clock.edit(edited)
        proof = api.file_proof(server, service, capture=False)
        assert not proof["ok"] and proof["how"] == "none" and "has not loaded that edit" in proof["why"]

    def test_a_write_over_a_hand_edit_sends_nothing(self, monkeypatch, fake, store, server, service):
        clock = _clock_world(monkeypatch, fake, store, server, service, self._build(service))
        edited = copy.deepcopy(fake.running)
        edited["valid-lifetime"] = 12
        clock.edit(edited)
        fake.commands.clear()
        cfg, digest = _plan(server, service)
        fake.commands.clear()
        result = api.apply(server, service, _candidate(cfg, service), digest, "x", before_cfg=cfg)
        assert result["code"] == "guard" and "has not loaded that edit" in result["detail"]
        assert "config-set" not in fake.commands and "config-write" not in fake.commands

    @pytest.mark.parametrize("build", [22, None, 0, True, "23"])
    def test_a_helper_below_build_23_proves_nothing_for_kea_dhcp6(self, monkeypatch, fake, store, server, build):
        """Build 22 reads kea-dhcp4's `Dhcp4` section for the control socket: whatever `daemon` it reports for a kea-dhcp6.conf is not kea-dhcp6's answer. Fail closed, with the sentence."""
        if fake.key != "Dhcp6":
            pytest.skip("kea-dhcp6 only")
        _clock_world(monkeypatch, fake, store, server, "dhcp6", build)
        proof = api.file_proof(server, "dhcp6", capture=False)
        assert not proof["ok"] and proof["how"] == "none"
        assert (
            "the daemon's own load time for kea-dhcp6 needs helper build 23 on kea-a - press Update helper"
            in proof["why"]
        )
        assert proof["mtime"] is None and proof["loaded_at"] is None

    def test_kea_dhcp4_does_not_need_a_build_in_the_reply(self, monkeypatch, fake, store, server):
        if fake.key != "Dhcp4":
            pytest.skip("kea-dhcp4 only")
        _clock_world(monkeypatch, fake, store, server, "dhcp4", None)
        assert api.file_proof(server, "dhcp4", capture=False)["how"] == "loaded"

    def test_a_host_with_no_config_loaded_says_the_build_of_its_daemon(self, monkeypatch, fake, store, server, service):
        clock = _clock_world(monkeypatch, fake, store, server, service, self._build(service))
        clock.has_op = False
        edited = copy.deepcopy(fake.running)
        edited["valid-lifetime"] = 13
        clock.edit(edited)
        why = api.file_proof(server, service, capture=False)["why"]
        want = "helper build 22" if service == "dhcp4" else "helper build 23"
        assert want in why and "press Update helper" in why

    def test_the_apply_writes_over_a_loaded_file_and_the_file_carries_what_runs(
        self, monkeypatch, fake, store, server, service
    ):
        _clock_world(monkeypatch, fake, store, server, service, self._build(service))
        result, _c, _d = _apply(server, service)
        assert result["ok"], result
        assert fake.file == fake.running
        assert [r["source"] for r in store.rows if r["hash_kind"] == "raw" and r["service"] == service][
            -1
        ] == "rendering"


class TestTheHelpersBuildReachesTheProof:
    """`kea_host.read_config_proof` carries the helper's own build from the reply's envelope into `times`, the one thing kea-dhcp6's proof reads to know the daemon was asked in its own section."""

    @pytest.mark.parametrize(("sent", "read"), [(23, 23), (22, 22), (None, None)])
    def test_the_build_is_read_from_the_reply(self, monkeypatch, sent, read):
        h = FakeHelper()
        h.configs[(3, "dhcp6")] = {"Dhcp6": dhcp6_config()}
        h.shas[(3, "dhcp6")] = "a" * 64
        h.helper_build = sent
        monkeypatch.setattr(host, "helper_call", h.helper_call)
        monkeypatch.setattr(host, "record_helper_status", lambda *a, **k: None)
        monkeypatch.setattr(host, "_capture_baseline_or_external_change", lambda *a, **k: None)
        monkeypatch.setattr(host, "read_config_proof", REAL_READ_PROOF)
        cfg, _sha, times = host.read_config_proof({"id": 3, "name": "s", "ssh_host": "h"}, "dhcp6", capture=False)
        assert cfg == {"Dhcp6": dhcp6_config()} and times["helper_build"] == read
        payload = h.payload_for("config-loaded")
        assert payload["service"] == "dhcp6" and payload["path"].endswith("kea-dhcp6.conf")

    def test_a_build_that_is_not_a_whole_number_is_none(self, monkeypatch):
        h = FakeHelper()
        h.configs[(3, "dhcp6")] = {"Dhcp6": dhcp6_config()}
        h.helper_build = "23"
        monkeypatch.setattr(host, "helper_call", h.helper_call)
        monkeypatch.setattr(host, "record_helper_status", lambda *a, **k: None)
        monkeypatch.setattr(host, "_capture_baseline_or_external_change", lambda *a, **k: None)
        assert REAL_READ_PROOF({"id": 3, "ssh_host": "h"}, "dhcp6", capture=False)[2]["helper_build"] is None

    def test_the_shipped_build_is_the_one_that_asks_kea_dhcp6(self):
        assert host.CONFIG_LOADED_MIN_HELPER_BUILD == 22 and host.CONFIG_LOADED6_MIN_HELPER_BUILD == 23
        assert host.JEN_HELPER_SHIPPED_BUILD >= host.CONFIG_LOADED6_MIN_HELPER_BUILD
        assert [host.helper_reads_dhcp6_clock(b) for b in (22, 23, 24, None, True)] == [False, True, True, False, False]


class TestThePendingRecord:
    def test_written_before_the_set_and_cleared_after_the_verify(self, fake, server, store, service):
        seen = {}
        fake.hooks["config-set"] = lambda f: seen.__setitem__("row", store.pending(SID, service))
        cfg, digest = _plan(server, service)
        result = api.apply(server, service, _candidate(cfg, service), digest, "x", before_cfg=cfg)
        assert result["ok"]
        assert seen["row"] is not None and seen["row"]["sha256"] == digest and seen["row"]["service"] == service
        assert json.loads(seen["row"]["config"])[KEY[service]]["valid-lifetime"] == 7200
        assert store.pending(SID, service) is None

    def _pending(self, fake, server, store, service):
        cfg, digest = _plan(server, service)
        cand = _candidate(cfg, service)
        store.record(SID, service, cand, digest, "interrupted", hash_kind="kea", source="pending")
        return cfg, digest, cand

    def test_a_live_change_is_classified_by_a_read_and_finished_by_the_settle(self, fake, server, store, service):
        _cfg, _digest, cand = self._pending(fake, server, store, service)
        fake.set_running(cand[KEY[service]])
        notes = []
        fake.commands.clear()
        _cfg, new = api.read(server, service, capture=False, notes=notes)
        assert fake.commands == ["config-get"] and fake.file != fake.running
        assert new == fake.digest() and notes and "shows in the daemon's configuration" in notes[0]
        assert "is live" not in notes[0], "(Q284, S6) a read has not asked Kea"
        lines, _settled = api.settle_pending(server, service)
        assert fake.file == fake.running and lines and "finished" in lines[0]
        assert store.pending(SID, service) is None and [r["source"] for r in store.rows] == ["jen"]

    def test_a_change_that_never_landed_is_deleted_by_the_settle(self, fake, server, store, service):
        self._pending(fake, server, store, service)
        notes = []
        api.read(server, service, capture=False, notes=notes)
        assert notes and "does not show in the daemon" in notes[0]
        lines, _settled = api.settle_pending(server, service)
        # (Q283, lane S) removed on Kea's answer to a set of the daemon's own configuration, never on the digest alone
        assert store.rows == [] and f"kea-{service} on kea-a accepted its own configuration again" in lines[0]

    def test_the_record_of_one_daemon_never_blocks_the_other(self, fake, server, store, service):
        """A pending change of kea-dhcp4 on a server is not a pending change of its kea-dhcp6: the store keys a row by (server, daemon)."""
        other = "dhcp6" if service == "dhcp4" else "dhcp4"
        store.record(SID, other, {KEY[other]: {"x": 1}}, "d" * 64, "interrupted", hash_kind="kea", source="pending")
        assert api.pending_block(server, service) == ""
        assert _apply(server, service)[0]["ok"]
        assert store.pending(SID, other) is not None


def _iso(days_ago=0.0):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat(timespec="seconds")


class TestTheGate:
    """`tests/test_kea_api_probe.py::TestTheGate` for both daemons: no write until the readiness check of THAT daemon has been read and consented to."""

    def test_a_daemon_never_checked_cannot_be_written(self, server, closed, service):
        assert "readiness check" in api.probe_gate(server, **api._for(service))

    def test_the_sentence_names_kea_dhcp6_for_kea_dhcp6_only(self, server, closed):
        assert "kea-dhcp6" not in api.probe_gate(server)
        six = api.probe_gate(server, service="dhcp6")
        assert "readiness check of kea-dhcp6" in six

    @pytest.mark.parametrize(
        ("stored", "needle"),
        [
            ({"at": _iso(8), "config_api": True, "consented_at": _iso(8)}, "older than 7 days"),
            ({"at": _iso(), "config_api": False, "consented_at": _iso()}, "could not be read over its API"),
            ({"at": _iso(), "config_api": True}, "have not been allowed yet"),
            (
                {"at": _iso(), "config_api": True, "consented_at": _iso(), "refused": "Permission denied"},
                "may not write its file",
            ),
        ],
        ids=["stale", "no digest", "no consent", "refused"],
    )
    def test_each_way_to_be_refused(self, server, closed, service, stored, needle):
        closed[pkey(service)] = stored
        assert needle in api.probe_gate(server, **api._for(service))

    def test_a_fresh_consented_check_passes_and_a_rollback_is_never_stopped_by_a_refusal(self, server, closed, service):
        closed[pkey(service)] = {"at": _iso(6), "config_api": True, "consented_at": _iso(6)}
        assert api.probe_gate(server, **api._for(service)) == ""
        closed[pkey(service)]["refused"] = "denied"
        assert api.probe_gate(server, "jen", **api._for(service))
        assert api.probe_gate(server, "rollback", **api._for(service)) == ""

    def test_apply_asks_the_gate_of_its_own_daemon_before_it_sends_anything(self, fake, server, closed, service):
        cfg, digest, _ = api._get(server, service)
        fake.commands.clear()
        result = api.apply(server, service, cfg, digest, "x", before_cfg=cfg)
        assert result["code"] == "guard" and "readiness check" in result["detail"] and fake.commands == []

    def test_the_other_daemons_consent_does_not_open_this_one(self, fake, server, closed, service):
        other = "dhcp6" if service == "dhcp4" else "dhcp4"
        closed[pkey(other)] = {"at": _iso(), "config_api": True, "consented_at": _iso()}
        assert api.probe_gate(server, **api._for(other)) == ""
        assert "readiness check" in api.probe_gate(server, **api._for(service))
        cfg, digest, _ = api._get(server, service)
        assert api.apply(server, service, cfg, digest, "x", before_cfg=cfg)["code"] == "guard"


class TestTheProbeIsBoundToItsEndpoint:
    """`test_kea_api_probe.py::TestTheProbeIsBoundToItsEndpoint` for kea-dhcp6: the record is bound to kea-dhcp6's own address, `ssh_host`, `ssh_user` and kea-dhcp6's file; the real `_bound` is used."""

    BASE = {
        "id": 4,
        "name": "kea-d",
        "api_url": "http://10.0.0.1:8000",
        "api6_url": "http://10.0.0.1:8006",
        "ssh_host": "10.0.0.1",
        "ssh_user": "jen",
        "kea_conf": "/etc/kea/kea-dhcp4.conf",
    }

    @pytest.mark.parametrize(
        ("change", "moves"),
        [
            ({"api6_url": "http://10.0.0.9:8006"}, {"dhcp6"}),
            ({"api_url": "http://10.0.0.9:8000"}, {"dhcp4"}),
            ({"ssh_host": "10.0.0.9"}, {"dhcp4", "dhcp6"}),
            ({"ssh_user": "root"}, {"dhcp4", "dhcp6"}),
            ({"kea_conf": "/etc/kea-b/kea-dhcp4.conf"}, {"dhcp4", "dhcp6"}),
            ({"name": "renamed"}, set()),
        ],
        ids=["api6_url", "api_url", "ssh_host", "ssh_user", "kea_conf", "name"],
    )
    def test_what_each_record_is_bound_to(self, change, moves):
        real = world.REAL_BOUND
        moved = {s for s in SERVICES if real({**self.BASE, **change}, **api._for(s)) != real(self.BASE, **api._for(s))}
        assert moved == moves

    def test_the_two_bounds_are_never_equal_for_one_server(self):
        assert world.REAL_BOUND(self.BASE) != world.REAL_BOUND(self.BASE, service="dhcp6")

    def test_a_repointed_kea_dhcp6_closes_the_gate_of_kea_dhcp6_only(self, monkeypatch, closed):
        monkeypatch.setattr(api, "_bound", world.REAL_BOUND)
        server = dict(self.BASE)
        for service in SERVICES:
            closed[pkey(service, 4)] = {
                "at": _iso(),
                "config_api": True,
                "consented_at": _iso(),
                "bound": world.REAL_BOUND(server, **api._for(service)),
            }
            assert api.probe_gate(server, **api._for(service)) == ""
        server["api6_url"] = "http://10.0.0.9:8006"
        assert "different Kea" in api.probe_gate(server, service="dhcp6")
        assert api.probe_gate(server) == ""

    def test_the_address_kea_dhcp6_is_asked_at_is_the_resolved_one(self):
        """`kea._endpoint_for(server, "dhcp6")` and `api.dhcp6_address` read the same field."""
        from jen.services import kea

        assert api.dhcp6_address(self.BASE) == kea.configured_url(self.BASE, "dhcp6") == "http://10.0.0.1:8006"
        assert api.dhcp6_address({"api_url": "http://x"}) == ""

    def test_endpoints_are_compared_per_daemon(self):
        a = {"id": 1, "api_url": "http://h:8000", "api6_url": "http://h:8006"}
        b = {"id": 2, "api_url": "http://h:8000", "api6_url": "http://h:8016"}
        assert api.shares_endpoint(a, [a, b]) is True
        assert api.shares_endpoint(a, [a, b], "dhcp6") is False
        c = {"id": 3, "api_url": "http://h3:8000", "api6_url": "http://h:8006"}
        assert api.shares_endpoint(a, [a, c]) is False and api.shares_endpoint(a, [a, c], "dhcp6") is True


class TestTheTwoRecordsNeverReadEachOther:
    """(T3) The REAL `stored_probe` / `store_probe` over an in-memory settings table: kea-dhcp4's record is `config_transport_probe:<id>` (nothing of it is rewritten), kea-dhcp6's is `...:<id>:dhcp6`."""

    @pytest.fixture
    def settings(self, monkeypatch):
        rows = {}
        from jen.models import user

        monkeypatch.setattr(user, "get_global_setting", lambda key, default=None: rows.get(key, default))
        monkeypatch.setattr(user, "set_global_setting", lambda key, value: rows.__setitem__(key, value) or True)
        monkeypatch.setattr(api, "stored_probe", REAL_STORED)
        monkeypatch.setattr(api, "store_probe", REAL_STORE)
        return rows

    def test_the_keys(self):
        assert api.probe_key(4) == "config_transport_probe:4" == api.probe_key(4, "dhcp4")
        assert api.probe_key(4, "dhcp6") == "config_transport_probe:4:dhcp6"

    def test_each_daemon_has_its_own_record(self, settings):
        api.store_probe(4, {"at": "A", "config_api": True})
        api.store_probe(4, {"at": "B", "config_api": False}, service="dhcp6")
        assert set(settings) == {"config_transport_probe:4", "config_transport_probe:4:dhcp6"}
        assert api.stored_probe(4)["at"] == "A" and api.stored_probe(4, "dhcp6")["at"] == "B"
        assert api.stored_probe(5, "dhcp6") is None

    def test_a_refusal_remembered_for_one_is_not_shown_for_the_other(self, settings):
        server = {"id": 4, "name": "kea-d", "api_url": "http://a", "api6_url": "http://b"}
        api.store_probe(4, {"at": "A"})
        api.store_probe(4, {"at": "B"}, service="dhcp6")
        api.remember_refusal(server, "denied", service="dhcp6")
        assert "denied" in api.refusal_sentence(server, service="dhcp6") and "kea-dhcp6" in api.refusal_sentence(
            server, service="dhcp6"
        )
        assert api.refusal_sentence(server) == ""
        api.remember_refusal(server, "nope")
        assert "nope" in api.refusal_sentence(server) and "denied" not in api.refusal_sentence(server)
        assert api.clear_refusal(4, service="dhcp6") is True
        assert api.refusal_sentence(server, service="dhcp6") == "" and "nope" in api.refusal_sentence(server)


class TestTheProbeKeyIsOne:
    """The settings key of a stored readiness check is built in ONE place (`kea_api_config.probe_key`); no other module of the product names it."""

    def test_no_module_but_the_engine_names_the_key(self):
        offenders = []
        for path in sorted((ROOT / "jen").rglob("*.py")) + sorted((ROOT / "plugins").rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            if rel == "jen/services/kea_api_config.py":
                continue
            if "config_transport_probe" in path.read_text(encoding="utf-8"):
                offenders.append(rel)
        assert offenders == []

    def test_every_reader_and_writer_of_the_record_passes_the_daemon(self):
        """Inside the engine the key is built from `probe_key` only, and each call of `stored_probe`, `store_probe`, `refusal_sentence`, `remember_refusal`, `clear_refusal` and `probe_gate`
        in a function that has a `service` carries it (`**_for(service)`), so a kea-dhcp6 call can never read kea-dhcp4's record by omission."""
        src = (ROOT / "jen/services/kea_api_config.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        names = {
            "stored_probe",
            "store_probe",
            "refusal_sentence",
            "remember_refusal",
            "clear_refusal",
            "probe_gate",
            "_bound",
        }
        checked = 0
        for fn in (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)):
            if "service" not in {a.arg for a in fn.args.args + fn.args.kwonlyargs}:
                continue
            for call in (c for c in ast.walk(fn) if isinstance(c, ast.Call)):
                callee = call.func.id if isinstance(call.func, ast.Name) else ""
                if callee in names:
                    checked += 1
                    carried = any(kw.arg in (None, "service") for kw in call.keywords)
                    assert carried, f"{fn.name} calls {callee} without the daemon (line {call.lineno})"
        assert checked >= 12, checked


# ── the transport of one server (T1) ──────────────────────────────────────────────────────────────────────────

# (config_transport, config_transport6, ssh host) -> what kea-dhcp6's transport is. Written out row by row: the rule is "off where the server is Read-only; api where kea-dhcp6's own key says api;
# else what kea-dhcp6 has always had - the file path with an SSH host, off without". (Q283, F1) Read-only is one reading: a server with no write path for kea-dhcp4 (no setting or `file`, and no
# SSH host) is Read-only as an `off` is, so the two rows that said `api` there say `off`.
DHCP6_TABLE = [
    (None, None, False, "off"),
    (None, None, True, "file"),
    (None, "api", False, "off"),  # Read-only by derivation covers both daemons (Q283, F1)
    (None, "api", True, "api"),
    ("file", None, False, "off"),
    ("file", None, True, "file"),
    ("file", "api", False, "off"),  # File over SSH with no SSH host is Read-only too (Q283, F1)
    ("file", "api", True, "api"),
    ("api", None, False, "off"),
    ("api", None, True, "file"),  # the upgrade world: kea-dhcp4 on Live API, kea-dhcp6 untouched
    ("api", "api", False, "api"),
    ("api", "api", True, "api"),
    ("off", None, False, "off"),
    ("off", None, True, "off"),
    ("off", "api", False, "off"),  # Read-only covers both daemons
    ("off", "api", True, "off"),
]


class TestTheTransportOfKeaDhcp6:
    @pytest.mark.parametrize(("c4", "c6", "ssh", "want"), DHCP6_TABLE)
    def test_the_table(self, c4, c6, ssh, want):
        server = {"id": 1, "name": "s"}
        if c4 is not None:
            server["config_transport"] = c4
        if c6 is not None:
            server["config_transport6"] = c6
        if ssh:
            server["ssh_host"] = "10.0.0.1"
        assert cs._transport(server, "dhcp6") == want
        assert api.declared_transport(server, "dhcp6") == want

    @pytest.mark.parametrize(("c4", "c6", "ssh", "_want"), DHCP6_TABLE)
    def test_a_server_whose_kea_dhcp4_takes_no_change_is_read_only_for_kea_dhcp6_too(self, c4, c6, ssh, _want):
        """(Q283, F1) One definition of Read-only, derived and explicit: wherever a change set writes nothing to kea-dhcp4, it writes nothing to kea-dhcp6, and `server_is_read_only` says so."""
        server = {"id": 1, "name": "s"}
        if c4 is not None:
            server["config_transport"] = c4
        if c6 is not None:
            server["config_transport6"] = c6
        if ssh:
            server["ssh_host"] = "10.0.0.1"
        four = cs._transport(server, "dhcp4")
        assert api.server_is_read_only(server) is (four == "off")
        if four == "off":
            assert cs._transport(server, "dhcp6") == "off" and api.declared_transport(server, "dhcp6") == "off"

    #: (Q283, F1) every place under `jen/` and `plugins/` that reads the `config_transport` key itself, with why it may: anything else asks `declared_transport` or `server_is_read_only`
    READS_THE_KEY = {
        "jen/config.py": 2,  # the parse of `[kea]` and of each `[kea_server_N]` into the server dict
        "jen/services/config_doctor.py": 2,  # the Doctor judges the INI text, before there is a server dict
        "jen/services/kea_api_config.py": 1,  # `declared_transport`: the one reading
        "jen/services/kea_changeset.py": 1,  # a line of the result for a server its operator SET to `off`; it decides no target (`_transport_for_run` does)
        "jen/services/support_bundle.py": 1,  # the bundle prints the key as it is on file
    }

    def test_read_only_is_read_in_one_place_over_the_whole_tree(self):
        import re
        from pathlib import Path

        root = Path(__file__).resolve().parents[1]
        reads = re.compile(r"""\.get\(\s*(?:[\w."']+\s*,\s*)?["']config_transport["']""")
        found = {}
        for top in ("jen", "plugins"):
            for path in sorted((root / top).rglob("*.py")):
                n = len(reads.findall(path.read_text(encoding="utf-8")))
                if n:
                    found[path.relative_to(root).as_posix()] = n
        assert found == self.READS_THE_KEY
        source = (root / "jen/services/kea_api_config.py").read_text(encoding="utf-8")
        body = source.split("def server_is_read_only", 1)[1].split("\ndef ", 1)[0]
        assert 'declared_transport(server, "dhcp4")' in body and "config_transport" not in body.split('"""')[2]
        restore = (root / "jen/routes/servers.py").read_text(encoding="utf-8")
        assert (
            "__api.server_is_read_only(server)"
            in restore.split("def config_history_restore", 1)[1].split("\ndef ", 1)[0]
        )

    @pytest.mark.parametrize(("c4", "c6", "ssh", "_want"), DHCP6_TABLE)
    def test_kea_dhcp4_is_what_it_was_whatever_kea_dhcp6_says(self, c4, c6, ssh, _want):
        server = {"id": 1, "name": "s"}
        if c4 is not None:
            server["config_transport"] = c4
        if ssh:
            server["ssh_host"] = "10.0.0.1"
        alone = cs._transport(server, "dhcp4")
        if c6 is not None:
            server["config_transport6"] = c6
        assert cs._transport(server, "dhcp4") == alone

    @pytest.mark.parametrize("value", ["API", "yes", "file", "off", " ", "true"])
    def test_a_value_that_is_not_exactly_api_is_absent(self, value):
        server = {"id": 1, "ssh_host": "h", "config_transport6": value}
        assert cs._transport(server, "dhcp6") == "file"
        assert cs._transport({"id": 1, "config_transport6": value}, "dhcp6") == "off"

    def test_a_misspelled_server_mode_is_read_only_for_both_daemons(self):
        server = {"id": 1, "ssh_host": "h", "config_transport": "API", "config_transport6": "api"}
        assert cs._transport(server, "dhcp4") == "off" and cs._transport(server, "dhcp6") == "off"

    def test_d2_is_unchanged(self):
        assert (
            cs._transport({"id": 1, "ssh_host": "h", "config_transport": "api", "config_transport6": "api"}, "d2")
            == "file"
        )
        assert cs._transport({"id": 1, "config_transport": "api", "config_transport6": "api"}, "d2") == "off"

    def test_the_twin_fields_of_the_capabilities(self, monkeypatch, probes):
        server = {
            "id": 1,
            "ssh_host": "h",
            "api6_url": "http://h:8006",
            "config_transport": "file",
            "config_transport6": "api",
        }
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: False)
        assert caps.config_inputs6(server) == {} and "config_transport6" not in caps.config_inputs(server)
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: True)
        got = caps.config_inputs6(server)
        assert got["config_transport6"] == "api" and got["config_gate6"] == "", (
            "the stand-in record is fresh and consented"
        )
        probes[pkey("dhcp6", 1)] = {"at": _iso(), "config_api": True}
        assert "have not been allowed yet" in caps.config_inputs6(server)["config_gate6"]
        assert caps.config_inputs6({**server, "api6_url": ""}) == {}, (
            "a server with no kea-dhcp6 address says nothing of kea-dhcp6"
        )
        derived = caps.derive(ssh=True, **caps.config_inputs(server))
        assert derived.config_transport == "file" and derived.config_transport6 == "api" and derived.transport_blocked6


# ── the change set (T7) ───────────────────────────────────────────────────────────────────────────────────────


@pytest.fixture
def quiet(monkeypatch):
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    monkeypatch.setattr("jen.services.investigation_logging.restore_window", lambda server, now=None: "")
    monkeypatch.setattr(cs, "record_outcome", lambda *a, **k: None)
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
    world.install_wait(monkeypatch)


@pytest.fixture
def daemon6(quiet):
    f = StatefulKeaServer(dhcp6_config(), key="Dhcp6")
    f.hang_seconds = 1.2
    f.start()
    yield f
    f.stop()


@pytest.fixture
def daemon4(quiet):
    f = StatefulKeaServer(copy.deepcopy(TWO_SUBNET_DHCP4))
    f.start()
    yield f
    f.stop()


@pytest.fixture
def helper(monkeypatch):
    h = FakeHelper()
    h.configs[(2, "dhcp6")] = {"Dhcp6": dhcp6_config()}
    h.shas[(2, "dhcp6")] = "sha-b6"
    h.responses["test-config"] = {"ok": True}
    h.responses["apply-config"] = {"ok": True, "sha256": "new-b6", "helper_version": 2}
    h.responses["service"] = {"ok": True, "unit": "kea-dhcp6-server", "state": "active"}
    monkeypatch.setattr(host, "helper_call", h.helper_call)
    monkeypatch.setattr(host, "record_helper_status", lambda *a, **k: None)
    monkeypatch.setattr(host, "helper_status", dict)
    return h


def lifetime6(value):
    def mutate(cfg):
        out = copy.deepcopy(cfg)
        out["Dhcp6"]["valid-lifetime"] = value
        return out, "ok"

    return mutate


def api6_server(daemon6, daemon4=None, **extra):
    """A server whose kea-dhcp6 is on Live API: its own `config_transport6`, its own address; its kea-dhcp4 address (if any) is a tripwire. (Q283, F1) The server is not Read-only: kea-dhcp4's own
    write mode is Live API too, which is what lets kea-dhcp6 have one."""
    out = {
        "id": 1,
        "name": "kea-a",
        "api6_url": daemon6.url,
        "config_transport": "api",
        "config_transport6": "api",
        **extra,
    }
    if daemon4 is not None:
        out["api_url"] = daemon4.url
    return out


FILE6_SERVER = {"id": 2, "name": "kea-b", "ssh_host": "10.0.0.2", "config_transport": "file"}


class TestTheChangeSetOverTheApi:
    def test_an_api_target_is_planned_tested_committed_with_no_restart(self, daemon6, daemon4, helper, store):
        result = cs.apply_change("dhcp6", lifetime6(7200), "lifetime", servers=[api6_server(daemon6, daemon4)])
        assert result.status == "ok", result.lines
        assert daemon6.running["valid-lifetime"] == 7200 and daemon6.file == daemon6.running
        assert daemon6.commands == [
            "config-get",
            "config-test",
            "config-hash-get",
            "config-set",
            "config-write",
            "config-get",
        ]
        assert daemon4.commands == [], "kea-dhcp4's address was asked"
        assert helper.calls == [], "nothing touched SSH"
        assert any("over the API, no restart" in text for _k, text in result.lines)

    def test_the_revision_is_a_kea_row_of_kea_dhcp6(self, daemon6, daemon4, helper, store):
        cs.apply_change("dhcp6", lifetime6(7200), "lifetime", servers=[api6_server(daemon6, daemon4)])
        assert [(r["service"], r["hash_kind"], r["source"]) for r in store.rows] == [
            ("dhcp6", "kea", "baseline"),
            ("dhcp6", "kea", "jen"),
        ]

    def test_a_kea_dhcp6_that_does_not_answer_aborts_the_set(self, daemon6, daemon4, helper, store):
        daemon6.stopped = True
        result = cs.apply_change("dhcp6", lifetime6(1), "x", servers=[FILE6_SERVER, api6_server(daemon6, daemon4)])
        assert result.status == "aborted" and "apply-config" not in helper.ops()

    def test_an_unconsented_kea_dhcp6_is_stopped_at_the_plan_with_no_read(
        self, daemon6, daemon4, helper, store, closed
    ):
        result = cs.apply_change("dhcp6", lifetime6(1), "x", servers=[api6_server(daemon6, daemon4)])
        assert result.status == "aborted" and result.last_code == "needs-probe"
        assert daemon6.commands == [] and any("readiness check of kea-dhcp6" in t for _k, t in result.lines)

    def test_kea_dhcp4_consent_is_not_kea_dhcp6s(self, daemon6, daemon4, helper, store, closed):
        """A dhcp4-only record is the real shape of an operator who has used the card of kea-dhcp4 alone."""
        closed[1] = {"at": _iso(), "config_api": True, "consented_at": _iso()}
        result = cs.apply_change("dhcp6", lifetime6(1), "x", servers=[api6_server(daemon6, daemon4)])
        assert result.status == "aborted" and result.last_code == "needs-probe"

    def test_file_first_then_api_goes_live_then_only_the_file_target_restarts(self, daemon6, helper, store):
        order = []
        helper.responses["apply-config"] = lambda s, o, p: (
            order.append("file-write"),
            {"ok": True, "sha256": "new-b6", "helper_version": 2},
        )[1]
        helper.responses["service"] = lambda s, o, p: (
            order.append("restart") if p["action"] == "restart" else None,
            {"ok": True, "unit": "kea-dhcp6-server", "state": "active"},
        )[1]
        daemon6.hooks["config-set"] = lambda f: order.append("api-set")
        daemon6.hooks["config-write"] = lambda f: order.append("api-write")
        result = cs.apply_change("dhcp6", lifetime6(7200), "x", servers=[api6_server(daemon6), FILE6_SERVER])
        assert result.status == "ok", result.lines
        assert order == ["file-write", "api-set", "api-write", "restart"]
        assert helper.ops().count("service") == 1

    def test_the_api_targets_write_failure_reverts_the_file_target(self, daemon6, helper, store):
        daemon6.write_fails = "Unable to open file /etc/kea/kea-dhcp6.conf for writing"
        before = copy.deepcopy(daemon6.running)
        result = cs.apply_change("dhcp6", lifetime6(7200), "x", servers=[api6_server(daemon6), FILE6_SERVER])
        assert result.status == "aborted" and daemon6.running == before
        files = [p for (_sid, op, p) in helper.calls if op == "apply-config"]
        assert len(files) == 2 and files[1]["config"] == helper.configs[(2, "dhcp6")] and files[0]["service"] == "dhcp6"

    def test_the_file_targets_restart_failing_reverts_the_api_target_over_the_api(self, daemon6, helper, store):
        before = copy.deepcopy(daemon6.running)
        helper.responses["service"] = {"ok": False, "error": "systemctl failed", "detail": "unit failed"}
        result = cs.apply_change("dhcp6", lifetime6(7200), "x", servers=[api6_server(daemon6), FILE6_SERVER])
        assert result.last_code == "restart-failed"
        assert daemon6.running == before and daemon6.file == before
        assert [
            r["source"]
            for r in store.rows
            if r["source"] == "rollback" and r["hash_kind"] == "kea" and r["service"] == "dhcp6"
        ] == ["rollback"]

    def test_a_conflict_line_names_two_servers_that_share_a_kea_dhcp6_address(
        self, daemon6, helper, store, monkeypatch
    ):
        a = api6_server(daemon6)
        b = {"id": 3, "name": "kea-c", "api6_url": daemon6.url, "config_transport": "api", "config_transport6": "api"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [a, b])
        result = cs.apply_change("dhcp6", lifetime6(7200), "x", servers=[a, b])
        assert result.status == "aborted" and any(cs.ENDPOINT_NOTE in text for _k, text in result.lines), result.lines

    def test_an_api_server_with_a_dhcp4_gate_that_is_closed_does_not_close_kea_dhcp6(
        self, daemon6, daemon4, helper, store, closed
    ):
        closed["1:dhcp6"] = {"at": _iso(), "config_api": True, "consented_at": _iso()}
        server = api6_server(daemon6, daemon4, config_transport="api")
        assert cs.apply_change("dhcp6", lifetime6(5), "x", servers=[server]).status == "ok"
        assert cs.apply_change("dhcp4", lambda c: (c, "nochange"), "x", servers=[server]).last_code == "needs-probe"


class TestAnUpgradedServerWritesKeaDhcp6OverSsh:
    """The upgrade world: a server whose kea-dhcp4 is on Live API, with an SSH host and NO `config_transport6`, writes kea-dhcp6.conf over SSH exactly as 7.4.0-beta.2 did (this class passes on `25d637bc`'s
    product code too: it pins what must not move)."""

    def test_the_file_path_is_taken_and_kea_dhcp6s_address_is_never_asked(self, daemon6, daemon4, helper, store):
        helper.configs[(1, "dhcp6")] = {"Dhcp6": dhcp6_config()}
        helper.shas[(1, "dhcp6")] = "sha-a6"
        server = {
            "id": 1,
            "name": "kea-a",
            "api_url": daemon4.url,
            "api6_url": daemon6.url,
            "ssh_host": "10.0.0.1",
            "config_transport": "api",
        }
        result = cs.apply_change("dhcp6", lifetime6(7200), "lifetime", servers=[server])
        assert result.status == "ok", result.lines
        assert daemon6.commands == [] and daemon4.commands == []
        writes = [p for (_sid, op, p) in helper.calls if op == "apply-config"]
        assert len(writes) == 1 and writes[0]["service"] == "dhcp6" and writes[0]["path"].endswith("kea-dhcp6.conf")
        assert helper.ops().count("service") == 1 and any(
            "restarted" in t and "over the API" not in t for _k, t in result.lines
        )

    def test_a_file_write_of_kea_dhcp6_is_not_compared_with_a_daemon_it_is_not_on(
        self, daemon6, daemon4, helper, store, monkeypatch
    ):
        """`kea_host.apply_config` asks `api_daemon_differs` only for a daemon whose OWN write mode is the API."""
        asked = []
        monkeypatch.setattr(api, "api_daemon_differs", lambda *a, **k: asked.append(a) or "")
        helper.configs[(1, "dhcp6")] = {"Dhcp6": dhcp6_config()}
        server = {
            "id": 1,
            "name": "kea-a",
            "api_url": daemon4.url,
            "api6_url": daemon6.url,
            "ssh_host": "10.0.0.1",
            "config_transport": "api",
        }
        cs.apply_change("dhcp6", lifetime6(7200), "x", servers=[server])
        assert asked == []
        server["config_transport6"] = "api"
        host.apply_config(server, "dhcp6", {"Dhcp6": dhcp6_config()}, expect_sha256=None)
        assert [a[1] for a in asked] == ["dhcp6"], "a kea-dhcp6 on Live API IS compared before its file is written"


# ── the switch of kea-dhcp6 (T5) ──────────────────────────────────────────────────────────────────────────────


@pytest.fixture
def written(monkeypatch):
    """The settings the switch writes, recorded (`app_config` is the one writer; nothing here touches a file): `(section, key, value)` for a write, `(section, key, None)` for a removal."""
    from jen import config as jconfig

    calls = []
    monkeypatch.setattr(
        jconfig.app_config, "write_value", lambda section, key, value, **k: calls.append((section, key, value))
    )

    def mutate(fn, **k):
        import configparser

        parser = configparser.ConfigParser(interpolation=None)
        parser.add_section("kea_server_7")
        parser.set("kea_server_7", "config_transport6", "api")
        parser.set("kea_server_7", "config_transport", "file")
        fn(parser)
        calls.append(
            ("kea_server_7", "config_transport6", parser.get("kea_server_7", "config_transport6", fallback=None))
        )
        assert parser.get("kea_server_7", "config_transport") == "file", "only kea-dhcp6's key is removed"

    monkeypatch.setattr(jconfig.app_config, "mutate", mutate)
    return calls


class TestTheSwitchOfKeaDhcp6:
    CONSENTS = {"consent_rendering", "confirm_no_include", "consent_unauthenticated"}

    @pytest.fixture
    def fake6(self, monkeypatch, store, refusal):
        f = StatefulKeaServer(dhcp6_config(), key="Dhcp6")
        f.start()
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        world.install_wait(monkeypatch)
        monkeypatch.setattr(host, "guard_kea_write", lambda *a, **k: "")
        yield f
        f.stop()

    @pytest.fixture
    def server6(self, fake6):
        return {
            "id": 7,
            "name": "kea-a",
            "api6_url": fake6.url,
            "api6_user": "",
            "api6_pass": "",
            "api_url": "http://127.0.0.1:9/",
            "config_transport": "api",  # (Q283, F1) not Read-only: a server with no write path for kea-dhcp4 has none for kea-dhcp6
        }

    def test_the_switch_to_live_api_is_the_transaction_of_kea_dhcp4_over_kea_dhcp6(
        self, fake6, server6, closed, written
    ):
        from jen.services import kea_transport_switch as switch

        result = switch.switch(server6, "api", consents=self.CONSENTS, actor="root", service="dhcp6")
        assert result["ok"], result
        assert result["line"].startswith("kea-a (kea-dhcp6): switched to Live API")
        assert fake6.commands.count("config-write") == 1 and fake6.file == fake6.running
        assert written == [("kea_server_7", "config_transport6", "api")]
        record = closed["7:dhcp6"]
        assert record["service"] == "dhcp6" and record["consented_at"] and record["config_api"] is True
        assert 7 not in closed, "kea-dhcp4's record is never written by kea-dhcp6's switch"

    def test_a_switch_that_is_already_there_changes_nothing(self, fake6, server6, closed, written):
        from jen.services import kea_transport_switch as switch

        server6["config_transport6"] = "api"
        result = switch.switch(server6, "api", service="dhcp6")
        assert (
            result["ok"]
            and result.get("unchanged")
            and "kea-a (kea-dhcp6) is already in write mode Live API" in result["line"]
        )
        assert fake6.commands == [] and written == []

    def test_kea_dhcp6_has_no_read_only_of_its_own(self, fake6, server6, closed, written):
        from jen.services import kea_transport_switch as switch

        result = switch.switch(server6, "off", service="dhcp6")
        assert not result["ok"] and "no Read-only of its own" in result["line"]
        assert fake6.commands == [] and written == []

    def test_a_read_only_server_is_read_only_for_both_daemons(self, fake6, server6, closed, written):
        from jen.services import kea_transport_switch as switch

        server6["config_transport"] = "off"
        result = switch.switch(server6, "api", consents=self.CONSENTS, service="dhcp6")
        assert not result["ok"] and "the server is Read-only, which covers kea-dhcp6" in result["line"]
        assert fake6.commands == [] and written == []

    @pytest.mark.parametrize("four", [None, "", "file"])
    def test_a_server_read_only_by_derivation_refuses_a_kea_dhcp6_switch(self, fake6, server6, closed, written, four):
        """(Q283, F1) No `config_transport` (or `file`) and no SSH host: kea-dhcp4's card reads Read-only, and kea-dhcp6 is not switched to Live API beside it."""
        from jen.services import kea_transport_switch as switch

        server6.pop("config_transport", None)
        if four is not None:
            server6["config_transport"] = four
        assert api.declared_transport(server6, "dhcp6") == "off"
        result = switch.switch(server6, "api", consents=self.CONSENTS, service="dhcp6")
        assert not result["ok"] and "the server is Read-only, which covers kea-dhcp6" in result["line"]
        assert fake6.commands == [] and written == []

    def test_a_key_already_on_file_changes_nothing_on_a_server_read_only_by_derivation(self, server6):
        """(Q283, F1) An install that already has `config_transport6 = api` on such a server: kea-dhcp6 reads as Read-only, and nothing rewrites the key."""
        server6.pop("config_transport", None)
        server6["config_transport6"] = "api"
        assert api.server_is_read_only(server6)
        assert cs._transport(server6, "dhcp6") == "off" and server6["config_transport6"] == "api"

    def test_a_missing_consent_is_refused_with_the_field_to_tick_and_nothing_is_written(
        self, fake6, server6, closed, written
    ):
        from jen.services import kea_transport_switch as switch

        result = switch.switch(server6, "api", consents={"consent_rendering"}, service="dhcp6")
        assert (
            not result["ok"] and result.get("needs") == "confirm_no_include" and "kea-a (kea-dhcp6)" in result["line"]
        )
        assert fake6.commands.count("config-write") == 0 and written == []

    def test_back_to_file_needs_an_ssh_host_and_removes_the_key_when_it_has_one(
        self, fake6, server6, closed, written, monkeypatch
    ):
        from jen.services import kea_transport_switch as switch

        server6["config_transport6"] = "api"
        refused = switch.switch(server6, "file", service="dhcp6")
        assert not refused["ok"] and "needs an SSH host" in refused["line"] and written == []
        # with an SSH host and a file the daemon has loaded the key is removed, and nothing else of the section
        server6["ssh_host"] = "10.0.0.9"
        _clock_world(monkeypatch, fake6, world.install_store(monkeypatch), server6, "dhcp6", 23)
        result = switch.switch(server6, "file", service="dhcp6")
        assert result["ok"], result
        assert written == [("kea_server_7", "config_transport6", None)]

    def test_the_setting_is_written_through_the_one_writer(self, written):
        from jen.services import kea_transport_switch as switch

        switch._write_setting({"id": 1}, "dhcp4", "file")
        switch._write_setting({"id": 1}, "dhcp6", "api")
        switch._write_setting({"id": 7}, "dhcp6", "file")
        assert written == [
            ("kea", "config_transport", "file"),
            ("kea", "config_transport6", "api"),
            ("kea_server_7", "config_transport6", None),
        ]


class TestTheKeyIsReadFromTheConfig:
    def _derive(self, text):
        import configparser

        from jen import config as jconfig

        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(text)
        return jconfig.AppConfig.derive_kea_servers(parser, quiet=True)

    def test_it_rides_on_the_server_dicts_and_an_absent_key_is_none(self):
        servers = self._derive(
            "[kea]\napi_url = http://k\nconfig_transport6 = api\n[kea_server_2]\napi_url = http://k2\n"
        )
        assert [s["config_transport6"] for s in servers] == ["api", None]

    def test_it_is_no_identity_key(self):
        from jen import config as jconfig

        assert "config_transport6" not in jconfig.IDENTITY_KEYS


# ── Health, the Doctor and the scheduler (T6) ─────────────────────────────────────────────────────────────────


class TestHealthAndTheDoctorSayKeaDhcp6:
    SERVERS = [
        {
            "id": 1,
            "name": "kea-a",
            "api_url": "http://a",
            "api6_url": "http://a6",
            "config_transport6": "api",
            "ssh_host": "h",
        },
        {"id": 2, "name": "kea-b", "api_url": "http://b", "api6_url": "http://b6", "ssh_host": "h"},
        {"id": 3, "name": "kea-c", "api_url": "http://c", "config_transport": "api", "config_transport6": "api"},
    ]

    def _row(self, monkeypatch, servers, gate="", *, ipv6=True, superadmin=True):
        from types import SimpleNamespace

        from jen.services import health

        monkeypatch.setattr(extensions, "KEA_SERVERS", servers)
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: ipv6)
        monkeypatch.setattr("flask.has_request_context", lambda: True)
        monkeypatch.setattr(
            "flask_login.current_user", SimpleNamespace(is_authenticated=True, is_superadmin=superadmin)
        )
        monkeypatch.setattr(
            api, "probe_gate", lambda server, source="jen", service="dhcp4": gate if service == "dhcp6" else ""
        )
        return health._kea6_write_gate({"unrestricted": True})

    def test_there_is_no_row_while_ipv6_is_off(self, monkeypatch):
        assert self._row(monkeypatch, self.SERVERS, ipv6=False) is None

    def test_open_gates_are_ok_and_only_servers_with_a_kea_dhcp6_address_count(self, monkeypatch):
        c = self._row(monkeypatch, self.SERVERS)
        assert c.id == "kea6_write_gate" and c.status == "ok" and "1 kea-dhcp6 on Live API" in c.detail

    def test_a_closed_gate_warns_with_the_readers_words(self, monkeypatch):
        c = self._row(monkeypatch, self.SERVERS, gate="the daemon's account (_kea) may not write its file")
        assert c.status == "warn" and "kea-a" in c.detail and "_kea" in c.detail and "kea-b" not in c.detail
        c = self._row(
            monkeypatch, self.SERVERS, gate="the daemon's account (_kea) may not write its file", superadmin=False
        )
        assert c.status == "warn" and "_kea" not in c.detail and "a superadmin has read its Write mode card" in c.detail

    def test_no_kea_dhcp6_on_live_api_is_a_skip_and_the_check_is_registered(self, monkeypatch):
        from jen.services import health

        assert self._row(monkeypatch, [self.SERVERS[1]]).status == "skip"
        assert health._CHECK_META["kea6_write_gate"][1] == "kea" and "kea6_write_gate" in health.CHECK_IDS
        ids = list(health._CHECK_META)
        assert ids.index("kea6_write_gate") == ids.index("kea_write_gate") + 1
        assert [fn.__name__ for fn in health._CHECKS].index("_kea6_write_gate") == ids.index("kea6_write_gate")

    def test_the_doctor_names_a_kea_dhcp6_on_live_api_with_no_address_of_its_own(self):
        import configparser

        from jen.services import config_doctor as doctor

        def ids(text):
            parser = configparser.ConfigParser(interpolation=None)
            parser.read_string(text)
            return [f["id"] for f in doctor._check_config_transport(parser)]

        four = "[kea]\napi_url = http://k\nconfig_transport = api\nconfig_transport6 = api\n"
        assert ids(four + "[kea6]\napi_url = http://k6\n") == []
        assert ids(four + "[kea6]\napi_url =\n") == ["config-transport6-api-without-address"], (
            "a present-blank [kea6] api_url is explicit: kea-dhcp6 has no address"
        )
        assert ids(four) == [], "the Control Agent's own address is kea-dhcp6's too"
        # (Q283, F1) Read-only by derivation is named as an `off` is: no setting (or `file`) and no SSH host
        derived = "[kea]\napi_url = http://k\nconfig_transport6 = api\n[kea6]\napi_url = http://k6\n"
        assert ids(derived) == ["config-transport6-under-read-only"]
        assert "config-transport6-under-read-only" in ids(derived.replace("[kea6]", "config_transport = file\n[kea6]"))
        assert ids(derived + "[kea_ssh]\nhost = h\n") == [], (
            "with an SSH host kea-dhcp4 is on the file path: not Read-only"
        )
        assert ids("[kea]\nconfig_transport6 = API\n") == ["config-transport6-unrecognized"]
        assert ids("[kea]\nconfig_transport6 =\n") == []
        assert "config-transport6-under-read-only" in ids(
            "[kea]\napi_url = http://k\nconfig_transport = off\nconfig_transport6 = api\n[kea6]\napi_url = http://k6\n"
        )

    def test_the_hourly_refresh_asks_kea_dhcp6_on_its_own_record_only_while_ipv6_is_on(self, monkeypatch):
        import types

        from jen.services import scheduler

        refreshed = []
        monkeypatch.setattr(extensions, "KEA_SERVERS", self.SERVERS[:2])
        monkeypatch.setattr(
            api, "refresh_probe", lambda server, service="dhcp4": refreshed.append((server["id"], service)) or True
        )
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: True)
        app = types.SimpleNamespace(app_context=lambda: __import__("contextlib").nullcontext())
        scheduler._run_probe_refresh(app)
        assert refreshed == [(1, "dhcp6")], "kea-a's kea-dhcp4 is not on the API; its kea-dhcp6 is"
        refreshed.clear()
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: False)
        scheduler._run_probe_refresh(app)
        assert refreshed == []

    def test_the_support_bundle_prints_kea_dhcp6s_mode_only_while_ipv6_is_on(self, monkeypatch, probes):
        from jen.services import support_bundle

        server = dict(self.SERVERS[0])
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: False)
        off = support_bundle._write_mode_of(server)
        assert not any(k.endswith("6") for k in off), off
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: True)
        on = support_bundle._write_mode_of(server)
        assert on["config_transport6"] == "api" and on["write_mode6"] == "Live API" and "transport_blocked6" in on


class TestTheServersBadgeGainsTheTwinAndIsTheBasesWithout:
    """`templates/_write_mode_badge.html` is the one place the Servers page prints a server's write mode. kea-dhcp6's row appears only for a server the route marked with `transport6`; a server without it
    renders the bytes the macro rendered at 25d637bc (the expected string below is that output, taken from the base's macro)."""

    BASE_OUTPUT = (
        '<tr><td class="stat-label u-d8c022">Write mode</td>\n    <td><a href="/settings/kea#config-card-3" class="badge badge-tone-blue" data-transport="api" title="why">'
        'Live API, unauthenticated, blocked</a>\n        <span class="u-41e804" data-transport-blocked> \u2014 why</span>\n        '
        '<span class="u-41e804" data-transport-refused> \u2014 denied</span></td></tr>'
    )
    S = {
        "server": {"id": 3},
        "transport": "api",
        "transport_word": "Live API",
        "transport_why": "why",
        "transport_blocked": True,
        "transport_unauthenticated": True,
        "transport_refused": "denied",
    }

    def _render(self, s, admin=True):
        import types

        from jinja2 import Environment, FileSystemLoader, StrictUndefined

        class D(dict):
            def __getattr__(self, key):
                try:
                    return self[key]
                except KeyError:
                    raise AttributeError(key) from None

        env = Environment(loader=FileSystemLoader(str(ROOT / "templates")), undefined=StrictUndefined, autoescape=True)
        env.globals["current_user"] = types.SimpleNamespace(is_admin_or_above=admin)
        return env.from_string(
            "{% from '_write_mode_badge.html' import write_mode_badge with context %}{{ write_mode_badge(s) }}"
        ).render(s=D(s))

    #: the keys the route puts on a server it marks with `transport6` (all five together)
    TWIN = {"transport6_blocked": False, "transport6_refused": ""}

    def test_a_server_with_no_twin_renders_the_bases_bytes(self):
        assert self._render(self.S) == self.BASE_OUTPUT
        assert self._render({**self.S, "transport6": None}) == self.BASE_OUTPUT

    def test_a_server_with_a_twin_gets_one_more_row_after_the_first(self):
        out = self._render(
            {**self.S, **self.TWIN, "transport6": "file", "transport6_word": "File over SSH", "transport6_why": "w"}
        )
        assert out.startswith(self.BASE_OUTPUT) and out.count("<tr>") == 2
        row = out[len(self.BASE_OUTPUT) :]
        assert (
            "Write mode (kea-dhcp6)" in row
            and "#config-card-3-dhcp6" in row
            and "File over SSH" in row
            and 'data-transport6="file"' in row
        )

    def test_the_link_to_the_card_is_an_admins_and_a_blocked_gate_says_so(self):
        out = self._render(
            {
                **self.S,
                "transport6": "api",
                "transport6_word": "Live API",
                "transport6_blocked": True,
                "transport6_why": "closed",
                "transport6_refused": "denied",
            },
            admin=False,
        )
        row = out[len(self.BASE_OUTPUT) :]
        assert (
            "href=" not in row
            and "Live API, blocked" in row
            and "data-transport6-blocked" in row
            and "data-transport6-refused" in row
        )


class TestARestoreOverTheApi:
    """(Q282, six layers: restored) A revision of a daemon from Config history is put back over ITS API: the restore is `apply(source="restore")` of that daemon's own section, guarded by the live digest, and over a
    change of the same daemon that is live and unsettled it asks for the settlement first (a pending change of the OTHER daemon does not)."""

    def test_the_old_configuration_is_set_and_written(self, fake, server, store, service):
        old_cfg, old_digest = _plan(server, service)
        old_id = store.record(
            SID, service, old_cfg, old_digest, "an earlier configuration", hash_kind="kea", source="jen"
        )
        changed = _apply(server, service, "a change")[0]
        assert changed["ok"] and fake.running["valid-lifetime"] == 7200
        live, digest = _plan(server, service)
        row = next(r for r in store.rows if r["id"] == old_id)
        restored = api.apply(
            server,
            service,
            json.loads(row["config"]),
            digest,
            f"restore of #{old_id}",
            source="restore",
            before_cfg=live,
        )
        assert restored["ok"], restored
        assert fake.running == old_cfg[KEY[service]], "the earlier configuration is what runs"
        assert fake.file == fake.running
        assert [r["source"] for r in store.rows][-1] == "restore"

    def test_a_live_unsettled_change_of_this_daemon_is_settled_first(self, fake, server, store, service):
        cfg, digest = _plan(server, service)
        cand = _candidate(cfg, service)
        store.record(SID, service, cand, digest, "interrupted", hash_kind="kea", source="pending")
        store.rows[-1]["created_at"] = "2020-01-01 00:00:00"
        store.rows[-1]["age_seconds"] = 3600
        fake.set_running(cand[KEY[service]])
        live, now = _plan(server, service)
        result = api.apply(
            server, service, _candidate(cfg, service, 5), now, "restore", source="restore", before_cfg=live
        )
        assert result["code"] == "unverified" and "settle the unresolved change" in result["detail"]

    def test_a_pending_change_of_the_other_daemon_is_not_in_the_way(self, fake, server, store, service):
        other = "dhcp6" if service == "dhcp4" else "dhcp4"
        store.record(SID, other, {KEY[other]: {"x": 1}}, "d" * 64, "interrupted", hash_kind="kea", source="pending")
        live, digest = _plan(server, service)
        result = api.apply(
            server, service, _candidate(live, service, 5), digest, "restore", source="restore", before_cfg=live
        )
        assert result["ok"], result


class TestTheWriteModeCardOfKeaDhcp6:
    """The card, rendered by the real builder through the real template (`tests/_write_mode_render.py`, no server): with IPv6 off it is the bytes of 25d637bc's card
    (`tests/vectors/q282_write_mode_card_base.html`, rendered by the base's own code; Q289 added one line to it, the hint under the File over SSH panel's discard box); with IPv6 on a server that has a kea-dhcp6 address gets a second block after its own and nothing else moves."""

    GOLDEN = (ROOT / "tests" / "vectors" / "q282_write_mode_card_base.html").read_text(encoding="utf-8")

    @staticmethod
    def servers(six=True):
        from tests import _write_mode_render as wm

        out = [dict(wm.S_FILE), dict(wm.S_API), dict(wm.S_API_NOSSH), dict(wm.S_OFF)]
        if six:
            for s in out[:3]:
                s["api6_url"] = f"http://10.9.9.{s['id']}:8006"
        return out

    @staticmethod
    def probes():
        from tests import _write_mode_render as wm

        return {2: dict(wm.GOOD), 3: dict(wm.GOOD)}

    @staticmethod
    def without_the_blocks(html):
        parts = html.split("\n    <hr>\n")
        return "\n    <hr>\n".join(
            p for p in parts if not p.lstrip().startswith('<div id="config-card-') or "-dhcp6" not in p.lstrip()[:60]
        )

    def test_with_ipv6_off_the_card_is_the_bases_bytes(self, monkeypatch):
        from tests import _write_mode_render as wm

        _cards, html = wm.render(monkeypatch, self.servers(), self.probes())
        assert html == self.GOLDEN

    def test_with_ipv6_on_and_no_kea_dhcp6_address_it_is_the_bases_bytes_too(self, monkeypatch):
        from tests import _write_mode_render as wm

        _cards, html = wm.render(monkeypatch, self.servers(six=False), self.probes(), ipv6=True)
        assert html == self.GOLDEN

    def test_with_ipv6_on_the_blocks_are_added_and_the_rest_does_not_move(self, monkeypatch):
        from tests import _write_mode_render as wm

        cards, html = wm.render(monkeypatch, self.servers(), self.probes(), ipv6=True)
        assert [(c["id"], c["service"]) for c in cards] == [
            (1, "dhcp4"),
            (1, "dhcp6"),
            (2, "dhcp4"),
            (2, "dhcp6"),
            (3, "dhcp4"),
            (3, "dhcp6"),
            (4, "dhcp4"),
        ]
        assert self.without_the_blocks(html) == self.GOLDEN
        for sid in (1, 2, 3):
            assert f'id="config-card-{sid}-dhcp6"' in html and f'data-wm-card="{sid}-dhcp6"' in html

    def test_a_block_has_two_modes_its_own_ids_and_a_hidden_service_in_every_form(self, monkeypatch):
        import re

        from tests import _write_mode_render as wm

        _cards, html = wm.render(monkeypatch, self.servers(), self.probes(), ipv6=True)
        block = html[html.index('id="config-card-2-dhcp6"') :]
        block = block[: block.index('id="config-card-3"')]
        assert "kea-b (kea-dhcp6)" in block
        assert re.findall(r'data-wm-radio="([^"]+)" data-wm-word="([^"]+)"', block) == [
            ("2-dhcp6", "Live API"),
            ("2-dhcp6", "File over SSH"),
        ]
        assert (
            'id="wm-form-2-dhcp6"' in block and 'data-wm-check="2-dhcp6"' in block and 'form="wm-form-2-dhcp6"' in block
        )
        assert 'wm-form-2"' not in block and 'data-wm-check="2"' not in block
        forms = re.findall(r"<form\b.*?</form>", block, re.S)
        assert forms and all('name="service" value="dhcp6"' in f for f in forms if "/install-kea-helper/" not in f), [
            f[:80] for f in forms
        ]
        assert "Jen rewrites kea-dhcp6.conf over SSH" in block and "kea-dhcp4.conf" not in block

    def test_the_mode_of_kea_dhcp6_is_its_own(self, monkeypatch):
        from tests import _write_mode_render as wm

        cards, _html = wm.render(monkeypatch, self.servers(), self.probes(), ipv6=True)
        by = {(c["id"], c["service"]): c for c in cards}
        assert (
            by[(2, "dhcp4")]["transport"] == "api" and by[(2, "dhcp6")]["transport"] == "file"
        )  # kea-dhcp4 on Live API, kea-dhcp6 untouched
        assert by[(3, "dhcp6")]["transport"] == "off" and by[(3, "dhcp6")]["declared"] == "off"

    def test_a_read_only_server_gets_no_radio_in_its_block(self, monkeypatch):
        from tests import _write_mode_render as wm

        servers = self.servers()
        servers[3]["api6_url"] = "http://10.9.9.4:8006"
        cards, html = wm.render(monkeypatch, servers, self.probes(), ipv6=True)
        block = html[html.index('id="config-card-4-dhcp6"') :]
        assert [c["modes"] for c in cards if (c["id"], c["service"]) == (4, "dhcp6")] == [[]]
        assert "data-wm-radio" not in block and "Read-only, which covers kea-dhcp6" in block

    def test_an_admin_gets_the_header_of_the_block_and_no_fact(self, monkeypatch):
        from tests import _write_mode_render as wm

        _cards, html = wm.render(monkeypatch, self.servers(), self.probes(), ipv6=True, superadmin=False)
        block = html[html.index('id="config-card-2-dhcp6"') :]
        block = block[: block.index('id="config-card-3"')]
        assert (
            "kea-b (kea-dhcp6)" in block
            and "<form" not in block
            and "<button" not in block
            and "data-mode-panel" not in block
        )
        assert "A superadmin changes the write mode" in block

    def test_a_fact_of_the_check_is_the_blocks_own(self, monkeypatch):
        from tests import _write_mode_render as wm

        probes = self.probes()
        probes["2:dhcp6"] = dict(
            wm.GOOD, agree=False, agree_at="at Dhcp6.valid-lifetime: the file says 1, the daemon 2", proof="none"
        )
        cards, html = wm.render(monkeypatch, self.servers(), probes, ipv6=True)
        by = {(c["id"], c["service"]): c for c in cards}
        assert by[(2, "dhcp6")]["probe"]["agree"] is False and by[(2, "dhcp4")]["probe"]["agree"] is True
        assert "Dhcp6.valid-lifetime" in html and html.count("Dhcp6.valid-lifetime") == 1, (
            "the fact of kea-dhcp6's check is printed in kea-dhcp6's block only"
        )


class TestARefusedSetIsFollowedByThePreviousConfiguration:
    """(Q282, T11) After a refusal the daemon is not assumed to serve: the previous configuration is sent again and the daemon's own `config-get` proves it. The stand-in refuses what the records of lane S2 show
    refused and holds what they show held (`F6-refused-set-*` in `pass/q282/s2/out/<version>/F-dhcp6.jsonl` and `F-dhcp4.jsonl`): (a) a parser refusal - the old document; (b) a commit refusal - the old document and
    the same hash and NO lease manager; (c) a D2-client refusal - the NEW document and its hash. The previous configuration is accepted at once in every case, and restores everything."""

    LEASE = {"dhcp4": "lease4-get-all", "dhcp6": "lease6-get-all"}

    @pytest.mark.parametrize("how", ["a", "b", "c"])
    def test_the_daemon_serves_again_with_the_old_hash(self, fake, server, store, service, how):
        fake.set_fails = "refused by Kea (case " + how + ")"
        fake.set_fails_how = how
        before = copy.deepcopy(fake.running)
        old_digest = fake.digest()
        result, _c, digest = _apply(server, service)
        assert result["code"] == "set-failed" and not result["ok"] and not result.get("needs_hands")
        assert "refused by Kea" in result["detail"] and result["detail"].endswith(
            "Jen applied the previous configuration again."
        )
        assert fake.running == before and fake.digest() == old_digest == digest
        assert fake.lease_manager is True, "the lease manager is back"
        reply = fake._answer(self.LEASE[service], {})
        assert reply["result"] == 0, reply
        assert fake.commands.count("config-set") == 2, "the change, then the previous configuration"
        assert store.pending(SID, service) is None

    def test_the_stand_in_is_no_more_capable_than_the_records(self, fake, service):
        """(b) leaves no lease manager and (c) holds the new document, until the old one is set: this is what the three cases above are measured against."""
        fake.set_fails = "x"
        fake.set_fails_how = "b"
        new = copy.deepcopy(fake.running)
        new["valid-lifetime"] = 1
        fake._answer("config-set", {KEY[service]: new})
        assert fake._answer(self.LEASE[service], {})["result"] == 1 and fake.running != new
        fake.set_fails_how = "c"
        fake._answer("config-set", {KEY[service]: new})
        assert fake.running == new and fake._answer("config-hash-get", {})["arguments"]["hash"] == fake.digest()

    def test_a_previous_configuration_that_is_refused_too_needs_hands_with_both_digests(
        self, fake, server, store, service
    ):
        fake.set_fails = "refused"
        fake.set_fails_always = True
        fake.set_fails_how = "b"
        result, _c, digest = _apply(server, service)
        assert result["code"] == "unverified" and result["needs_hands"]
        assert "could not be applied again" in result["detail"] and "restart Kea on that host" in result["detail"]
        assert result["before_hash"] == result["after_hash"] == digest
        assert store.pending(SID, service) is not None, "a half-known state keeps its record"

    def test_a_new_document_held_after_the_refusal_and_not_put_back_is_unverified_with_the_new_hash(
        self, fake, server, store, service
    ):
        fake.set_fails = "refused"
        fake.set_fails_always = True
        fake.set_fails_how = "c"
        result, _c, digest = _apply(server, service)
        assert (
            result["code"] == "unverified"
            and result["needs_hands"]
            and result["before_hash"] == digest != result["after_hash"]
        )

    def test_no_answer_at_all_is_noanswer(self, fake, server, store, service):
        fake.set_fails = "fatal"
        fake.set_fails_and_stops = True
        result, _c, _d = _apply(server, service)
        assert result["code"] == "noanswer" and result["needs_hands"] and "restart reloads its file" in result["detail"]

    def test_the_lease_cleanup_sentence_follows_either_outcome(self, fake, server, store, service):
        fake.set_fails = "unable to load leases from files while the lease file cleanup is in progress"
        proved = _apply(server, service)[0]
        assert proved["code"] == "set-failed" and api.LEASE_CLEANUP_SENTENCE in proved["detail"]
        fake.set_fails_always = True
        unproved = _apply(server, service)[0]
        assert unproved["needs_hands"] and api.LEASE_CLEANUP_SENTENCE in unproved["detail"]

    def test_without_the_previous_configuration_it_is_the_old_question(self, fake, server, service):
        fake.set_fails = "refused"
        digest = fake.digest()
        reply = {"result": 1, "text": "refused"}
        assert api._after_a_set_failure(server, service, digest, reply)["code"] == "set-failed"
        fake.stopped = True
        assert api._after_a_set_failure(server, service, digest, reply)["code"] == "noanswer"


class TestOnlyAnAnswerToAConfigSetIsAProof:
    """(Q283, D2; the pass on 7.4.0-beta.3: R1 = C7 = C2, C3, C4) A `config-set` that got no answer is sent again, the same document, up to `SET_ATTEMPTS`; the first reply Kea MADE is the answer; no
    answer at all is `needs_hands`. A digest, a canonical compare or `_carries` never stands in for an answer to a `config-set`: after a refusal of kind (b) the daemon shows the previous document and its
    digest with NO lease manager, and after one of kind (c) it shows the candidate, so each of those reads the same whether a set arrived or not. The stand-in is the one of T11, no more capable."""

    LEASE = {"dhcp4": "lease4-get-all", "dhcp6": "lease6-get-all"}

    def _refuses(self, fake, how):
        fake.set_fails = "refused by Kea (case " + how + ")"
        fake.set_fails_how = how

    def test_r1_an_undo_kea_never_received_is_not_proved(self, fake, server, store, service):
        # the forward set is refused (b): the old document, the old digest, no lease manager. The undo never arrives. `config-get` equals the previous configuration all the same
        self._refuses(fake, "b")

        def drop_every_set_after_the_first(f):
            if f.commands.count("config-set") >= 2:
                f.hang["config-set"] = "before"

        fake.hooks["config-set"] = drop_every_set_after_the_first
        before = copy.deepcopy(fake.running)
        result, _c, digest = _apply(server, service)
        assert fake.running == before and fake.digest() == digest, "the daemon shows the previous configuration"
        assert fake.lease_manager is False and fake._answer(self.LEASE[service], {})["result"] == 1, "and serves nobody"
        assert result["needs_hands"] and result["code"] != "set-failed", result
        assert "could not be applied again" in result["detail"] and "restart Kea on that host" in result["detail"]
        assert fake.commands.count("config-set") == 1 + api.SET_ATTEMPTS, "the change, then the undo sent three times"
        assert store.pending(SID, service) is not None

    def test_r1_an_undo_whose_reply_was_lost_once_is_proved_by_the_answer_to_the_second(
        self, fake, server, store, service
    ):
        self._refuses(fake, "b")
        fake.hang = _TheNthHangs(
            fake, "config-set", 2, "after"
        )  # the change is #1; the undo is #2: Kea applies it and its reply is lost
        result, _c, digest = _apply(server, service)
        assert result["code"] == "set-failed" and not result.get("needs_hands"), result
        assert fake.lease_manager is True and fake.digest() == digest and fake.commands.count("config-set") == 3

    def test_r1_the_undo_after_a_refused_write_is_held_to_the_same_rule(self, fake, server, store, service):
        fake.write_fails = "denied"

        def drop_the_undo(f):
            if f.commands.count("config-set") >= 2:
                f.hang["config-set"] = "before"

        fake.hooks["config-set"] = drop_the_undo
        result, _c, _d = _apply(server, service)
        assert result["code"] == "write-failed" and result["needs_hands"], result
        assert fake.running["valid-lifetime"] == 7200, "the daemon still runs the change"

    def test_c3_a_refused_set_whose_reply_never_comes_is_not_a_set_failed(self, fake, server, store, service):
        # (b) applied-and-refused each time, every reply lost: the daemon "still runs the previous configuration" and has no lease manager
        self._refuses(fake, "b")
        fake.set_fails_always = True
        fake.hang = {"config-set": "after"}
        result, _c, digest = _apply(server, service)
        assert fake.digest() == digest and fake.lease_manager is False
        assert result["code"] == "noanswer" and result["needs_hands"] and not result["ok"], result
        assert result["before_hash"] == result["after_hash"] == digest
        assert fake.commands.count("config-set") == api.SET_ATTEMPTS and "config-write" not in fake.commands
        assert store.pending(SID, service) is not None, "a half-known state keeps its record"

    def test_c3_a_refused_set_whose_first_reply_was_lost_is_answered_by_the_second_and_undone(
        self, fake, server, store, service
    ):
        self._refuses(fake, "b")
        _hang_once(fake, "config-set", "after")
        result, _c, digest = _apply(server, service)
        assert result["code"] == "set-failed" and not result.get("needs_hands"), result
        assert result["detail"].endswith("Jen applied the previous configuration again.")
        assert fake.lease_manager is True and fake.digest() == digest
        assert fake.commands.count("config-set") == 3, (
            "the change twice (one reply lost), then the previous configuration"
        )
        assert store.pending(SID, service) is None

    def test_c4_a_refused_set_that_left_the_new_document_is_never_carried(self, fake, server, store, service):
        # (c) the candidate is held although every set was refused, every reply lost: `_carries` of the candidate is true and proves nothing
        self._refuses(fake, "c")
        fake.hang = {"config-set": "after"}
        result, _c, digest = _apply(server, service)
        assert fake.running["valid-lifetime"] == 7200, "the daemon shows the change"
        # (Q284, S1) it was `noanswer` after every attempt: the digest moved after the first, so the first is the only one
        assert not result["ok"] and result["code"] == "unverified" and result["needs_hands"], result
        # (Q285, HJ) the candidate went out once; the daemon shows it, so it is sent the document it shows, and no reply to those came back either
        assert fake.commands.count("config-set") == 1 + api.SET_ATTEMPTS
        assert result["before_hash"] == digest != result["after_hash"]
        assert "config-write" not in fake.commands, "nothing was written to the file"
        assert store.pending(SID, service) is not None

    def test_c4_with_the_first_reply_lost_the_set_of_what_the_daemon_shows_is_refused_and_it_is_undone(
        self, fake, server, store, service
    ):
        """(Q283) `..._the_second_answer_is_the_refusal_and_it_is_undone`; (Q284, S1) no second set of the candidate over a digest that moved, and the refusal reached the settlement only.
        (Q285, HJ) The daemon holds a document it refused; it shows the change and nothing else, so it is sent the document it shows in this request, Kea's answer is the refusal, and the
        previous configuration is put back: the change set sees a refused change, never a server left with the change while the others were rolled back."""
        self._refuses(fake, "c")
        _hang_once(fake, "config-set", "after")
        before = copy.deepcopy(fake.running)
        result, _c, digest = _apply(server, service)
        assert result["code"] == "set-failed" and not result.get("needs_hands"), result
        assert fake.running == before and fake.digest() == digest and "config-write" not in fake.commands

    def test_a_set_that_is_answered_is_sent_once(self, fake, server, service):
        result, _c, _d = _apply(server, service)
        assert result["ok"] and fake.commands.count("config-set") == 1

    def test_the_sentence_of_a_set_never_answered_says_both_digests_and_claims_nothing(self, fake, server, service):
        fake.hang = {"config-set": "before"}
        result, _c, digest = _apply(server, service)
        assert f"({api.SET_ATTEMPTS} attempts)" in result["detail"] and digest in result["detail"]
        assert "still runs the previous configuration" not in result["detail"]

    def test_one_function_sends_config_set_and_nothing_stands_in_for_its_answer(self):
        import ast
        import pathlib

        root = pathlib.Path(__file__).resolve().parent.parent
        senders = []
        for base in ("jen", "plugins"):
            for path in sorted((root / base).rglob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
                    for node in ast.walk(fn):
                        if isinstance(node, ast.Call) and any(
                            isinstance(a, ast.Constant) and a.value == "config-set" for a in node.args
                        ):
                            senders.append((path.relative_to(root).as_posix(), fn.name))
        assert senders == [("jen/services/kea_api_config.py", "_set_until_answered")]
        src = (root / "jen/services/kea_api_config.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        by = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}

        def calls(fn):
            return {
                getattr(n.func, "id", getattr(n.func, "attr", None))
                for n in ast.walk(by[fn])
                if isinstance(n, ast.Call)
            }

        # the function that follows a set with no answer compares nothing: no `_carries`, no `_canonical`
        assert not calls("_after_a_set_without_an_answer") & {"_carries", "_canonical", "_result"}
        # the undo reads `_ok` of the set's own reply before it reads anything else
        undo = ast.get_source_segment(src, by["_undo"])
        assert undo.index("if not _ok(reply):") < undo.index("_get_again(server, service)")
        # (Q284, S1) the undo is sent over the digest it has just read (or the one before the change)
        assert (
            "if not _answered(" not in undo
            and "_set_until_answered(server, service, before_cfg, _hash_again(server, service)" in undo
        )


class TestASettlementAsksTheDaemonItSettles:
    """(Q283, lane S) The settlement of a pending row holds to the one proof rule, for kea-dhcp6 as for kea-dhcp4 and by the same code: it sends the daemon OF THE ROW a `config-set` (of the configuration
    the daemon shows, whether that is the one before the change or one that carries it) and closes the row on Kea's answer only. The other daemon of the server is asked nothing."""

    LEASE = {"dhcp4": "lease4-get-all", "dhcp6": "lease6-get-all"}

    def _left_by_no_answer(self, fake, server, service, how=None, when="after"):
        if how:
            fake.set_fails, fake.set_fails_how = f"refused by Kea (case {how})", how
        fake.hang = {"config-set": when}
        result, cfg, digest = _apply(server, service)
        # (Q284, S1) a daemon that shows another digest after the first attempt gets no second one (`unverified`); one that shows the same digest is sent every attempt (`noanswer`)
        left = "noanswer" if fake.digest() == digest else "unverified"
        assert result["code"] == left and result["needs_hands"], result
        fake.hang = {}
        fake.commands.clear()
        return cfg, digest

    def test_b_the_daemon_is_given_its_own_configuration_and_serves_again(self, fake, stranger, server, store, service):
        _cfg, digest = self._left_by_no_answer(fake, server, service, "b")
        assert fake.digest() == digest and fake._answer(self.LEASE[service], {})["result"] == 1, "it serves nobody"
        assert api.pending_block(server, service) == ""
        assert fake.commands.count("config-set") == 1 and "config-write" not in fake.commands
        assert fake._answer(self.LEASE[service], {})["result"] == 0 and store.rows == [] and fake.digest() == digest
        assert stranger.commands == []

    def test_c_a_refused_document_is_not_written_and_the_restore_is_the_way_out(
        self, fake, stranger, server, store, service
    ):
        cfg, digest = self._left_by_no_answer(fake, server, service, "c")
        file_before = copy.deepcopy(fake.file)
        lines, settled = api.settle_pending(server, service)
        assert settled is False and f"kea-{service} on kea-a refused the change its configuration shows" in lines[0], (
            lines
        )
        assert "restore the revision you want from Config history" in lines[0]
        assert (
            "config-write" not in fake.commands and fake.file == file_before and store.pending(SID, service) is not None
        )
        live, now = _plan(server, service)
        out = api.apply(server, service, copy.deepcopy(cfg), now, "restore", source="restore", before_cfg=live)
        assert out["ok"], out
        assert fake.running == cfg[KEY[service]] and fake.digest() == digest
        assert sorted(r["source"] for r in store.rows) == ["damaged", "restore"] and stranger.commands == []

    def test_a_change_that_landed_is_written_and_one_that_never_arrived_is_removed(self, fake, server, store, service):
        self._left_by_no_answer(fake, server, service)
        assert api.pending_block(server, service) == ""
        assert fake.file == fake.running and fake.running["valid-lifetime"] == 7200
        assert [r["source"] for r in store.rows] == ["jen"]
        store.rows.clear()
        fake.running["valid-lifetime"] = 100  # (the next candidate differs from what runs)
        fake.file = copy.deepcopy(fake.running)
        self._left_by_no_answer(fake, server, service, when="before")
        assert api.pending_block(server, service) == ""
        assert store.rows == [] and fake.commands.count("config-set") == 1 and "config-write" not in fake.commands

    def test_a_daemon_no_longer_on_live_api_gets_no_set(self, fake, server, store, service):
        """Each daemon has its own write mode: kea-dhcp6 back on the file path (`config_transport6` no longer `api`), or the server Read-only, which covers both."""
        self._left_by_no_answer(fake, server, service, when="before")
        modes = [{"config_transport": "off"}]
        modes.append({"config_transport6": ""} if service == "dhcp6" else {"config_transport": "file", "ssh_host": "h"})
        for mode in modes:
            there = dict(server, **mode)
            fake.commands.clear()
            lines, settled = api.settle_pending(there, service)
            assert settled is False and f"kea-{service} on kea-a is no longer in write mode Live API" in lines[0], lines
            assert "config-set" not in fake.commands and store.pending(SID, service) is not None
            assert lines[0].endswith(f"switch kea-{service} on kea-a back to Live API on the Write mode card")
        # the switch of THIS daemon back to Live API settles its row: the settlement reads the mode the switch is going to
        assert api.pending_block(dict(server, **modes[-1]), service, switching_to="api") == ""
        assert fake.commands.count("config-set") == 1 and store.rows == []
        if service == "dhcp4":
            self._left_by_no_answer(fake, server, service, when="before")
            # kea-dhcp6's own mode is not kea-dhcp4's: the row of kea-dhcp4 is settled whatever `config_transport6` says
            assert api.pending_block(dict(server, config_transport6=""), service) == ""


class TestTheServerIdOfKeaDhcp6IsNotChangedOverTheApi:
    """(Q282, T11, FACTS F14) `config-get` upper-cases a `server-id` identifier, shows a persisted one as `""`, and SENDING an identifier replaces the persisted DUID. Until the default has been measured the API path
    does not change the key: a kea-dhcp6 candidate whose `server-id` differs from the daemon's own is refused before anything is sent; absent on both sides is equal; kea-dhcp4 has no such key."""

    def _guard(self, running, candidate, service="dhcp6"):
        return api._api_only_guard(service, {KEY[service]: running}, {KEY[service]: candidate})

    def test_a_different_server_id_is_refused_with_its_own_sentence(self):
        a = {"server-id": {"type": "EN", "persist": True, "enterprise-id": 0, "identifier": ""}}
        b = {"server-id": {"type": "EN", "persist": True, "enterprise-id": 0, "identifier": "0102030405060708"}}
        assert (
            self._guard(a, b)
            == api.SERVER_ID_SENTENCE
            == "a change to kea-dhcp6's server-id goes through the file path"
        )
        assert self._guard(a, {}) == api.SERVER_ID_SENTENCE and self._guard({}, a) == api.SERVER_ID_SENTENCE

    def test_the_daemons_own_answer_sent_back_and_a_key_absent_on_both_sides_pass(self):
        a = {
            "server-id": {"type": "LL", "htype": 1, "identifier": "02AAA0000654", "persist": False},
            "valid-lifetime": 1,
        }
        assert self._guard(a, dict(copy.deepcopy(a), **{"valid-lifetime": 2})) == ""
        assert self._guard({"valid-lifetime": 1}, {"valid-lifetime": 2}) == ""

    def test_kea_dhcp4_is_not_asked(self):
        assert self._guard({"server-id": 1}, {"server-id": 2}, "dhcp4") == ""

    def test_the_identifier_in_another_case_and_the_keys_the_daemon_writes_out_are_the_same_server_id(self):
        """(Q283, R4; the pass on 7.4.0-beta.3, reader R, kea-dhcp6 3.0.5) The daemon answers the identifier in CAPITALS with `enterprise-id` and `time` written out; the file a person wrote says it in
        lower case without them. That is the server-id the daemon holds, read as the proof reads it (`_walk`), and a revision of that file is not refused."""
        running = {
            "server-id": {
                "type": "LL",
                "htype": 1,
                "identifier": "0A0B0C0D0E0F",
                "persist": False,
                "enterprise-id": 0,
                "time": 0,
            }
        }
        file = {"server-id": {"type": "LL", "htype": 1, "identifier": "0a0b0c0d0e0f", "persist": False}}
        assert self._guard(running, file) == ""

    def test_a_server_id_that_differs_in_more_than_case_is_still_refused(self):
        running = {
            "server-id": {
                "type": "LL",
                "htype": 1,
                "identifier": "0A0B0C0D0E0F",
                "persist": False,
                "enterprise-id": 0,
                "time": 0,
            }
        }

        def said(**change):
            out = {"type": "LL", "htype": 1, "identifier": "0a0b0c0d0e0f", "persist": False, **change}
            return {"server-id": {k: v for k, v in out.items() if v is not None}}

        assert self._guard(running, said(identifier="0a0b0c0d0e10")) == api.SERVER_ID_SENTENCE
        assert self._guard(running, said(type="LLT")) == api.SERVER_ID_SENTENCE
        assert self._guard(running, said(persist=True)) == api.SERVER_ID_SENTENCE
        assert self._guard(running, said(time=5)) == api.SERVER_ID_SENTENCE
        assert self._guard(running, said(identifier=None)) == api.SERVER_ID_SENTENCE, (
            "an identifier left unsaid is a change"
        )
        assert self._guard(running, said(htype=None)) == api.SERVER_ID_SENTENCE
        moved = copy.deepcopy(running)
        moved["server-id"]["time"] = 7
        assert self._guard(moved, said()) == api.SERVER_ID_SENTENCE, (
            "a written-out key is allowed unsaid only at its default"
        )
        assert self._guard(running, said(extra=1)) == api.SERVER_ID_SENTENCE

    def test_apply_sends_nothing_for_a_changed_server_id(self, fake, server, service):
        if service != "dhcp6":
            pytest.skip("kea-dhcp6 only")
        fake.set_running(
            {**fake.running, "server-id": {"type": "LL", "htype": 1, "identifier": "000102030405", "persist": False}}
        )
        cfg, digest = _plan(server, "dhcp6")
        cand = _candidate(cfg, "dhcp6")
        cand["Dhcp6"]["server-id"] = {"type": "LL", "htype": 1, "identifier": "FFFFFFFFFFFF", "persist": False}
        fake.commands.clear()
        result = api.apply(server, "dhcp6", cand, digest, "x", before_cfg=cfg)
        assert result["code"] == "guard" and result["detail"] == api.SERVER_ID_SENTENCE and fake.commands == []

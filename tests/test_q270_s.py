"""
tests/test_q270_s.py
────────────────────
Q270 lane S - a restart that did not hold, and a Kea server that hangs.

    TestARestartIsHeld            BS1   a restart is ok only when the unit is still active 1, 2 and 3 s after it returned
    TestTheNextRestartWaits       BS1   a restart that did not hold has used the unit's start limit: the next one waits a whole window
    TestAChangeSetThatDidNotHold  BS1   the change set ends rolled back, every target put back and restarted
    TestAProcessThatJustStarted   BS17  an empty record is the start of this process
    TestTheWaitedSentence         BS18  one sentence, one function, every caller
    TestAHungPrimary              BS4   one probe round per call, against a REAL socket that accepts and never answers
    TestPassiveBackupRests        BS14  passive-backup and backup are resting states
    TestTheKeaPairWording         BS37  the two sentences read as English

Pure: `py -m pytest --noconftest tests/test_q270_s.py` runs it with no database.
"""

import copy
import socket
import threading
import time
from pathlib import Path

import pytest

from jen import extensions
from jen.services import kea, kea_host
from jen.services import kea_changeset as cs
from tests._kea_host_fakes import FakeHelper

ROOT = Path(__file__).resolve().parent.parent

SERVER = {"id": 1, "name": "kea-a", "ssh_host": "10.0.0.2"}
SERVER_A = {"id": 1, "name": "kea-a", "ssh_host": "10.0.0.1"}
SERVER_B = {"id": 2, "name": "kea-b", "ssh_host": "10.0.0.2"}


@pytest.fixture
def clocked(monkeypatch):
    """A clock this test owns, a sleep that only moves it, and the pacing record empty and the process old. Yields (clock, sleeps)."""
    clock, sleeps = [1000.0], []

    def sleep(seconds):
        sleeps.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(kea_host, "_clock", lambda: clock[0])
    monkeypatch.setattr(kea_host, "_sleep", sleep)
    monkeypatch.setattr(kea_host, "_process_started", -1.0e9)
    kea_host._restart_times.clear()
    yield clock, sleeps
    kea_host._restart_times.clear()


def _unit(answers, log=None, via="helper"):
    """A `_service_action` whose `status` answers come from `answers` (a list, the last one repeating); a restart is ok."""
    seen = {"n": 0}

    def act(server, service, action):
        if log is not None:
            log.append(action)
        if action == "restart":
            return {"ok": True, "code": "ok", "unit": "kea-dhcp4-server", "state": "active", "via": via}
        a = answers[min(seen["n"], len(answers) - 1)]
        seen["n"] += 1
        if isinstance(a, Exception):
            raise a
        return a

    return act


ACTIVE = {"ok": True, "code": "ok", "unit": "kea-dhcp4-server", "state": "active", "via": "helper"}


def failed(state="failed"):
    return {"ok": True, "code": "ok", "unit": "kea-dhcp4-server", "state": state, "via": "helper"}


class TestARestartIsHeld:
    def test_the_checks_are_one_two_and_three_seconds(self):
        assert kea_host.RESTART_HOLD_CHECKS == (1.0, 2.0, 3.0)

    def test_a_unit_that_stays_active_is_ok(self, clocked, monkeypatch):
        clock, sleeps = clocked
        log = []
        monkeypatch.setattr(kea_host, "_service_action", _unit([ACTIVE], log))
        answer = kea_host.service_action(SERVER, "dhcp4", "restart")
        assert answer["ok"] is True and "not_held" not in answer and "hold_unknown" not in answer
        assert log == ["restart", "status", "status", "status"]
        assert sleeps == [1.0, 1.0, 1.0] and clock[0] == pytest.approx(
            1003.0
        )  # the checks are 1, 2 and 3 s after the restart returned

    def test_a_unit_that_is_not_active_at_the_second_check_did_not_hold(self, clocked, monkeypatch):
        clock, sleeps = clocked
        log = []
        monkeypatch.setattr(kea_host, "_service_action", _unit([ACTIVE, failed("activating")], log))
        answer = kea_host.service_action(SERVER, "dhcp4", "restart")
        assert answer == {
            "ok": False,
            "code": "error",
            "detail": "kea-dhcp4-server did not stay running after the restart (systemd says: activating)",
            "via": "helper",
            "not_held": True,
            # (Q288, LW) what systemd said, and whether a process of the daemon runs outside its unit
            "state": "activating",
            "outside_unit": False,
        }
        assert log == ["restart", "status", "status"], "a state that is not active ends the checks at once"
        assert sleeps == [1.0, 1.0]

    def test_a_status_that_could_not_be_asked_keeps_the_restart_and_says_so(self, clocked, monkeypatch, caplog):
        unaskable = {"ok": False, "code": "error", "detail": "timed out", "via": "helper"}
        monkeypatch.setattr(kea_host, "_service_action", _unit([ACTIVE, unaskable]))
        with caplog.at_level("WARNING"):
            answer = kea_host.service_action(SERVER, "dhcp4", "restart")
        assert answer["ok"] is True and answer["hold_unknown"] is True and "not_held" not in answer
        assert sum("could not ask whether" in r.getMessage() for r in caplog.records) == 1

    def test_a_status_that_raised_is_a_status_that_could_not_be_asked(self, clocked, monkeypatch):
        monkeypatch.setattr(kea_host, "_service_action", _unit([EOFError("channel closed")]))
        answer = kea_host.service_action(SERVER, "dhcp4", "restart")
        assert answer["ok"] is True and answer["hold_unknown"] is True

    def test_a_restart_on_the_legacy_path_is_not_checked_at_all(self, clocked, monkeypatch):
        """The legacy sudoers line Jen documents grants `systemctl restart` and no `status`: the question would be refused on such a host, and a refusal read as
        "not active" would roll back every good change there. So no status is asked after a legacy restart, whatever it would answer."""
        _clock, sleeps = clocked
        log = []
        refused = {"ok": False, "code": "error", "detail": "sudo: a password is required", "via": "legacy"}
        monkeypatch.setattr(kea_host, "_service_action", _unit([refused], log, via="legacy"))
        answer = kea_host.service_action(SERVER, "dhcp4", "restart")
        assert answer["ok"] is True and "not_held" not in answer and "hold_unknown" not in answer
        assert log == ["restart"] and sleeps == []

    def test_a_status_answered_by_the_legacy_path_after_a_helper_restart_is_not_known(self, clocked, monkeypatch):
        refused = {"ok": False, "code": "error", "detail": "sudo: a password is required", "via": "legacy"}
        monkeypatch.setattr(kea_host, "_service_action", _unit([refused]))
        answer = kea_host.service_action(SERVER, "dhcp4", "restart")
        assert answer["ok"] is True and answer["hold_unknown"] is True and "not_held" not in answer

    def test_only_a_restart_is_held(self, clocked, monkeypatch):
        _clock, sleeps = clocked
        log = []
        monkeypatch.setattr(kea_host, "_service_action", _unit([ACTIVE], log))
        for action in ("status", "enable", "disable"):
            kea_host.service_action(SERVER, "dhcp4", action)
        assert sleeps == [] and log == ["status", "enable", "disable"]

    def test_a_restart_that_failed_is_not_asked_about(self, clocked, monkeypatch):
        log = []

        def act(server, service, action):
            log.append(action)
            return {"ok": False, "code": "error", "detail": "x", "via": "helper"}

        monkeypatch.setattr(kea_host, "_service_action", act)
        answer = kea_host.service_action(SERVER, "dhcp4", "restart")
        assert answer["ok"] is False and "not_held" not in answer and log == ["restart"]


class TestTheNextRestartWaits:
    def test_a_restart_that_did_not_hold_makes_the_next_wait_a_whole_window(self, clocked, monkeypatch):
        clock, sleeps = clocked
        monkeypatch.setattr(kea_host, "_service_action", _unit([failed()]))
        assert kea_host.service_action(SERVER, "dhcp4", "restart")["not_held"] is True
        read_at = clock[0]
        sleeps.clear()
        monkeypatch.setattr(kea_host, "_service_action", _unit([ACTIVE]))
        answer = kea_host.service_action(SERVER, "dhcp4", "restart")
        assert answer["ok"] is True
        assert answer["waited"] == pytest.approx(kea_host.RESTART_WINDOW)
        assert sleeps[0] == pytest.approx(kea_host.RESTART_WINDOW)
        assert clock[0] - read_at >= kea_host.RESTART_WINDOW

    def test_the_count_is_that_servers_and_that_daemons(self, clocked, monkeypatch):
        _clock, sleeps = clocked
        monkeypatch.setattr(kea_host, "_service_action", _unit([failed()]))
        kea_host.service_action(SERVER, "dhcp4", "restart")
        sleeps.clear()
        monkeypatch.setattr(kea_host, "_service_action", _unit([ACTIVE]))
        kea_host.service_action({"id": 2, "name": "kea-b"}, "dhcp4", "restart")
        kea_host.service_action(SERVER, "dhcp6", "restart")
        assert sleeps == [1.0, 1.0, 1.0, 1.0, 1.0, 1.0], "only the holds of the two restarts: neither of them waited"

    def test_a_restart_that_held_does_not_make_the_next_wait(self, clocked, monkeypatch):
        _clock, sleeps = clocked
        monkeypatch.setattr(kea_host, "_service_action", _unit([ACTIVE]))
        kea_host.service_action(SERVER, "dhcp4", "restart")
        answer = kea_host.service_action(SERVER, "dhcp4", "restart")
        assert "waited" not in answer


@pytest.fixture
def world(monkeypatch, clocked, request):
    """The change set over a FakeHelper (the stand-in of tests/test_kea_changeset.py), with the pacing clock of `clocked`. The change set reads Jen's own settings: it needs the suite's database."""
    if request.config.getoption("noconftest", default=False):
        pytest.skip("the change set needs the suite's database fixtures (run on the test machine)")
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    f = FakeHelper()
    for sid in (1, 2):
        f.configs[(sid, "dhcp4")] = {"Dhcp4": {"subnet4": [{"id": 1}]}}
        f.shas[(sid, "dhcp4")] = f"sha-{sid}"
    monkeypatch.setattr(kea_host, "helper_call", f.helper_call)
    monkeypatch.setattr(kea_host, "record_helper_status", lambda *a, **k: None)
    monkeypatch.setattr(kea_host, "helper_status", dict)
    monkeypatch.setattr("jen.services.config_revisions.latest", lambda *a, **k: None)
    monkeypatch.setattr("jen.services.config_revisions.record", lambda *a, **k: None)
    monkeypatch.setattr(cs, "record_outcome", lambda *a, **k: None)
    monkeypatch.setattr(
        cs, "_wait_for_ha", lambda t, service, lines: None
    )  # the HA settle has its own tests; here no api is configured
    f.responses["test-config"] = {"ok": True}
    f.responses["apply-config"] = {"ok": True, "sha256": "new", "helper_version": 2}
    return f


def _add_pool(cfg):
    c = copy.deepcopy(cfg)
    c["Dhcp4"]["subnet4"][0].setdefault("pools", []).append({"pool": "10.0.0.10 - 10.0.0.20"})
    return c, "ok"


class TestAChangeSetThatDidNotHold:
    def test_a_restart_that_does_not_hold_rolls_every_target_back_and_restarts_it(self, world, clocked):
        clock, sleeps = clocked
        states = {"b_restarts": 0}

        def service(server, op, payload):
            if payload["action"] == "restart" and server["id"] == 2:
                states["b_restarts"] += 1
            # server 2 is `failed` after its FIRST restart (the new config), and active after the rollback's
            if payload["action"] == "status" and server["id"] == 2 and states["b_restarts"] == 1:
                return {"ok": True, "unit": "kea-dhcp4-server", "state": "failed"}
            return {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}

        world.responses["service"] = service
        result = cs.apply_change("dhcp4", _add_pool, "test change", servers=[SERVER_A, SERVER_B])

        assert result.status == "rolled_back", result.lines
        assert result.last_code == "restart-failed" and result.restart_failures == ["kea-b"]
        applies = [sid for (sid, op, _p) in world.calls if op == "apply-config"]
        assert applies == [1, 2, 2, 1]
        restarts = [sid for (sid, op, p) in world.calls if op == "service" and p["action"] == "restart"]
        assert restarts == [1, 2, 2, 1], "both servers are restarted on the new config and again on the old one"
        text = " | ".join(t for _k, t in result.lines)
        assert "did not stay running after the restart" in text
        assert any(s == pytest.approx(kea_host.RESTART_WINDOW) for s in sleeps), (
            "the rollback's restart of the failed unit waited the window"
        )

    def test_a_hold_that_could_not_be_asked_is_one_warning_line(self, world, clocked):
        def service(server, op, payload):
            if payload["action"] == "status":
                return {"ok": False, "error": "systemctl", "detail": "timed out"}
            return {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}

        world.responses["service"] = service
        result = cs.apply_change("dhcp4", _add_pool, "test change", servers=[SERVER_A, SERVER_B])
        assert result.status == "ok", result.lines
        asked = [t for _k, t in result.lines if "Jen could not ask whether Kea stayed running after the restart" in t]
        assert len(asked) == 2 and asked[0].startswith("⚠️ kea-a: ")


class TestAProcessThatJustStarted:
    def _start(self, monkeypatch, clock, at):
        monkeypatch.setattr(kea_host, "_process_started", at)
        monkeypatch.setattr(kea_host, "RESTART_HOLD_CHECKS", ())
        monkeypatch.setattr(kea_host, "_service_action", _unit([ACTIVE]))

    def test_a_restart_one_second_after_the_process_started_waits_about_ten(self, clocked, monkeypatch):
        clock, sleeps = clocked
        self._start(monkeypatch, clock, clock[0] - 1.0)
        answer = kea_host.service_action(SERVER, "dhcp4", "restart")
        assert answer["waited"] == pytest.approx(10.0)
        assert sleeps == [pytest.approx(10.0)]

    def test_a_restart_twelve_seconds_after_does_not_wait(self, clocked, monkeypatch):
        clock, sleeps = clocked
        self._start(monkeypatch, clock, clock[0] - 12.0)
        assert "waited" not in kea_host.service_action(SERVER, "dhcp4", "restart")
        assert sleeps == []

    def test_five_restarts_from_twelve_seconds_on_behave_as_before(self, clocked, monkeypatch):
        clock, sleeps = clocked
        self._start(monkeypatch, clock, clock[0] - 12.0)
        for _ in range(4):
            assert "waited" not in kea_host.service_action(SERVER, "dhcp4", "restart")
            clock[0] += 1.0
        answer = kea_host.service_action(SERVER, "dhcp4", "restart")
        assert answer["waited"] == pytest.approx(7.0)


class TestTheWaitedSentence:
    def test_the_sentence_is_the_one_the_change_set_always_showed(self):
        assert kea_host.waited_sentence("kea-a", "kea-dhcp4", 7.0) == (
            "⏳ kea-a: waited 7 s before restarting kea-dhcp4. Restarting it more than a few times in ten seconds makes systemd refuse to start it."
        )

    def test_the_change_set_shows_it_through_the_function(self, monkeypatch):
        t = type("T", (), {"name": "kea-a", "server": SERVER})()
        monkeypatch.setattr(kea_host, "service_action", lambda *a: {"ok": True, "waited": 4.5})
        lines = []
        cs._restart(t, "dhcp4", "kea-dhcp4", lines)
        assert lines == [("warning", kea_host.waited_sentence("kea-a", "kea-dhcp4", 4.5))]

    def test_every_route_that_restarts_by_itself_shows_it(self):
        """The whole tree: each `service_action(..., "restart")` outside kea_host and the change set sits in a function that reads `waited`, or is a service that returns lines."""
        callers = {}
        for path in list((ROOT / "jen" / "routes").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            n = text.count('"restart")')
            if n and "service_action(" in text:
                callers[str(path.relative_to(ROOT)).replace("\\", "/")] = (n, text.count("waited_sentence("))
        assert callers, "the grep found no caller: the test is looking in the wrong place"
        for name, (restarts, shown) in callers.items():
            assert shown >= restarts, f"{name}: {restarts} restarts, {shown} places that show the wait"


def _hang_server():
    """A real listener that accepts a connection and never answers it. Returns (port, stop)."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    held = []
    alive = [True]

    def accept():
        while alive[0]:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            held.append(c)

    threading.Thread(target=accept, daemon=True).start()

    def stop():
        alive[0] = False
        srv.close()
        for c in held:
            c.close()

    return srv.getsockname()[1], stop


class TestAHungPrimary:
    @pytest.fixture
    def pair(self, monkeypatch):
        port, stop = _hang_server()
        primary = {"id": 1, "name": "hung", "api_url": f"http://127.0.0.1:{port}", "role": "primary"}
        second = {"id": 2, "name": "second", "api_url": "http://127.0.0.1:1", "role": "backup"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [primary, second])
        monkeypatch.setattr(extensions, "_active_server_cache", {"server": None, "ts": 0})
        monkeypatch.setattr(kea, "_PROBE_TIMEOUT_S", 0.5)
        yield primary
        stop()

    def test_ten_calls_cost_one_probe_round(self, pair):
        started = time.monotonic()
        chosen = [kea.get_active_kea_server() for _ in range(10)]
        took = time.monotonic() - started
        assert all(c["name"] == "hung" for c in chosen), "no server answered: the first configured one, remembered"
        # a round is one timeout for the hung server (the other refuses at once); the base cost ten rounds of two probes each
        assert took < 1.5, f"10 calls took {took:.1f} s: more than one probe round (0.5 s a probe)"

    def test_the_cache_is_stamped_when_the_answer_arrived(self, pair):
        before = time.time()
        kea.get_active_kea_server()
        stamp = extensions._active_server_cache["ts"]
        assert stamp >= before + 0.4, "the stamp is taken after the 0.5 s probe, not before it"

    def test_a_probe_round_probes_each_server_once(self, pair, monkeypatch):
        asked = []
        real = kea.kea_command

        def counting(command, *a, **kw):
            asked.append((command, (kw.get("server") or {}).get("name")))
            return real(command, *a, **kw)

        monkeypatch.setattr(kea, "kea_command", counting)
        kea.get_active_kea_server()
        assert asked.count(("version-get", "hung")) == 1 and asked.count(("version-get", "second")) == 1


class TestPassiveBackupRests:
    def test_the_two_states_a_passive_backup_pair_rests_in(self):
        for state in ("passive-backup", "backup", "hot-standby", "load-balancing", "partner-down"):
            assert state in cs.HA_RESTING_STATES
        assert "waiting" not in cs.HA_RESTING_STATES and "terminated" not in cs.HA_RESTING_STATES

    @pytest.mark.parametrize("state", ["passive-backup", "backup"])
    def test_a_target_in_such_a_state_is_not_waited_for(self, monkeypatch, state):
        t = type("T", (), {"name": "kea-a", "server": SERVER})()
        reply = {
            "result": 0,
            "arguments": {
                "high-availability": [{"ha-mode": "passive-backup", "ha-servers": {"local": {"state": state}}}]
            },
        }
        monkeypatch.setattr(kea, "kea_command", lambda *a, **k: reply)
        slept = []
        monkeypatch.setattr(cs, "_ha_sleep", slept.append)
        lines = []
        cs._wait_for_ha(t, "dhcp4", lines)
        assert slept == [] and lines == []


class TestTheKeaPairWording:
    def test_the_old_sentences_are_gone(self):
        text = (ROOT / "jen" / "services" / "health.py").read_text(encoding="utf-8")
        assert "of DHCP explain" not in text
        assert "both servers say the other is down" not in text
        assert "is more than a few seconds of DHCP traffic can explain" in text
        assert "every server that is in partner-down says the others are down" in text

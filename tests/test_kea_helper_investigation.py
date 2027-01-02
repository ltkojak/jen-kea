"""
tests/test_kea_helper_investigation.py
──────────────────────────────────────
v5.68.0-beta.29 (Q165) - jen-kea-helper build 15: the Kea HOST owns the restore of investigation logging. Three ops (`investigation-arm`, `-disarm`, `-status`), the
`--self-restore [--now]` argv mode the timer runs, and the restore routine they share. Pure / tmp-dir tests with `systemctl`, the SIGHUP and the `-t` check faked: nothing
here needs systemd, a Kea or root. The logger transformation itself is tested against the vector file Jen's own routine is tested against
(tests/vectors/investigation_restore.json), so the two can never put a logger back differently.

Build 24 (Q283): investigation logging is kea-dhcp4's or kea-dhcp6's. EVERY test of this file runs once for each daemon (the autouse `family` fixture; `FAM` is the daemon of the
run: its service, section, logger, unit, id prefix, state file), except the ones marked `only_kea_dhcp4`, which test machinery that has no daemon in it (the log cursor, the
transport, the credential walls, the shape of a restore object). The classes at the end hold the two daemons on ONE host: `TestTwoDaemonsOnOneHost` and the ones after it.

    pytest --noconftest tests/test_kea_helper_investigation.py
"""

import base64
import contextlib
import copy
import importlib.util
import io
import json
import os
import pathlib
import re
import socket
import stat
import subprocess
import time
from datetime import datetime, timedelta, timezone
from importlib.machinery import SourceFileLoader

import pytest

_SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "jen-kea-helper"
_VECTORS = pathlib.Path(__file__).resolve().parent / "vectors" / "investigation_restore.json"

NOW = datetime(2026, 10, 10, 12, 0, tzinfo=timezone.utc)
RESTORE = {"severity": "WARN", "debuglevel": 0}


class _Family:
    """What differs between the two daemons, as the helper has to know it."""

    def __init__(self, service):
        n = service[-1]
        self.service = service
        self.next = "dhcp6" if n == "4" else "dhcp4"  # the daemon beside this one
        self.section = f"Dhcp{n}"
        self.subnets = f"subnet{n}"
        self.logger = f"kea-dhcp{n}"
        self.unit = f"kea-dhcp{n}-server"
        self.prefix = f"DHCP{n}"
        self.word = f"DHCPv{n}"
        self.state_file = f"investigation-{service}.json"


class _Current:
    """`FAM.<attribute>` is the attribute of the daemon the running test is for."""

    fam = _Family("dhcp4")

    def __getattr__(self, name):
        return getattr(type(self).fam, name)


FAM = _Current()


@pytest.fixture(autouse=True, params=["dhcp4", "dhcp6"])
def family(request):
    _Current.fam = _Family(request.param)
    yield _Current.fam
    _Current.fam = _Family("dhcp4")


only_kea_dhcp4 = pytest.mark.parametrize(
    "family", ["dhcp4"], indirect=True
)  # machinery with no daemon in it: one run says all there is


def _socket_of(helper, config):
    """(spec, note) of the control socket of the run's daemon in `config`: kea-dhcp4 with the call build 23 made, kea-dhcp6 by its service."""
    if FAM.service == "dhcp4":
        return helper._control_socket(config)
    return helper._control_socket(config, service=FAM.service)


posix = pytest.mark.skipif(
    os.name == "nt", reason="needs POSIX file semantics (symlinks, flock, O_NOFOLLOW, FIFOs, descriptors)"
)


def _load():
    loader = SourceFileLoader("jen_kea_helper_inv", str(_SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def helper():
    return _load()


def _config(at_debug=True, marker=True, service=None):
    fam = _Family(service or FAM.service)
    entry = {"name": fam.logger, "output-options": [{"output": f"/var/log/kea/{fam.logger}.log"}]}
    if at_debug:
        entry.update(severity="DEBUG", debuglevel=55)
    else:
        entry.update(severity="WARN", debuglevel=0)
    if marker:
        entry["user-context"] = {"jen-investigation": {"until": "2099-01-01T00:00:00+00:00", "restore": dict(RESTORE)}}
    return {fam.section: {"valid-lifetime": 3600, fam.subnets: [], "loggers": [entry]}}


class Proc:
    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr


class Host:
    """One Kea host as the helper sees it: a config file, a state directory, a unit directory, a faked `systemctl` and a faked SIGHUP."""

    def __init__(self, helper, monkeypatch, tmp_path, service=None):
        self.helper, self.tmp_path = helper, tmp_path
        self.f = _Family(
            service or FAM.service
        )  # the daemon this host runs: fixed here, so two of them can stand on one machine
        self.service = self.f.service
        self.conf_dir = tmp_path / "etc-kea"
        self.conf_dir.mkdir(exist_ok=True)
        self.conf = self.conf_dir / f"{self.f.logger}.conf"
        self.sock = str(tmp_path / f"kea{self.service[-1]}-ctrl.sock")
        self.asked_as = []  # the service every `_control_socket` and `_run_kea_test` was called for
        self.test_timeouts = []  # the `timeout` every `_run_kea_test` was called with (build 25: the restore's is bounded, the arm's is not)
        self.stray_pids = []  # processes of the daemon's binary that are not the unit's (build 25: `_daemon_pids`)
        self.state_dir = tmp_path / "state"
        self.units = tmp_path / "units"
        self.now = NOW
        self.calls = []  # (name, args) of every _run_bin
        self.signals = []  # (pid, signal) of every os.kill
        self.timer = "ok"  # "ok" | "no-systemctl" | "enable-fails" | "inactive"
        self.unit_states = ["active"]  # what `is-active <kea unit>` answers, in turn (the last one repeats)
        self.restart_rc = 0
        self.main_pid = 4242
        # build 17 (Q168): the evidence is the daemon's own ANSWER. `loaded` is what the RUNNING daemon runs (the first config written is what it was started with); `socket_mode` says whether
        # its control socket "answers" config-get from `loaded`, is "silent" (refuses / times out) or is "absent" from the config. A SIGHUP does what `reload_mode` says -
        #   "success" (loaded := the file; Kea logs started + completion), "applied_hidden" (loaded := the file; the restored level hides the completion line: only the START is in the log),
        #   "started_not_applied" (Kea logs the START and never applies the file: THE beta.30 P1 sequence), "fail" (Kea logs a refusal; loaded unchanged), "silent" (nothing at all);
        # a restart does what `restart_mode` says - "ok" (a NEW pid, loaded := the file), "same_pid" (the restart was absorbed: same pid, loaded unchanged), "fail" (a start-failure id, no
        # process), "fresh_but_old" (a new pid still running the OLD config).
        self.log = tmp_path / f"{self.f.logger}.log"
        self.log.write_text(
            f"old line {self.f.prefix}_DYNAMIC_RECONFIGURATION_SUCCESS from long ago\n", encoding="utf-8"
        )
        self.reload_mode = "success"
        self.restart_mode = "ok"
        self.socket_mode = "answers"  # or a LIST consumed one entry per `config-get` (the last one repeats): ["at-debug", "silent", "silent"]; "at-debug" = the daemon answers with the DEBUG-55 + marker logger, "hang" = it accepts and never answers (two socket waits of the fake clock)
        self.asks, self.log_on_ask = (
            0,
            None,
        )  # `log_on_ask=(n, [lines])`: the lines are appended when the n-th question is asked
        self.clock = 0.0  # the fake wall clock: `_sleep` advances it and `_monotonic` reads it, so every wait of the helper is measured in time, not in sleeps
        self.loaded = None
        # build 28 (Q291): what `status-get` answers. `commit` is Kea's own number of its last commit (`uptime - reload`): a reload or a restart that takes gives it a new one. A test may
        # set `numbers` to answer something else, and `after_status` runs once a `status-get` is answered (another program that acts right then)
        self.commit, self.numbers, self.after_status, self.commands = 100, None, None, []
        # and the time of the statistic Kea sets at every commit (`statistic-get`): `commit_id` is another one after each, in the same second too. `stat_reply` answers something else, and
        # `before_stat` runs just before it is answered
        self.commit_id, self.stat_reply, self.before_stat, self.stat_asked = 0, None, None, []
        self.pid_after_restart = None
        self.kea_test = (True, {"ok": True})
        monkeypatch.setattr(helper, "_STATE_DIR", str(self.state_dir))
        monkeypatch.setattr(helper, "_SYSTEMD_DIR", str(self.units))
        monkeypatch.setattr(
            helper, "_allowed_conf_path", lambda p: isinstance(p, str) and p.endswith(".conf") and ".." not in p
        )
        monkeypatch.setattr(helper, "_now", lambda: self.now)
        monkeypatch.setattr(helper, "_sleep", self._sleep)
        monkeypatch.setattr(helper, "_monotonic", lambda: self.clock)
        monkeypatch.setattr(helper, "_find_bin", self._find_bin)
        monkeypatch.setattr(helper, "_run_bin", self._run_bin)
        monkeypatch.setattr(helper, "_run_kea_test", self._kea_test)
        monkeypatch.setattr(helper, "_daemon_pids", self._daemon_pids)
        monkeypatch.setattr(os, "kill", self._kill)
        monkeypatch.setattr(helper, "_control_socket", self._control_socket)
        monkeypatch.setattr(helper, "_ask_daemon", self._ask)
        monkeypatch.setattr(helper, "_allowed_log_path", lambda p: isinstance(p, str) and p.endswith(".log"))
        monkeypatch.setattr(os, "fchown", lambda *a: None, raising=False)
        monkeypatch.setattr(os, "chown", lambda *a: None, raising=False)

    def _kea_test(self, service, path, cfg, tls, timeout=None):
        self.asked_as.append(service)
        self.test_timeouts.append(timeout)
        return self.kea_test

    def _daemon_pids(self, service):
        """(build 25) Every process of the daemon's binary on the host: the unit's main process when it has one, and any somebody started by hand (`stray_pids`)."""
        return ([self.main_pid] if self.main_pid else []) + list(self.stray_pids)

    def _control_socket(self, config, strict=False, service="dhcp4"):
        """The daemon's control socket as its config names it. kea-dhcp4 is asked with ONE argument, as build 23 asked it; kea-dhcp6 by its service."""
        self.asked_as.append(service)
        if self._peek_mode() == "absent":
            return None, "no control socket in the config"
        return ("unix", self.sock), ""

    def _append(self, *lines):
        with open(self.log, "a", encoding="utf-8") as f:
            f.write("".join(line + "\n" for line in lines))

    def _file_config(self):
        try:
            return json.loads(self.conf.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _sleep(self, seconds):
        self.clock += seconds

    def _cursor_of(self):
        """The mode source in force: a plain value, a list, or {"before": ..., "after": ...} (before / after the one restart was issued)."""
        if isinstance(self.socket_mode, dict):
            return self.socket_mode, ("after" if self.restarts() else "before")
        return None, None

    def _peek_mode(self):
        holder, key = self._cursor_of()
        value = holder[key] if holder else self.socket_mode
        return value[0] if isinstance(value, list) else value

    def _next_mode(self):
        holder, key = self._cursor_of()
        value = holder[key] if holder else self.socket_mode
        if isinstance(value, list):
            return value.pop(0) if len(value) > 1 else value[0]
        return value

    def another_program_sets(self, cfg=None, seconds=0, *lines):
        """Another program's `config-set`: one more commit (in the same second with 0) and one more completion line, or `lines` instead of it."""
        self.commit += seconds
        self.commit_id += 1
        self._append(*(lines or (self.completion(),)))
        if cfg is not None:
            self.daemon_runs(cfg)

    def completion(self):
        return f"2026-10-10 12:00:00.090 INFO  [{self.f.logger}.{self.service}/1] {self.f.prefix}_CONFIG_COMPLETE {self.f.word} server has completed configuration"

    def stat_time(self):
        return f"2026-10-10 12:00:00.{self.commit_id:06d}"

    def _ask(self, spec, command, arguments=None):
        """What the daemon's own control socket answers (in-process: the transport has its own tests, with real sockets)."""
        self.asks += 1
        if self.log_on_ask is not None and self.asks == self.log_on_ask[0]:
            self._append(
                *self.log_on_ask[1]
            )  # a line that lands in Kea's log between two questions (another instance of Kea wrote it)
        mode = self._next_mode()
        if mode == "hang":
            self.clock += 2 * self.helper._SOCKET_WAIT_S  # the connect and the read each wait the full time
            return None
        if mode not in ("answers", "at-debug"):
            return None
        self.commands.append(command)
        if command == "status-get":
            said = {"pid": self.main_pid, "uptime": 3600, "reload": 3600 - self.commit}
            reply = {"result": 0, "arguments": said} if self.numbers is None else self.numbers
            if self.after_status is not None:
                self.after_status()
            return reply
        if command == "statistic-get":
            self.stat_asked.append(arguments["name"])
            if self.before_stat is not None:
                self.before_stat()
            if self.stat_reply is not None:
                return self.stat_reply
            return {
                "result": 0,
                "arguments": {arguments["name"]: [[90, self.stat_time()], [80, "2026-10-09 01:00:00.5"]]},
            }
        if command != "config-get":
            return {"result": 1, "text": "unsupported"}
        source = _config(service=self.service) if mode == "at-debug" else self.loaded
        section = copy.deepcopy((source or {}).get(self.f.section, {}))
        return {
            "result": 0,
            "arguments": {self.f.section: section},
        }  # (the daemon answers with ITS section: a helper that read the other one sees no answer)

    def daemon_runs(self, cfg):
        self.loaded = copy.deepcopy(cfg)

    def _kill(self, pid, sig):
        self.signals.append((pid, sig))
        tag, pre, word = f"[{self.f.logger}.{self.service}/1]", self.f.prefix, self.f.word
        started = f"2026-10-10 12:00:00.001 INFO  {tag} {pre}_DYNAMIC_RECONFIGURATION initiate server reconfiguration using file: x"
        if self.reload_mode in ("success", "applied_hidden"):
            self.loaded = copy.deepcopy(self._file_config())
            self.commit += 100
            self.commit_id += 1
        if self.reload_mode == "success":
            self._append(
                started,
                f"2026-10-10 12:00:00.090 INFO  {tag} {pre}_CONFIG_COMPLETE {word} server has completed configuration",
                f"2026-10-10 12:00:00.095 INFO  {tag} {pre}_DYNAMIC_RECONFIGURATION_SUCCESS dynamic server reconfiguration succeeded with file: x",
            )
        elif self.reload_mode in ("applied_hidden", "started_not_applied"):
            self._append(started)
        elif (
            self.reload_mode == "logged_but_not_loaded"
        ):  # Kea logs the whole success and the daemon is still running the old config: the log and the daemon DISAGREE
            self._append(
                started,
                f"2026-10-10 12:00:00.090 INFO  {tag} {pre}_CONFIG_COMPLETE {word} server has completed configuration",
                f"2026-10-10 12:00:00.095 INFO  {tag} {pre}_DYNAMIC_RECONFIGURATION_SUCCESS dynamic server reconfiguration succeeded with file: x",
            )
        elif self.reload_mode == "fail":
            self._append(
                started,
                f"2026-10-10 12:00:00.050 ERROR {tag} {pre}_CONFIG_LOAD_FAIL configuration error using file: x, reason: unsupported parameter",
                f"2026-10-10 12:00:00.051 ERROR {tag} {pre}_DYNAMIC_RECONFIGURATION_FAIL dynamic server reconfiguration failed with file: x",
            )

    # ── the log, rotated and flooded the way a real one is ─────────────────────────────────────────────────────────────
    def log_rotate(self, rename=True, then=""):
        """Rotate Kea's log: by rename (the old file becomes `<log>.1`, a new one starts) or by truncation in place; `then` is written into the new/emptied file."""
        if rename:
            os.replace(self.log, str(self.log) + ".1")
            self.log.write_text(then, encoding="utf-8")
        else:
            self.log.write_text(then, encoding="utf-8")

    def log_flood(self, nbytes, last_line=""):
        """Append `nbytes` of unrelated DEBUG lines and then `last_line`."""
        filler = f"2026-10-10 12:00:01.000 DEBUG [{self.f.logger}.packets/1] {self.f.prefix}_PACKET_RECEIVED noise noise noise noise noise noise noise noise\n"
        with open(self.log, "a", encoding="utf-8") as f:
            written = 0
            while written < nbytes:
                f.write(filler)
                written += len(filler)
            if last_line:
                f.write(last_line + "\n")

    def _find_bin(self, name):
        return None if (name == "systemctl" and self.timer == "no-systemctl") else f"/usr/bin/{name}"

    def _run_bin(self, name, args, **kw):
        self.calls.append((name, list(args)))
        if name != "systemctl":
            return Proc()
        if args[:1] == ["show"]:
            if "LoadState" in args:
                return Proc("loaded\n")
            if "MainPID" in args:
                return Proc(f"{self.main_pid}\n")
            return Proc("\n")
        if args[:1] == ["is-active"]:
            if args[1].endswith(".timer"):
                return Proc(
                    "inactive\n" if self.timer == "inactive" else "active\n", 0 if self.timer != "inactive" else 3
                )
            state = self.unit_states[0] if len(self.unit_states) == 1 else self.unit_states.pop(0)
            return Proc(state + "\n", 0 if state == "active" else 3)
        if args[:1] == ["is-enabled"]:
            return Proc("enabled\n" if self.timer not in ("inactive", "enable-fails") else "disabled\n", 0)
        if args[:1] == ["enable"]:
            return Proc(
                "",
                1 if self.timer == "enable-fails" else 0,
                "Failed to enable unit" if self.timer == "enable-fails" else "",
            )
        if args[:1] == ["try-restart"] and self.unit_states[0] in ("inactive", "failed"):
            return (
                Proc()
            )  # (build 26) systemd's `try-restart` does nothing to a unit that does not run, and says so with exit 0
        if args[:1] in (["restart"], ["try-restart"]):
            if self.restart_rc == 0:
                self.unit_states = ["active"]
                new_pid = self.pid_after_restart or self.main_pid + 1
                if self.restart_mode in ("ok", "fresh_but_old"):
                    self.main_pid = new_pid
                    if self.restart_mode == "ok":
                        self.loaded = copy.deepcopy(self._file_config())
                    self._append(
                        f"2026-10-10 12:00:03.000 INFO  [{self.f.logger}.{self.service}/1] {self.f.prefix}_STARTED Kea {self.f.word} server version 3.0.5 started"
                    )
                elif self.restart_mode == "fail":
                    self.unit_states = ["inactive"]
                    self.main_pid = 0
                    self._append(
                        f"2026-10-10 12:00:03.000 ERROR [{self.f.logger}.{self.service}/1] {self.f.prefix}_CONFIG_LOAD_FAIL configuration error using file: x"
                    )
            return Proc("", self.restart_rc, "Job failed" if self.restart_rc else "")
        return Proc()

    def write_config(self, cfg):
        self.conf.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        if self.loaded is None:
            self.loaded = copy.deepcopy(cfg)  # the first file written is what the daemon was started with

    def config(self):
        return json.loads(self.conf.read_text(encoding="utf-8"))

    def state(self):
        return json.loads((self.state_dir / self.f.state_file).read_text(encoding="utf-8"))

    def arm(self, minutes=5, restore=None, **extra):
        payload = {
            "service": self.service,
            "path": str(self.conf),
            "until": (self.now + timedelta(minutes=minutes)).isoformat(),
            "restore": dict(restore or RESTORE),
            "log_path": str(self.log),
            **extra,
        }
        return self.op("investigation-arm", payload)

    def op(self, name, payload):
        out = io.StringIO()
        code = self.helper.main(
            argv=["jen-kea-helper", name], stdin=io.StringIO(json.dumps(payload)), stdout=out, stderr=io.StringIO()
        )
        reply = json.loads(out.getvalue())
        assert code == 0
        return reply

    def tick(self, *flags):
        out = io.StringIO()
        code = self.helper.main(
            argv=["jen-kea-helper", "--self-restore", *flags], stdin=io.StringIO(""), stdout=out, stderr=io.StringIO()
        )
        self.last_code = code
        reply = json.loads(out.getvalue())
        assert code == (0 if reply["ok"] else 1), "the exit status says whether a restore failed (build 16)"
        return reply

    def restarts(self):
        return [c for c in self.calls if c[0] == "systemctl" and c[1][:1] in (["restart"], ["try-restart"])]


@pytest.fixture
def host(helper, monkeypatch, tmp_path):
    return Host(helper, monkeypatch, tmp_path)


@only_kea_dhcp4
class TestTheSharedVectors:
    """The logger transformation is the same one Jen's `clear_investigation_logging` performs: the vector file holds both kinds of case."""

    @pytest.mark.parametrize(
        "case", json.loads(_VECTORS.read_text(encoding="utf-8"))["cases"], ids=lambda c: c["name"][:60]
    )
    def test_restore_logger_gives_the_vectors_after(self, helper, case):
        before = copy.deepcopy(case["before"])
        out, code = helper._restore_logger(before, case["restore"], case.get("service", "dhcp4"))
        assert out == case["after"]
        assert before == case["before"], "the caller's config is never mutated"
        assert code == ("nothing" if case["after"] == case["before"] else "ok")

    def test_a_case_that_names_no_service_is_kea_dhcp4s_and_build_23s_call_gives_its_after(self, helper):
        """The cases of before build 24 carry no `service` key and are run with the two-argument call build 23 was tested with."""
        cases = [c for c in json.loads(_VECTORS.read_text(encoding="utf-8"))["cases"] if "service" not in c]
        assert (
            len(cases) == 16
        )  # (the twelve of build 23, untouched and first, one Q283 added and three Q284 added: a created entry that carries an output)
        for case in cases:
            assert helper._restore_logger(copy.deepcopy(case["before"]), case["restore"])[0] == case["after"], case[
                "name"
            ]

    def test_every_kea_dhcp4_case_has_its_kea_dhcp6_twin(self):
        """Build 24 (Q283): the two daemons are put back by ONE transformation. A case added for one and not for the next fails here."""

        def twin(value):
            if isinstance(value, dict):
                return {{"Dhcp4": "Dhcp6", "subnet4": "subnet6"}.get(k, k): twin(v) for k, v in value.items()}
            if isinstance(value, list):
                return [twin(v) for v in value]
            return value.replace("kea-dhcp4", "kea-dhcp6") if isinstance(value, str) else value

        cases = json.loads(_VECTORS.read_text(encoding="utf-8"))["cases"]
        assert {c.get("service", "dhcp4") for c in cases} == {"dhcp4", "dhcp6"}
        assert len({c["name"] for c in cases}) == len({c["name"][:60] for c in cases}) == len(cases), "a name is an id"
        six = {c["name"]: c for c in cases if c.get("service") == "dhcp6"}
        four = [c for c in cases if "service" not in c]
        for case in four:
            mine = six.get("kea-dhcp6: " + case["name"].replace("kea-dhcp4", "kea-dhcp6"))
            assert mine is not None, f"no kea-dhcp6 twin of: {case['name']}"
            assert (mine["before"], mine["after"], mine["restore"], mine["both"]) == (
                twin(case["before"]),
                twin(case["after"]),
                case["restore"],
                case["both"],
            ), case["name"]
        assert len(four) == 16 and len(six) == 18

    def test_no_restore_leaves_the_empty_loggers_list_kea_refuses(self, helper):
        """`kea-dhcp4 -t` and `kea-dhcp6 -t` exit 1 on `"loggers": []` (3.0.5, 3.2.1 and 3.3.4: pass/q283/h/measure_loggers.sh; pass/q283/m6/FACTS.md F6), so a restore that left one was
        refused by the helper's own `-t` on every tick and DEBUG 55 outlived its deadline: build 23 did that for a kea-dhcp4 file that had no `loggers` key before the session. No `after`
        of the vector file holds an empty list the restore made, and the cases whose created entry was the only one are the two of build 23 that changed, and their twins."""
        cases = json.loads(_VECTORS.read_text(encoding="utf-8"))["cases"]
        gone = []
        for case in cases:
            before, after = next(iter(case["before"].values())), next(iter(case["after"].values()))
            if case["after"] != case["before"]:
                assert after.get("loggers") != [], case["name"]
            if "loggers" in before and "loggers" not in after:
                gone.append(case["name"])
        assert gone == [
            "an entry Jen created is removed again",
            "the rest of the config is byte-for-byte what it was",
            "an entry Jen created with an output of its own is removed whole",
            "kea-dhcp6: an entry Jen created is removed again",
            "kea-dhcp6: the rest of the config is byte-for-byte what it was",
            "kea-dhcp6: an entry Jen created with an output of its own is removed whole",
        ]
        marker = {"jen-investigation": {"until": "2099-01-01T00:00:00+00:00", "restore": {"created": True}}}

        def armed(section, logger, beside=()):
            entry = {"name": logger, "severity": "DEBUG", "debuglevel": 55, "user-context": copy.deepcopy(marker)}
            return {section: {"valid-lifetime": 3600, "loggers": [*copy.deepcopy(list(beside)), entry]}}

        for service, section, logger in (("dhcp4", "Dhcp4", "kea-dhcp4"), ("dhcp6", "Dhcp6", "kea-dhcp6")):
            out, code = helper._restore_logger(armed(section, logger), {"created": True}, service)
            assert (out, code) == ({section: {"valid-lifetime": 3600}}, "ok")
            other = [{"name": logger + ".hosts", "severity": "INFO"}]
            out, code = helper._restore_logger(armed(section, logger, other), {"created": True}, service)
            assert (out, code) == ({section: {"valid-lifetime": 3600, "loggers": other}}, "ok"), (
                "a list that still holds an entry stays"
            )
            # an empty list that was there with no entry of Jen's in it is not the restore's to remove (and Kea would not have started on it)
            untouched = {section: {"valid-lifetime": 3600, "loggers": []}}
            assert helper._restore_logger(untouched, {"created": True}, service) == (untouched, "nothing")
        assert helper._restore_logger(armed("Dhcp4", "kea-dhcp4"), {"created": True})[0] == {
            "Dhcp4": {"valid-lifetime": 3600}
        }, "and with the call build 23 made"

    def test_one_daemons_restore_leaves_the_logger_of_the_next_alone(self, helper):
        cases = json.loads(_VECTORS.read_text(encoding="utf-8"))["cases"]
        crossed = [c for c in cases if c["name"].endswith("alone") and " restore leaves " in c["name"]]
        assert len(crossed) == 4 and all(c["after"] == c["before"] and c["both"] for c in crossed)
        assert sorted(c["service"] for c in crossed) == ["dhcp4", "dhcp4", "dhcp6", "dhcp6"]
        for case in crossed:  # ... and the same document IS restored when the daemon is the one it belongs to (the control: these cases can change something)
            owner = "dhcp6" if "Dhcp6" in case["before"] else "dhcp4"
            name = case["before"][{"dhcp4": "Dhcp4", "dhcp6": "Dhcp6"}[owner]]["loggers"][0]["name"]
            out, code = helper._restore_logger(copy.deepcopy(case["before"]), case["restore"], owner)
            assert (code == "ok") is (name == f"kea-{owner}"), case["name"]


@only_kea_dhcp4
class TestRestoreShape:
    @pytest.mark.parametrize(
        "restore",
        [
            {"created": True},
            {"severity": "INFO", "debuglevel": 0},
            {"severity": "absent", "debuglevel": "absent"},
            {"severity": "WARN", "debuglevel": "absent"},
        ],
    )
    def test_valid(self, helper, restore):
        assert helper._restore_shape_ok(restore) is True

    @pytest.mark.parametrize(
        "restore",
        [
            None,
            {},
            "created",
            {"created": False},
            {"created": "yes"},
            {"created": True, "severity": "INFO"},
            {"severity": "INFO"},
            {"debuglevel": 0},
            {"severity": "", "debuglevel": 0},
            {"severity": 3, "debuglevel": 0},
            {"severity": "INFO", "debuglevel": True},
            {"severity": "INFO", "debuglevel": "0"},
            {"severity": "INFO", "debuglevel": 0, "extra": 1},
        ],
    )
    def test_invalid(self, helper, restore):
        assert helper._restore_shape_ok(restore) is False


class TestArm:
    def test_it_writes_the_state_and_starts_the_timer(self, host):
        reply = host.arm(5, jen={"server_id": 1, "name": "kea-a"})
        assert reply["ok"] is True and reply["timer"] == "systemd"
        state = host.state()
        assert state["service"] == FAM.service and state["path"] == str(host.conf) and state["restore"] == RESTORE
        assert (
            state["restored_at"] is None
            and state["how"] is None
            and state["last_error"] is None
            and state["restarts"] == 0
        )
        assert state["jen"] == {"server_id": 1, "name": "kea-a"}
        assert datetime.fromisoformat(state["until"]) == NOW + timedelta(minutes=5)
        assert ("systemctl", ["enable", "--now", "jen-kea-investigation.timer"]) in host.calls

    def test_the_state_is_private_and_so_is_its_directory(self, host):
        host.arm()
        if os.name == "nt":
            pytest.skip("POSIX modes")
        assert (host.state_dir.stat().st_mode & 0o777) == 0o700
        assert ((host.state_dir / FAM.state_file).stat().st_mode & 0o777) == 0o600
        assert [n for n in os.listdir(host.state_dir) if n.endswith(".jen_tmp")] == []

    def test_the_units_are_written_once_and_the_daemon_reloaded_only_when_they_changed(self, host):
        host.arm()
        assert (host.units / "jen-kea-investigation.service").read_text().count("--self-restore") == 1
        timer = (host.units / "jen-kea-investigation.timer").read_text()
        service = (host.units / "jen-kea-investigation.service").read_text()
        assert (
            "OnBootSec=30s" in timer
            and "OnUnitActiveSec=60s" in timer
            and "Persistent=true" not in timer
            and "TimeoutStartSec=120" in service
        )
        assert host.calls.count(("systemctl", ["daemon-reload"])) == 1
        if os.name == "nt":
            pytest.skip(
                "os.open on Windows translates newlines, so the units never byte-compare equal there; the helper only runs on Linux"
            )
        host.arm()
        assert host.calls.count(("systemctl", ["daemon-reload"])) == 1, (
            "unchanged units are not rewritten and systemd is not told again"
        )

    @pytest.mark.parametrize("failure", ["no-systemctl", "enable-fails", "inactive"])
    def test_a_host_with_no_working_timer_says_none(self, host, failure):
        host.timer = failure
        reply = host.arm()
        assert reply["ok"] is True and reply["timer"] == "none" and reply["detail"]

    @pytest.mark.parametrize(
        ("change", "error"),
        [
            ({"service": "dhcpv6"}, "not-allowed"),
            ({"service": "d2"}, "not-allowed"),
            ({"service": None}, "not-allowed"),
            ({"service": ["dhcp6"]}, "not-allowed"),
            ({"service": {"dhcp6": 1}}, "not-allowed"),
            ({"service": "Dhcp6"}, "not-allowed"),
            ({"path": "/tmp/evil.txt"}, "not-allowed"),
            ({"path": "/etc/kea/../x.conf"}, "not-allowed"),
            ({"until": "not-a-date"}, "bad-until"),
            ({"until": 12345}, "bad-until"),
            ({"until": "2099-01-01T00:00:00+00:00"}, "bad-until"),
            ({"restore": {}}, "bad-restore"),
            ({"restore": {"severity": "INFO"}}, "bad-restore"),
            ({"restore": {"created": True, "severity": "INFO"}}, "bad-restore"),
            ({"jen": "x"}, "bad-jen"),
            ({"jen": {"other": 1}}, "bad-jen"),
            ({"log_path": "/tmp/kea.txt"}, "bad-log-path"),
        ],
    )
    def test_a_bad_request_is_refused_and_writes_nothing(self, host, change, error):
        payload = {
            "service": FAM.service,
            "path": str(host.conf),
            "until": (NOW + timedelta(minutes=5)).isoformat(),
            "restore": dict(RESTORE),
            "log_path": str(host.log),
            **change,
        }
        reply = host.op("investigation-arm", payload)
        assert reply["ok"] is False and reply["error"] == error
        assert not (host.state_dir / FAM.state_file).exists()
        assert host.calls == []

    def test_the_log_path_is_optional_when_the_daemon_has_a_control_socket(self, host):
        """Build 17 (Q168): a Kea that logs to syslog or stdout has no log file, but its control socket can answer the question directly."""
        reply = host.arm(5, log_path=None)
        assert reply["ok"] is True and host.state()["log_path"] is None

    def test_a_log_that_does_not_exist_is_fine_while_the_daemon_can_be_asked(self, host):
        assert host.arm(5, log_path=str(host.log) + ".missing.log")["ok"] is True

    def test_no_socket_and_no_log_is_refused_because_nothing_could_be_verified(self, host):
        host.socket_mode = "absent"
        host.log.unlink()
        reply = host.arm(5, log_path=None)
        assert reply["ok"] is False and reply["error"] == "no-evidence" and "no way to see" in reply["detail"]
        assert not (host.state_dir / FAM.state_file).exists()

    def test_no_socket_but_a_readable_log_is_enough(self, host):
        host.socket_mode = "absent"
        assert host.arm(5)["ok"] is True

    def test_the_log_path_is_found_from_the_files_own_logger_when_the_caller_sent_none(self, host):
        host.write_config(
            {FAM.section: {"loggers": [{"name": FAM.logger, "output-options": [{"output": str(host.log)}]}]}}
        )
        host.socket_mode = "absent"
        assert host.arm(5, log_path=None)["ok"] is True and host.state()["log_path"] == str(host.log)

    def test_a_past_deadline_is_armed_and_due_at_the_next_tick(self, host):
        assert host.arm(-3)["ok"] is True

    def test_arming_after_the_last_session_was_restored_is_a_new_session(self, host):
        host.write_config(_config())
        host.arm(5, restore={"created": True})
        host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        host.arm(15, restore=RESTORE)
        state = host.state()
        assert (
            state["restore"] == RESTORE
            and datetime.fromisoformat(state["until"]) == NOW + timedelta(minutes=15)
            and state["restored_at"] is None
        )


class TestDisarm:
    def test_it_restores_the_logger_and_asks_the_daemon_to_re_read_the_file(self, host):
        host.write_config(_config())
        host.arm()
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        said = reply.pop("commit")
        assert said == host.state()["commit"] and said["author"] is False and "stat" not in said, (
            "the level of this file hides Kea's completion line (`TestTheReloadIsNamedByTheOneWhoMadeIt`)"
        )
        assert reply == {
            "ok": True,
            "restored": True,
            "how": "reload",
            "signalled": True,
            "detail": "",
            "helper_version": 7,
            "helper_build": 28,
        }
        assert host.config() == _config(at_debug=False, marker=False)
        assert host.signals and host.signals[0][0] == 4242
        assert host.restarts() == []
        state = host.state()
        assert state["restored_at"] and state["how"] == "reload" and state["last_error"] is None
        assert json.loads((host.conf_dir / (host.conf.name + ".jen_backup")).read_text()) == _config(), (
            "the previous file is kept"
        )

    def test_a_file_that_is_already_restored_still_gets_a_reload_when_the_daemon_is_not_running_it(self, host):
        """Jen (or a person) cleaned the file but the daemon never re-read it: the host makes sure."""
        host.write_config(_config(at_debug=False, marker=False))
        host.daemon_runs(_config())  # the daemon is still at DEBUG 55
        host.arm()
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert reply["restored"] is True and reply["how"] == "reload" and host.signals
        assert host.config() == _config(at_debug=False, marker=False)

    def test_not_armed_is_not_an_error(self, host):
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert (
            reply["ok"] is True
            and reply["restored"] is False
            and reply["how"] == "nothing"
            and reply["detail"] == "not armed"
        )

    def test_a_second_disarm_does_nothing(self, host):
        host.write_config(_config())
        host.arm()
        host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        signals = len(host.signals)
        again = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert (
            again["ok"] is True
            and again["restored"] is False
            and again["detail"] == "already restored"
            and len(host.signals) == signals
        )

    def test_another_path_than_the_armed_one_is_refused(self, host):
        host.write_config(_config())
        host.arm()
        other = host.conf_dir / "other.conf"
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(other)})
        assert reply["ok"] is False and reply["error"] == "bad-state"
        assert host.config() == _config(), "nothing was touched"

    def test_a_bad_request_is_refused(self, host):
        for service in ("d2", "dhcpv6", None, ["dhcp6"]):
            assert (
                host.op("investigation-disarm", {"service": service, "path": str(host.conf)})["error"] == "not-allowed"
            )
        assert host.op("investigation-disarm", {"service": FAM.service, "path": "/tmp/x.txt"})["error"] == "not-allowed"

    def test_a_config_that_fails_the_daemons_own_check_is_not_written(self, host):
        host.write_config(_config())
        host.arm()
        host.kea_test = (False, {"ok": False, "error": "testerror", "detail": "ERROR bad"})
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert reply["ok"] is False and reply["error"] == "restore-failed" and "testerror" in reply["detail"]
        assert host.config() == _config(), "the live file is untouched"
        assert host.signals == [] and host.restarts() == []
        state = host.state()
        assert state["restored_at"] is None and "testerror" in state["last_error"], "and the next tick tries again"

    def test_an_unreadable_config_is_a_recorded_failure_not_a_crash(self, host):
        host.conf.write_text("{ not json", encoding="utf-8")
        host.arm()
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert reply["ok"] is False and "could not be read" in reply["detail"]
        assert "could not be read" in host.state()["last_error"]

    def test_a_missing_config_is_a_recorded_failure(self, host):
        host.arm()
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert reply["ok"] is False and host.state()["restored_at"] is None


class TestTheReload:
    def test_a_unit_that_is_not_active_after_the_hup_is_restarted(self, host):
        host.write_config(_config())
        host.arm()
        host.reload_mode = "silent"  # the HUP left Kea saying nothing: not confirmed
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert reply["ok"] is True and reply["how"] == "restart" and len(host.restarts()) == 1
        assert host.state()["restarts"] == 1

    def test_a_unit_with_no_main_process_is_restarted_without_a_signal(self, host):
        host.write_config(_config())
        host.arm()
        host.main_pid = 0
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert reply["how"] == "restart" and host.signals == []

    def test_a_restart_that_fails_is_recorded_and_never_repeated(self, host):
        host.write_config(_config())
        host.arm()
        host.reload_mode = "silent"
        host.restart_rc = 1
        first = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert first["ok"] is False and "restart" in first["detail"] and len(host.restarts()) == 1
        for _ in range(3):
            host.tick("--now")
        assert len(host.restarts()) == 1, "one restart per state file, whatever the ticks do"
        assert "not restarting again" in host.state()["last_error"]
        assert host.config() == _config(at_debug=False, marker=False), (
            "the FILE is restored; only the daemon could not be made to re-read it"
        )

    def test_a_host_with_no_kea_unit_reports_it(self, host, monkeypatch):
        host.write_config(_config())
        host.arm()
        monkeypatch.setattr(host.helper, "_resolve_unit", lambda service: None)
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert reply["ok"] is False and "no Kea unit" in reply["detail"]


class TestStatus:
    def test_not_armed(self, host):
        assert host.op("investigation-status", {"service": FAM.service})["armed"] is False

    def test_armed_then_restored(self, host):
        host.write_config(_config())
        host.arm(5, jen={"server_id": 2, "name": "kea-b"})
        status = host.op("investigation-status", {"service": FAM.service})
        assert (
            status["ok"]
            and status["armed"] is True
            and status["restored_at"] is None
            and status["jen"]["name"] == "kea-b"
        )
        host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        status = host.op("investigation-status", {"service": FAM.service})
        assert status["armed"] is False and status["restored_at"] and status["how"] == "reload"

    def test_a_failed_restore_shows_the_hosts_own_error(self, host):
        host.conf.write_text("{ not json", encoding="utf-8")
        host.arm()
        host.tick("--now")
        assert "could not be read" in host.op("investigation-status", {"service": FAM.service})["last_error"]

    def test_another_service_is_refused(self, host):
        for service in ("d2", "dhcpv6", None, ["dhcp4"], {"dhcp4": 1}):
            assert host.op("investigation-status", {"service": service})["error"] == "not-allowed"


class TestSelfRestore:
    """The timer's tick: no stdin, no Jen, nothing but the state file."""

    def test_an_expired_state_is_restored_and_one_that_is_not_due_is_left(self, host):
        host.write_config(_config())
        host.arm(5)
        out = host.tick()
        assert out["restored"] == [] and host.config() == _config(), "five minutes left: not due"
        host.now = NOW + timedelta(minutes=5, seconds=1)
        out = host.tick()
        assert out["ok"] is True and out["restored"] == [{"service": FAM.service, "how": "reload"}]
        assert host.config() == _config(at_debug=False, marker=False)
        assert host.tick()["restored"] == [], "restored once"

    def test_now_restores_what_is_armed_without_waiting(self, host):
        host.write_config(_config())
        host.arm(60)
        assert host.tick("--now")["restored"] == [{"service": FAM.service, "how": "reload"}]
        assert host.config() == _config(at_debug=False, marker=False)

    def test_a_failed_restore_is_retried_on_the_next_tick(self, host):
        host.write_config(_config())
        host.arm(-1)
        host.kea_test = (False, {"ok": False, "error": "testerror", "detail": "ERROR"})
        out = host.tick()
        assert out["ok"] is False and out["failed"][0]["error"]
        host.kea_test = (True, {"ok": True})
        assert host.tick()["restored"] == [{"service": FAM.service, "how": "reload"}]
        assert host.state()["last_error"] is None

    def test_it_works_with_nothing_armed_and_with_no_state_directory(self, host):
        assert host.tick() == {
            "ok": True,
            "checked": 0,
            "restored": [],
            "failed": [],
            "helper_version": 7,
            "helper_build": 28,
        }

    def test_a_state_file_the_helper_did_not_write_is_reported_and_never_acted_on(self, host):
        host.write_config(_config())
        host.arm(-1)
        state = host.state()
        state["path"] = "/etc/passwd"  # tampered
        (host.state_dir / FAM.state_file).write_text(json.dumps(state))
        out = host.tick()
        assert out["ok"] is False and out["failed"][0]["error"].startswith("the state file is not usable")
        assert host.config() == _config() and host.signals == []

    def test_an_unreadable_state_file_is_reported(self, host):
        host.arm(-1)
        (host.state_dir / FAM.state_file).write_text("not json")
        out = host.tick()
        assert out["ok"] is False and out["failed"]

    def test_the_argv_mode_reads_no_stdin(self, host):
        class Boom:
            def read(self, *_):
                raise AssertionError("stdin was read")

        out = io.StringIO()
        assert (
            host.helper.main(argv=["jen-kea-helper", "--self-restore"], stdin=Boom(), stdout=out, stderr=io.StringIO())
            == 0
        )
        assert json.loads(out.getvalue())["ok"] is True

    def test_the_record_of_the_daemon_beside_this_one_is_counted_and_a_bad_one_is_its_own_failure(self, host):
        """Build 24 (Q283): two names match, `investigation-dhcp4.json` and `investigation-dhcp6.json`. A record that is not one the arm writes fails ITS daemon's line and nothing else."""
        host.write_config(_config())
        host.arm(-1)
        (host.state_dir / f"investigation-{FAM.next}.json").write_text("{}")
        out = host.tick()
        assert out["checked"] == 2 and out["ok"] is False
        assert out["restored"] == [{"service": FAM.service, "how": "reload"}], "this daemon's restore was not held up"
        assert [f["service"] for f in out["failed"]] == [FAM.next] and "not usable" in out["failed"][0]["error"]
        assert host.config() == _config(at_debug=False, marker=False)

    def test_a_name_that_is_not_one_of_the_two_is_never_a_record(self, host):
        host.arm(-1)
        for name in (
            "investigation-d2.json",
            "investigation-dhcp6.json.bak",
            "investigation-dhcp46.json",
            "investigation-dhcp6.json\n",
        ):
            with contextlib.suppress(OSError):  # (a name with a newline is not a file name everywhere)
                (host.state_dir / name).write_text("{}")
        assert host.tick()["checked"] == 1


class TestTheContract:
    def test_the_ops_are_registered_and_the_build_is_18(self, helper):
        for name in ("investigation-arm", "investigation-disarm", "investigation-status", "investigation-timer"):
            assert name in helper._OPS
        assert helper.HELPER_BUILD == 28 and helper.HELPER_VERSION == 7

    def test_there_is_still_no_sudoers_change(self):
        # (Q213) Jen's own box has no sudoers file at all now; the timer still runs the helper as root without sudo
        assert not (_SCRIPT.parent / "jen-sudoers").exists()

    def test_the_timer_runs_the_installed_helper_as_a_oneshot(self, helper):
        assert "ExecStart=/usr/local/sbin/jen-kea-helper --self-restore" in helper._TIMER_SERVICE_TEXT
        assert "Type=oneshot" in helper._TIMER_SERVICE_TEXT
        assert "OnBootSec=30s" in helper._TIMER_TEXT and "OnUnitActiveSec=60s" in helper._TIMER_TEXT

    def test_the_helper_never_trusts_the_marker_to_know_how_to_restore(self):
        source = _SCRIPT.read_text(encoding="utf-8")
        a = source.index("def _restore_state(")
        b = source.index("def _restore_failed(")
        body = source[a:b]
        assert 'state["restore"]' in body and "investigation_marker" not in body and "_INV_KEY" not in body

    def test_the_timer_is_not_a_second_source_of_the_deadline(self, host):
        """`until` is the helper's own: the units carry no time and the tick reads only the state file."""
        host.arm(5)
        assert "2026" not in (host.units / "jen-kea-investigation.timer").read_text()


class TestARestoreIsDoneWhenTheDaemonSaysSo:
    """v5.68.0-beta.31 (Q168, INV-007): `restored_at` is written on exactly one of three pieces of evidence - the running daemon's own `config-get` shows the file's logger, Kea's own
    completion id (only when no socket answered), a NEW active process after the one restart - and the state says which. A reload-START line is never completion: that was the beta.30 P1
    (a restored WARN level hides the INFO completion line, and "started, nothing failed for three seconds" was recorded as a restore)."""

    def _disarm(self, host):
        return host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})

    def _armed_at_debug(self, host, **arm):
        host.write_config(_config())
        host.arm(**arm)

    # ── the daemon's own answer ─────────────────────────────────────────────────────────────────────────────────────────
    def test_the_p1_row_the_socket_says_restored_while_the_log_shows_only_the_started_line(self, host):
        self._armed_at_debug(host)
        host.reload_mode = (
            "applied_hidden"  # the restored level hides the completion line: the log has the START and nothing else
        )
        reply = self._disarm(host)
        assert reply["ok"] and reply["how"] == "reload" and host.restarts() == []
        assert host.state()["evidence"] == "config-get" and host.state()["restored_at"]

    def test_the_socket_alone_is_enough_when_there_is_no_log_file_at_all(self, host):
        self._armed_at_debug(host, log_path=None)
        host.log.unlink()
        host.reload_mode = "applied_hidden"
        reply = self._disarm(host)
        assert reply["ok"] and host.state()["evidence"] == "config-get", "no log was readable and none was needed"

    def test_a_daemon_that_already_runs_the_file_is_accepted_without_a_signal(self, host):
        host.write_config(
            _config(at_debug=False, marker=False)
        )  # the daemon was started with (or has been reloaded onto) the clean file
        host.arm()
        reply = self._disarm(host)
        assert reply["ok"] and host.signals == [] and host.restarts() == []
        assert host.state()["evidence"] == "config-get"

    def test_a_logger_somebody_changed_on_purpose_is_verified_against_the_file_not_the_restore_object(self, host):
        """The state says "created" (remove the logger); the file's logger is WARN with no marker (a person set it since): `_restore_logger` answers "nothing", and the daemon is judged by the FILE."""
        host.write_config(_config())
        host.arm(5, restore={"created": True})
        host.write_config(_config(at_debug=False, marker=False))
        host.reload_mode = "applied_hidden"
        reply = self._disarm(host)
        assert reply["ok"] and host.state()["evidence"] == "config-get", reply

    # ── the log, only when no socket answered ───────────────────────────────────────────────────────────────────────────
    def test_no_socket_and_a_completion_line_is_log_evidence(self, host):
        self._armed_at_debug(host)
        host.socket_mode = "silent"
        reply = self._disarm(host)
        assert reply["ok"] and reply["how"] == "reload" and host.state()["evidence"] == "log" and host.restarts() == []

    def test_a_silent_socket_and_only_a_started_line_is_not_a_restore_the_one_restart_decides(self, host):
        self._armed_at_debug(host)
        host.socket_mode = "silent"
        host.reload_mode = "started_not_applied"
        reply = self._disarm(host)
        assert len(host.restarts()) == 1, "the started line is not evidence: the one restart was taken"
        assert reply["ok"] and reply["how"] == "restart" and host.state()["evidence"] == "process"

    def test_the_started_line_is_quoted_in_the_error_when_nothing_ever_confirms(self, host):
        self._armed_at_debug(host)
        host.socket_mode = "silent"
        host.reload_mode = "started_not_applied"
        host.restart_mode = "same_pid"
        reply = self._disarm(host)
        assert (
            reply["ok"] is False
            and "the reload started (" in reply["detail"]
            and "nothing shows it completed" in reply["detail"]
        )
        assert host.state()["restored_at"] is None

    def test_the_socket_still_at_debug_while_the_log_shows_completion_is_a_contradiction_not_a_restore(self, host):
        self._armed_at_debug(host)
        host.reload_mode = "logged_but_not_loaded"
        host.restart_mode = "fresh_but_old"
        reply = self._disarm(host)
        assert reply["ok"] is False and host.state()["restored_at"] is None

    def test_a_refused_reload_is_reported_with_kea_s_line_and_nothing_is_restarted(self, host):
        self._armed_at_debug(host)
        host.reload_mode = "fail"
        reply = self._disarm(host)
        assert (
            reply["ok"] is False
            and "Kea refused the restored config" in reply["detail"]
            and f"{FAM.prefix}_CONFIG_LOAD_FAIL" in reply["detail"]
        )
        assert host.restarts() == [] and host.state()["restored_at"] is None and host.state()["attempts"] == 1

    # ── the one restart ─────────────────────────────────────────────────────────────────────────────────────────────────
    def test_a_restart_gives_a_new_active_process_and_that_is_process_evidence_when_no_socket_answers(self, host):
        self._armed_at_debug(host)
        host.socket_mode = "absent"
        host.reload_mode = "silent"
        reply = self._disarm(host)
        assert reply["ok"] and reply["how"] == "restart" and host.state()["evidence"] == "process"

    def test_a_restart_that_was_absorbed_keeps_the_same_pid_and_is_not_a_restore(self, host):
        self._armed_at_debug(host)
        host.socket_mode = "absent"
        host.reload_mode = "silent"
        host.restart_mode = "same_pid"
        reply = self._disarm(host)
        assert reply["ok"] is False and host.state()["restored_at"] is None and len(host.restarts()) == 1

    def test_a_restart_with_a_start_failure_id_is_not_a_restore(self, host):
        self._armed_at_debug(host)
        host.reload_mode = "silent"
        host.restart_mode = "fail"
        reply = self._disarm(host)
        assert reply["ok"] is False and "restarted, but Kea refused the restored config" in reply["detail"]
        assert host.state()["restarts"] == 1 and host.state()["restored_at"] is None

    def test_a_restart_the_socket_confirms_is_config_get_evidence(self, host):
        self._armed_at_debug(host)
        host.reload_mode = "silent"
        reply = self._disarm(host)
        assert reply["ok"] and reply["how"] == "restart" and host.state()["evidence"] == "config-get"

    def test_a_new_process_the_socket_says_is_still_at_debug_is_not_a_restore(self, host):
        self._armed_at_debug(host)
        host.reload_mode = "silent"
        host.restart_mode = "fresh_but_old"
        reply = self._disarm(host)
        assert reply["ok"] is False and host.state()["restored_at"] is None

    def test_a_restart_that_fails_outright_is_recorded_and_never_repeated(self, host):
        self._armed_at_debug(host)
        host.reload_mode = "silent"
        host.restart_rc = 1
        assert self._disarm(host)["ok"] is False
        for _ in range(3):
            host.tick("--now")
        assert len(host.restarts()) == 1 and "not restarting again" in host.state()["last_error"]

    # ── bookkeeping ─────────────────────────────────────────────────────────────────────────────────────────────────────
    def test_ten_unconfirmed_ticks_say_a_person_has_to_act_and_a_later_success_clears_it(self, host):
        self._armed_at_debug(host)
        host.socket_mode = "silent"
        host.reload_mode = "started_not_applied"
        host.restart_mode = "same_pid"
        for n in range(10):
            out = host.tick("--now")
            assert out["ok"] is False and host.last_code == 1
            assert host.state()["attempts"] == n + 1
        assert host.state()["needs_hand"] is True
        host.socket_mode, host.reload_mode = "answers", "success"
        assert host.tick("--now")["ok"] is True
        assert host.state()["needs_hand"] is False and host.state()["evidence"] == "config-get"

    def test_restored_at_and_its_evidence_are_written_in_exactly_one_place(self):
        source = _SCRIPT.read_text(encoding="utf-8")
        assert source.count("restored_at=") == 1, "one writer of restored_at"
        a = source.index("restored_at=")
        before = source[a - 900 : a]
        assert "not _completion_ok(how, evidence)" in before, (
            "after a verified how AND the evidence that verified it (build 25: or nothing sent, on the evidence that no daemon runs)"
        )
        assert "evidence=evidence" in source[a : a + 200]

    def test_there_is_no_legacy_branch_and_no_settle_heuristic_left(self):
        source = _SCRIPT.read_text(encoding="utf-8")
        section = source[source.index("# ── Build 15") :]
        for gone in ("_load_state", "_STARTED_SETTLE_S", "_log_lines_after", '"log_path" not in state', "legacy ="):
            assert gone not in section, gone


class TestTheReloadIsNamedByTheOneWhoMadeIt:
    """Build 28 (Q291, the real-Kea gate's H1). Jen records the reload that ended a session, and read which commit it was itself, over SSH and seconds later: another program's commit in
    between was recorded as the reload, and an option value it had brought was erased by Jen's next change. The helper, which sent the SIGHUP, asks at once and says so."""

    #: the numbers and the statistic, in this order, after the proof and before the last look
    QUESTIONS = ("status-get", "statistic-get", "config-get")

    def _file(self, host, severity="INFO", extra=(), outputs=None, **section):
        """A file whose level lets Kea write its completion line, with two subnets of its own and one in a shared network."""
        cfg = _config()
        cfg[FAM.section][FAM.subnets] = [{"id": 9}, {"id": 4}]
        cfg[FAM.section]["shared-networks"] = [{"name": "n", FAM.subnets: [{"id": 3}]}]
        cfg[FAM.section].update(section)
        loggers = cfg[FAM.section]["loggers"]
        loggers[0]["output-options"] = outputs or [{"output": str(host.log)}]
        loggers += extra
        return cfg, {"severity": severity, "debuglevel": 0}

    def _armed(self, host, **file):
        cfg, restore = self._file(host, **file)
        cfg[FAM.section]["loggers"][0]["user-context"]["jen-investigation"]["restore"] = restore
        host.write_config(cfg)
        host.arm(restore=restore)

    @property
    def name(self):
        return f"subnet[3].{'total-addresses' if FAM.service == 'dhcp4' else 'total-nas'}"

    def _disarm(self, host):
        return host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})

    def _status(self, host):
        return host.op("investigation-status", {"service": FAM.service})

    def _nothing_named(self, host, reply, how="reload"):
        assert reply["ok"] and reply["how"] == how and host.state()["restored_at"], "the restore is done all the same"
        assert "commit" not in reply and "commit" not in host.state() and "commit" not in self._status(host)

    def _whose_is_not_known(self, host, reply):
        """(E11) The reload is this helper's and nobody can say it was the only configuration Kea took: Kea's numbers, and no statistic a caller could take for the reload's."""
        assert reply["ok"] and reply["how"] == "reload" and host.state()["restored_at"], (
            "the restore is done all the same"
        )
        said = reply["commit"]
        assert said == {**{k: said[k] for k in ("pid", "uptime", "reload", "now")}, "author": False}
        assert said["pid"] == 4242 and host.state()["commit"] == said == self._status(host)["commit"]

    def _named_or_not(self, host, reply, named):
        if named:
            assert reply["ok"] and set(reply["commit"]) == {"pid", "uptime", "reload", "now", "stat"}
        else:
            self._whose_is_not_known(host, reply)

    def test_the_commit_is_asked_right_after_the_proof_and_answered_everywhere(self, host):
        self._armed(host)
        before = int(time.time())
        reply = self._disarm(host)
        said = reply["commit"]
        stat = {"name": self.name, "time": host.stat_time()}
        assert said == {"pid": 4242, "uptime": 3600, "reload": 3400, "now": said["now"], "stat": stat}
        assert host.stat_asked == [self.name], "the lowest subnet of the FILE, a shared network's among them"
        assert before <= said["now"] <= int(time.time())
        # the first `config-get` finds the daemon at DEBUG (a signal is due), the second is the proof; then the questions, in their order
        assert host.commands == ["config-get", "config-get", *self.QUESTIONS]
        assert host.state()["commit"] == said and self._status(host)["commit"] == said
        again = self._disarm(host)
        assert again["detail"] == "already restored" and again["commit"] == said

    def test_the_hosts_own_timer_names_it_too(self, host):
        self._armed(host)
        host.now = NOW + timedelta(minutes=6)
        assert host.tick()["ok"]
        said = host.state()["commit"]
        assert (said["pid"], said["uptime"] - said["reload"]) == (4242, 200)
        assert self._status(host)["commit"] == said and self._disarm(host)["commit"] == said

    def test_the_clock_is_read_before_the_question(self, host, helper, monkeypatch):
        """As in `config-loaded`: the second Kea started is then never put too late."""
        self._armed(host)
        moments = iter([5000.9, 9999.0, 9999.0, 9999.0])
        real = helper._ask_daemon

        def ask(spec, command, *a):
            if command == "status-get":
                next(moments)  # the question takes until later
            return real(spec, command, *a)

        class Clock:
            sleep, monotonic = time.sleep, time.monotonic

            @staticmethod
            def time():
                return next(moments)

        monkeypatch.setattr(helper, "_ask_daemon", ask)
        monkeypatch.setattr(helper, "time", Clock)
        assert self._disarm(host)["commit"]["now"] == 5000

    @pytest.mark.parametrize("changed", ["the-level", "the-marker"])
    def test_a_logger_somebody_changed_in_between_names_nothing(self, host, changed):
        """The last question: another program has given the daemon something else since. Its commit may be the one the number names."""
        self._armed(host)

        def changes():
            cfg = copy.deepcopy(host.loaded)
            logger = cfg[FAM.section]["loggers"][0]
            if changed == "the-level":
                logger["severity"] = "ERROR"
            else:
                logger["user-context"] = {"jen-investigation": {"until": "2099-01-01T00:00:00+00:00"}}
            host.daemon_runs(cfg)

        host.after_status = changes
        self._nothing_named(host, self._disarm(host))

    def test_a_daemon_that_goes_silent_after_the_proof_names_nothing(self, host):
        self._armed(host)
        host.socket_mode = ["answers", "answers", "silent"]
        self._nothing_named(host, self._disarm(host))

    @pytest.mark.parametrize("answered", [3, 4])
    def test_and_so_does_one_silent_at_a_later_question(self, host, answered):
        self._armed(host)
        host.socket_mode = ["answers"] * answered + ["silent"]
        self._nothing_named(host, self._disarm(host))
        assert host.commands[2:] == list(self.QUESTIONS[: answered - 2])

    @pytest.mark.parametrize("when", ["before-the-numbers", "after-the-numbers", "before-the-signal"])
    @pytest.mark.parametrize("seconds", [0, 1])
    def test_a_second_configuration_names_nothing_whichever_came_last(self, host, when, seconds):
        """The gate's H1 below the second: the numbers and the logger are the reload's own, and only the log says there were two."""
        self._armed(host)
        act = lambda: host.another_program_sets(seconds=seconds)  # noqa: E731
        if when == "before-the-signal":
            kill = os.kill
            with pytest.MonkeyPatch.context() as mp:
                mp.setattr(os, "kill", lambda *a: (act(), kill(*a)))
                return self._whose_is_not_known(host, self._disarm(host))
        if when == "before-the-numbers":
            host.log_on_ask = (3, [host.completion()])
            host.commit += seconds
        else:
            host.before_stat = act
        self._whose_is_not_known(host, self._disarm(host))

    def test_the_log_is_counted_after_the_statistic_is_read(self, host):
        """The identity first, then the count: a commit in between is in the count, and one after the count is not in the identity."""
        self._armed(host)
        order, real = [], host.helper._LogCursor.completions
        host.before_stat = lambda: order.append("statistic")
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(host.helper._LogCursor, "completions", lambda *a: order.append("count") or real(*a))
            assert "stat" in self._disarm(host)["commit"]
        assert order == ["statistic", "count"]

    def test_a_configuration_that_hides_its_own_line_names_nothing(self, host):
        """Kea writes the completion line through the loggers of the configuration that is COMING: another program's can silence it, and then the log has one line and the daemon two commits."""
        self._armed(host)
        hiding = {"name": f"{FAM.logger}.{FAM.service}", "severity": "WARN"}

        def set_silently():
            cfg = copy.deepcopy(host.loaded)
            cfg[FAM.section]["loggers"].append(hiding)
            host.another_program_sets(cfg, 0, "an unrelated line")

        host.after_status = set_silently
        self._whose_is_not_known(host, self._disarm(host))

    @pytest.mark.parametrize(
        "line,named",
        [
            ("SUBNET_CMDS_SUBNET_UPDATE successfully updated subnet 10.3.0.0/24 having id 3", False),
            ("SUBNET_CMDS_NETWORK_ADD successfully added shared network n", False),
            ("SUBNET_CMDS_INIT_OK loading Subnet Commands hooks library successful", True),
        ],
    )
    def test_a_subnet_command_of_keas_names_nothing(self, host, line, named):
        """It changes what runs and sets the statistics again, with no commit. The library's own start line is written at every reload."""
        self._armed(host)
        host.after_status = lambda: host._append(
            f"2026-10-10 12:00:00.1 INFO [{FAM.logger}.subnet-cmds-hooks/1] {line}"
        )
        reply = self._disarm(host)
        self._named_or_not(host, reply, named)

    @pytest.mark.parametrize(
        "severity,named", [("INFO", True), ("WARN", False), ("ERROR", False), ("NONE", False), ("DEBUG", True)]
    )
    def test_a_level_that_hides_the_completion_line_names_nothing(self, host, severity, named):
        self._armed(host, severity=severity)
        reply = self._disarm(host)
        self._named_or_not(host, reply, named)
        assert ("statistic-get" in host.commands) is named, "nothing is asked where nothing could be named"

    @pytest.mark.parametrize(
        "extra,named",
        [
            ({"severity": "WARN"}, False),
            ({"severity": "INFO"}, True),
            ({}, True),
            ({"severity": "INFO", "output-options": [{"output": "syslog"}]}, False),
        ],
    )
    def test_the_logger_that_writes_the_line_is_the_one_that_is_judged(self, host, extra, named):
        self._armed(host, extra=[dict(extra, name=f"{FAM.logger}.{FAM.service}")])
        reply = self._disarm(host)
        self._named_or_not(host, reply, named)

    @pytest.mark.parametrize("flush", [True, False])
    def test_an_output_that_is_not_flushed_at_once_names_nothing(self, host, flush):
        self._armed(host, outputs=[{"output": str(host.log), "flush": flush}])
        reply = self._disarm(host)
        self._named_or_not(host, reply, flush)

    @pytest.mark.parametrize("how", ["rotated-once", "rotated-twice", "truncated", "gone", "half-a-line"])
    def test_a_log_that_may_have_lost_a_line_names_nothing(self, host, how):
        """The reload's own line is in the part that is gone and another program's is in the part that is left: exactly one line can be read, and it is the wrong one."""
        self._armed(host)
        host.log_flood(5000)
        its_own = host.completion() + "\n"

        def happens():
            if how == "rotated-once":
                host.log_rotate()
            elif how == "rotated-twice":
                host.log_rotate()
                host.log_rotate(then=its_own)
            elif how == "truncated":
                host.log_rotate(rename=False, then=its_own)
            elif how == "gone":
                os.unlink(host.log)
                host._append(host.completion())
            else:
                with open(host.log, "a", encoding="utf-8") as f:
                    f.write("2026-10-10 12:00:00.1 INFO half of a li")

        host.after_status = happens
        reply = self._disarm(host)
        self._named_or_not(host, reply, how == "rotated-once")

    def test_a_file_with_no_subnet_names_nothing(self, host):
        self._armed(host, **{FAM.subnets: [], "shared-networks": []})
        self._whose_is_not_known(host, self._disarm(host))

    @pytest.mark.parametrize(
        "samples", [None, [], {}, [[90]], [[90, 5]], [[90, "soon"]], [["2026-10-10 12:00:00.000001"]], "x"]
    )
    def test_an_answer_without_the_statistics_time_names_nothing(self, host, samples):
        self._armed(host)
        host.stat_reply = {"result": 0, "arguments": {} if samples is None else {self.name: samples}}
        self._whose_is_not_known(host, self._disarm(host))

    @pytest.mark.parametrize(
        "reply", [{"result": 1}, {"result": False}, {"result": 0, "arguments": None}, {"result": 0, "arguments": []}]
    )
    def test_and_neither_does_a_refusal(self, host, reply):
        self._armed(host)
        host.stat_reply = {"arguments": {self.name: [[90, host.stat_time()]]}, **reply}
        self._whose_is_not_known(host, self._disarm(host))

    def test_a_log_with_no_completion_line_names_nothing(self, host):
        """The daemon runs the file, and the line that says so is not in the log the host reads: nobody can say how many there were."""
        self._armed(host)
        host.reload_mode = "applied_hidden"
        self._whose_is_not_known(host, self._disarm(host))
        assert host.commands[2:] == list(self.QUESTIONS)

    @pytest.mark.parametrize(
        "numbers",
        [
            {"result": 1, "text": "no", "arguments": {"pid": 1, "uptime": 5, "reload": 5}},
            {"result": False, "arguments": {"pid": 1, "uptime": 5, "reload": 5}},
            {"result": 0},
            {"result": 0, "arguments": []},
            {"result": 0, "arguments": {"pid": 1, "uptime": 5}},
            {"result": 0, "arguments": {"pid": 1, "uptime": 5, "reload": -1}},
            {"result": 0, "arguments": {"pid": True, "uptime": 5, "reload": 5}},
            {"result": 0, "arguments": {"pid": 1, "uptime": "5", "reload": 5}},
        ],
    )
    def test_an_answer_without_the_numbers_names_nothing(self, host, numbers):
        self._armed(host)
        host.numbers = numbers
        self._nothing_named(host, self._disarm(host))

    def test_evidence_from_the_log_names_nothing(self, host):
        """No control socket: Kea's own completion line proves the reload, and nobody can ask which commit it was."""
        self._armed(host)
        host.socket_mode = "absent"
        self._nothing_named(host, self._disarm(host))
        assert host.state()["evidence"] == "log"

    def test_a_restart_names_nothing(self, host):
        self._armed(host)
        host.reload_mode = "silent"
        reply = self._disarm(host)
        self._nothing_named(host, reply, how="restart")
        assert host.state()["evidence"] == "config-get" and "status-get" not in host.commands

    def test_a_daemon_that_ran_the_file_already_names_nothing(self, host):
        """No signal was sent: somebody else made the daemon take the file, and nobody knows with which commit."""
        cfg, restore = self._file(host)
        entry = cfg[FAM.section]["loggers"][0]
        entry.update(restore)
        del entry["user-context"]
        host.write_config(cfg)
        host.arm(restore=restore)
        reply = self._disarm(host)
        assert reply["signalled"] is False and host.signals == []
        self._nothing_named(host, reply)
        assert "status-get" not in host.commands

    def test_a_second_restore_of_the_record_does_not_keep_the_first_ones_number(self, host):
        """Build 19's second look: the marker came back into the daemon after the restore, and the restore that follows is another reload, or a restart that names none."""
        self._armed(host)
        host.now = NOW + timedelta(minutes=6)
        host.tick()
        first = host.state()["commit"]
        stray = _config()
        logger = stray[FAM.section]["loggers"][0]
        logger["user-context"]["jen-investigation"]["until"] = host.state()["until"]
        host.daemon_runs(stray)
        host.tick()
        second = host.state()["commit"]
        assert second["uptime"] - second["reload"] == first["uptime"] - first["reload"] + 100
        host.daemon_runs(stray)
        host.reload_mode = "silent"
        host.tick()
        assert host.state()["how"] == "restart" and "commit" not in host.state()

    @pytest.mark.parametrize(
        "bad", ["x", {}, {"pid": 1}, {"pid": 1, "uptime": 2, "reload": -3, "now": 4}, 7, "no-stat", "bad-time"]
    )
    def test_a_commit_of_another_shape_in_the_record_is_not_shown_and_the_record_stays_good(self, host, bad):
        self._armed(host)
        good = self._disarm(host)["commit"]
        if bad == "no-stat":
            bad = {k: v for k, v in good.items() if k != "stat"}
        elif bad == "bad-time":
            bad = dict(good, stat={"name": self.name, "time": "soon"})
        path = host.state_dir / FAM.state_file
        state = dict(host.state(), commit=bad)
        path.write_text(json.dumps(state), encoding="utf-8")
        shown = self._status(host)
        assert shown["ok"] and shown["restored_at"] == state["restored_at"] and "commit" not in shown

    @pytest.mark.parametrize("author", [True, None, 0, "no", False])
    def test_a_commit_of_nobodys_is_shown_only_where_it_says_so(self, host, author):
        self._armed(host)
        good = {k: v for k, v in self._disarm(host)["commit"].items() if k != "stat"}
        path = host.state_dir / FAM.state_file
        path.write_text(json.dumps(dict(host.state(), commit=dict(good, author=author, more=1))), encoding="utf-8")
        assert self._status(host).get("commit") == (dict(good, author=False) if author is False else None)

    def test_an_open_session_shows_no_commit(self, host):
        self._armed(host)
        path = host.state_dir / FAM.state_file
        said = {"pid": 1, "uptime": 2, "reload": 1, "now": 4, "stat": {"name": self.name, "time": host.stat_time()}}
        path.write_text(json.dumps(dict(host.state(), commit=said)), encoding="utf-8")
        assert self._status(host)["armed"] is True and "commit" not in self._status(host)


class TestOneAnswerAboutTheStateFile:
    """v5.68.0-beta.31 (Q168, INV-009): an existing state file that cannot be trusted is never "no session". Arm, disarm, status and the tick give ONE answer."""

    BAD = {
        "malformed JSON": "{ nope",
        "a JSON list": "[1, 2]",
        "an object with missing fields": '{"service": "dhcp4"}',
        "a bad restore object": None,  # filled from a real state below
    }

    def _write(self, host, kind):
        host.write_config(_config())
        if kind == "absent":
            return
        host.arm()
        path = host.state_dir / FAM.state_file
        if kind == "pending":
            return
        if kind == "restored":
            state = host.state()
            state.update(restored_at="2026-10-10T12:05:00+00:00", how="reload", evidence="config-get")
            path.write_text(json.dumps(state))
            return
        if kind == "a bad restore object":
            state = host.state()
            state["restore"] = {"severity": 5}
            path.write_text(json.dumps(state))
            return
        path.write_text(self.BAD[kind])

    @pytest.mark.parametrize(
        "kind", ["malformed JSON", "a JSON list", "an object with missing fields", "a bad restore object"]
    )
    def test_a_file_that_exists_and_cannot_be_trusted_is_bad_state_everywhere(self, host, kind):
        self._write(host, kind)
        status = host.op("investigation-status", {"service": FAM.service})
        assert status["ok"] is False and status["error"] == "bad-state" and status["armed"] is None
        assert (
            "cannot be trusted" in status["detail"]
            and "--self-restore --now" in status["detail"]
            and status["state_file"].endswith(FAM.state_file)
        )
        disarm = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert disarm["ok"] is False and disarm["error"] == "bad-state" and "cannot be trusted" in disarm["detail"]
        arm = host.arm(5)
        assert (
            arm["ok"] is False
            and arm["error"] == "armed"
            and arm["existing"]["unreadable"] is True
            and "cannot be trusted" in arm["detail"]
        )
        tick = host.tick("--now")
        assert (
            tick["ok"] is False
            and tick["failed"][0]["error"].startswith("the state file is not usable")
            and host.last_code == 1
        )
        assert host.signals == [] and host.config() == _config(), "nothing was restored, signaled or overwritten"

    def test_an_absent_file_is_no_session_everywhere(self, host):
        self._write(host, "absent")
        status = host.op("investigation-status", {"service": FAM.service})
        assert status["ok"] is True and status["armed"] is False
        assert (
            host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})["detail"] == "not armed"
        )
        assert host.tick("--now")["checked"] == 0
        assert host.arm(5)["ok"] is True

    def test_a_pending_file_is_a_session_everywhere(self, host):
        self._write(host, "pending")
        assert host.op("investigation-status", {"service": FAM.service})["armed"] is True
        assert host.arm(5)["idempotent"] is True
        assert host.tick("--now")["restored"] == [{"service": FAM.service, "how": "reload"}]

    def test_a_restored_file_is_a_finished_session_everywhere(self, host):
        self._write(host, "restored")
        status = host.op("investigation-status", {"service": FAM.service})
        assert status["armed"] is False and status["restored_at"] and status["evidence"] == "config-get"
        assert (
            host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})["detail"]
            == "already restored"
        )
        # build 19 (Q212): a restored session whose FILE still carries the marker is asked about again at every tick (tests/test_kea_helper_config_write.py::TestTheTickKeepsVerifying); a
        # finished session is one whose file does not - this is that one
        host.write_config(_config(at_debug=False, marker=False))
        host.loaded = _config(at_debug=False, marker=False)  # ... and the RUNNING daemon carries none either
        assert host.tick("--now")["restored"] == []
        assert host.arm(5)["ok"] is True

    @pytest.mark.skipif(
        os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
        reason="needs a POSIX non-root user to make a file unreadable",
    )
    def test_an_unreadable_file_is_bad_state_too(self, host):
        self._write(host, "pending")
        path = host.state_dir / FAM.state_file
        path.chmod(0)
        try:
            assert host.op("investigation-status", {"service": FAM.service})["error"] == "bad-state"
            assert (
                host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})["error"]
                == "bad-state"
            )
            assert host.arm(5)["error"] == "armed"
            assert host.tick("--now")["failed"]
        finally:
            path.chmod(0o600)

    def test_a_dangling_symlink_is_a_file_that_exists_and_cannot_be_read(self, host):
        if os.name == "nt":
            pytest.skip("symlinks need privileges on Windows")
        host.state_dir.mkdir(parents=True, exist_ok=True)
        (host.state_dir / FAM.state_file).symlink_to(host.tmp_path / "nowhere")
        assert host.op("investigation-status", {"service": FAM.service})["error"] == "bad-state"


class TestTheLogIsFollowedNotAssumed:
    """v5.68.0-beta.31 (Q168, INV-010): log evidence follows the file's identity across rotation and is read incrementally; an exhausted or unreadable log is unconfirmed, never success."""

    @property
    def OK(self):
        return f"2026-10-10 12:00:00.095 INFO  [{FAM.logger}.{FAM.service}/1] {FAM.prefix}_DYNAMIC_RECONFIGURATION_SUCCESS dynamic server reconfiguration succeeded"

    def _cursor(self, host):
        return host.helper._LogCursor(str(host.log))

    def test_appended_lines_are_read(self, host):
        cursor = self._cursor(host)
        host._append("new line one", self.OK)
        assert cursor.new_lines()[-1] == self.OK
        assert cursor.new_lines() == [], "and only once"

    def test_a_truncation_in_place_is_read_from_the_start(self, host):
        host.log_flood(
            2000
        )  # (a file the truncation makes SMALLER than the offset: the same inode grown past it again cannot be told from an append - the socket is the arbiter then)
        cursor = self._cursor(host)
        host.log_rotate(rename=False, then=self.OK + "\n")
        assert cursor.new_lines() == [self.OK]

    def test_a_rename_with_a_smaller_new_file(self, host):
        cursor = self._cursor(host)
        host.log_rotate(rename=True, then=self.OK + "\n")
        assert self.OK in cursor.new_lines()

    def test_a_rename_with_a_new_file_LARGER_than_the_old_offset_is_read_from_its_start(self, host):
        """Beta.30 read a rotated file from the OLD offset whenever it had grown past it: the completion line at byte 10 of the new file was never seen."""
        cursor = self._cursor(host)
        size_before = os.path.getsize(host.log)
        host.log_rotate(rename=True, then=self.OK + "\n" + "x" * (size_before * 3) + "\n")
        assert self.OK in cursor.new_lines()

    def test_the_completion_line_written_to_the_old_file_just_before_the_rotation_is_found_in_dot_1(self, host):
        cursor = self._cursor(host)
        host._append(self.OK)
        host.log_rotate(rename=True, then="a fresh line\n")
        lines = cursor.new_lines()
        assert self.OK in lines and "a fresh line" in lines

    @staticmethod
    def _complete():
        return f"2026-12-31 12:00:00.095 INFO  [{FAM.logger}.{FAM.service}/1] {FAM.prefix}_CONFIG_COMPLETE {FAM.prefix.lower()} server has completed configuration"

    @pytest.mark.parametrize("log", ["whole", "rotated", "rotated-twice", "dot-1-unreadable", "cut"])
    def test_completions_are_counted_only_where_no_line_can_have_been_missed(self, host, monkeypatch, log):
        """(Q291, the reader's R37 and R38) The count signs a reload as the Kea host's own. A completion another program caused, in a file the helper did not read, must not read as "there was one":
        rotated once the old file is `.1` and is read to its end; rotated twice it is `.2`, and an unreadable `.1` says nothing."""
        host.log_flood(2000)
        cursor, ids = self._cursor(host), (f"{FAM.prefix}_CONFIG_COMPLETE",)
        host._append(self._complete())  # another program's: it is what must not be missed
        if log == "cut":
            host.log_rotate(rename=False, then=self._complete() + "\n")
        elif log != "whole":
            host.log_rotate(rename=True, then=self._complete() + "\n")
        if log == "rotated-twice":
            os.replace(str(host.log) + ".1", str(host.log) + ".2")
            os.replace(host.log, str(host.log) + ".1")
            host.log.write_text(self._complete() + "\n", encoding="utf-8")
        if log == "dot-1-unreadable":
            real = host.helper._LogCursor._read
            monkeypatch.setattr(
                host.helper._LogCursor,
                "_read",
                lambda self, path, start: (None, 0) if path.endswith(".1") else real(self, path, start),
            )
        assert cursor.completions(ids) == {"whole": 1, "rotated": 2}.get(log)

    @pytest.mark.parametrize("name", ["", ".service"], ids=["root", "its-own-logger"])
    @pytest.mark.parametrize("twice", [True, False], ids=["twice", "control-once"])
    def test_two_loggers_of_one_name_say_nothing_of_where_the_line_goes(self, host, name, twice):
        """(Q291, the reader's R34) Kea 3.0.5, 3.2.1 and 3.3.4 take two entries of one name, `-t` and start, and write the completion line by the FIRST of two entries of the root logger and by the
        LAST of two of the logger's own (measured, both daemons): no count of either file may sign a reload."""
        h, path = host.helper, str(host.log)
        entry = {"severity": "INFO", "output-options": [{"output": path}]}
        named = {**entry, "name": FAM.logger + name.replace("service", FAM.service)}
        section = {"loggers": [{**entry, "name": FAM.logger}, *([named] if name else []), *([named] if twice else [])]}
        assert h._completions_are_written(FAM.service, h._loggers_of(section), path) is not twice

    def test_two_mebibytes_of_noise_before_the_one_line_that_matters(self, host):
        cursor = self._cursor(host)
        host.log_flood(2 << 20, last_line=self.OK)
        lines = cursor.new_lines()
        assert lines[-1] == self.OK and cursor.scanned > host.helper._LOG_READ_MAX

    def test_sixty_five_mebibytes_exhaust_the_scan(self, host):
        cursor = self._cursor(host)
        host.log_flood(65 << 20, last_line=self.OK)
        cursor.new_lines()
        assert cursor.exhausted is True and cursor.new_lines() == []

    def test_an_exhausted_log_is_unconfirmed_never_success_and_the_restart_is_taken(self, host, monkeypatch):
        monkeypatch.setattr(host.helper, "_LOG_SCAN_MAX", 3 << 20)
        host.write_config(_config())
        host.arm()
        host.socket_mode = "silent"
        host.reload_mode = "silent"
        host.restart_mode = "same_pid"
        real_kill = host._kill

        def flood_then_complete(pid, sig):
            real_kill(pid, sig)
            host.log_flood(4 << 20, last_line=self.OK)  # the completion line is past the scan budget

        monkeypatch.setattr(os, "kill", flood_then_complete)
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert reply["ok"] is False and host.state()["restored_at"] is None and len(host.restarts()) == 1

    def test_a_log_deleted_during_the_wait_reads_as_unreadable(self, host):
        cursor = self._cursor(host)
        host.log.unlink()
        assert cursor.new_lines() is None

    def test_a_log_replaced_by_a_new_file_without_the_line_is_unconfirmed(self, host):
        cursor = self._cursor(host)
        host.log_rotate(rename=True, then="nothing of interest\n")
        assert self.OK not in (cursor.new_lines() or [])

    def test_an_unreadable_log_before_the_signal_means_no_cursor_and_the_socket_decides(self, host):
        host.write_config(_config())
        host.arm()
        host.log.unlink()
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert reply["ok"] and host.state()["evidence"] == "config-get"


class TestABuild15RecordIsVerifiedLikeAnyOther:
    """v5.68.0-beta.31 (Q168, INV-011): every host record is verified by the one contract, whatever build armed it."""

    def _as_armed_by_build_15(self, host, **arm):
        host.write_config(
            {
                FAM.section: {
                    **_config()[FAM.section],
                    "loggers": [
                        {**_config()[FAM.section]["loggers"][0], "output-options": [{"output": str(host.log)}]}
                    ],
                }
            }
        )
        host.arm(**arm)
        state = host.state()
        state.pop("log_path", None)
        for key in ("attempts", "needs_hand", "evidence", "verified_by_build"):
            state.pop(key, None)
        (host.state_dir / FAM.state_file).write_text(json.dumps(state))
        return state

    def test_with_a_socket_it_is_verified_by_the_daemons_answer_and_the_log_path_is_recorded(self, host):
        before = self._as_armed_by_build_15(host)
        host.reload_mode = "applied_hidden"
        reply = host.tick("--now")
        assert reply["ok"] and host.state()["evidence"] == "config-get"
        after = host.state()
        assert after["log_path"] == str(host.log) and after["verified_by_build"] == host.helper.HELPER_BUILD
        assert (after["until"], after["restore"], after["armed_at"]) == (
            before["until"],
            before["restore"],
            before["armed_at"],
        )

    def test_with_only_a_log_it_is_verified_by_the_completion_line(self, host):
        self._as_armed_by_build_15(host)
        host.socket_mode = "absent"
        assert host.tick("--now")["ok"] and host.state()["evidence"] == "log"

    def test_with_neither_there_is_no_evidence_and_the_record_is_otherwise_untouched(self, host):
        before = self._as_armed_by_build_15(host)
        host.socket_mode = "absent"
        host.log.unlink()
        for n in range(3):
            out = host.tick("--now")
            assert out["ok"] is False and "no way to see whether Kea re-read its file" in out["failed"][0]["error"]
            assert host.state()["attempts"] == n + 1
        after = host.state()
        assert (after["until"], after["restore"], after["armed_at"]) == (
            before["until"],
            before["restore"],
            before["armed_at"],
        )
        assert after["restored_at"] is None and host.signals == []

    def test_a_weaker_rule_is_never_presented_as_verification(self, host):
        self._as_armed_by_build_15(host)
        host.socket_mode = "silent"
        host.reload_mode = "silent"
        host.restart_mode = "same_pid"
        assert host.tick("--now")["ok"] is False and host.state()["restored_at"] is None, (
            "an active unit is not a restore, whatever build armed it"
        )


class TestADaemonThatAnsweredOnceIsJudgedByItsAnswer:
    """The release audit's two P1s (Q168 fixup): the socket is the arbiter for the WHOLE verification. A daemon that answered once - with the investigation level still running - and then
    went silent is never rescued by a completion line in the log (another instance wrote it) or by a fresh process (a unit whose `-c` is not this file)."""

    def _disarm(self, host):
        return host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})

    def _armed_at_debug(self, host):
        host.write_config(_config())
        host.arm()

    def test_f1_a_restarted_daemon_that_answered_at_debug_and_then_went_silent_is_not_a_restore(self, host):
        self._armed_at_debug(host)
        host.reload_mode = "silent"  # the reload is not taken: the one restart decides
        host.restart_mode = "fresh_but_old"  # a new pid that still runs the old config
        host.socket_mode = {
            "before": "silent",
            "after": ["at-debug", "silent"],
        }  # after the restart: one answer at DEBUG 55 with the marker, then silence
        reply = self._disarm(host)
        assert reply["ok"] is False and host.state()["restored_at"] is None, reply
        assert len(host.restarts()) == 1

    def test_f1_the_same_restart_with_the_socket_silent_from_the_start_is_process_evidence(self, host):
        self._armed_at_debug(host)
        host.reload_mode = "silent"
        host.socket_mode = "silent"
        reply = self._disarm(host)
        assert reply["ok"] and reply["how"] == "restart" and host.state()["evidence"] == "process"

    def test_f2_a_completion_line_after_a_socket_that_answered_at_debug_is_not_evidence(self, host):
        """Poll 1 the daemon answers DEBUG/55 + marker; poll 2 its socket times out while the completion line lands (written by another instance of Kea)."""
        self._armed_at_debug(host)
        host.reload_mode = "started_not_applied"
        host.restart_mode = "same_pid"
        host.socket_mode = ["at-debug", "at-debug", "silent"]  # the pre-check, poll 1, then silence
        host.log_on_ask = (
            3,
            [
                f"2026-10-10 12:00:00.095 INFO  [{FAM.logger}.{FAM.service}/1] {FAM.prefix}_DYNAMIC_RECONFIGURATION_SUCCESS dynamic server reconfiguration succeeded with file: x"
            ],
        )  # lands as poll 2 is asked
        reply = self._disarm(host)
        assert reply["ok"] is False and host.state()["restored_at"] is None, reply
        assert len(host.restarts()) == 1, "the log line was not taken for the answer: the one restart was spent"

    def test_f2_the_same_with_no_socket_at_all_is_log_evidence(self, host):
        self._armed_at_debug(host)
        host.socket_mode = "absent"
        reply = self._disarm(host)
        assert reply["ok"] and reply["how"] == "reload" and host.state()["evidence"] == "log" and host.restarts() == []


class TestTheMatcherAcceptsTheOperatorsOwnDebug:
    """F3: the restore object may itself be DEBUG/55 (the operator's own level when logging was turned on); after the restore the FILE says so and the daemon shows the same."""

    def test_a_file_that_is_itself_debug_55_without_a_marker_matches_a_daemon_showing_exactly_that(self, helper):
        file_entry = {"name": FAM.logger, "severity": "DEBUG", "debuglevel": 55}
        seen = {"present": True, "severity": "DEBUG", "debuglevel": 55, "marker": None}
        assert helper._daemon_matches(seen, file_entry) is True

    def test_the_same_daemon_with_the_marker_still_carried_is_not_a_match(self, helper):
        file_entry = {"name": FAM.logger, "severity": "DEBUG", "debuglevel": 55}
        seen = {"present": True, "severity": "DEBUG", "debuglevel": 55, "marker": {"until": "x"}}
        assert helper._daemon_matches(seen, file_entry) is False

    def test_a_file_without_a_level_does_not_match_a_daemon_at_the_investigation_level(self, helper):
        seen = {"present": True, "severity": "DEBUG", "debuglevel": 55, "marker": None}
        assert helper._daemon_matches(seen, {"name": FAM.logger}) is False

    def test_an_end_to_end_restore_to_the_operators_own_debug_55_is_recorded_by_the_daemons_answer(self, host):
        host.write_config(_config())
        own = {"severity": "DEBUG", "debuglevel": 55}
        host.arm(5, restore=own)
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert reply["ok"] and host.state()["how"] == "reload" and host.state()["evidence"] == "config-get", reply
        assert host.restarts() == [], "no restart was spent on a restore that was already right"


class TestTheRestartBudgetIsSpentOnDiskFirst:
    """F4 and F5: the one restart is recorded BEFORE it is issued, and an extension of the session does not forget it."""

    def test_f4_the_state_on_disk_already_says_restarts_1_when_the_restart_itself_blows_up(self, host, monkeypatch):
        host.write_config(_config())
        host.arm()
        host.reload_mode = "silent"
        host.socket_mode = "silent"
        real = host._run_bin

        def dies_on_restart(name, args, **kw):
            if name == "systemctl" and args[:1] == ["try-restart"]:
                raise KeyboardInterrupt("the helper was killed between the restart and the end of the restore")
            return real(name, args, **kw)

        monkeypatch.setattr(host.helper, "_run_bin", dies_on_restart)
        with pytest.raises(KeyboardInterrupt):
            host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert host.state()["restarts"] == 1, "the budget was spent on disk before systemctl was asked"

    def test_f4_the_next_tick_does_not_restart_kea_again(self, host, monkeypatch):
        host.write_config(_config())
        host.arm()
        state = host.state()
        state["restarts"] = 1
        (host.state_dir / FAM.state_file).write_text(json.dumps(state), encoding="utf-8")
        host.reload_mode = "silent"
        host.socket_mode = "silent"
        host.now = NOW + timedelta(minutes=6)
        out = host.tick()
        assert out["ok"] is False and host.restarts() == []

    def test_f5_an_extension_keeps_the_spent_restart_the_failures_and_the_hand_flag(self, host):
        host.write_config(_config())
        host.arm(5)
        state = host.state()
        state.update(restarts=1, attempts=4, needs_hand=True, last_error="nothing shows it", verified_by_build=17)
        (host.state_dir / FAM.state_file).write_text(json.dumps(state), encoding="utf-8")
        reply = host.arm(15)
        assert reply["ok"] and reply.get("extended_from"), reply
        after = host.state()
        assert (after["restarts"], after["attempts"], after["needs_hand"], after["last_error"]) == (
            1,
            4,
            True,
            "nothing shows it",
        )
        assert after["extended_from"] == state["until"] and after["verified_by_build"] == 17


class TestEveryWaitIsBoundedByTheClock:
    """F6: the waits are measured in time, not in sleeps - a socket that accepts and never answers costs two socket waits a poll, and the verification still ends on its deadline."""

    def test_await_reload_ends_within_the_hup_wait_plus_two_socket_waits_against_a_hanging_socket(self, host):
        host.write_config(_config())
        host.socket_mode = "hang"
        before = host.clock
        verdict = host.helper._await_reload(
            ("unix", "x"), None, host.helper._logger_entry(_config(at_debug=False, marker=False))
        )
        assert verdict == ("none", None, None)
        assert host.clock - before <= host.helper._HUP_WAIT_S + 2 * host.helper._SOCKET_WAIT_S + 0.5

    def test_await_restart_ends_within_the_restart_wait_plus_two_socket_waits_against_a_hanging_socket(self, host):
        host.write_config(_config())
        host.socket_mode = "hang"
        host.main_pid = 9001  # a new, active process
        before = host.clock
        verdict = host.helper._await_restart(
            FAM.unit, 4242, ("unix", "x"), None, host.helper._logger_entry(_config(at_debug=False, marker=False))
        )
        assert verdict == ("ok", "process", None), (
            "a daemon that NEVER answered is judged by the process: a new active pid, settled"
        )
        assert host.clock - before <= host.helper._RESTART_WAIT_S + 2 * host.helper._SOCKET_WAIT_S + 0.5

    def test_the_socket_wait_is_two_seconds(self, helper):
        assert helper._SOCKET_WAIT_S == 2.0


class TestATamperedCounterIsBadState:
    """F8: a counter the arm never writes as anything but an integer is not a state this helper wrote - never a traceback."""

    @pytest.mark.parametrize("bad", ["x", None, True, 1.5, [1]])
    def test_all_four_ops_say_bad_state(self, host, bad):
        host.write_config(_config())
        host.arm()
        state = host.state()
        state["restarts"] = bad
        (host.state_dir / FAM.state_file).write_text(json.dumps(state), encoding="utf-8")
        payload = {"service": FAM.service, "path": str(host.conf)}
        status = host.op("investigation-status", {"service": FAM.service})
        assert status["ok"] is False and status["error"] == "bad-state"
        disarm = host.op("investigation-disarm", payload)
        assert disarm["ok"] is False and disarm["error"] == "bad-state"
        arm = host.arm()
        assert arm["ok"] is False and arm["error"] == "armed" and arm["existing"]["unreadable"] is True
        tick = host.tick("--now")
        assert tick["ok"] is False and tick["failed"] and "not usable" in tick["failed"][0]["error"]


class TestTheStoredLogPathFallsBackToTheFilesOwnOutput:
    """F10: a stored `log_path` that no longer reads must not cost the log evidence the file's own logger can give."""

    def test_a_stored_path_that_is_gone_and_a_file_logger_that_exists_is_log_evidence(self, host, monkeypatch):
        cfg = _config()
        cfg[FAM.section]["loggers"][0]["output-options"] = [{"output": str(host.log)}]
        host.write_config(cfg)
        host.arm(log_path=str(host.log))
        state = host.state()
        state["log_path"] = str(host.tmp_path / "gone.log")
        (host.state_dir / FAM.state_file).write_text(json.dumps(state), encoding="utf-8")
        host.socket_mode = "absent"
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert reply["ok"] and reply["how"] == "reload" and host.state()["evidence"] == "log", reply


class TestEveryVerifiedRestoreNamesTheBuildThatVerifiedIt:
    """F7: `verified_by_build` is written with the one `restored_at`, whatever armed the record."""

    def test_a_record_that_already_had_a_log_path_still_gets_it(self, host):
        host.write_config(_config())
        host.arm()
        assert "verified_by_build" not in host.state() or host.state()["verified_by_build"] is None
        host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert host.state()["verified_by_build"] == host.helper.HELPER_BUILD


@only_kea_dhcp4
class TestALineIsNeverCutAcrossReads:
    """F11: an id split across two 1 MiB reads is found (and counted once)."""

    def test_the_completion_id_split_across_the_read_boundary_is_found_once(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_LOG_READ_MAX", 64)
        log = tmp_path / "k.log"
        log.write_text("start\n", encoding="utf-8")
        cursor = helper._LogCursor(str(log))
        line = "2026-10-10 12:00:00.095 INFO  [kea-dhcp4.dhcp4/1] DHCP4_DYNAMIC_RECONFIGURATION_SUCCESS dynamic server reconfiguration succeeded\n"
        with open(log, "a", encoding="utf-8") as f:
            f.write("x" * 40 + "\n" + line)
        lines = cursor.new_lines()
        found = [ln for ln in lines if "DHCP4_DYNAMIC_RECONFIGURATION_SUCCESS" in ln]
        assert len(found) == 1 and found[0].endswith("succeeded"), lines

    def test_a_partial_line_is_kept_until_it_is_finished(self, helper, tmp_path):
        log = tmp_path / "k.log"
        log.write_text("", encoding="utf-8")
        cursor = helper._LogCursor(str(log))
        with open(log, "a", encoding="utf-8") as f:
            f.write("DHCP4_DYNAMIC_RECON")
        assert cursor.new_lines() == []
        with open(log, "a", encoding="utf-8") as f:
            f.write("FIGURATION_SUCCESS ok\n")
        assert cursor.new_lines() == ["DHCP4_DYNAMIC_RECONFIGURATION_SUCCESS ok"]

    def test_the_unfinished_tail_of_a_rotated_file_is_flushed_through_the_same_splitter(self, helper, tmp_path):
        log = tmp_path / "k.log"
        log.write_text("", encoding="utf-8")
        cursor = helper._LogCursor(str(log))
        with open(log, "a", encoding="utf-8") as f:
            f.write("whole line\ntail without newline")
        assert cursor.new_lines() == ["whole line"]
        os.replace(log, str(log) + ".1")
        log.write_text("fresh\n", encoding="utf-8")
        assert cursor.new_lines() == ["tail without newline", "fresh"]


class TestTwoRestoresAtOnce:
    def test_a_restore_that_finds_the_session_already_restored_under_the_lock_does_nothing(self, host):
        host.write_config(_config())
        host.arm()
        stale = host.state()  # what a caller loaded BEFORE it took the lock
        assert host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})["restored"] is True
        signals, restarts = len(host.signals), len(host.restarts())
        ok, how, detail = host.helper._restore_state(FAM.service, stale)
        assert (ok, how, detail) == (True, "reload", "already restored")
        assert len(host.signals) == signals and len(host.restarts()) == restarts, (
            "no second signal, and the one restart is not spent"
        )

    def test_a_state_file_that_became_unreadable_underneath_is_not_overwritten_by_the_restore(self, host):
        host.write_config(_config())
        host.arm()
        stale = host.state()
        (host.state_dir / FAM.state_file).write_text("{ garbage")
        ok, how, detail = host.helper._restore_state(FAM.service, stale)
        assert ok is False and "changed underneath" in detail
        assert (host.state_dir / FAM.state_file).read_text() == "{ garbage"


class TestTheControlSocketIsFoundInTheConfig:
    def _c(self, helper, sockets=None, singular=None):
        section = {}
        if sockets is not None:
            section["control-sockets"] = sockets
        if singular is not None:
            section["control-socket"] = singular
        return _socket_of(helper, {FAM.section: section})[0]

    def test_a_unix_socket_is_preferred(self, helper):
        got = self._c(
            helper,
            [
                {
                    "socket-type": "http",
                    "socket-address": "127.0.0.1",
                    "socket-port": 8000,
                    "authentication": {"type": "basic", "clients": [{"user": "u", "password": "p"}]},
                },
                {"socket-type": "unix", "socket-name": "/run/kea/k4.sock"},
            ],
        )
        assert got == ("unix", "/run/kea/k4.sock")

    def test_a_plain_local_http_socket_with_inline_credentials(self, helper):
        entry = {
            "socket-type": "http",
            "socket-address": "0.0.0.0",
            "socket-port": 8004,
            "authentication": {"type": "basic", "clients": [{"user": "jen", "password": "pw"}]},
        }
        assert self._c(helper, [entry]) == ("http", ("127.0.0.1", 8004, "jen", "pw"))

    @pytest.mark.skipif(os.name == "nt", reason="a credential is read through a directory descriptor")
    def test_a_plain_local_http_socket_with_credential_files_under_directory(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_CRED_ROOT", str(tmp_path))
        monkeypatch.setattr(helper, "_credential_file_ok", lambda st, service="dhcp4": True)
        (tmp_path / "u").write_text("jen\n")
        (tmp_path / "p").write_text("secret\n")
        entry = {
            "socket-type": "http",
            "socket-address": "::",
            "socket-port": 8005,
            "authentication": {
                "type": "basic",
                "directory": str(tmp_path),
                "clients": [{"user-file": "u", "password-file": "p"}],
            },
        }
        assert self._c(helper, [entry]) == ("http", ("::1", 8005, "jen", "secret"))

    @pytest.mark.skipif(os.name == "nt", reason="a credential is read through a directory descriptor")
    def test_the_directory_defaults_to_etc_kea(self, helper, tmp_path, monkeypatch):
        assert helper._CRED_ROOT == "/etc/kea"
        monkeypatch.setattr(
            helper, "_CRED_ROOT", str(tmp_path)
        )  # the default IS the wall's root: files placed there are found with no `directory` key
        monkeypatch.setattr(helper, "_credential_file_ok", lambda st, service="dhcp4": True)
        (tmp_path / "u").write_text("jen\n")
        (tmp_path / "p").write_text("pw\n")
        entry = {
            "socket-type": "http",
            "socket-address": "127.0.0.1",
            "socket-port": 8004,
            "authentication": {"type": "basic", "clients": [{"user-file": "u", "password-file": "p"}]},
        }
        assert self._c(helper, [entry]) == ("http", ("127.0.0.1", 8004, "jen", "pw"))

    def test_a_remote_address_is_no_socket_evidence(self, helper):
        entry = {
            "socket-type": "http",
            "socket-address": "10.1.2.3",
            "socket-port": 8004,
            "authentication": {"type": "basic", "clients": [{"user": "a", "password": "b"}]},
        }
        assert self._c(helper, [entry]) is None

    def test_https_is_no_socket_evidence(self, helper):
        entry = {
            "socket-type": "http",
            "socket-address": "127.0.0.1",
            "socket-port": 8004,
            "trust-anchor": "/etc/kea/ca.pem",
            "cert-file": "/c",
            "key-file": "/k",
            "authentication": {"type": "basic", "clients": [{"user": "a", "password": "b"}]},
        }
        assert self._c(helper, [entry]) is None

    def test_http_without_basic_auth_is_no_socket_evidence(self, helper):
        assert self._c(helper, [{"socket-type": "http", "socket-address": "127.0.0.1", "socket-port": 8004}]) is None

    def test_the_singular_pre_2_7_2_map_is_a_one_entry_list(self, helper):
        assert self._c(helper, singular={"socket-type": "unix", "socket-name": "/run/kea/old.sock"}) == (
            "unix",
            "/run/kea/old.sock",
        )

    def test_neither_is_none(self, helper):
        assert (
            self._c(helper) is None
            and helper._control_socket(None)[0] is None
            and _socket_of(helper, {FAM.section: {"control-sockets": "x"}})[0] is None
        )
        assert self._c(helper, [{"socket-type": "unix", "socket-name": "relative.sock"}]) is None


@only_kea_dhcp4
class TestAskingTheDaemon:
    """`_ask_daemon` against real sockets: a reply the daemon keeps the connection open after, one it closes after, a list (the Control Agent's wrapping), garbage, nothing listening."""

    REPLY = {"result": 0, "arguments": {"Dhcp4": {"loggers": []}}}

    def _serve_http(self, reply_bytes, close_after=True, expect_auth=None):
        import threading

        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        seen = {}

        def run():
            conn, _ = server.accept()
            with conn:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += conn.recv(4096)
                head, _, rest = data.partition(b"\r\n\r\n")
                length = int(
                    [h.split(b":")[1] for h in head.split(b"\r\n") if h.lower().startswith(b"content-length")][0]
                )
                while len(rest) < length:
                    rest += conn.recv(4096)
                seen["head"], seen["body"] = head.decode(), rest
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + reply_bytes)
                if not close_after:
                    time.sleep(1.5)  # a daemon that keeps the connection open

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return server, seen, thread

    def test_http_with_basic_auth_a_reply_that_closes(self, helper):
        server, seen, thread = self._serve_http(json.dumps([self.REPLY]).encode())
        reply = helper._ask_daemon(("http", ("127.0.0.1", server.getsockname()[1], "jen", "pw")), "config-get")
        thread.join(3)
        server.close()
        assert reply == self.REPLY and json.loads(seen["body"]) == {"command": "config-get"}
        assert "Authorization: Basic " + base64.b64encode(b"jen:pw").decode() in seen["head"]

    def test_http_a_reply_the_daemon_keeps_the_connection_open_after(self, helper):
        server, _seen, thread = self._serve_http(json.dumps(self.REPLY).encode(), close_after=False)
        started = time.monotonic()
        reply = helper._ask_daemon(("http", ("127.0.0.1", server.getsockname()[1], "jen", "pw")), "config-get")
        assert reply == self.REPLY and time.monotonic() - started < 1.4, (
            "returned as soon as the reply parsed, not when the connection closed"
        )
        thread.join(3)
        server.close()

    def test_garbage_is_none(self, helper):
        server, _seen, thread = self._serve_http(b"<html>not json</html>")
        assert helper._ask_daemon(("http", ("127.0.0.1", server.getsockname()[1], "jen", "pw")), "config-get") is None
        thread.join(3)
        server.close()

    def test_nothing_listening_is_none(self, helper):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        assert helper._ask_daemon(("http", ("127.0.0.1", port, "a", "b")), "config-get") is None

    @pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="no unix sockets here")
    def test_a_unix_socket_a_plain_json_reply_and_a_list_reply(self, helper, tmp_path):
        import threading

        for payload in (self.REPLY, [self.REPLY]):
            path = str(tmp_path / f"k{type(payload).__name__}.sock")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(path)
            server.listen(1)

            def run(server=server, payload=payload):
                conn, _ = server.accept()
                with conn:
                    conn.recv(4096)
                    conn.sendall(json.dumps(payload).encode())
                    time.sleep(0.5)

            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            assert helper._ask_daemon(("unix", path), "config-get") == self.REPLY
            thread.join(3)
            server.close()
        assert helper._ask_daemon(("unix", str(tmp_path / "nothing.sock")), "config-get") is None


@only_kea_dhcp4
class TestWhatTheDaemonMustShowToMatchTheFile:
    """`_daemon_matches`: the running logger against the logger of the FILE the helper wrote."""

    def _seen(self, severity="INFO", level=None, marker=None, present=True):
        return {"present": present, "severity": severity, "debuglevel": level, "marker": marker}

    @pytest.mark.parametrize(
        "seen,file_entry,expected",
        [
            (
                {"present": True, "severity": "WARN", "debuglevel": 0, "marker": None},
                {"severity": "WARN", "debuglevel": 0},
                True,
            ),
            (
                {"present": True, "severity": "warn", "debuglevel": 0, "marker": None},
                {"severity": "WARN", "debuglevel": 0},
                True,
            ),
            (
                {"present": True, "severity": "DEBUG", "debuglevel": 55, "marker": None},
                {"severity": "WARN", "debuglevel": 0},
                False,
            ),
            (
                {"present": True, "severity": "WARN", "debuglevel": 0, "marker": {"until": "x"}},
                {"severity": "WARN", "debuglevel": 0},
                False,
            ),
            (
                {"present": True, "severity": "INFO", "debuglevel": 0, "marker": None},
                {"severity": "WARN", "debuglevel": 0},
                False,
            ),
            ({"present": True, "severity": "INFO", "debuglevel": 0, "marker": None}, {"output-options": []}, True),
            ({"present": True, "severity": "DEBUG", "debuglevel": 55, "marker": None}, {"output-options": []}, False),
            ({"present": False, "severity": None, "debuglevel": None, "marker": None}, None, True),
            ({"present": True, "severity": "INFO", "debuglevel": 0, "marker": None}, None, False),
            ({"present": False, "severity": None, "debuglevel": None, "marker": None}, {"severity": "INFO"}, False),
            (None, {"severity": "INFO"}, False),
        ],
    )
    def test_the_table(self, helper, seen, file_entry, expected):
        assert helper._daemon_matches(seen, file_entry) is expected


class TestAnUnresolvedHostRecordIsNeverOverwritten:
    """v5.68.0-beta.30 (Q167, INV-008): `investigation-arm` used to replace the previous state 'restored or not'. The record on the host is authoritative."""

    def _record(self, host):
        return json.loads((host.state_dir / FAM.state_file).read_text(encoding="utf-8"))

    def test_the_same_session_again_is_idempotent_and_writes_nothing(self, host):
        host.arm(5, jen={"server_id": 1, "name": "kea-a"})
        before = self._record(host)
        reply = host.arm(5, jen={"server_id": 1, "name": "kea-a"})
        assert reply["ok"] and reply.get("idempotent") is True
        assert self._record(host) == before

    def test_two_jens_with_the_same_session_do_not_change_whose_record_it_is(self, host):
        host.arm(5, jen={"server_id": 1, "name": "kea-a"})
        reply = host.arm(5, jen={"server_id": 9, "name": "second-jen"})
        assert reply["ok"] and reply.get("idempotent") is True
        assert self._record(host)["jen"] == {"server_id": 1, "name": "kea-a"}

    def test_the_same_restore_with_a_later_deadline_is_an_extension(self, host):
        host.arm(5)
        reply = host.arm(15)
        assert reply["ok"] and reply["extended_from"]
        state = self._record(host)
        assert (
            datetime.fromisoformat(state["until"]) == NOW + timedelta(minutes=15)
            and state["extended_from"] == reply["extended_from"]
        )

    def test_an_earlier_deadline_is_not_an_extension(self, host):
        host.arm(15)
        reply = host.arm(5)  # a Jen restored from an older backup
        assert reply["ok"] is False and reply["error"] == "armed" and reply["existing"]["restore"] == RESTORE
        assert datetime.fromisoformat(self._record(host)["until"]) == NOW + timedelta(minutes=15)

    def test_a_different_restore_object_is_refused_with_the_record(self, host):
        host.arm(5, restore=RESTORE)
        reply = host.arm(5, restore={"created": True})
        assert reply["ok"] is False and reply["error"] == "armed" and reply["existing"]["restore"] == RESTORE
        assert self._record(host)["restore"] == RESTORE, "the original level is still the one the host holds"

    def test_a_different_config_path_is_refused(self, host):
        host.arm(5)
        other = host.conf_dir / "other.conf"
        reply = host.arm(5, path=str(other))
        assert reply["ok"] is False and reply["error"] == "armed"

    def test_a_record_waiting_for_a_person_is_still_unresolved(self, host):
        host.write_config(_config())
        host.arm(-1)
        host.kea_test = (False, {"ok": False, "error": "testerror", "detail": "bad"})
        for _ in range(10):
            host.tick()
        assert self._record(host)["needs_hand"] is True
        host.kea_test = (
            True,
            {"ok": True},
        )  # (the arm now checks the file with `-t` before anything else: it must pass for the record to be what refuses)
        assert host.arm(30, restore={"created": True})["error"] == "armed"

    def test_once_it_is_restored_the_next_arm_is_a_new_session(self, host):
        host.write_config(_config())
        host.arm(5)
        host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        reply = host.arm(5, restore={"created": True})
        assert reply["ok"] and not reply.get("idempotent")
        assert self._record(host)["restore"] == {"created": True} and self._record(host)["restored_at"] is None

    def test_a_state_file_that_cannot_be_read_blocks_an_arm_until_a_person_looks(self, host):
        host.arm(5)
        (host.state_dir / FAM.state_file).write_text("not json")
        reply = host.arm(5)
        assert (
            reply["ok"] is False
            and reply["error"] == "armed"
            and reply["existing"]["unreadable"] is True
            and "cannot be trusted" in reply["detail"]
        )

    def test_the_arms_write_is_guarded_by_the_existing_state_check(self):
        source = _SCRIPT.read_text(encoding="utf-8")
        a = source.index("def op_investigation_arm(")
        body = source[a : source.index("def op_investigation_disarm(")]
        body += source[source.index("def _arm_locked(") : source.index("def op_investigation_disarm(")]
        assert body.index("_read_state(service)") < body.index("_save_state(service, state)")
        assert '"dhcp4"' not in body and '"dhcp6"' not in body, (
            "the arm names no daemon of its own: the service is the payload's, validated"
        )


class TestTheTimersOwnLiveness:
    def test_an_armed_state_with_a_stopped_timer_says_so(self, host):
        host.arm()
        host.timer = "inactive"
        status = host.op("investigation-status", {"service": FAM.service})
        assert status["armed"] is True and status["timer_active"] is False and status["timer_enabled"] is False
        assert status["timer_error"] == "Restoration timer is not active" and status["last_error"] is None, (
            "the timer line is its own field: the restore's reason is never overwritten"
        )

    def test_a_running_timer_is_reported_active_and_enabled(self, host):
        host.arm()
        status = host.op("investigation-status", {"service": FAM.service})
        assert status["timer_active"] is True and status["timer_enabled"] is True and status["last_error"] is None

    def test_nothing_armed_means_the_timer_is_not_asked_about(self, host):
        status = host.op("investigation-status", {"service": FAM.service})
        assert status["armed"] is False and not [c for c in host.calls if c[1][:1] == ["is-active"]]

    def test_the_timer_op_re_asserts_it(self, host):
        host.arm()
        before = len([c for c in host.calls if c[1][:1] == ["enable"]])
        reply = host.op("investigation-timer", {"action": "ensure"})
        assert reply["ok"] is True and reply["timer"] == "systemd"
        assert len([c for c in host.calls if c[1][:1] == ["enable"]]) == before + 1

    def test_the_timer_op_reports_a_host_that_cannot(self, host):
        host.timer = "no-systemctl"
        reply = host.op("investigation-timer", {"action": "ensure"})
        assert reply["ok"] is False and reply["timer"] == "none" and reply["detail"]

    def test_the_timer_op_takes_one_action_only(self, host):
        assert host.op("investigation-timer", {"action": "disable"})["error"] == "not-allowed"
        assert host.op("investigation-timer", {})["error"] == "not-allowed"


# ── Q170 (helper build 18): the four registry rules INV-012..015, and the walls around the restore ───────────────────────────────────────────────


class TestARestartIsIssuedOnlyAfterItsBudgetIsOnDisk:
    """INV-012 (build 18, Q170). The one restart is recorded BEFORE it is issued - and a budget that cannot be recorded (the file or its directory) is a restart that is not issued:
    a helper killed between the restart and the end of the restore must never restart Kea a second time, and a helper that cannot write must not restart it at all."""

    def _stuck(self, host):
        host.write_config(_config())
        host.arm()
        host.reload_mode = "silent"  # the signal is not taken: the one restart decides
        host.socket_mode = "silent"

    def _disarm(self, host):
        return host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})

    def test_a_budget_that_cannot_be_saved_refuses_the_restart(self, host, monkeypatch):
        self._stuck(host)
        real = host.helper._save_state

        def refuses(service, state):
            if state.get("restarts"):
                raise OSError(28, "No space left on device")
            return real(service, state)

        monkeypatch.setattr(host.helper, "_save_state", refuses)
        reply = self._disarm(host)
        assert (
            reply["ok"] is False
            and "restart refused" in reply["detail"]
            and "No space left on device" in reply["detail"]
        ), reply
        assert host.restarts() == [], "Kea was not restarted"
        state = host.state()
        assert state["restored_at"] is None and state["restarts"] == 0, (
            "the session stays unresolved and the budget was given back"
        )

    def test_the_state_directory_is_synced_after_every_state_write(self, host, monkeypatch):
        synced = []
        monkeypatch.setattr(host.helper, "_fsync_dir", lambda directory: synced.append(directory))
        host.write_config(_config())
        host.arm()
        assert str(host.state_dir) in synced

    def test_a_failed_directory_sync_refuses_the_restart_too(self, host, monkeypatch):
        self._stuck(host)

        def fails(directory):
            raise OSError(5, "Input/output error")

        monkeypatch.setattr(host.helper, "_fsync_dir", fails)
        reply = self._disarm(host)
        assert reply["ok"] is False and "restart refused" in reply["detail"] and host.restarts() == []

    def test_the_budget_is_on_disk_when_the_restart_itself_dies(self, host, monkeypatch):
        self._stuck(host)
        real = host._run_bin

        def dies(name, args, **kw):
            if name == "systemctl" and args[:1] == ["try-restart"]:
                raise KeyboardInterrupt("killed between the restart and the end of the restore")
            return real(name, args, **kw)

        monkeypatch.setattr(host.helper, "_run_bin", dies)
        with pytest.raises(KeyboardInterrupt):
            self._disarm(host)
        assert host.state()["restarts"] == 1


class TestAnUnreadableStateDirectoryIsAFailedTick:
    """INV-013 (build 18, Q170). Failing to ENUMERATE the host's records is never proof that none exist."""

    def test_a_directory_that_cannot_be_listed_fails_the_tick_and_says_why(self, host, monkeypatch):
        host.write_config(_config())
        host.arm(-1)
        real = os.listdir
        state_dir = str(host.state_dir)

        def listdir(path="."):
            if str(path) == state_dir:
                raise PermissionError(13, "Permission denied")
            return real(path)

        monkeypatch.setattr(os, "listdir", listdir)
        out = host.tick()  # (the harness asserts the exit status is 1 for a failed tick)
        assert out["ok"] is False and out["checked"] == 0 and out["restored"] == []
        assert (
            "the state directory cannot be read" in out["failed"][0]["error"]
            and "Permission denied" in out["failed"][0]["error"]
        )

    def test_a_directory_that_does_not_exist_is_nothing_armed_yet(self, host):
        out = host.tick()
        assert out["ok"] is True and out["checked"] == 0 and out["failed"] == []

    def test_checked_counts_state_files_only(self, host):
        host.write_config(_config())
        host.arm(-1)
        (host.state_dir / "locks-and-other-things.txt").write_text("x")
        assert host.tick()["checked"] == 1


class TestTheCompletionValidator:
    """INV-014 (build 18, Q170). A record that says it is DONE must be a completion this helper could have written; a malformed one is `bad-state` from all four ops and is
    never acted on. A completed build-15/16 record has no `evidence` key: it is usable, reported as `legacy-unverified`, and never given an evidence it did not have."""

    TS = "2026-10-10T12:03:00+00:00"
    GONE = object()
    # (name, changes to a valid pending record, usable?)
    ROWS = [
        ("valid pending", {}, True),
        ("completed by build 17", {"restored_at": TS, "how": "reload", "evidence": "config-get"}, True),
        ("legacy pending", {"verified_by_build": GONE, "log_path": GONE, "evidence": GONE}, True),
        ("legacy completed", {"restored_at": TS, "how": "reload", "evidence": GONE}, True),
        ("missing deadline", {"until": GONE}, False),
        ("malformed deadline", {"until": "tomorrow"}, False),
        ("malformed completion timestamp", {"restored_at": "yesterday", "how": "reload", "evidence": "log"}, False),
        ("negative restarts", {"restarts": -1}, False),
        ("negative attempts", {"attempts": -3}, False),
        ("completed with a missing how", {"restored_at": TS, "evidence": "log"}, False),
        ("completed with an invalid evidence", {"restored_at": TS, "how": "reload", "evidence": "magic"}, False),
        ("pending with completion fields", {"how": "reload", "evidence": "log"}, False),
    ]

    def _make(self, host, changes):
        host.write_config(_config())
        host.arm(5)
        state = host.state()
        for key, value in changes.items():
            if value is self.GONE:
                state.pop(key, None)
            else:
                state[key] = value
        (host.state_dir / FAM.state_file).write_text(json.dumps(state), encoding="utf-8")
        return state

    @pytest.mark.parametrize("name,changes,usable", ROWS, ids=[r[0] for r in ROWS])
    def test_the_twelve_rows(self, host, name, changes, usable):
        state = self._make(host, changes)
        assert host.helper._state_usable(state, FAM.service) is usable, name
        status = host.op("investigation-status", {"service": FAM.service})
        if usable:
            assert status["ok"] is True, (name, status)
            return
        assert status["ok"] is False and status["error"] == "bad-state", (name, status)
        disarm = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert disarm["ok"] is False and disarm["error"] == "bad-state", (name, disarm)
        arm = host.arm(5)
        assert arm["ok"] is False and arm["error"] == "armed" and arm["existing"]["unreadable"] is True, (name, arm)
        tick = host.tick("--now")
        assert tick["ok"] is False and "not usable" in tick["failed"][0]["error"], (name, tick)

    def test_a_legacy_completed_record_is_reported_legacy_unverified_and_never_synthesised(self, host):
        self._make(host, {"restored_at": self.TS, "how": "reload", "evidence": self.GONE})
        status = host.op("investigation-status", {"service": FAM.service})
        assert status["armed"] is False and status["evidence"] == "legacy-unverified"
        assert "evidence" not in host.state(), (
            "the status view reports it; the file is not rewritten with an evidence it never had"
        )

    def test_a_completed_record_with_evidence_reports_that_evidence(self, host):
        self._make(host, {"restored_at": self.TS, "how": "restart", "evidence": "process"})
        assert host.op("investigation-status", {"service": FAM.service})["evidence"] == "process"


class TestTheCredentialAndSocketWalls:
    """INV-015 (build 18, Q170). The helper, as root, reads a credential or connects to a socket only at a path inside its walls - and only from a config it validated (`-t` in
    this process). The release audit's P1: a daemon-owned /etc/kea let the daemon's account point `directory` at `/`, name `root/.ssh/id_ed25519` as the password file and a
    local port as the socket, and the next armed tick sent root's key there."""

    @pytest.fixture
    def cred(self, helper, tmp_path, monkeypatch):
        root = tmp_path / "etc-kea"
        root.mkdir()
        monkeypatch.setattr(helper, "_CRED_ROOT", str(root))
        monkeypatch.setattr(
            helper, "_credential_file_ok", lambda st, service="dhcp4": True
        )  # (ownership is its own test below: these files are the test user's)
        return root

    def _opened(self, monkeypatch):
        seen = []
        real = os.open

        def spy(path, *a, **k):
            seen.append(str(path))
            return real(path, *a, **k)

        monkeypatch.setattr(os, "open", spy)
        return seen

    @pytest.mark.skipif(os.name == "nt", reason="a credential is read through a directory descriptor")
    def test_a_file_inside_the_wall_is_read_first_line_only(self, helper, cred):
        (cred / "u").write_text("jen\nsecond line\n")
        assert helper._read_credential(str(cred), "u") == "jen"

    def test_directory_slash_reads_nothing_and_opens_nothing(self, helper, cred, monkeypatch):
        opened = self._opened(monkeypatch)
        assert helper._read_credential("/", "etc/passwd") is None
        assert helper._read_credential("/", "u") is None
        assert opened == []

    @pytest.mark.parametrize("name", ["../../root/x", "../secret", "/etc/shadow", "sub/dir", "", ".", ".."])
    def test_a_file_name_that_is_not_a_bare_name_reads_nothing(self, helper, cred, monkeypatch, name):
        opened = self._opened(monkeypatch)
        assert helper._read_credential(str(cred), name) is None
        assert opened == []

    def test_a_directory_that_resolves_outside_the_wall_reads_nothing(self, helper, cred, tmp_path, monkeypatch):
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "u").write_text("root\n")
        opened = self._opened(monkeypatch)
        assert helper._read_credential(str(cred / ".." / "outside"), "u") is None
        assert opened == []

    @posix
    def test_a_symlink_inside_the_wall_is_never_followed(self, helper, cred, tmp_path):
        outside = tmp_path / "root-home"
        outside.mkdir()
        (outside / "id_ed25519").write_text("PRIVATE KEY\n")
        os.symlink(outside / "id_ed25519", cred / "password")
        assert helper._read_credential(str(cred), "password") is None

    @posix
    def test_a_directory_symlink_that_leaves_the_wall_reads_nothing(self, helper, cred, tmp_path):
        outside = tmp_path / "root-home"
        outside.mkdir()
        (outside / "u").write_text("root\n")
        os.symlink(outside, cred / "d")
        assert helper._read_credential(str(cred / "d"), "u") is None

    @pytest.mark.skipif(os.name == "nt", reason="a credential is read through a directory descriptor")
    def test_a_file_over_the_cap_is_not_read(self, helper, cred):
        (cred / "big").write_bytes(b"x" * (1 << 20))
        assert helper._read_credential(str(cred), "big") is None

    @pytest.mark.parametrize(
        "mode,size,uid,expect",
        [
            (0o100644, 10, 0, True),  # root's own, readable
            (0o100664, 10, 0, False),  # group-writable
            (0o100666, 10, 0, False),
            (0o100600, 5000, 0, False),  # over the cap
            (0o040755, 10, 0, False),  # a directory
            (0o120777, 10, 0, False),  # a link
            (0o100640, 10, 105, True),  # the daemon's account (below)
            (0o100640, 10, 1000, False),  # somebody else
        ],
    )
    def test_the_ownership_and_mode_rule(self, helper, monkeypatch, mode, size, uid, expect):
        import types

        monkeypatch.setattr(
            helper, "_unit_account", lambda service: {"name": "_kea", "uid": 105, "gid": 106, "extra_groups": []}
        )
        st = types.SimpleNamespace(st_mode=mode, st_size=size, st_uid=uid, st_nlink=1)
        assert helper._credential_file_ok(st) is expect

    def test_with_the_root_daemon_only_root_owns_a_credential(self, helper, monkeypatch):
        import types

        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        assert (
            helper._credential_file_ok(types.SimpleNamespace(st_mode=0o100640, st_size=1, st_uid=105, st_nlink=1))
            is False
        )

    def test_the_socket_rows(self, helper):
        def sock(name):
            return _socket_of(
                helper, {FAM.section: {"control-sockets": [{"socket-type": "unix", "socket-name": name}]}}
            )[0]

        assert sock("/run/kea/kea4-ctrl.sock") == ("unix", "/run/kea/kea4-ctrl.sock")
        assert sock("/var/run/kea/kea4-ctrl.sock") == ("unix", "/var/run/kea/kea4-ctrl.sock")
        assert sock("/tmp/kea.sock") == ("unix", "/tmp/kea.sock")
        assert sock("/root/s") is None
        assert sock("/etc/kea/s") is None
        assert sock("/run/kea/../../root/s") is None, "a traversal is resolved before the wall looks"
        assert sock("/var/lib/kea/kea4-ctrl.sock") is None

    def test_an_http_socket_whose_credentials_lie_outside_the_wall_is_no_socket(self, helper, cred):
        entry = {
            "socket-type": "http",
            "socket-address": "127.0.0.1",
            "socket-port": 8004,
            "authentication": {
                "type": "basic",
                "directory": "/",
                "clients": [{"user-file": "u", "password-file": "root/.ssh/id_ed25519"}],
            },
        }
        assert _socket_of(helper, {FAM.section: {"control-sockets": [entry]}})[0] is None

    def test_the_restore_checks_the_file_with_t_before_any_socket_on_the_nothing_branch(self, host, monkeypatch):
        """The branch that writes nothing (a person changed the logger since): nothing had validated the file the helper is about to derive a socket from."""
        cfg = _config(
            at_debug=False, marker=False
        )  # a logger that is neither marked nor at DEBUG 55: `_restore_logger` answers "nothing"
        host.write_config(cfg)
        host.arm(-1)
        asked = []
        real = host.helper._control_socket
        monkeypatch.setattr(host.helper, "_control_socket", lambda config, **kw: asked.append(1) or real(config, **kw))
        host.kea_test = (False, {"ok": False, "error": "testerror", "detail": "unknown parameter"})
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert reply["ok"] is False and "testerror" in reply["detail"], reply
        assert asked == [] and host.asks == 0 and host.signals == [], (
            "no socket was derived from, or asked, on a file that failed -t"
        )

    def test_the_arm_checks_the_file_with_t_before_any_socket(self, host, monkeypatch):
        host.write_config(_config())
        asked = []
        real = host.helper._control_socket
        monkeypatch.setattr(host.helper, "_control_socket", lambda config, **kw: asked.append(1) or real(config, **kw))
        host.kea_test = (False, {"ok": False, "error": "testerror", "detail": "unknown parameter"})
        reply = host.arm()
        assert reply["ok"] is False and reply["error"] == "testerror"
        assert asked == [] and not (host.state_dir / FAM.state_file).exists()


@posix
class TestARestoreCannotBeHeldForever:
    """Build 18 (Q170). The restore's lock is bounded and lives where the daemon's account cannot reach it; the unit has a start timeout."""

    def _lock_files(self, host):
        import hashlib

        new = host.state_dir / "locks" / (hashlib.sha256(str(host.conf).encode()).hexdigest()[:16] + ".lock")
        return new, pathlib.Path(str(host.conf) + ".jen_lock")

    def _holding(self, path):
        import fcntl

        fd = os.open(path, os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    @pytest.mark.parametrize("which", [0, 1], ids=["the new lock", "the old lock, held one more build"])
    def test_a_lock_held_by_somebody_else_fails_the_tick_loudly_within_the_bound(self, host, which):
        host.write_config(_config())
        host.arm(-1)
        fd = self._holding(self._lock_files(host)[which])
        try:
            out = host.tick()
        finally:
            os.close(fd)
        assert out["ok"] is False and "the config lock could not be taken" in out["failed"][0]["error"], out
        assert host.clock >= host.helper._TICK_LOCK_WAIT_S and host.restarts() == [] and host.signals == []
        state = host.state()
        assert state["attempts"] == 1 and state["restored_at"] is None

    def test_the_next_tick_after_the_holder_lets_go_finishes_the_job(self, host):
        host.write_config(_config())
        host.arm(-1)
        fd = self._holding(self._lock_files(host)[0])
        assert host.tick()["ok"] is False
        os.close(fd)
        out = host.tick()
        assert out["ok"] is True and host.state()["restored_at"]

    def test_the_lock_lives_in_a_root_only_directory_and_the_old_one_is_taken_too(self, host):
        host.write_config(_config())
        host.arm(5)
        host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        new, old = self._lock_files(host)
        assert new.exists() and old.exists(), "both locks are taken for this one build"
        assert stat.S_IMODE(os.stat(new.parent).st_mode) == 0o700 and stat.S_IMODE(os.stat(new).st_mode) == 0o600

    def test_the_unit_has_a_start_timeout_and_no_persistent_clause(self, host):
        host.arm()
        service = (host.units / "jen-kea-investigation.service").read_text()
        timer = (host.units / "jen-kea-investigation.timer").read_text()
        assert "TimeoutStartSec=120" in service and "Persistent" not in timer


@posix
class TestSymlinksNeverLeaveTheWall:
    """Build 18 (Q170). `_allowed_conf_path` is a string wall; a daemon-owned /etc/kea lets its account plant a symlink at an allowed name. Every reader opens `O_NOFOLLOW`."""

    def _link(self, host):
        target = host.tmp_path / "somewhere-else.conf"
        target.write_text(json.dumps(_config()))
        os.symlink(target, host.conf)
        return target

    def test_the_arm_refuses_a_symlinked_config(self, host):
        self._link(host)
        reply = host.arm()
        assert reply["ok"] is False and reply["error"] == "symlink"
        assert not (host.state_dir / FAM.state_file).exists()

    def test_the_restore_does_not_follow_a_symlink_planted_after_the_arm(self, host):
        host.write_config(_config())
        host.arm(-1)
        os.unlink(host.conf)
        target = self._link(host)
        before = target.read_bytes()
        out = host.tick()
        assert out["ok"] is False and "symlink" in out["failed"][0]["error"]
        assert target.read_bytes() == before and host.signals == [] and host.restarts() == []


class TestEveryRemainingP3OfTheHelperItems:
    """The register's one-liners (Q170 item 12)."""

    def test_a_deeply_nested_payload_is_a_json_error_not_a_traceback(self, host):
        out = io.StringIO()
        code = host.helper.main(
            argv=["jen-kea-helper", "investigation-status"],
            stdin=io.StringIO("[" * 100000),
            stdout=out,
            stderr=io.StringIO(),
        )
        assert code == 2 and json.loads(out.getvalue())["error"] == "bad-json"

    def test_a_daemon_that_already_runs_the_restored_file_is_reported_as_not_signaled(self, host):
        host.write_config(_config(at_debug=False, marker=False))
        host.arm()
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert reply["ok"] is True and reply["how"] == "reload" and reply["signalled"] is False
        assert host.signals == []

    def test_a_restore_that_sent_a_signal_says_so(self, host):
        host.write_config(_config())
        host.arm()
        reply = host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert reply["signalled"] is True and host.signals

    def test_the_dead_code_is_gone(self, helper):
        assert not hasattr(helper, "_kea_binary")
        import inspect

        assert list(inspect.signature(helper._resolve_unit).parameters) == ["service"]
        assert helper._UPDATE_MAX_SIGNATURE == helper._UPDATE_MAX_SIGNERS == 8 * 1024


# ── the fixup of the release audit (F1-F9) ───────────────────────────────────────────────────────────────────────────────────────────────────


def _within(seconds, fn):
    """Run `fn()` on a thread and fail the test, not the run, when it has not returned in `seconds` (a read that waits on a FIFO would hang for ever). What `fn` raised is raised here."""
    import threading

    box = {}

    def run():
        try:
            box["v"] = fn()
        except BaseException as e:
            box["e"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(seconds)
    assert not t.is_alive(), "the call did not return: it is waiting on a file that is not a regular file"
    if "e" in box:
        raise box["e"]
    return box.get("v")


@only_kea_dhcp4
class TestACredentialIsReadFromADescriptorOfEtcKeaWithOneLink:
    """F1 (build 18 fixup). The directory is `_CRED_ROOT` itself, opened by descriptor; the name is opened relative to it; a file with a second link is refused."""

    @pytest.fixture
    def cred(self, helper, tmp_path, monkeypatch):
        root = tmp_path / "etc-kea"
        root.mkdir()
        monkeypatch.setattr(helper, "_CRED_ROOT", str(root))
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        return root

    def test_a_directory_below_the_root_is_not_the_root(self, helper, cred):
        (cred / "sub").mkdir()
        (cred / "sub" / "u").write_text("jen\n")
        assert helper._read_credential(str(cred / "sub"), "u") is None

    @posix
    def test_a_file_with_two_links_is_refused(self, helper, cred, monkeypatch):
        (cred / "u").write_text("jen\n")
        # (Q288) the mode is set, never inherited: under a umask of 0002 the file is group-writable, which the helper refuses on its own, so the two refusals
        # below said nothing of the link count and the read after the unlink failed
        os.chmod(cred / "u", 0o644)
        os.link(cred / "u", cred / "u2")
        import types

        real = helper._credential_file_ok

        def own_by_root(st, service="dhcp4"):
            return real(types.SimpleNamespace(st_mode=st.st_mode, st_size=st.st_size, st_uid=0, st_nlink=st.st_nlink))

        monkeypatch.setattr(helper, "_credential_file_ok", own_by_root)
        assert helper._read_credential(str(cred), "u") is None, (
            "the same inode under two names is the same file anywhere"
        )
        assert helper._read_credential(str(cred), "u2") is None
        os.unlink(cred / "u2")
        assert helper._read_credential(str(cred), "u") == "jen"

    def test_the_link_count_is_part_of_the_rule(self, helper, monkeypatch):
        import types

        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        ok = types.SimpleNamespace(st_mode=0o100644, st_size=3, st_uid=0, st_nlink=1)
        assert helper._credential_file_ok(ok) is True
        assert (
            helper._credential_file_ok(types.SimpleNamespace(st_mode=0o100644, st_size=3, st_uid=0, st_nlink=2))
            is False
        )

    @posix
    def test_a_fifo_as_a_credential_is_refused_without_waiting(self, helper, cred, monkeypatch):
        monkeypatch.setattr(helper, "_credential_file_ok", lambda st, service="dhcp4": stat.S_ISREG(st.st_mode))
        os.mkfifo(cred / "u")
        assert _within(5, lambda: helper._read_credential(str(cred), "u")) is None


@only_kea_dhcp4
@posix
class TestEveryDescriptorJudgedOpenIsNonBlocking:
    """F2 (build 18 fixup). A FIFO at a config path, a log path, a log cursor's path or a TLS member is seen by `fstat` before any read can wait on it."""

    def test_the_five_read_sites_carry_the_flag(self, helper):
        source = _SCRIPT.read_text(encoding="utf-8")
        assert source.count("_READ_FLAGS") >= 6  # the definition and the five sites
        assert helper._READ_FLAGS & os.O_NONBLOCK

    def test_a_fifo_at_the_config_path(self, helper, tmp_path):
        fifo = tmp_path / "kea-dhcp4.conf"
        os.mkfifo(fifo)
        with pytest.raises(helper._ConfLink):
            _within(5, lambda: helper._open_conf(str(fifo)))

    def test_a_fifo_at_a_log_path_for_tail_log(self, helper, tmp_path, monkeypatch):
        fifo = tmp_path / "k.log"
        os.mkfifo(fifo)
        monkeypatch.setattr(helper, "_allowed_log_path", lambda p: True)
        out = io.StringIO()
        code = _within(
            5,
            lambda: helper.main(
                argv=["jen-kea-helper", "tail-log"],
                stdin=io.StringIO(json.dumps({"path": str(fifo)})),
                stdout=out,
                stderr=io.StringIO(),
            ),
        )
        assert code == 0 and json.loads(out.getvalue())["error"] == "missing"

    def test_a_fifo_under_the_log_cursor(self, helper, tmp_path):
        fifo = tmp_path / "k.log"
        os.mkfifo(fifo)
        cursor = helper._LogCursor(str(fifo))
        assert _within(5, cursor.new_lines) is None

    def test_a_fifo_as_a_member_of_the_tls_set(self, helper, tmp_path, monkeypatch):
        d = tmp_path / "set"
        d.mkdir()
        os.mkfifo(d / "server.crt")
        fd = os.open(d, os.O_RDONLY)
        try:
            with pytest.raises(OSError):
                _within(5, lambda: helper._commit_file_set([("server.crt", b"x", None, None, 0o644)], dir_fd=fd))
        finally:
            os.close(fd)


class TestALockTheTickCannotTakeIsARecordedFailure:
    """F3 and F6 (build 18 fixup)."""

    @posix
    def test_a_lock_that_raises_oserror_is_a_failed_attempt_on_the_record(self, host, monkeypatch):
        import contextlib

        host.write_config(_config())
        host.arm(-1)

        @contextlib.contextmanager
        def broken(path, wait_s=None, old_lock=True):
            raise OSError(40, "Too many levels of symbolic links")
            yield

        monkeypatch.setattr(host.helper, "_locked", broken)
        out = host.tick()
        assert out["ok"] is False and "the config lock could not be taken" in out["failed"][0]["error"]
        state = host.state()
        assert (
            state["attempts"] == 1
            and "the config lock could not be taken" in state["last_error"]
            and state["restored_at"] is None
        )

    @posix
    def test_the_two_bounded_waits_share_one_deadline(self, host, monkeypatch):
        import fcntl
        import hashlib

        host.write_config(_config())
        host.arm(-1)
        new = host.state_dir / "locks" / (hashlib.sha256(str(host.conf).encode()).hexdigest()[:16] + ".lock")
        old = pathlib.Path(str(host.conf) + ".jen_lock")
        fd_new, fd_old = os.open(new, os.O_RDWR), os.open(old, os.O_RDWR)
        fcntl.flock(fd_new, fcntl.LOCK_EX)
        fcntl.flock(fd_old, fcntl.LOCK_EX)
        released = []
        real_sleep = host._sleep

        def sleeper(seconds):
            real_sleep(seconds)
            if (
                host.clock >= 10 and not released
            ):  # the holder of the NEW lock lets go half way through the wait; the OLD one never does
                os.close(fd_new)
                released.append(1)

        monkeypatch.setattr(host.helper, "_sleep", sleeper)
        try:
            out = host.tick()
        finally:
            os.close(fd_old)
        assert out["ok"] is False and "config lock" in out["failed"][0]["error"]
        assert host.clock <= host.helper._TICK_LOCK_WAIT_S + 1.0, (
            f"one deadline for both locks, not one each: {host.clock}"
        )


@only_kea_dhcp4
@posix
class TestInstallTlsTakesTheNewLockOnly:
    """F4 (build 18 fixup)."""

    def test_no_jen_lock_appears_beside_the_tls_directory(self, helper, tmp_path, monkeypatch):
        root = tmp_path / "tls"
        monkeypatch.setattr(helper, "_TLS_ROOT", str(root))
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        monkeypatch.setattr(helper, "_STATE_DIR", str(tmp_path / "state"))
        monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: None, raising=False)
        pem = "-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n"
        key = "-----BEGIN PRIVATE KEY-----\nZm9v\n-----END PRIVATE KEY-----\n"
        out = io.StringIO()
        files = {"ca.crt": pem, "server.crt": pem, "server.key": key}
        helper.main(
            argv=["jen-kea-helper", "install-tls"],
            stdin=io.StringIO(json.dumps({"service": "dhcp4", "files": files})),
            stdout=out,
            stderr=io.StringIO(),
        )
        assert json.loads(out.getvalue())["ok"] is True, out.getvalue()
        assert not list(root.rglob("*.jen_lock")) and not (root / "dhcp4.jen_lock").exists()
        assert list((tmp_path / "state" / "locks").glob("*.lock")), (
            "the lock it took is the one in the root-only directory"
        )


class TestTheSocketNote:
    """F7 (build 18 fixup): the reason a socket was not used is recorded, reported, and shown by Jen only beside a failed restore."""

    def _entry(self, **kw):
        return {"socket-type": "http", "socket-address": "127.0.0.1", "socket-port": 8004, **kw}

    def test_the_notes(self, helper):
        def note(sockets):
            return _socket_of(helper, {FAM.section: {"control-sockets": sockets}})[1]

        assert note([]) == "no control socket in the config"
        assert helper._control_socket(None)[1] == "no control socket in the config"
        assert (
            note([{"socket-type": "unix", "socket-name": "/root/s"}])
            == "the unix socket is outside the directories the helper connects to"
        )
        assert note([self._entry(**{"cert-file": "x"})]) == "the http socket is https or not local"
        assert (
            note(
                [
                    self._entry(
                        **{
                            "socket-address": "10.1.2.3",
                            "authentication": {"type": "basic", "clients": [{"user": "a", "password": "b"}]},
                        }
                    )
                ]
            )
            == "the http socket is https or not local"
        )
        assert note(
            [
                self._entry(
                    authentication={
                        "type": "basic",
                        "directory": "/",
                        "clients": [{"user-file": "u", "password-file": "p"}],
                    }
                )
            ]
        ).startswith(
            "the credential file is not one the helper reads (it must be in /etc/kea, a regular file with one link"
        )
        spec, ok_note = _socket_of(
            helper, {FAM.section: {"control-sockets": [{"socket-type": "unix", "socket-name": "/run/kea/k.sock"}]}}
        )
        assert spec == ("unix", "/run/kea/k.sock") and ok_note == ""

    def test_status_reports_the_note_after_an_arm_without_a_socket(self, host):
        host.write_config(_config())
        host.socket_mode = "absent"
        assert host.arm()["ok"] is True
        status = host.op("investigation-status", {"service": FAM.service})
        assert status["socket_note"] == "no control socket in the config"

    def test_a_restore_that_had_a_socket_carries_no_note(self, host):
        host.write_config(_config())
        host.arm()
        host.op("investigation-disarm", {"service": FAM.service, "path": str(host.conf)})
        assert host.op("investigation-status", {"service": FAM.service})["socket_note"] is None


@only_kea_dhcp4
class TestReadConfigNamesAnUnreadableFile:
    """F8 (build 18 fixup)."""

    @pytest.mark.skipif(os.name == "nt", reason="the POSIX path wall")
    def test_an_oserror_is_unreadable_not_invalid_json(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        monkeypatch.setattr(
            helper, "_open_conf", lambda path: (_ for _ in ()).throw(PermissionError(13, "Permission denied"))
        )
        out = io.StringIO()
        helper.main(
            argv=["jen-kea-helper", "read-config"],
            stdin=io.StringIO(json.dumps({"service": "dhcp4", "path": str(tmp_path / "kea-dhcp4.conf")})),
            stdout=out,
            stderr=io.StringIO(),
        )
        reply = json.loads(out.getvalue())
        assert reply["ok"] is False and reply["error"] == "unreadable" and "Permission denied" in reply["detail"]


# ── Q283 (helper build 24): kea-dhcp4 and kea-dhcp6 on ONE Kea host ──────────────────────────────────────────────────────────────────────────────────────────


class Pair:
    """kea-dhcp4 and kea-dhcp6 on one Kea host: ONE state directory, one timer and one clock; each daemon its own file, log, control socket, unit and process. Two `Host`s on the same
    directories, with every call of the helper sent to the daemon it names - by the service, by the unit in a `systemctl` call, by the pid of a signal, by the socket asked. `-t` is a
    daemon's own: a file without that daemon's section is refused, as real Kea refuses it."""

    def __init__(self, helper, monkeypatch, tmp_path):
        self.helper = helper
        self.h4 = Host(helper, monkeypatch, tmp_path, "dhcp4")
        self.h6 = Host(helper, monkeypatch, tmp_path, "dhcp6")
        self.h6.main_pid = 6464
        self.by = {"dhcp4": self.h4, "dhcp6": self.h6}
        self.state_dir = self.h4.state_dir
        self.now = NOW
        self.calls = []
        monkeypatch.setattr(helper, "_now", lambda: self.now)
        monkeypatch.setattr(helper, "_sleep", self.h4._sleep)
        monkeypatch.setattr(helper, "_monotonic", lambda: self.h4.clock + self.h6.clock)
        monkeypatch.setattr(helper, "_run_kea_test", self._kea_test)
        monkeypatch.setattr(helper, "_daemon_pids", lambda service: self.by[service]._daemon_pids(service))
        monkeypatch.setattr(
            helper,
            "_control_socket",
            lambda config, strict=False, service="dhcp4": self.by[service]._control_socket(config, strict, service),
        )
        monkeypatch.setattr(helper, "_ask_daemon", lambda spec, command: self._of_socket(spec)._ask(spec, command))
        monkeypatch.setattr(os, "kill", lambda pid, sig: self._of_pid(pid)._kill(pid, sig))
        monkeypatch.setattr(helper, "_run_bin", self._run_bin)

    def _kea_test(self, service, path, cfg, tls, timeout=None):
        host = self.by[service]
        if not isinstance(cfg, dict) or host.f.section not in cfg:
            host.asked_as.append(service)
            return False, {
                "ok": False,
                "error": "testerror",
                "detail": f"{host.f.logger} -t: no {host.f.section} section",
            }
        return host._kea_test(service, path, cfg, tls, timeout)

    def _of_socket(self, spec):
        return next(h for h in self.by.values() if spec == ("unix", h.sock))

    def _of_pid(self, pid):
        return next(h for h in self.by.values() if h.main_pid == pid)

    def _run_bin(self, name, args, **kw):
        self.calls.append((name, list(args)))
        host = (
            self.h6 if any("dhcp6" in str(a) for a in args) else self.h4
        )  # (the timer's own calls go to one of them: there is one timer)
        return host._run_bin(name, args, **kw)

    def arm(self, service, minutes=5, **extra):
        host = self.by[service]
        payload = {
            "service": service,
            "path": str(host.conf),
            "until": (self.now + timedelta(minutes=minutes)).isoformat(),
            "restore": dict(RESTORE),
            "log_path": str(host.log),
            **extra,
        }
        return self.h4.op("investigation-arm", payload)

    def op(self, name, payload):
        return self.h4.op(name, payload)

    def tick(self, *flags):
        return self.h4.tick(*flags)

    def settled(self):
        """Forget what the arming itself asked (its `-t`, its look for a socket): what is counted from here on is what happens AFTER."""
        for host in self.by.values():
            host.asked_as.clear()
            host.asks, host.signals = 0, []
        self.calls.clear()

    def both_at_debug(self):
        for host in self.by.values():
            host.write_config(_config(service=host.service))

    def record_bytes(self, service):
        return (self.state_dir / f"investigation-{service}.json").read_bytes()

    def untouched(self, service):
        """Nothing was done to this daemon: no signal, no question on its socket, no restart or stop of its unit, no `-t` as it."""
        host = self.by[service]
        unit_calls = [
            c
            for c in self.calls
            if c[0] == "systemctl"
            and c[1][:1] in (["restart"], ["try-restart"], ["stop"], ["reload"])
            and host.f.unit in c[1]
        ]
        return host.signals == [] and host.asks == 0 and unit_calls == [] and service not in host.asked_as


@pytest.fixture
def pair(helper, monkeypatch, tmp_path):
    return Pair(helper, monkeypatch, tmp_path)


AT_DEBUG = {s: _config(service=s) for s in ("dhcp4", "dhcp6")}
RESTORED = {s: _config(at_debug=False, marker=False, service=s) for s in ("dhcp4", "dhcp6")}
EACH_WAY = pytest.mark.parametrize(("first", "second"), [("dhcp4", "dhcp6"), ("dhcp6", "dhcp4")])


@only_kea_dhcp4  # (both daemons are in every test here: the family of the run says nothing)
class TestTwoDaemonsOnOneHost:
    """Build 24 (Q283, INV-007..011 for two daemons). Each daemon has its own record, deadline, file, lock, socket, unit and ids; the ONE timer restores each at its own deadline."""

    @EACH_WAY
    def test_each_is_restored_at_its_own_deadline_and_the_timer_goes_on_for_the_later_one(self, pair, first, second):
        pair.both_at_debug()
        assert pair.arm(first, 5)["ok"] and pair.arm(second, 15)["ok"]
        pair.settled()
        assert pair.tick()["restored"] == [], "neither is due"
        pair.now = NOW + timedelta(minutes=5, seconds=1)
        out = pair.tick()
        assert out["ok"] is True and out["checked"] == 2 and out["restored"] == [{"service": first, "how": "reload"}]
        assert pair.by[first].config() == RESTORED[first] and pair.by[first].state()["evidence"] == "config-get"
        assert pair.by[second].config() == AT_DEBUG[second], (
            "ten minutes left: its file still holds DEBUG 55 and the marker"
        )
        assert pair.by[second].state()["restored_at"] is None and pair.untouched(second)
        status = pair.op("investigation-status", {"service": second})
        assert status["armed"] is True and status["timer_active"] is True and status["timer_enabled"] is True
        assert not [c for c in pair.calls if c[1][:1] in (["disable"], ["stop"])], (
            "the timer is never stopped while a record is armed (nor at all: a tick with nothing due does nothing)"
        )
        pair.now = NOW + timedelta(minutes=15, seconds=1)
        out = pair.tick()
        assert out["restored"] == [{"service": second, "how": "reload"}]
        assert pair.by[second].config() == RESTORED[second] and pair.by[second].state()["evidence"] == "config-get"
        assert pair.tick()["restored"] == []

    @EACH_WAY
    def test_arming_one_never_shortens_lengthens_or_rewrites_the_session_of_the_next(self, pair, first, second):
        pair.both_at_debug()
        assert pair.arm(first, 5, jen={"server_id": 1, "name": "kea-a"})["ok"]
        before = pair.record_bytes(first)
        reply = pair.arm(second, 60, jen={"server_id": 1, "name": "kea-a"})
        assert reply["ok"] is True and "extended_from" not in reply and "idempotent" not in reply
        assert pair.record_bytes(first) == before, "the first record is the same bytes"
        assert datetime.fromisoformat(pair.by[first].state()["until"]) == NOW + timedelta(minutes=5)
        assert datetime.fromisoformat(pair.by[second].state()["until"]) == NOW + timedelta(minutes=60)
        reply = pair.arm(
            second, 2
        )  # an EARLIER deadline for the second is refused against ITS record, and is never taken for the first's
        assert reply["error"] == "armed" and reply["existing"]["service"] == second
        assert pair.record_bytes(first) == before

    @EACH_WAY
    def test_a_restore_of_one_never_touches_the_logger_the_file_or_the_process_of_the_next(self, pair, first, second):
        pair.both_at_debug()  # the second daemon's file holds DEBUG 55 and a marker too, and nobody armed it on this host
        pair.arm(first, 5)
        bytes_before, mtime_before = pair.by[second].conf.read_bytes(), pair.by[second].conf.stat().st_mtime_ns
        reply = pair.op("investigation-disarm", {"service": first, "path": str(pair.by[first].conf)})
        assert reply["ok"] is True and reply["restored"] is True
        assert pair.by[first].config() == RESTORED[first]
        assert (
            pair.by[second].conf.read_bytes() == bytes_before
            and pair.by[second].conf.stat().st_mtime_ns == mtime_before
        )
        assert not (pair.by[second].conf_dir / (pair.by[second].conf.name + ".jen_backup")).exists()
        assert pair.untouched(second) and pair.by[second].loaded == AT_DEBUG[second]
        assert set(pair.by[first].asked_as) == {first}, (
            "every `-t` and every socket of the restore was the restored daemon's own"
        )
        assert pair.tick("--now")["restored"] == [], "and there is no record of the second to act on"

    @EACH_WAY
    @pytest.mark.parametrize("damage", ["{ nope", "[1, 2]", "{}", ""], ids=["not JSON", "a list", "no fields", "empty"])
    def test_a_record_that_cannot_be_read_is_bad_state_for_its_daemon_only(self, pair, first, second, damage):
        pair.both_at_debug()
        pair.arm(first, -1)
        pair.arm(second, -1)
        (pair.state_dir / f"investigation-{second}.json").write_text(damage, encoding="utf-8")
        pair.settled()
        out = pair.tick()
        assert out["ok"] is False and out["checked"] == 2
        assert out["restored"] == [{"service": first, "how": "reload"}], "the readable record's restore ran"
        assert [f["service"] for f in out["failed"]] == [second]
        assert pair.by[first].config() == RESTORED[first] and pair.by[second].config() == AT_DEBUG[second]
        assert pair.untouched(second), "nothing is done on the word of a record that cannot be trusted"
        good, bad = (
            pair.op("investigation-status", {"service": first}),
            pair.op("investigation-status", {"service": second}),
        )
        assert good["ok"] is True and good["restored_at"]
        assert bad["ok"] is False and bad["error"] == "bad-state" and bad["armed"] is None
        assert (
            bad["state_file"].endswith(f"investigation-{second}.json")
            and f"investigation-{second}.json" in bad["detail"]
        )
        assert f"investigation-{first}.json" not in bad["detail"], (
            "the sentence names the file that is bad, not the one beside it"
        )

    @EACH_WAY
    def test_a_bad_record_of_one_does_not_refuse_the_arm_or_the_disarm_of_the_next(self, pair, first, second):
        pair.both_at_debug()
        pair.state_dir.mkdir(exist_ok=True)
        (pair.state_dir / f"investigation-{second}.json").write_text("{ nope", encoding="utf-8")
        assert pair.arm(first, 5)["ok"] is True, "INV-008 is the record of THIS daemon"
        reply = pair.arm(second, 5)
        assert (
            reply["error"] == "armed"
            and reply["existing"]["unreadable"] is True
            and f"investigation-{second}.json" in reply["detail"]
        )
        assert pair.op("investigation-disarm", {"service": first, "path": str(pair.by[first].conf)})["restored"] is True
        reply = pair.op("investigation-disarm", {"service": second, "path": str(pair.by[second].conf)})
        assert (
            reply["error"] == "bad-state"
            and (pair.state_dir / f"investigation-{second}.json").read_text(encoding="utf-8") == "{ nope"
        )

    def test_self_restore_now_restores_both_without_waiting(self, pair):
        pair.both_at_debug()
        pair.arm("dhcp4", 60)
        pair.arm("dhcp6", 600)
        out = pair.tick("--now")
        assert out["ok"] is True and out["checked"] == 2
        assert out["restored"] == [{"service": "dhcp4", "how": "reload"}, {"service": "dhcp6", "how": "reload"}]
        for service, host in pair.by.items():
            state = host.state()
            assert host.config() == RESTORED[service] and state["restored_at"] and state["evidence"] == "config-get", (
                service
            )
            assert state["verified_by_build"] == 28 and host.signals == [(host.main_pid, pair.helper._SIGHUP)]

    @EACH_WAY
    def test_a_restore_that_fails_for_one_is_not_the_failure_of_the_next(self, pair, first, second):
        pair.both_at_debug()
        pair.arm(first, -1)
        pair.arm(second, -1)
        pair.by[first].kea_test = (False, {"ok": False, "error": "testerror", "detail": "unknown parameter"})
        out = pair.tick()
        assert out["ok"] is False and pair.h4.last_code == 1, "a failed restore is a failed unit"
        assert out["restored"] == [{"service": second, "how": "reload"}] and [f["service"] for f in out["failed"]] == [
            first
        ]
        assert pair.by[first].state()["restored_at"] is None and pair.by[first].state()["attempts"] == 1
        assert pair.by[second].state()["attempts"] == 0 and pair.by[second].state()["last_error"] is None
        pair.by[first].kea_test = (True, {"ok": True})
        assert pair.tick()["restored"] == [{"service": first, "how": "reload"}]

    @EACH_WAY
    def test_the_one_restart_of_one_is_not_spent_from_the_budget_of_the_next(self, pair, first, second):
        pair.both_at_debug()
        pair.arm(first, -1)
        pair.arm(second, -1)
        pair.by[first].reload_mode = "silent"  # the first daemon ignores the SIGHUP: it gets its ONE restart
        out = pair.tick()
        assert sorted((r["service"], r["how"]) for r in out["restored"]) == sorted(
            [(first, "restart"), (second, "reload")]
        )
        restarted = [c[1][1] for c in pair.calls if c[1][:1] == ["try-restart"]]
        assert restarted == [pair.by[first].f.unit], "only the unit of the daemon that did not answer was restarted"
        assert pair.by[first].state()["restarts"] == 1 and pair.by[second].state()["restarts"] == 0

    def test_an_unreadable_directory_says_nothing_is_known_of_either(self, pair, monkeypatch):
        pair.both_at_debug()
        pair.arm("dhcp6", -1)
        real, state_dir = os.listdir, str(pair.state_dir)
        monkeypatch.setattr(
            os,
            "listdir",
            lambda path=".": (
                (_ for _ in ()).throw(PermissionError(13, "Permission denied"))
                if str(path) == state_dir
                else real(path)
            ),
        )
        out = pair.tick()
        assert out["ok"] is False and [f["service"] for f in out["failed"]] == ["dhcp4", "dhcp6"]
        assert all("the state directory cannot be read" in f["error"] for f in out["failed"])


@only_kea_dhcp4
class TestOneDaemonsEvidenceIsNeverTheNextDaemons:
    """Build 24 (Q283, INV-007 and INV-010 for two daemons). kea-dhcp4 and kea-dhcp6 may write ONE log file (pass/q283/m6/FACTS.md F36) and may both have a control socket: a completion
    id, a refusal or an answer of one daemon never verifies, and never fails, the restore of the next."""

    def _one_log(self, pair):
        pair.h6.log = pair.h4.log  # both loggers name the same file

    @EACH_WAY
    def test_the_completion_id_of_one_in_a_shared_log_does_not_verify_the_restore_of_the_next(
        self, pair, first, second, monkeypatch
    ):
        self._one_log(pair)
        pair.both_at_debug()
        victim, noisy = pair.by[first], pair.by[second]
        pair.arm(first, -1)
        victim.socket_mode, victim.reload_mode, victim.restart_mode = "absent", "silent", "same_pid"
        real_kill = victim._kill

        def the_next_daemon_reloads_just_then(pid, sig):
            real_kill(pid, sig)
            tag = f"[{noisy.f.logger}.{noisy.service}/1] {noisy.f.prefix}"
            victim._append(
                f"2026-10-10 12:00:00.001 INFO  {tag}_DYNAMIC_RECONFIGURATION initiate server reconfiguration using file: y",
                f"2026-10-10 12:00:00.095 INFO  {tag}_DYNAMIC_RECONFIGURATION_SUCCESS dynamic server reconfiguration succeeded with file: y",
            )

        monkeypatch.setattr(victim, "_kill", the_next_daemon_reloads_just_then)
        out = pair.tick()
        assert out["restored"] == [] and out["failed"][0]["service"] == first
        state = victim.state()
        assert state["restored_at"] is None and "evidence" not in state and state["restarts"] == 1, (
            "its own daemon never said so: the one restart was spent and it is still unresolved"
        )
        assert "the reload started" not in state["last_error"], (
            "nor is the next daemon's START line quoted as this one's"
        )

    @EACH_WAY
    def test_the_refusal_id_of_one_in_a_shared_log_does_not_fail_the_restore_of_the_next(
        self, pair, first, second, monkeypatch
    ):
        self._one_log(pair)
        pair.both_at_debug()
        mine, noisy = pair.by[first], pair.by[second]
        pair.arm(first, -1)
        mine.socket_mode = "absent"  # log evidence only
        real_kill = mine._kill

        def the_next_daemon_refuses_a_file_just_then(pid, sig):
            tag = f"[{noisy.f.logger}.{noisy.service}/1] {noisy.f.prefix}"
            mine._append(
                f"2026-10-10 12:00:00.000 ERROR {tag}_CONFIG_LOAD_FAIL configuration error using file: y",
                f"2026-10-10 12:00:00.000 FATAL {tag}_DYNAMIC_RECONFIGURATION_FAIL dynamic server reconfiguration failed with file: y",
            )
            real_kill(pid, sig)

        monkeypatch.setattr(mine, "_kill", the_next_daemon_refuses_a_file_just_then)
        out = pair.tick()
        assert out["ok"] is True and out["restored"] == [{"service": first, "how": "reload"}]
        assert mine.state()["evidence"] == "log" and mine.restarts() == []

    @EACH_WAY
    def test_an_answer_that_carries_the_section_of_the_next_daemon_is_not_an_answer(
        self, pair, first, second, monkeypatch
    ):
        """A socket that turned out to be the other daemon's (a copied `control-sockets` block): its `config-get` has no section of the daemon being restored."""
        pair.both_at_debug()
        mine, theirs = pair.by[first], pair.by[second]
        theirs.daemon_runs(
            RESTORED[second]
        )  # the daemon that answers is at its own plain level: nothing about it says DEBUG
        monkeypatch.setattr(pair.helper, "_ask_daemon", lambda spec, command: theirs._ask(spec, command))
        assert pair.helper._daemon_logger_now(("unix", mine.sock), first) is None
        assert pair.helper._daemon_logger_now(("unix", theirs.sock), second)["present"] is True, (
            "the control: its own daemon is read"
        )
        pair.arm(first, -1)
        mine.reload_mode = "applied_hidden"  # the completion line is hidden and the socket is not this daemon's: nothing may call it done but the restart
        out = pair.tick()
        assert out["restored"] == [{"service": first, "how": "restart"}] and mine.state()["evidence"] == "process"

    def test_the_ids_of_kea_dhcp6_are_kea_dhcp4s_with_the_prefix_and_no_id_is_in_both(self, helper):
        four, six = helper._INV_IDS["dhcp4"], helper._INV_IDS["dhcp6"]
        assert four == {
            "ok": helper._RELOAD_OK_IDS,
            "started": helper._RELOAD_STARTED_IDS,
            "fail": helper._RELOAD_FAIL_IDS,
            "start_fail": helper._START_FAIL_IDS,
        }, "kea-dhcp4's are the four tuples build 23 read (tests/kea_compat/test_log_levels.py reads them by name)"
        assert six == {
            "ok": ("DHCP6_DYNAMIC_RECONFIGURATION_SUCCESS",),  # pass/q283/m6/FACTS.md F26
            "started": ("DHCP6_DYNAMIC_RECONFIGURATION",),  # F26
            "fail": ("DHCP6_DYNAMIC_RECONFIGURATION_FAIL", "DHCP6_CONFIG_LOAD_FAIL"),  # F28
            "start_fail": ("DHCP6_CONFIG_LOAD_FAIL", "DHCP6_INIT_FAIL", "DHCP6_SERVER_FAILED"),  # F29, F30
        }
        assert {k: tuple(i.replace("DHCP4_", "DHCP6_") for i in v) for k, v in four.items()} == six
        for kind in four:
            for line in (f"x {i} y" for i in four[kind]):
                assert helper._find_id([line], six[kind]) is None
            for line in (f"x {i} y" for i in six[kind]):
                assert helper._find_id([line], four[kind]) is None
        assert helper._find_id(["x DHCP6_DYNAMIC_RECONFIGURATION_SUCCESS y"], six["started"]) is None, (
            "the START id is a whole word: the completion line is not a start"
        )


@only_kea_dhcp4
class TestARecordBelongsToTheDaemonItsFileNameSays:
    """Build 24 (Q283, INV-014 for two daemons)."""

    @EACH_WAY
    def test_a_record_that_names_the_next_daemon_is_bad_state_and_is_never_acted_on(self, pair, first, second):
        pair.both_at_debug()
        pair.arm(first, -1)
        (pair.state_dir / f"investigation-{second}.json").write_bytes(
            pair.record_bytes(first)
        )  # a copy under the other name: `service` says `first`
        (pair.state_dir / f"investigation-{first}.json").unlink()
        pair.settled()
        out = pair.tick()
        assert out["restored"] == [] and [f["service"] for f in out["failed"]] == [second]
        assert pair.by[first].config() == AT_DEBUG[first] and pair.untouched(first) and pair.untouched(second)
        assert pair.op("investigation-status", {"service": second})["error"] == "bad-state"
        assert pair.helper._state_usable(json.loads(pair.record_bytes(second)), first) is True, (
            "the control: under its own name it is a record"
        )

    @posix  # (the name of a file is read with `posixpath`: these are paths on the Kea host)
    def test_a_kea_dhcp6_session_is_never_armed_on_or_restored_from_the_file_that_carries_kea_dhcp4s_name(self, pair):
        pair.both_at_debug()
        payload = {
            "service": "dhcp6",
            "path": str(pair.h4.conf),
            "until": (NOW + timedelta(minutes=5)).isoformat(),
            "restore": dict(RESTORE),
        }
        assert pair.op("investigation-arm", payload) == {
            "ok": False,
            "error": "not-allowed",
            "helper_version": 7,
            "helper_build": 28,
        }
        assert (
            pair.op("investigation-disarm", {"service": "dhcp6", "path": str(pair.h4.conf)})["error"] == "not-allowed"
        )
        assert not pair.state_dir.exists() and pair.calls == [] and pair.untouched("dhcp4") and pair.untouched("dhcp6")

    def test_a_custom_file_name_names_no_daemon_and_kea_dhcp6s_own_check_is_what_refuses_a_kea_dhcp4_file(self, pair):
        custom = pair.h4.conf_dir / "site.conf"
        custom.write_text(json.dumps(AT_DEBUG["dhcp4"]), encoding="utf-8")
        payload = {
            "service": "dhcp6",
            "path": str(custom),
            "until": (NOW + timedelta(minutes=5)).isoformat(),
            "restore": dict(RESTORE),
        }
        reply = pair.op("investigation-arm", payload)
        assert (
            reply["ok"] is False
            and reply["error"] == "testerror"
            and not (pair.state_dir / "investigation-dhcp6.json").exists()
        )
        assert json.loads(custom.read_text(encoding="utf-8")) == AT_DEBUG["dhcp4"]


@only_kea_dhcp4
class TestBuild24AddsNoOpNoUnitAndNoDaemonNameOutsideItsTables:
    """Build 24 (Q283). What did NOT change, and the whole-file source rule that keeps a third `"Dhcp4"` from being typed into the restore."""

    def test_the_two_timer_units_are_the_bytes_build_23_installed(self, helper):
        import hashlib

        assert (
            hashlib.sha256(helper._TIMER_SERVICE_TEXT.encode()).hexdigest()
            == "82c230ca5d863226fef9a926be10136b88296fe438b72a2f9f1c37f9c221d962"
        )
        assert (
            hashlib.sha256(helper._TIMER_TEXT.replace("AccuracySec=1s\n", "").encode()).hexdigest()
            == "d8f825ff53c10b9be274d0fc339a429a984895a863256b35e92033c680c0383c"
        ), "build 25 (Q284) adds one line to the timer, `AccuracySec=1s`: TestTheTimerFiresWithinASecondOfItsMinute"
        assert helper._TIMER_NAME == "jen-kea-investigation", (
            "a host armed by build 23 is not asked to rewrite a unit or to `daemon-reload` by build 24"
        )

    def test_there_are_eighteen_ops_and_two_state_files(self, helper):
        assert len(helper._OPS) == 18 and helper.HELPER_BUILD == 28
        assert (
            sorted(helper._INV_SECTIONS) == sorted(helper._INV_LOGGERS) == sorted(helper._INV_IDS) == ["dhcp4", "dhcp6"]
        )
        assert [helper._state_path(s).rsplit("/", 1)[-1].rsplit("\\", 1)[-1] for s in ("dhcp4", "dhcp6")] == [
            "investigation-dhcp4.json",
            "investigation-dhcp6.json",
        ]
        for name, matches in (
            ("investigation-dhcp4.json", True),
            ("investigation-dhcp6.json", True),
            ("investigation-d2.json", False),
            ("investigation-dhcp6.json\n", False),
        ):
            assert bool(helper._STATE_FILE_RE.fullmatch(name)) is matches, name

    def test_no_function_of_the_investigation_half_names_a_daemon_itself(self):
        """The whole file, by `ast`: from `_restore_logger` to `_self_restore` (and every function between them) no string constant in a function BODY is a section, a logger or an id
        of one daemon, and the two service names are spelled in only the functions whose job is to tell kea-dhcp4's build-23 call from kea-dhcp6's."""
        import ast

        tree = ast.parse(_SCRIPT.read_text(encoding="utf-8"))
        functions = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
        names = [f.name for f in functions]
        half = functions[names.index("_restore_logger") : names.index("_self_restore") + 1]
        assert len(half) >= 40 and {
            "_reload_daemon",
            "_arm_locked",
            "_reverify",
            "_daemon_logger_now",
            "_state_usable",
        } <= {f.name for f in half}
        may_spell_a_service = {"_inv_socket", "_inv_logger_now", "_names_the_other_daemons_file"}
        found = []
        for function in half:
            for node in function.body:
                for sub in ast.walk(node):
                    if not (isinstance(sub, ast.Constant) and isinstance(sub.value, str)):
                        continue
                    if sub is getattr(function.body[0], "value", None):
                        continue  # the docstring
                    text = sub.value
                    if any(w in text for w in ("Dhcp4", "Dhcp6", "kea-dhcp4", "kea-dhcp6", "DHCP4_", "DHCP6_")):
                        found.append((function.name, text[:50]))
                    if text in ("dhcp4", "dhcp6") and function.name not in may_spell_a_service:
                        found.append((function.name, text))
        assert found == []

    @pytest.mark.parametrize(
        ("address", "four", "six"),
        [
            (None, "127.0.0.1", "::1"),
            ("0.0.0.0", "127.0.0.1", "127.0.0.1"),
            ("::", "::1", "::1"),
            ("::1", "::1", "::1"),
            ("127.0.0.1", "127.0.0.1", "127.0.0.1"),
        ],
    )
    def test_an_http_socket_with_no_address_is_asked_where_that_daemon_listens(self, helper, address, four, six):
        """kea-dhcp4 listens on 127.0.0.1 and kea-dhcp6 on [::1] when the socket names no address, and kea-dhcp6 does not answer on 127.0.0.1 (pass/q283/m6/FACTS.md F32)."""
        entry = {
            "socket-type": "http",
            "socket-port": 8000,
            "authentication": {"type": "basic", "clients": [{"user": "jen", "password": "pw"}]},
        }
        if address is not None:
            entry["socket-address"] = address
        assert helper._control_socket({"Dhcp4": {"control-sockets": [entry]}})[0] == ("http", (four, 8000, "jen", "pw"))
        assert helper._control_socket({"Dhcp6": {"control-sockets": [entry]}}, service="dhcp6")[0] == (
            "http",
            (six, 8000, "jen", "pw"),
        )
        assert helper._control_socket({"Dhcp4": {"control-sockets": [entry]}}, service="dhcp6")[0] is None, (
            "kea-dhcp4's block is not kea-dhcp6's socket"
        )


def _watch(pair, monkeypatch):
    """Every SIGHUP and every `systemctl restart` of a tick, in order, each with the daemon it was for and the tick's clock when it was sent."""
    events = []
    kill, run = os.kill, pair.helper._run_bin

    def killed(pid, sig):
        events.append(("hup", pair._of_pid(pid).service, pair.h4.clock + pair.h6.clock))
        return kill(pid, sig)

    def ran(name, args, **kw):
        if name == "systemctl" and args[:1] == ["try-restart"]:
            events.append(("restart", "dhcp6" if "dhcp6" in args[1] else "dhcp4", pair.h4.clock + pair.h6.clock))
        return run(name, args, **kw)

    monkeypatch.setattr(os, "kill", killed)
    monkeypatch.setattr(pair.helper, "_run_bin", ran)
    return events


@only_kea_dhcp4  # (both daemons are in every test here: the family of the run says nothing)
class TestOneDaemonsTroubleNeverHoldsTheNextDaemonsRestore:
    """Build 25 (Q284, FO; INV-027). The tick works each record under its own guard, most overdue first, and leaves the two steps that can take long (a config lock somebody holds, the
    one restart) until its other records have been worked. Every test runs both ways round: the trouble is kea-dhcp4's and then kea-dhcp6's."""

    @EACH_WAY
    def test_an_exception_out_of_one_records_restore_is_that_records_failure_and_the_next_is_restored(
        self, pair, monkeypatch, first, second
    ):
        pair.both_at_debug()
        pair.arm(first, -2)
        pair.arm(second, -1)
        real = pair.helper._restore_locked

        def raising(service, state, path, *args, **kwargs):
            if service == first:
                raise RuntimeError("boom in the first record")
            return real(service, state, path, *args, **kwargs)

        monkeypatch.setattr(pair.helper, "_restore_locked", raising)
        out = pair.tick()
        assert out["ok"] is False and out["checked"] == 2
        assert out["restored"] == [{"service": second, "how": "reload"}]
        assert out["failed"] == [{"service": first, "error": "helper-exception: boom in the first record"}]
        state = pair.by[first].state()
        assert state["restored_at"] is None and state["attempts"] == 1
        assert state["last_error"] == "helper-exception: boom in the first record"
        assert pair.by[second].config() == RESTORED[second] and pair.by[second].state()["evidence"] == "config-get"
        monkeypatch.setattr(pair.helper, "_restore_locked", real)
        assert pair.tick()["restored"] == [{"service": first, "how": "reload"}], "and the next tick retries the first"

    @EACH_WAY
    def test_a_resolved_records_file_that_cannot_be_walked_never_ends_the_tick_for_the_next(self, pair, first, second):
        """Reader H's S7: `"loggers": 5` in the file of a record that is already resolved raised out of the re-verification and ended the tick before the next record."""
        pair.both_at_debug()
        pair.arm(first, -2)
        assert pair.tick()["restored"] == [{"service": first, "how": "reload"}]
        pair.by[first].conf.write_text(json.dumps({pair.by[first].f.section: {"loggers": 5}}), encoding="utf-8")
        pair.arm(second, -1)
        out = pair.tick()
        assert out["ok"] is True and out["restored"] == [{"service": second, "how": "reload"}]
        assert pair.by[second].config() == RESTORED[second]

    @EACH_WAY
    def test_the_most_overdue_record_is_worked_first(self, pair, monkeypatch, first, second):
        pair.both_at_debug()
        pair.arm(first, -1)
        pair.arm(second, -30)
        events = _watch(pair, monkeypatch)
        out = pair.tick()
        assert [e[:2] for e in events] == [("hup", second), ("hup", first)]
        assert out["restored"] == [{"service": second, "how": "reload"}, {"service": first, "how": "reload"}]

    @EACH_WAY
    def test_a_resolved_record_is_looked_at_after_every_open_one(self, pair, monkeypatch, first, second):
        pair.both_at_debug()
        pair.arm(first, -30)
        assert pair.tick()["restored"] == [{"service": first, "how": "reload"}]
        pair.by[first].write_config(
            AT_DEBUG[first]
        )  # the marker of the finished session is back in its file: a re-restore
        state = pair.by[first].state()
        marked = copy.deepcopy(AT_DEBUG[first])
        for entry in marked[pair.by[first].f.section]["loggers"]:
            if "user-context" in entry:
                entry["user-context"]["jen-investigation"]["until"] = state["until"]
        pair.by[first].write_config(marked)
        pair.arm(second, -1)
        events = _watch(pair, monkeypatch)
        out = pair.tick()
        assert [e[:2] for e in events][:1] == [("hup", second)], "the open session before the look at a finished one"
        assert {"service": second, "how": "reload"} in out["restored"]

    @EACH_WAY
    def test_a_resolved_record_inside_its_window_is_restored_again_after_every_open_one(self, pair, first, second):
        """INV-027, the order (Q285, IW; the pass on Q284, A7 and mutation H15). The test above arms its finished session thirty minutes back: past `_REVERIFY_WINDOW` nobody looks at
        it, so its order could not be wrong, and `_overdue_first` reversed (resolved records FIRST) kept every test green. Here the finished session is five minutes old, its marker is
        back in its file, and the tick restores it AGAIN - after the open session. The second restore of a record is read in `restored` (its `again`)."""
        pair.both_at_debug()
        pair.arm(first, -5)
        assert pair.tick()["restored"] == [{"service": first, "how": "reload"}]
        state = pair.by[first].state()
        assert pair.helper._parse_iso(state["until"]) + pair.helper._REVERIFY_WINDOW > pair.now, (
            "the premise: it is looked at"
        )
        marked = copy.deepcopy(AT_DEBUG[first])
        for entry in marked[pair.by[first].f.section]["loggers"]:
            if "user-context" in entry:
                entry["user-context"]["jen-investigation"]["until"] = state["until"]
        pair.by[first].write_config(marked)
        pair.arm(second, -1)
        out = pair.tick()
        assert [(r["service"], bool(r.get("again"))) for r in out["restored"]] == [(second, False), (first, True)], out
        assert pair.by[first].config() == RESTORED[first] and pair.by[second].config() == RESTORED[second]
        assert pair.by[first].state()["re_restores"] == 1

    @posix
    @EACH_WAY
    def test_a_busy_config_lock_is_left_until_the_next_record_is_restored_and_then_waited_twenty_seconds(
        self, pair, monkeypatch, first, second
    ):
        import fcntl
        import hashlib

        pair.both_at_debug()
        pair.arm(first, -2)
        pair.arm(second, -1)
        conf = pair.by[first].conf
        lock = pair.state_dir / "locks" / (hashlib.sha256(str(conf).encode()).hexdigest()[:16] + ".lock")
        fd = os.open(lock, os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX)
        events = _watch(pair, monkeypatch)
        try:
            out = pair.tick()
        finally:
            os.close(fd)
        assert events == [("hup", second, 0.0)], "the next daemon was told before a second was waited for the lock"
        assert out["restored"] == [{"service": second, "how": "reload"}]
        assert [f["service"] for f in out["failed"]] == [first] and "config lock" in out["failed"][0]["error"]
        waited = pair.h4.clock + pair.h6.clock
        assert pair.helper._TICK_LOCK_WAIT_S <= waited <= pair.helper._TICK_LOCK_WAIT_S + 1.0, waited
        assert pair.by[first].state()["attempts"] == 1 and pair.by[first].config() == AT_DEBUG[first]
        assert pair.tick()["restored"] == [{"service": first, "how": "reload"}], (
            "the holder let go: the next tick restores it"
        )

    @posix
    @EACH_WAY
    def test_the_tick_gives_a_busy_config_lock_twenty_seconds_by_the_clock(self, pair, first, second):
        """INV-027 "at most 20 s" (Q285, IW; mutation H5). The test above compares the wait with the module's own constant, so the constant at 60 passed it. The number here is the
        rule's own."""
        import fcntl
        import hashlib

        pair.both_at_debug()
        pair.arm(first, -2)
        pair.arm(second, -1)
        conf = pair.by[first].conf
        lock = pair.state_dir / "locks" / (hashlib.sha256(str(conf).encode()).hexdigest()[:16] + ".lock")
        fd = os.open(lock, os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            out = pair.tick()
        finally:
            os.close(fd)
        assert [f["service"] for f in out["failed"]] == [first] and "config lock" in out["failed"][0]["error"]
        waited = pair.h4.clock + pair.h6.clock
        assert 20.0 <= waited <= 21.0, waited

    @EACH_WAY
    def test_the_one_restart_is_issued_only_after_the_next_record_is_restored(self, pair, monkeypatch, first, second):
        pair.both_at_debug()
        pair.arm(first, -2)
        pair.arm(second, -1)
        pair.by[first].socket_mode, pair.by[first].reload_mode = (
            "absent",
            "silent",
        )  # a daemon that takes the signal and shows nothing
        events = _watch(pair, monkeypatch)
        out = pair.tick()
        assert [e[:2] for e in events] == [("hup", first), ("hup", second), ("hup", first), ("restart", first)]
        assert events[1][2] <= pair.helper._HUP_WAIT_S + 1.0, (
            f"the next daemon waited for the first one's signal only, never for its restart: {events[1][2]}"
        )
        assert out["ok"] is True
        assert out["restored"] == [{"service": second, "how": "reload"}, {"service": first, "how": "restart"}]
        assert pair.by[first].state()["restarts"] == 1 and pair.by[first].config() == RESTORED[first]

    @EACH_WAY
    def test_a_record_that_came_due_during_a_slow_step_is_looked_at_once_more_in_the_same_tick(
        self, pair, monkeypatch, first, second
    ):
        pair.both_at_debug()
        pair.arm(first, -2)
        pair.arm(second, 1)  # not due when the tick begins
        pair.by[first].socket_mode, pair.by[first].reload_mode = "absent", "silent"
        run = pair.helper._run_bin

        def slow(name, args, **kw):
            if name == "systemctl" and args[:1] == ["try-restart"]:
                pair.now = NOW + timedelta(
                    seconds=61
                )  # the restart took a minute: the second daemon's deadline passed in it
            return run(name, args, **kw)

        monkeypatch.setattr(pair.helper, "_run_bin", slow)
        out = pair.tick()
        assert out["restored"] == [{"service": first, "how": "restart"}, {"service": second, "how": "reload"}]
        assert pair.by[second].config() == RESTORED[second]

    @EACH_WAY
    def test_with_no_slow_step_a_record_that_is_not_due_is_looked_at_once(self, pair, first, second):
        pair.both_at_debug()
        pair.arm(first, -2)
        pair.arm(second, 1)
        pair.settled()
        out = pair.tick()
        assert out["restored"] == [{"service": first, "how": "reload"}]
        assert pair.untouched(second) and pair.by[second].config() == AT_DEBUG[second]

    def test_a_record_alone_in_the_tick_is_worked_to_its_end_at_once(self, pair, monkeypatch):
        """The kea-dhcp4-only host: nothing is left for later when there is nobody to work first."""
        pair.both_at_debug()
        pair.arm("dhcp4", -1)
        pair.h4.socket_mode, pair.h4.reload_mode = "absent", "silent"
        events = _watch(pair, monkeypatch)
        out = pair.tick()
        assert [e[:2] for e in events] == [("hup", "dhcp4"), ("restart", "dhcp4")], "one signal, then the one restart"
        assert out["restored"] == [{"service": "dhcp4", "how": "restart"}]


class TestTheRestoresSlowStepsAreBounded:
    """Build 25 (Q284, FO; INV-027): `-t` and `systemctl restart` of the restore have a timeout; a timeout is a failed attempt the next tick retries."""

    def test_the_restore_gives_its_validation_thirty_seconds_and_the_arm_gives_it_none(self, host):
        host.write_config(_config())
        host.arm(-1)
        assert host.test_timeouts == [None], "the arm's `-t` is called as build 24 called it"
        host.tick()
        assert host.test_timeouts == [None, 30.0] and host.helper._KEA_TEST_TIMEOUT_S == 30.0

    @only_kea_dhcp4
    def test_only_the_restore_passes_a_timeout_to_the_validation(self, helper):
        import inspect

        text = _SCRIPT.read_text(encoding="utf-8")
        assert text.count("timeout=_KEA_TEST_TIMEOUT_S") == 1
        assert "timeout=_KEA_TEST_TIMEOUT_S" in inspect.getsource(helper._restore_locked)

    def test_a_validation_that_timed_out_is_a_failed_attempt_and_the_file_is_untouched(self, host):
        host.write_config(_config())
        host.arm(-1)
        before = host.conf.read_bytes()
        host.kea_test = (
            False,
            {"ok": False, "error": "testerror", "detail": "kea-dhcp4 -t did not finish in 30 s and was stopped"},
        )
        out = host.tick()
        assert out["ok"] is False and "did not finish in 30 s" in out["failed"][0]["error"]
        assert host.conf.read_bytes() == before and host.state()["attempts"] == 1 and host.signals == []
        host.kea_test = (True, {"ok": True})
        assert host.tick()["restored"] == [{"service": host.service, "how": "reload"}]

    @posix
    def test_a_validation_binary_that_hangs_is_stopped_and_answers_testerror(self, helper, monkeypatch, tmp_path):
        """The real `_run_kea_test` and a real process that never ends (reader H's T4: build 24 waited for it forever, holding the config lock)."""
        import time

        stub = tmp_path / ("kea-" + FAM.service)
        stub.write_text("#!/bin/sh\nexec sleep 60\n", encoding="utf-8")
        stub.chmod(0o755)
        conf_dir = tmp_path / "etc-kea"
        conf_dir.mkdir()
        monkeypatch.setattr(helper, "_find_kea", lambda service: {"binary": str(stub)})
        began = time.monotonic()
        ok, result = helper._run_kea_test(FAM.service, str(conf_dir / "kea.conf"), {FAM.section: {}}, None, timeout=1.0)
        took = time.monotonic() - began
        assert (
            ok is False
            and result["error"] == "testerror"
            and "did not finish in 1 s and was stopped" in result["detail"]
        )
        assert took < 10, took
        assert os.listdir(conf_dir) == [], "the private copy is removed after a timeout too"

    def test_a_restart_that_does_not_return_in_sixty_seconds_is_a_failed_attempt_with_the_budget_spent(
        self, host, monkeypatch
    ):
        import subprocess

        host.write_config(_config())
        host.arm(-1)
        host.socket_mode, host.reload_mode = "absent", "silent"
        run, seen = host.helper._run_bin, []

        def hanging(name, args, **kw):
            if name == "systemctl" and args[:1] == ["try-restart"]:
                seen.append(kw.get("timeout"))
                raise subprocess.TimeoutExpired(["systemctl", "restart"], kw.get("timeout"))
            return run(name, args, **kw)

        monkeypatch.setattr(host.helper, "_run_bin", hanging)
        out = host.tick()
        assert seen == [60.0] and out["ok"] is False
        assert "did not finish in 60 s" in out["failed"][0]["error"]
        state = host.state()
        assert state["restarts"] == 1 and state["restored_at"] is None and state["attempts"] == 1
        # systemd finished the job after the tick gave up: a new process runs the restored file and says so
        host.socket_mode, host.loaded = "answers", host.config()
        out = host.tick()
        assert out["restored"] == [{"service": host.service, "how": "reload"}] and seen == [60.0], "no second restart"
        assert host.state()["evidence"] == "config-get"


class TestADaemonThatIsNotRunningIsLeftStopped:
    """Build 25 (Q284, H4, decision M3; INV-007, INV-028). At the deadline (and at a disarm) a daemon whose unit is inactive or failed, with no main pid and no process of its binary on
    the host, has its FILE restored and is not started: the record is resolved with `how: nothing` on the evidence `not-running`."""

    def _stop(self, host, unit_state="inactive"):
        host.unit_states, host.main_pid = [unit_state], 0

    def _started(self, host):
        """Every call that STARTS a unit that does not run. `try-restart` (build 26) is not one: systemd does nothing with it to such a unit, and the stand-in does the same."""
        return [c for c in host.calls if c[0] == "systemctl" and c[1][:1] in (["start"], ["restart"], ["reload"])]

    @pytest.mark.parametrize("unit_state", ["inactive", "failed"])
    def test_the_tick_restores_the_file_and_starts_nothing(self, host, unit_state):
        host.write_config(_config())
        host.arm(-1)
        self._stop(host, unit_state)
        host.calls.clear()
        out = host.tick()
        out.pop("helper_version", None), out.pop("helper_build", None)
        assert out == {
            "ok": True,
            "checked": 1,
            "restored": [{"service": host.service, "how": "nothing"}],
            "failed": [],
        }
        assert host.config() == _config(at_debug=False, marker=False)
        assert self._started(host) == [] and host.signals == [] and host.asks == 0
        state = host.state()
        assert (state["how"], state["evidence"], state["unit_state"]) == ("nothing", "not-running", unit_state)
        assert state["restored_at"] and state["signalled"] is False and state["verified_by_build"] == 28
        assert state.get("restarts", 0) == 0, "the one restart was not spent"
        status = host.op("investigation-status", {"service": host.service})
        assert status["ok"] is True and status["armed"] is False
        assert (status["how"], status["evidence"], status["unit_state"]) == ("nothing", "not-running", unit_state)
        assert host.tick()["restored"] == [] and self._started(host) == [], "and no later tick starts it"

    @pytest.mark.parametrize("unit_state", ["inactive", "failed"])
    def test_a_disarm_restores_the_file_starts_nothing_and_says_so(self, host, unit_state):
        host.write_config(_config())
        host.arm(5)
        self._stop(host, unit_state)
        host.calls.clear()
        reply = host.op("investigation-disarm", {"service": host.service, "path": str(host.conf)})
        reply.pop("helper_version", None), reply.pop("helper_build", None)
        assert reply == {
            "ok": True,
            "restored": True,
            "how": "nothing",
            "signalled": False,
            "evidence": "not-running",
            "unit_state": unit_state,
            "detail": "the daemon was not running and was left stopped",
        }
        assert host.config() == _config(at_debug=False, marker=False) and self._started(host) == []

    def test_a_process_of_the_daemon_outside_its_unit_is_not_called_stopped(self, host):
        """Somebody runs the daemon by hand on this very file: nothing is claimed. Build 25 went on to build 24's one restart of the unit, which STARTED it (the pass on Q284, HP a:
        two DHCP servers). Build 26: `try-restart` does nothing to a unit that does not run, nothing is started, and the session stays unresolved and says so."""
        host.write_config(_config())
        host.arm(-1)
        self._stop(host)
        host.stray_pids = [777]
        out = host.tick()
        assert out["restored"] == [] and self._started(host) == []
        assert host.restarts() == [], "(build 27) a try-restart could do nothing, so none is issued"
        assert "is not running and was not started" in out["failed"][0]["error"]
        state = host.state()
        assert state["restored_at"] is None and "unit_state" not in state and state.get("restarts", 0) == 0
        assert host.config() == _config(at_debug=False, marker=False), "the file is restored all the same"

    @pytest.mark.parametrize("unit_state", ["activating", "deactivating", "reloading", "unknown", ""])
    def test_a_unit_systemd_does_not_call_inactive_or_failed_is_not_called_stopped(self, host, unit_state):
        host.write_config(_config())
        host.arm(-1)
        self._stop(host, unit_state)
        out = host.tick()
        assert out["restored"] == [{"service": host.service, "how": "restart"}] and len(host.restarts()) == 1

    def test_a_host_whose_processes_cannot_be_listed_is_not_called_stopped(self, host, monkeypatch):
        host.write_config(_config())
        host.arm(-1)
        self._stop(host)
        monkeypatch.setattr(host.helper, "_daemon_pids", lambda service: None)
        out = host.tick()
        # (build 26) "could not look" is still never "no process": nothing is claimed - and nothing is started either
        assert out["restored"] == [] and self._started(host) == [] and host.restarts() == []
        assert "is not running and was not started" in out["failed"][0]["error"] and host.state()["restored_at"] is None

    def test_a_unit_with_a_main_process_is_never_called_stopped_whatever_is_active_says(self, host):
        host.write_config(_config())
        host.arm(-1)
        host.unit_states = ["inactive"]  # (and a main pid: a unit on its way down or up)
        out = host.tick()
        assert out["restored"] == [{"service": host.service, "how": "reload"}] and host.signals == [(4242, 1)]

    def test_a_new_session_is_armed_over_a_record_resolved_this_way(self, host):
        host.write_config(_config())
        host.arm(-1)
        self._stop(host)
        host.tick()
        host.unit_states, host.main_pid = ["active"], 5151  # the operator started it again
        host.write_config(_config())
        reply = host.arm(5)
        assert reply["ok"] is True
        state = host.state()
        assert state["restored_at"] is None and "unit_state" not in state and state.get("evidence") is None

    @only_kea_dhcp4
    @pytest.mark.parametrize(
        ("how", "evidence", "ok"),
        [
            ("nothing", "not-running", True),
            ("reload", "config-get", True),
            ("restart", "process", True),
            ("reload", "log", True),
            ("nothing", "config-get", False),
            ("nothing", None, False),
            ("reload", "not-running", False),
            ("restart", "not-running", False),
            (None, "not-running", False),
            ("reload", None, False),
        ],
    )
    def test_nothing_and_not_running_are_a_completion_only_together(self, helper, how, evidence, ok):
        assert helper._completion_ok(how, evidence) is ok

    @pytest.mark.parametrize(
        ("how", "evidence"), [("nothing", "config-get"), ("reload", "not-running"), ("nothing", None)]
    )
    def test_a_record_that_holds_one_half_of_the_pair_is_bad_state(self, host, how, evidence):
        host.write_config(_config())
        host.arm(-1)
        self._stop(host)
        host.tick()
        state = host.state()
        state["how"] = how
        if evidence is None:
            state.pop("evidence")
        else:
            state["evidence"] = evidence
        (host.state_dir / host.f.state_file).write_text(json.dumps(state), encoding="utf-8")
        assert host.op("investigation-status", {"service": host.service})["error"] == "bad-state"

    @only_kea_dhcp4
    def test_the_process_scan_reads_the_command_name_of_every_pid(self, helper, monkeypatch, tmp_path):
        """The real `_daemon_pids` over a directory laid out as /proc is."""
        proc = tmp_path / "proc"
        for name, comm in (
            ("1", "systemd\n"),
            ("812", "kea-dhcp4\n"),
            ("813", "kea-dhcp6\n"),
            ("900", "kea-dhcp4-x\n"),
        ):
            (proc / name).mkdir(parents=True)
            (proc / name / "comm").write_text(comm, encoding="utf-8")
        (proc / "950").mkdir()  # a process that ended between the listing and the read
        (proc / "self").mkdir()
        (proc / "self" / "comm").write_text("kea-dhcp4\n", encoding="utf-8")
        monkeypatch.setattr(helper, "_PROC_DIR", str(proc))
        assert helper._daemon_pids("dhcp4") == [812] and helper._daemon_pids("dhcp6") == [813]
        monkeypatch.setattr(helper, "_PROC_DIR", str(tmp_path / "absent"))
        assert helper._daemon_pids("dhcp4") is None, "could not look is never `no process`"

    @only_kea_dhcp4
    def test_a_status_reply_of_any_other_record_has_the_keys_build_24_sent(self, host):
        host.write_config(_config())
        host.arm(-1)
        armed = host.op("investigation-status", {"service": host.service})
        host.tick()
        done = host.op("investigation-status", {"service": host.service})
        assert "unit_state" not in armed and "unit_state" not in done and done["evidence"] == "config-get"


@only_kea_dhcp4
class TestTheTimerFiresWithinASecondOfItsMinute:
    """Build 25 (Q284, H5; INV-027). systemd's default accuracy let a tick slide a whole minute; the unit says `AccuracySec=1s`, and a host that holds build 24's unit gets the new one
    (and a `daemon-reload`) the next time the timer is ensured."""

    BUILD_24_TIMER = "d8f825ff53c10b9be274d0fc339a429a984895a863256b35e92033c680c0383c"

    def test_the_timer_unit_is_build_24s_plus_the_one_line(self, helper):
        import hashlib

        lines = helper._TIMER_TEXT.splitlines(keepends=True)
        assert lines.count("AccuracySec=1s\n") == 1
        assert lines[lines.index("AccuracySec=1s\n") - 1] == "OnUnitActiveSec=60s\n"
        before = "".join(line for line in lines if line != "AccuracySec=1s\n")
        assert hashlib.sha256(before.encode()).hexdigest() == self.BUILD_24_TIMER

    @posix
    def test_a_host_with_build_24s_timer_unit_gets_the_new_one_and_one_daemon_reload(self, host):
        before = host.helper._TIMER_TEXT.replace("AccuracySec=1s\n", "")
        host.units.mkdir(parents=True, exist_ok=True)
        (host.units / "jen-kea-investigation.timer").write_text(before, encoding="utf-8", newline="")
        (host.units / "jen-kea-investigation.service").write_text(
            host.helper._TIMER_SERVICE_TEXT, encoding="utf-8", newline=""
        )
        reply = host.op("investigation-timer", {"action": "ensure"})
        assert reply["ok"] is True
        assert (host.units / "jen-kea-investigation.timer").read_bytes() == host.helper._TIMER_TEXT.encode()
        reloads = [c for c in host.calls if c == ("systemctl", ["daemon-reload"])]
        assert len(reloads) == 1
        host.calls.clear()
        assert host.op("investigation-timer", {"action": "ensure"})["ok"] is True
        assert ("systemctl", ["daemon-reload"]) not in host.calls, "a unit that is already the new one is not rewritten"


class TestBuild26NeverStartsAUnitThatDoesNotRun:
    """Build 26 (Q285; the pass on Q284, HP, HQ, HT; INV-028). The restore's one restart is `systemctl try-restart`, `_not_running` is asked again immediately before it, a unit that is
    masked or removed with no process of the daemon is "not running", the tick asks `until` again under the config lock, an exception is recorded on the record as it is on disk, and
    every `systemctl` call is bounded. The stand-in's `try-restart` does what systemd's does: nothing, with exit 0, to a unit that is inactive or failed."""

    def _started(self, host):
        return [c for c in host.calls if c[0] == "systemctl" and c[1][:1] in (["start"], ["restart"])]

    def test_the_one_restart_is_try_restart_and_never_restart(self, host):
        host.write_config(_config())
        host.arm(-1)
        host.reload_mode = "silent"  # the SIGHUP is not taken: the one restart decides
        out = host.tick()
        assert out["restored"] == [{"service": host.service, "how": "restart"}]
        assert [c[1][:1] for c in host.restarts()] == [["try-restart"]] and self._started(host) == []

    def test_no_line_of_the_helper_issues_systemctl_restart_or_start(self):
        """Whole file: the only verbs the helper hands systemd for a Kea unit that change whether it runs are `try-restart` here and the `service` op's own, a person's word."""
        src = _SCRIPT.read_text(encoding="utf-8")
        calls = re.findall(r'_run_bin\(\s*"systemctl",\s*\[([^\]]*)\]', src)
        verbs = sorted({c.split(",")[0].strip().strip('"') for c in calls})
        assert "try-restart" in verbs and "restart" not in verbs and "start" not in verbs, verbs

    @pytest.mark.parametrize("unit_state", ["inactive", "failed"])
    def test_a_daemon_stopped_while_the_routine_waited_for_its_sighup_is_left_stopped(
        self, host, monkeypatch, unit_state
    ):
        """(HP b) The first `_not_running` said "running"; the operator's stop lands in the wait. Build 25 went on to `restart`, which started it."""
        host.write_config(_config())
        host.arm(-1)
        host.reload_mode = "silent"
        waited = host.helper._await_reload

        def stopped_in_the_wait(*args, **kwargs):
            verdict = waited(*args, **kwargs)
            host.unit_states, host.main_pid = [unit_state], 0
            return verdict

        monkeypatch.setattr(host.helper, "_await_reload", stopped_in_the_wait)
        out = host.tick()
        assert out["restored"] == [{"service": host.service, "how": "nothing"}] and out["failed"] == []
        assert host.restarts() == [] and self._started(host) == []
        state = host.state()
        assert (state["how"], state["evidence"], state["unit_state"]) == ("nothing", "not-running", unit_state)
        assert state.get("restarts", 0) == 0, "the one restart was not spent on a daemon that does not run"

    def test_a_unit_that_is_masked_or_removed_with_no_process_is_not_running(self, host, monkeypatch):
        """(HQ) `systemctl disable --now` with `mask`: the unit is not `loaded`. Build 25 answered "no Kea unit was found on this host" at every tick, for ever."""
        host.write_config(_config())
        host.arm(-1)
        host.unit_states, host.main_pid = ["inactive"], 0
        monkeypatch.setattr(host.helper, "_resolve_unit", lambda service: None)
        out = host.tick()
        assert out["restored"] == [{"service": host.service, "how": "nothing"}] and out["failed"] == []
        state = host.state()
        assert (state["how"], state["evidence"], state["unit_state"]) == ("nothing", "not-running", "inactive")
        assert host.config() == _config(at_debug=False, marker=False) and host.signals == []

    def test_no_unit_and_a_process_that_runs_is_still_the_error(self, host, monkeypatch):
        """The control: a daemon runs and no unit of it can be found, so nobody can be told. Nothing is claimed."""
        host.write_config(_config())
        host.arm(-1)
        host.unit_states, host.main_pid, host.stray_pids = ["inactive"], 0, [777]
        monkeypatch.setattr(host.helper, "_resolve_unit", lambda service: None)
        out = host.tick()
        assert out["restored"] == [] and "no Kea unit was found on this host" in out["failed"][0]["error"]
        assert host.state()["restored_at"] is None

    def test_a_session_extended_while_the_tick_waited_for_the_lock_is_not_undone(self, host, monkeypatch):
        """(HT, H4) `_restore_locked` read the record again and asked only `restored_at`: an extension that landed in the wait was undone up to its whole length early."""
        host.write_config(_config())
        host.arm(-1)
        later = (NOW + timedelta(minutes=15)).isoformat(timespec="seconds")
        real = host.helper._locked

        def extended_in_the_wait(path, **kwargs):
            host.helper._save_state(host.service, dict(host.state(), until=later))
            return real(path, **kwargs)

        monkeypatch.setattr(host.helper, "_locked", extended_in_the_wait)
        out = host.tick()
        assert out["restored"] == [] and out["failed"] == [], out
        assert host.config() == _config(), "the file still carries the session"
        assert host.state()["restored_at"] is None and host.state()["until"] == later and host.signals == []

    def test_a_person_s_word_is_not_asked_the_deadline_again(self, host, monkeypatch):
        """The control: `--self-restore --now` and `investigation-disarm` restore a session that is not due."""
        host.write_config(_config())
        host.arm(15)
        assert host.tick()["restored"] == []
        assert host.tick("--now")["restored"] == [{"service": host.service, "how": "reload"}]
        host.write_config(_config())
        host.arm(15)
        reply = host.op("investigation-disarm", {"service": host.service, "path": str(host.conf)})
        assert reply["ok"] and reply["restored"] is True

    def test_an_exception_is_recorded_on_the_record_as_it_is_on_disk(self, host, monkeypatch):
        """(HT, R5) The tick wrote back the copy it read BEFORE the attempt: a restart budget spent inside the attempt was zero again, and every tick restarted the daemon."""
        host.write_config(_config())
        host.arm(-1)

        def spends_then_raises(service, state, path, *args, **kwargs):
            host.helper._save_state(service, dict(host.state(), restarts=1))
            raise RuntimeError("boom after the budget was spent")

        monkeypatch.setattr(host.helper, "_restore_locked", spends_then_raises)
        out = host.tick()
        assert out["failed"] == [
            {"service": host.service, "error": "helper-exception: boom after the budget was spent"}
        ]
        state = host.state()
        assert state["restarts"] == 1 and state["last_error"] == "helper-exception: boom after the budget was spent"

    def test_a_systemctl_that_does_not_answer_is_an_answer_of_nothing(self, helper, monkeypatch):
        """(HT, H3) The REAL `_run_bin`, a real process that outlives the bound: it comes back as a failed call with nothing on its output."""
        import sys

        monkeypatch.setattr(helper, "_find_bin", lambda name: sys.executable)
        monkeypatch.setattr(
            helper, "_CLEAN_ENV", dict(os.environ)
        )  # (this interpreter does not start on Windows with the helper's own three variables)
        monkeypatch.setattr(helper, "_SYSTEMCTL_TIMEOUT_S", 0.4)
        began = time.monotonic()
        proc = helper._run_bin("systemctl", ["-c", "import time; time.sleep(20)"], capture_output=True, text=True)
        assert time.monotonic() - began < 10
        assert proc.returncode == 124 and proc.stdout == "" and "did not answer" in proc.stderr
        # the control: a call that answers is returned as it is, and a caller's own bound is the caller's
        quick = helper._run_bin("systemctl", ["-c", "print('active')"], capture_output=True, text=True)
        assert quick.returncode == 0 and quick.stdout.strip() == "active"
        with pytest.raises(subprocess.TimeoutExpired):
            helper._run_bin(
                "systemctl", ["-c", "import time; time.sleep(20)"], capture_output=True, text=True, timeout=0.3
            )

    def test_every_reader_of_a_units_state_takes_that_answer_as_unknown(self, helper, monkeypatch):
        gone = subprocess.CompletedProcess(["systemctl"], 124, "", "systemctl is-active x did not answer in 15 s")
        monkeypatch.setattr(helper, "_run_bin", lambda name, args, **kw: gone)
        assert helper._unit_state("kea-dhcp4-server") == "unknown" and helper._unit_main_pid("kea-dhcp4-server") == 0
        assert helper._resolve_unit("dhcp4") is None


@only_kea_dhcp4
class TestBuild27ADaemonBesideItsUnitAndARestartThatIsNotSpent:
    """Build 27 (Q286; the pass on build 26, KD). A process of the daemon beside a stopped unit is found by its pid file and its control socket too, costs the record nothing, and a
    `try-restart` the unit stopped under is not the record's one restart. KD."""

    def _due(self, host):
        host.write_config(_config())
        host.arm(-1)
        host.reload_mode = "silent"

    def test_kd__a_hand_run_daemon_does_not_spend_the_one_restart__and_the_record_closes_later(self, host):
        self._due(host)
        host.unit_states, host.main_pid, host.stray_pids = ["inactive"], 0, [777]
        for _tick in range(3):
            out = host.tick()
            assert out["restored"] == [] and host.restarts() == [] and host.state().get("restarts", 0) == 0, out
        host.stray_pids = []  # the hand-run process is stopped
        assert host.tick()["restored"] == [{"service": host.service, "how": "nothing"}]

    def test_kd__a_unit_stopped_under_the_try_restart_gives_the_restart_back(self, host, monkeypatch):
        self._due(host)
        real = host._run_bin

        def stopped_first(name, args, **kw):
            if list(args[:1]) == ["try-restart"]:
                host.unit_states, host.main_pid = ["inactive"], 0
            return real(name, args, **kw)

        monkeypatch.setattr(host.helper, "_run_bin", stopped_first)
        out = host.tick()
        assert out["restored"] == [{"service": host.service, "how": "nothing"}] and out["failed"] == []
        assert host.state()["restarts"] == 0 and host.state()["evidence"] == "not-running"

    @pytest.mark.parametrize("by", ["pidfile", "socket"])
    def test_kd__the_pid_file_and_the_control_socket_each_say_somebody_runs_it(self, host, monkeypatch, by):
        self._due(host)
        host.unit_states, host.main_pid = ["inactive"], 0
        if by == "pidfile":
            monkeypatch.setattr(host.helper, "_pidfile_process", lambda service: True)
        else:
            monkeypatch.setattr(host.helper, "_socket_held", lambda service, config: True)
        out = host.tick()
        assert out["restored"] == [] and host.state()["restored_at"] is None, out

    def test_kd__a_pid_file_counts_only_when_the_pid_runs_that_binary(self, helper, monkeypatch, tmp_path):
        run, proc = tmp_path / "run", tmp_path / "proc"
        run.mkdir()
        (proc / "812").mkdir(parents=True)
        (proc / "812" / "cmdline").write_bytes(b"/usr/sbin/kea-dhcp4\0-c\0/etc/kea/kea-dhcp4.conf\0")
        monkeypatch.setattr(helper, "_PID_DIRS", (str(run), str(tmp_path / "absent")))
        monkeypatch.setattr(helper, "_PROC_DIR", str(proc))
        assert not helper._pidfile_process("dhcp4")
        (run / "kea-dhcp4.kea-dhcp4.pid").write_text("812\n", encoding="ascii")
        assert helper._pidfile_process("dhcp4") and not helper._pidfile_process("dhcp6")
        (proc / "812" / "cmdline").write_bytes(b"/usr/bin/vim\0")
        assert not helper._pidfile_process("dhcp4"), "a reused pid is somebody else's"
        (run / "kea-dhcp4.kea-dhcp4.pid").write_text("999\n", encoding="ascii")
        assert not helper._pidfile_process("dhcp4"), "a killed daemon leaves its file"

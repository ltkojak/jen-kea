"""
tests/kea_compat/test_q283_helper6.py
──────────────────────────────────────
(Q283) The Kea host's half of investigation logging for kea-dhcp6, against the REAL daemon: `jen-kea-helper` build 24's `investigation-arm`, `investigation-status`,
`investigation-disarm` and the timer's own routine (`--self-restore --now` is `_self_restore(force=True)`), run from the helper file itself on the job's own kea-dhcp6 of the
write step (`kea6w`, `own_daemons.py`). The witness of every restore is the daemon's own `config-get`, asked by this module's client over HTTP: never the helper's reading.
And the case the measurement of the build found in build 23 and in the stable release: a file that had NO `loggers` key before the session ends as it began, Kea's own `-t`
accepts it, and the daemon shows no investigation logger, on kea-dhcp6 and on kea-dhcp4 (`kea4w`).

A session is played as Jen plays it: the host is armed, then the file gets the entry `kea_config_edit.set_investigation_logging(cfg, until, service)` makes and the daemon
re-reads it; the restore is the helper's alone.

The compat runner is not root, the daemon is in a container and there is no systemd. What is stood in is WHERE and WHO, never what is asked, written, judged or answered:
  - the path wall `_allowed_conf_path` (the file is in the job's directory, not `/etc/kea`) and the state directory (a temporary one, not `/var/lib/jen-kea-helper`);
  - the socket's path (the file names `/var/run/kea/<name>-ctrl.sock` as the daemon sees it; the runner reaches the same socket at KEA_COMPAT_SOCK6W / KEA_COMPAT_SOCK4W);
  - the binary of `-t`: KEA_COMPAT_T6W / KEA_COMPAT_T4W is an executable that runs the daemon's OWN `kea-dhcp6 -t` / `kea-dhcp4 -t` (inside its container) on the copy the
    helper wrote, so the verdict on every file is real Kea's;
  - the unit: its main process id is the one the daemon reports in `status-get`, and the SIGHUP the helper sends that process is delivered by KEA_COMPAT_HUP6W / KEA_COMPAT_HUP4W
    (`docker kill -s HUP`), since the runner cannot signal a process of a container;
  - the timer: `_ensure_timer` answers "none" (no systemd), as it does on any host without one; nothing here waits for a tick.

The controls: read as build 23 read it (kea-dhcp4 only), the three ops refuse kea-dhcp6 and write nothing; and with build 23's restore (the emptied `loggers` list left in the
file) real Kea refuses the restored file, nothing is recorded as restored and the daemon STAYS at DEBUG 55. KEA_COMPAT_HELPER_FILE names another helper file to load in place
of the tree's (the test machine runs this module against the real build 23 that way). Every test skips unless the daemons of the write step and the four executables are
configured. A configuration is never printed whole.
"""

import contextlib
import importlib.util
import json
import os
import pathlib
import signal
import subprocess
import time
from datetime import datetime, timedelta, timezone
from importlib.machinery import SourceFileLoader

import pytest

from tests.kea_compat import own_daemons as own

pytestmark = pytest.mark.kea_write

N = {"dhcp4": "4", "dhcp6": "6"}
LOGGER = {"dhcp4": "kea-dhcp4", "dhcp6": "kea-dhcp6"}
HELPER_FILE = os.environ.get("KEA_COMPAT_HELPER_FILE") or str(
    pathlib.Path(__file__).resolve().parents[2] / "jen-kea-helper"
)


def _env(service, what):
    return os.environ.get(f"KEA_COMPAT_{what}{N[service]}W", "")


def _configured(service):
    return own.configured(service) and all(_env(service, what) for what in ("SOCK", "T", "HUP"))


def _until():
    return (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(timespec="seconds")


def _logger_of(section, service):
    """The root logger of a `Dhcp4` / `Dhcp6` section: {"present", "severity", "debuglevel", "marker"} and whether the section has a `loggers` key at all."""
    loggers = (section or {}).get("loggers")
    entry = next((x for x in loggers or [] if isinstance(x, dict) and x.get("name") == LOGGER[service]), None)
    context = (entry or {}).get("user-context")
    return {
        "key": loggers is not None,
        "present": entry is not None,
        "severity": (entry or {}).get("severity"),
        "debuglevel": (entry or {}).get("debuglevel"),
        "marker": context.get("jen-investigation") if isinstance(context, dict) else None,
    }


class Daemon:
    """One of the write step's own daemons, as this module uses it."""

    def __init__(self, service):
        self.service = service
        self.own = own.Own(service)
        self.conf = self.own.conf
        self.section = self.own.section

    def pid(self):
        reply = self.own.ask("status-get")
        return (reply.get("arguments") or {}).get("pid") if reply.get("result") == 0 else None

    def hup(self):
        done = subprocess.run([_env(self.service, "HUP")], capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, f"the SIGHUP could not be delivered: {done.stderr[-300:]}"

    def kea_t(self, path=None):
        """Real Kea's own verdict on a file of the configuration directory: (exit code, the last line it said)."""
        done = subprocess.run(
            [_env(self.service, "T"), "-t", path or self.conf], capture_output=True, text=True, timeout=60
        )
        said = (done.stdout + done.stderr).strip().splitlines()
        return done.returncode, (said[-1][:300] if said else "")

    def shown(self):
        """What the RUNNING daemon shows in its own `config-get`, asked by this module over HTTP."""
        return _logger_of(self.own.section_now(), self.service)

    def in_file(self):
        return _logger_of(json.loads(self.own.file_text()).get(self.section), self.service)

    def document(self):
        return json.loads(self.own.file_text())

    def write(self, document):
        tmp = self.conf + ".q283"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(document, fh, indent=2)
        os.chmod(tmp, 0o666)
        os.replace(tmp, self.conf)

    def reread(self, want, what):
        """SIGHUP, then wait until the daemon's own `config-get` shows `want(logger)`."""
        self.hup()
        seen = None
        for _ in range(40):
            seen = self.shown()
            if want(seen):
                return seen
            time.sleep(0.25)
        raise AssertionError(f"{self.service}: the daemon never showed {what}: {seen}")

    def tidy(self):
        for suffix in (".jen_backup", ".jen_lock", ".q283"):
            with contextlib.suppress(OSError):
                os.unlink(self.conf + suffix)
        return self.own.put_back()


@pytest.fixture(params=["dhcp6"])
def daemon(request):
    yield from _daemon(request.param)


@pytest.fixture(params=["dhcp6", "dhcp4"])
def either(request):
    yield from _daemon(request.param)


@pytest.fixture
def daemon4():
    yield from _daemon("dhcp4")


def _daemon(service):
    if not _configured(service):
        pytest.skip(
            f"KEA_COMPAT_URL{N[service]}W / _CONF{N[service]}W / _SOCK{N[service]}W / _T{N[service]}W / _HUP{N[service]}W not set "
            "(the write step's daemons and the step 'The Kea host's investigation logging for kea-dhcp6')"
        )
    d = Daemon(service)
    assert d.tidy()
    yield d
    d.tidy()


def _load():
    loader = SourceFileLoader("jen_kea_helper_q283", HELPER_FILE)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.fixture
def helper(monkeypatch, tmp_path):
    """The helper module with where and who stood in (the module's note). `helper.attach(daemon)` binds the socket, the binary and the signal to one daemon."""
    module = _load()
    real_socket = module._control_socket
    real_kill = os.kill
    bound = {}
    signals = []

    def socket_as_the_runner_reaches_it(config, strict=False, service="dhcp4"):
        spec, note = real_socket(config, strict=strict, service=service) if service != "dhcp4" else real_socket(config)
        if spec is not None and spec[0] == "unix" and service in bound:
            assert spec[1].endswith(f"kea{N[service]}w-ctrl.sock"), (
                spec
            )  # the name the FILE gives, as the daemon sees it
            return ("unix", _env(service, "SOCK")), note
        return spec, note

    def kill(pid, sig):
        for d in bound.values():
            if pid == d.pid() and sig == signal.SIGHUP:
                signals.append(d.service)
                return d.hup()
        return real_kill(pid, sig)

    def unit_main_pid(unit):
        d = bound.get(unit.rsplit(" ", 1)[-1])
        return (d.pid() or 0) if d is not None else 0

    monkeypatch.setattr(
        module, "_allowed_conf_path", lambda p: isinstance(p, str) and p in {d.conf for d in bound.values()}
    )
    monkeypatch.setattr(module, "_STATE_DIR", str(tmp_path / "jen-kea-helper"))
    monkeypatch.setattr(module, "_control_socket", socket_as_the_runner_reaches_it)
    monkeypatch.setattr(module, "_find_kea", lambda service: {"binary": _env(service, "T")})
    monkeypatch.setattr(module, "_resolve_unit", lambda service: f"the compat job's {service}")
    monkeypatch.setattr(module, "_unit_main_pid", unit_main_pid)
    monkeypatch.setattr(module, "_unit_state", lambda unit: "active")
    monkeypatch.setattr(module, "_ensure_timer", lambda: ("none", "no systemd in the compat job"))
    monkeypatch.setattr(module, "_timer_status", lambda: (False, False))
    monkeypatch.setattr(os, "kill", kill)

    def attach(d):
        bound[d.service] = d
        return module

    module.attach = attach
    module.signals = lambda: list(signals)
    module.state_file = lambda service: os.path.join(str(tmp_path / "jen-kea-helper"), f"investigation-{service}.json")
    return module


def _state(helper, service):
    try:
        with open(helper.state_file(service), encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return None


def _turn_on(helper, d, document=None):
    """Arm the host, then write Jen's own investigation entry into the file and have the daemon re-read it. Returns (the arm's answer, the file before, the marker)."""
    from jen.services import kea_config_edit as ed

    before = document if document is not None else d.document()
    until = _until()
    on, code = ed.set_investigation_logging(before, until, d.service)
    assert code == "ok", code
    marker = ed.investigation_marker(on, d.service)
    armed, _path = helper.op_investigation_arm(
        {
            "service": d.service,
            "path": d.conf,
            "until": until,
            "restore": marker["restore"],
            "jen": {"server_id": 1, "name": "kea-compat"},
        }
    )
    if not armed.get("ok"):
        return armed, before, marker
    d.write(on)
    d.reread(lambda s: s["debuglevel"] == 55 and s["marker"] is not None, "the investigation logger")
    return armed, before, marker


class TestTheKeaHostArmsAndRestoresKeaDhcp6:
    def test_arm_status_and_the_timers_routine_put_the_logger_back_and_the_daemon_says_so(self, helper, daemon):
        d = daemon
        helper.attach(d)
        pid = d.pid()
        began = d.shown()
        assert began["present"] and began["marker"] is None and str(began["severity"]).upper() == "INFO", began

        armed, before, marker = _turn_on(helper, d)
        assert armed["ok"] is True and armed["timer"] == "none", {k: armed.get(k) for k in ("ok", "error", "detail")}
        assert _state(helper, "dhcp6")["restore"] == marker["restore"] == {"severity": "INFO", "debuglevel": "absent"}
        assert _state(helper, "dhcp4") is None, "kea-dhcp6's session is no record of kea-dhcp4's"
        status, _path = helper.op_investigation_status({"service": "dhcp6"})
        assert status["ok"] is True and status["armed"] is True and status["path"] == d.conf, status
        assert status["restored_at"] is None and status["evidence"] is None, status
        other, _path = helper.op_investigation_status({"service": "dhcp4"})
        assert other == {"ok": True, "armed": False}, other
        on = d.shown()
        assert str(on["severity"]).upper() == "DEBUG" and on["debuglevel"] == 55 and on["marker"] == marker, on

        result = helper._self_restore(force=True)  # `jen-kea-helper --self-restore --now`
        assert result == {
            "ok": True,
            "checked": 1,
            "restored": [{"service": "dhcp6", "how": "reload"}],
            "failed": [],
        }, result
        after = d.shown()  # the witness: the daemon's own answer
        assert after == began, f"the running daemon shows the logger it began with: {after}"
        assert d.document() == before, "the file is the file of before the session"
        assert d.in_file()["marker"] is None
        assert d.pid() == pid and helper.signals() == ["dhcp6"], "one SIGHUP to the same process, no restart"
        state = _state(helper, "dhcp6")
        assert state["restored_at"] and state["how"] == "reload" and state["evidence"] == "config-get", state
        assert state["restarts"] == 0 and state["verified_by_build"] == helper.HELPER_BUILD, state
        status, _path = helper.op_investigation_status({"service": "dhcp6"})
        assert status["armed"] is False and status["evidence"] == "config-get", status

    def test_disarm_puts_the_logger_back_now(self, helper, daemon):
        d = daemon
        helper.attach(d)
        began = d.shown()
        armed, before, _marker = _turn_on(helper, d)
        assert armed["ok"] is True, {k: armed.get(k) for k in ("ok", "error", "detail")}
        pid = d.pid()
        answer, _path = helper.op_investigation_disarm({"service": "dhcp6", "path": d.conf})
        # build 28 (Q291) says whose the last commit is only where Kea's log can say that the reload was the only one, and this daemon logs to its container's stdout: the four numbers come,
        # and "nobody can say" (`tests/kea_compat/test_log_levels6.py` holds the naming against a daemon that logs to a file)
        commit = answer.pop("commit")
        assert commit["author"] is False and "stat" not in commit and commit["pid"] == pid, commit
        assert answer == {"ok": True, "restored": True, "how": "reload", "signalled": True, "detail": ""}, answer
        assert d.shown() == began and d.document() == before
        again, _path = helper.op_investigation_disarm({"service": "dhcp6", "path": d.conf})
        assert again["ok"] is True and again["restored"] is False and again["detail"] == "already restored", again

    def test_read_as_build_23_read_it_the_three_ops_refuse_kea_dhcp6_and_write_nothing_the_control(
        self, helper, daemon, monkeypatch
    ):
        """Build 23 had investigation logging for kea-dhcp4 only. With the helper's table of daemons narrowed to that, the same three calls are `not-allowed`, no record is
        written and the daemon is untouched: the tests above measure build 24's own doing."""
        d = daemon
        helper.attach(d)
        monkeypatch.setattr(helper, "_INV_SECTIONS", {"dhcp4": "Dhcp4"}, raising=False)
        began = d.shown()
        armed, before, _marker = _turn_on(helper, d)
        assert armed["ok"] is False and armed["error"] == "not-allowed", armed
        assert _state(helper, "dhcp6") is None and d.document() == before and d.shown() == began
        status, _path = helper.op_investigation_status({"service": "dhcp6"})
        assert status["ok"] is False and status["error"] == "not-allowed", status
        off, _path = helper.op_investigation_disarm({"service": "dhcp6", "path": d.conf})
        assert off["ok"] is False and off["error"] == "not-allowed", off


class TestAFileWithNoLoggersKeyEndsAsItBegan:
    def test_the_restore_removes_the_list_it_emptied_and_kea_accepts_the_file(self, helper, either):
        d = either
        helper.attach(d)
        pid = d.pid()
        document = d.document()
        del document[d.section]["loggers"]
        d.write(document)
        d.reread(lambda s: not s["key"], "a configuration with no `loggers` key")
        assert d.kea_t()[0] == 0, "the premise: Kea accepts the file with no `loggers` key"

        armed, before, marker = _turn_on(helper, d)
        assert armed["ok"] is True, {k: armed.get(k) for k in ("ok", "error", "detail")}
        assert marker["restore"] == {"created": True}, marker
        assert d.in_file()["key"] and d.shown()["debuglevel"] == 55

        result = helper._self_restore(force=True)
        assert result["ok"] is True and result["restored"] == [{"service": d.service, "how": "reload"}], result
        assert d.document() == before == document, "the file ends as it began"
        assert "loggers" not in d.document()[d.section], "the list the restore emptied is gone with its one entry"
        code, said = d.kea_t()
        assert code == 0, f"Kea's own -t refuses the restored file: {said}"
        shown = d.shown()
        assert not shown["present"] and shown["marker"] is None, (
            f"the running daemon shows no investigation logger: {shown}"
        )
        assert d.pid() == pid, "the same process"
        state = _state(helper, d.service)
        assert state["restored_at"] and state["evidence"] == "config-get" and state["attempts"] == 0, state

    def test_with_the_restore_of_build_23_kea_refuses_the_file_and_debug_stays_on_the_control(
        self, helper, daemon4, monkeypatch
    ):
        """Build 23 (and the stable release) left `"loggers": []` behind. Real Kea refuses that file, so the helper's own `-t` stops every tick, nothing is recorded as restored
        and the daemon stays at DEBUG 55 past its deadline: the defect, reproduced, and the proof that the test above measures the fix."""
        d = daemon4
        helper.attach(d)
        document = d.document()
        del document[d.section]["loggers"]
        d.write(document)
        d.reread(lambda s: not s["key"], "a configuration with no `loggers` key")
        armed, _before, marker = _turn_on(helper, d)
        assert armed["ok"] is True and marker["restore"] == {"created": True}

        real = helper._restore_logger

        def restore_of_build_23(cfg, restore, *service):
            new, code = real(cfg, restore, *service)
            if code == "ok" and restore.get("created"):
                new[d.section].setdefault("loggers", [])
            return new, code

        monkeypatch.setattr(helper, "_restore_logger", restore_of_build_23)
        emptied = d.document()
        emptied[d.section]["loggers"] = []
        probe = d.conf + ".q283"
        with open(probe, "w", encoding="utf-8") as fh:
            json.dump(emptied, fh)
        code, said = d.kea_t(probe)
        os.unlink(probe)
        assert code != 0, f"the premise: real Kea refuses an empty `loggers` list (it said: {said})"

        result = helper._self_restore(force=True)
        assert result["ok"] is False and result["restored"] == [], result
        assert [x["service"] for x in result["failed"]] == ["dhcp4"] and "testerror" in result["failed"][0]["error"], (
            result
        )
        state = _state(helper, "dhcp4")
        assert state["restored_at"] is None and state["attempts"] == 1 and "testerror" in state["last_error"], state
        still = d.shown()
        assert still["debuglevel"] == 55 and still["marker"] is not None, f"DEBUG 55 is still on: {still}"
        assert d.in_file()["marker"] is not None, "and the file still carries the marker"

        monkeypatch.setattr(helper, "_restore_logger", real)  # build 24's own restore finishes the job the next tick
        result = helper._self_restore(force=True)
        assert result["ok"] is True and result["restored"] == [{"service": "dhcp4", "how": "reload"}], result
        assert d.document() == document and not d.shown()["present"]

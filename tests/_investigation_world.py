"""
tests/_investigation_world.py
─────────────────────────────
The fake Kea host and the `world` fixture of tests/test_investigation_logging.py, in one place so the other files that drive the investigation-logging
service (tests/test_identity_guard.py, tests/test_investigation_model.py) use the SAME fake rather than a copy that drifts. Moved here unchanged in
v5.68.0-beta.28 (Q164); `pytest --noconftest` runs everything built on it.

NAMING: a fixture here must never share a name with one of tests/conftest.py's (`db`, `client`, `app`, ...): the conftest teardown would then be handed this
fixture's value (the beta.27 CI failure). The only fixture is `world`.
"""

import copy
import importlib.util
import itertools
import pathlib
import sys
from datetime import datetime, timedelta, timezone
from importlib.machinery import SourceFileLoader

import pytest

from jen.services import investigation_logging as inv
from jen.services.kea_changeset import ChangeSetResult

NOW = datetime(2026, 10, 4, 12, 0, tzinfo=timezone.utc)
FUTURE = (NOW + timedelta(minutes=10)).isoformat()
PAST = (NOW - timedelta(minutes=3)).isoformat()


_helper_module = None


def helper():
    """jen-kea-helper itself, loaded once: the fake host below restores a logger with the helper's OWN routine (`_restore_logger`), not a copy of it."""
    global _helper_module
    if _helper_module is None:
        path = pathlib.Path(__file__).resolve().parent.parent / "jen-kea-helper"
        loader = SourceFileLoader("jen_kea_helper_world", str(path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        _helper_module = importlib.util.module_from_spec(spec)
        loader.exec_module(_helper_module)
    return _helper_module


def _cfg(loggers="absent", service="dhcp4"):
    section = {"valid-lifetime": 3600, "subnet4" if service == "dhcp4" else "subnet6": []}
    if loggers != "absent":
        section["loggers"] = loggers
    return {SECTION[service]: section}


#: (Q283) the two daemons of one Kea host: each its own file, section, logger, unit and host record
SECTION = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6"}
CONF = {"dhcp4": "/etc/kea/kea-dhcp4.conf", "dhcp6": "/etc/kea/kea-dhcp6.conf"}


def _from_a_restore():
    """(Q286) Is the call being made from `investigation_logging._restore_restart`, the one place a restore restarts a daemon (also with its verb taken away)?"""
    frame = sys._getframe(1)
    while frame is not None:
        if frame.f_code.co_name == "_restore_restart":
            return True
        frame = frame.f_back
    return False


def kea_takes(cfg, service="dhcp4") -> bool:
    """Does Kea take this file? The one thing the fake knows of Kea's parser is what was measured for Q283: `"loggers": []` is a syntax error to `kea-dhcp4 -t` and to
    `kea-dhcp6 -t` on 3.0.5, 3.2.1 and 3.3.4 (pass/q283/i/out 0a), so a daemon does not load it, `config-set` refuses it and the helper's `-t` refuses to write it."""
    section = cfg.get(SECTION[service]) if isinstance(cfg, dict) else None
    return not (isinstance(section, dict) and section.get("loggers") == [])


HOST_NOW = 1_800_000_000  # the Kea host's clock, as `config-loaded` and the record of a reload answer it
_PIDS = itertools.count(1001)
STAT_NAME = {"dhcp4": "subnet[1].total-addresses", "dhcp6": "subnet[1].total-nas"}


class FakeKea:
    """One server's config file and daemon. `commands` is what `list-commands` answers; `reload` what config-reload returns."""

    def __init__(
        self, cfg, commands=("config-reload", "version-get"), reload_result=0, restart_ok=True, service="dhcp4"
    ):
        self.service = (
            service  # (Q283) the daemon this fake is: its section, its logger, its unit, its record on the host
        )
        self.section = SECTION[service]
        self.refused_by_kea = 0  # how often something handed this daemon a file Kea does not take (`kea_takes`)
        self.file = copy.deepcopy(cfg)
        # (Q291, the gate's H1) Kea's own number of its last commit (`uptime - reload` of its `status-get`), which moves whenever the daemon takes a configuration, and the numbers of
        # the commits that were RELOADS: Jen may record no other one as a reload (the walk's I25)
        self.pid = next(_PIDS)
        self.commit_no = 3550
        self.commit_id = 0  # every commit has another one, in the same second too: the time of the statistic Kea sets at every commit
        self.reloads = set()
        self.commands, self.reload_result, self.restart_ok = list(commands), reload_result, restart_ok
        self.calls = []
        self.writes = 0
        self.loaded = copy.deepcopy(
            cfg
        )  # what the RUNNING daemon is configured with: only a reload or a restart moves it
        self.fail_writes_after = None  # once this many writes have worked, every further change set fails
        self.rollback_fails = False  # a failed restart cannot be rolled back either
        self.list_unreachable = False  # the Control Agent does not answer (list-commands AND config-get)
        self.reload_applied_but_lost = False  # config-reload takes effect and its reply is lost (result 1)
        self.api_silent = False  # config-get never answers
        self.silent_gets = 0  # ... or the first N config-gets do not
        self.reload_ignored = False  # config-reload answers 0 and the daemon does not move
        self.restart_ignored = False  # the restart succeeds and the daemon does not move
        self.second = None  # config-get answers from ANOTHER daemon (api_url and ssh_host are not the same Kea)
        # v5.68.0-beta.29 (Q165): the Kea HOST - jen-kea-helper build 15 with its state file and its timer. `host_down` is a host Jen cannot reach over SSH at all.
        self.build = 24  # the build this tree ships (kea-dhcp6 needs it: `kea_host.investigation_min_build`)
        # v5.68.0-beta.31 (Q168): the host's EVIDENCE channel. A restore is recorded as done only on the daemon's own answer ("config-get" on its control socket), Kea's completion
        # id in its log ("log": only when no socket answered AND the restored level does not hide that line AND the log was not lost) or a NEW active process after the one restart
        # ("process"); a reload-start line is never evidence. `socket` is what the daemon has ("unix" | None); `socket_silent` and `log_rotated` and `state_bad` are the faults.
        self.socket = "unix"
        self.socket_silent = False  # the control socket does not answer (refuses / times out)
        self.socket_flaky = False  # the control socket answers some questions and not others (a stall, a second instance): a daemon that answered ONCE is judged only by its answer (the audit F1/F2)
        self.log_rotated = (
            False  # the log evidence of a tick is lost (rotated away, exhausted or unreadable): unconfirmed
        )
        self.sent = True  # did the last restore of the host send the daemon anything
        self.signaled = (
            True  # False: the host found the daemon already running the restored file and sent no signal (build 18)
        )
        self.names_its_reload = True  # False is the helper before build 28: its answers have no `commit`
        # (Q291, E11) asked before the helper reads the numbers of its reload: True is a daemon whose log cannot say whose the last commit is (ISC's packages log to stdout). `unsigned` keeps the
        # commits the helper answered so: Jen may record that the daemon has read the file at one of them, and never the commit
        self.nobody_can_sign = lambda: False
        self.unsigned = set()
        self.signed = (
            set()
        )  # the statistic's time of the reloads the Kea host signed: no other commit may be vouched for (E15)
        self.state_bad = False  # the host's state file exists and cannot be read (INV-009)
        self.last_bad_state_tick = (
            None  # when a tick last found it unreadable: the next tick after the file is readable again restores
        )
        self.restored_while_debug = (
            None  # I11: set when the host RECORDED a restore while its daemon was at investigation DEBUG
        )
        self.helper_code = "ok"  # "missing" | "unreachable" | "error": what `helper_build` answers
        self.timer = "systemd"  # what `investigation-arm` reports ("none" = a host that cannot run the timer)
        self.arm_fails = None  # a detail string: `investigation-arm` answers not-ok with it
        self.host_down = False
        self.host_restore_fails = (
            False  # the host's restore routine fails (its `-t` refuses, or the file cannot be written)
        )
        self.hup_refused = (
            False  # Kea logs a failure for the restored file (build 16: reported, kept pending, NOT restarted)
        )
        self.hup_ignored = (
            False  # the daemon does not re-read its config on SIGHUP (the host then falls back to ONE restart)
        )
        self.helper_state = (
            None  # the host's state file: {"until", "restore", "restored_at", "how", "last_error", "restarts", "jen"}
        )
        self.timer_running = True  # False: the host's timer never fires (the walk's "no HostTimer" case)
        # Q212: the daemon's own configuration commands (`config-hash-get`, `config-set`, `config-write`), the digest on `config-get`, a hook that runs when a command ARRIVES (the host's
        # restore landing between Jen's `config-hash-get` and its `config-set`), and whether the host's tick keeps verifying after a restore (build 19)
        self.include_hash = False
        self.before_command = {}
        self.reverify = (
            self.REVERIFY
        )  # build 19's keeps-verifying tick; the mutation checks of the walk switch it off for every fake at once
        # Q284 (M3, helper build 25): the OPERATOR's own `systemctl stop` of the daemon. A stopped daemon runs nothing (`loaded` is an empty section), answers nothing,
        # and the host's restore leaves it stopped: the file is put back and the record closed with `how: "nothing"`, `evidence: "not-running"` and the unit's state.
        self.stopped = False
        self.unit_failed = False  # the unit ended by itself (`failed`) rather than being stopped (`inactive`)
        self.leaves_stopped = (
            True  # False is the helper before build 25: its fallback restart STARTS a daemon that was not running
        )
        self.told_jen = None  # the `restored_at` of the not-running completion the host has ANSWERED Jen with (a status or a disarm): what Jen was told
        self.status_unanswered = (
            False  # the host does not answer the unit-state question (Q286: Jen then restarts nothing)
        )
        self.stopping = False  # (Q286) the operator's `systemctl stop` is in progress: the unit is `deactivating`, the daemon still runs
        self.hand_run = False  # (Q286, KD) a process of the daemon that is not the unit's runs while the unit is stopped (helper build 27's `outside_unit`)
        self.verbs = []  # the verbs sent to the unit, as sent ("restart", "try-restart"): `calls` says "restart:<svc>" for both
        self.started = []  # who started this daemon while its operator had it stopped or was stopping it ("host", "jen"): the walk's I23
        self.stops_under_restart = (
            False  # (Q288, LW) the operator stops the daemon inside the seconds Jen watches its own restart
        )
        self.tick_before_arm = False  # Q216 BF1: the host's timer fires BETWEEN Jen's file write and its arm (the walk's fault `tick_between_write_and_arm`)

    @property
    def loaded(self):
        return self._loaded

    @loaded.setter
    def loaded(self, cfg):
        """Whatever gives the daemon a configuration - its start, a reload, a `config-set` - is one more commit of it."""
        self._loaded = cfg
        self.commit_no += 1
        self.commit_id += 1

    def reload_the_file(self):
        self.loaded = copy.deepcopy(self.file)
        self.reloads.add((self.pid, self.commit_no))

    def another_program_commits(self, same_second=False):
        """Another program gives the daemon the configuration it runs again (a value Kea does not report may be among it): nothing Kea shows moves but the number of its last commit, and in
        the same second as the commit before not even that."""
        self.commit_no += not same_second
        self.commit_id += 1

    def stat_time(self) -> str:
        """The time of the statistic Kea sets at every commit (`statistic-get`)."""
        return f"2026-12-31 07:18:27.{self.commit_id:06d}"

    def numbers(self):
        """`status-get`: the daemon's `pid`, `uptime` and `reload`."""
        return {"pid": self.pid, "uptime": 50 + self.commit_no, "reload": 50}

    def digest(self):
        import hashlib
        import json

        return hashlib.sha256(json.dumps(self.loaded, sort_keys=True).encode()).hexdigest()

    def stop_daemon(self, failed=False):
        """The operator stops the daemon (or its unit fails): nothing runs, nothing answers."""
        self.stopped, self.unit_failed = True, bool(failed)
        self.loaded = {self.section: {}}

    def start_daemon(self):
        """The operator starts it again: it reads its file."""
        self.stopped = self.unit_failed = self.stopping = False
        self.loaded = copy.deepcopy(self.file)

    def _closed_as_not_running(self):
        st = self.helper_state
        return bool(st and st.get("restored_at") and st.get("evidence") == "not-running")

    def _tells_jen(self):
        if self._closed_as_not_running():
            self.told_jen = self.helper_state.get("restored_at")

    def _started_by(self, who):
        """Something other than the operator starts the daemon. The HOST never may (build 25); Jen never may once the host has TOLD it that it closed the session
        as `not-running` (an entry Jen holds no arm for is restored by Jen's own file path, which asks the host nothing: registered, not held here)."""
        if not (self.stopped or self.stopping):
            return
        # (Q285, HS; Q286, JN) Jen never may either, whatever the host told it and whether or not the host answers the unit question: its restore sends `try-restart`
        # to a unit it was told is running, and nothing else. A `restart` cancels a stop in progress and starts a stopped unit
        self.started.append(who)
        self.stopped = self.unit_failed = self.stopping = False

    def kea_command(self, command, **kw):
        self.calls.append(command)
        hook = self.before_command.get(command)
        if hook is not None:
            hook(self)
        if self.stopped:
            return {
                "result": 1,
                "text": "connection refused",
            }  # no process, no control socket, no Control Agent answer for it
        if command == "status-get":
            return {"result": 0, "arguments": self.numbers()}
        if command == "statistic-get":
            name = (kw.get("arguments") or {}).get("name")
            return {"result": 0, "arguments": {name: [[90, self.stat_time()]]} if name else {}}
        if command == "config-hash-get":
            return {"result": 0, "arguments": {"hash": self.digest()}}
        if command == "config-set":
            section = (kw.get("arguments") or {}).get(self.section)
            if not isinstance(section, dict):
                return {"result": 1, "text": f"missing {self.section}"}
            if not kea_takes({self.section: section}, self.service):
                self.refused_by_kea += 1
                return {"result": 1, "text": "syntax error, unexpected ], expecting {"}
            self.loaded = {self.section: copy.deepcopy(section)}
            return {"result": 0, "text": "Configuration successful.", "arguments": {"hash": self.digest()}}
        if command == "config-write":
            self.file = copy.deepcopy(self.loaded)
            self.writes += 1
            return {"result": 0, "text": "Configuration written", "arguments": {"filename": CONF[self.service]}}
        if command == "list-commands":
            if getattr(
                self, "list_unreachable", False
            ):  # the Control Agent did not answer: kea_command's connection-failure reply
                return {"result": 1, "text": "connection refused"}
            return {"result": 0, "arguments": self.commands}
        if command == "config-reload":
            if self.reload_ignored:
                return {"result": 0, "text": "reloaded"}
            if not kea_takes(self.file, self.service):
                self.refused_by_kea += 1
                return {"result": 1, "text": "Config reload failed: syntax error, unexpected ], expecting {"}
            if self.reload_applied_but_lost:
                # v5.68.0-beta.23 (Q158): Kea APPLIED the reload and the HTTP reply never arrived - the daemon moved, the caller is told it failed
                self.reload_the_file()
                return {"result": 1, "text": "timed out after 10 s"}
            if not self.reload_result:
                self.reload_the_file()
                self.nobody_can_sign()  # (E15) another program may commit before Jen's question, and nobody can say so: every reload over the API is unsigned
                self.unsigned.add((self.pid, self.commit_no))
            if self.reload_result:
                return {"result": self.reload_result, "text": getattr(self, "reload_text", "reload refused")}
            return {"result": 0, "text": "reloaded"}
        if command == "config-get":
            # the RUNNING daemon's configuration (`loaded`), never the file; `api_silent` is a Control Agent that does not answer at all
            if (
                self.api_silent or self.list_unreachable or self.silent_gets > 0
            ):  # a Control Agent that is down answers neither command
                self.silent_gets = max(0, self.silent_gets - 1)
                return {"result": 1, "text": "connection refused"}
            if self.second is not None:
                return {"result": 0, "arguments": copy.deepcopy(self.second)}
            arguments = copy.deepcopy(self.loaded)
            if self.include_hash:
                arguments["hash"] = self.digest()
            return {"result": 0, "arguments": arguments}
        return {"result": 0}

    def service_action(self, server, service, action):
        if action == "status":
            # (Q285, HS) `systemctl is-active` of the daemon's unit, as the helper's `service` op answers it: Jen asks it before every restart of its own
            self.calls.append(f"status:{service}")
            if self.status_unanswered:
                return {"ok": False, "code": "error", "detail": "TimeoutError", "transport": True}
            return self._unit_reply()
        self.verbs.append(action)
        if action == "try-restart":
            action = "restart"
            if self.stopped or self.stopping:  # systemd does nothing to a unit that does not run, or is stopping
                self.calls.append(f"restart:{service}")
                return {**self._unit_reply(), "not_started": True}
        self.calls.append(f"{action}:{service}")
        if not kea_takes(self.file, self.service):
            self.refused_by_kea += 1
            return {"ok": False, "detail": "unit failed: the daemon does not start on its file"}
        if self.restart_ok:
            if _from_a_restore():
                self._started_by("jen")
            else:
                # (Q286) a restart that is not a restore's is part of a change a person asked for (turning logging ON, another configuration change): their act
                self.stopped = self.unit_failed = self.stopping = False
            if not self.restart_ignored:
                self.loaded = copy.deepcopy(self.file)
            self.list_unreachable = False  # the restarted daemon answers on its control socket again
        if self.restart_ok and self.stops_under_restart and _from_a_restore():
            # (Q288, LW) systemd accepted the restart and the operator stopped the daemon before the hold check: the answer `kea_host._hold_the_restart` gives
            self.stops_under_restart = False
            self.stop_daemon()
            return {
                "ok": False,
                "detail": "did not stay running after the restart",
                "not_held": True,
                "state": "inactive",
            }
        return {"ok": self.restart_ok, "detail": "" if self.restart_ok else "unit failed"}

    def _unit_reply(self):
        """`systemctl is-active` of the daemon's unit, as the helper's `service` op answers `status` and `try-restart`."""
        if self.stopping:
            return {"ok": True, "state": "deactivating"}
        if not self.stopped:
            return {"ok": True, "state": "active"}
        reply = {"ok": True, "state": "failed" if self.unit_failed else "inactive"}
        if self.hand_run:
            reply["outside_unit"] = True
        return reply

    def apply_change(self, service, mutate_fn, summary, **kw):
        after, code = mutate_fn(self.file)
        skip = kw.get("skip_codes", ("notfound", "nochange"))
        assert kw["servers"] and len(kw["servers"]) == 1, "always exactly one target"
        self.calls.append(f"apply(restart={kw.get('restart', True)}):{summary}")
        if code in skip:
            return ChangeSetResult("nothing", code, [("success", f"ℹ️ {code}")])
        if code != "ok":
            return ChangeSetResult("aborted", code, [("error", f"❌ {kw['code_messages'].get(code, code)}")])
        if self.fail_writes_after is not None and self.writes >= self.fail_writes_after:
            return ChangeSetResult("rolled_back", "error", [("error", "❌ the change could not be applied")])
        if not kea_takes(after, self.service):
            # the real change set gives the candidate to `kea-dhcpX -t` on the host before it writes anything
            self.refused_by_kea += 1
            return ChangeSetResult("aborted", "invalid", [("error", "❌ kea -t refused the file")])
        before = self.file
        self.file = after
        self.writes += 1
        if kw.get("restart", True):  # the real change set restarts the daemon inside apply_change
            if self.restart_ok:
                if str(summary).startswith("investigation logging") and not (
                    self.stopping and str(summary).startswith("investigation logging on for")
                ):
                    self._started_by(
                        "jen"
                    )  # (a person's own change of the configuration restarting the daemon is the person's act)
                else:
                    self.stopped = self.unit_failed = self.stopping = False
                if not self.restart_ignored:
                    self.loaded = copy.deepcopy(self.file)
                self.list_unreachable = False  # the restarted daemon answers on its control socket again
            else:
                self.file = after if self.rollback_fails else before
                status = "rollback_failed" if self.rollback_fails else "rolled_back"
                return ChangeSetResult(status, "restart-failed", [("error", "❌ the daemon did not restart")])
        return ChangeSetResult("ok", "ok", [("success", f"✅ {summary}")])

    def read_config_versioned(self, server, service):
        return copy.deepcopy(self.file), "sha"

    # ── the Kea host (jen-kea-helper build 15) ─────────────────────────────────────────────────────────────────────

    MIN_BUILD = 16  # (the build whose investigation ops this fake answers as; kea-dhcp6's are build 24's)

    def _host_error(self):
        return {"ok": False, "code": "error", "detail": "ssh: connection refused"}

    def _too_old(self):
        return {
            "ok": False,
            "code": "old",
            "detail": "the Kea host helper on this host is older than build 18 - press Update helper",
        }

    def helper_build_info(self, server):
        if self.host_down:
            return {"code": "unreachable", "version": None, "build": None, "detail": "ssh: connection refused"}
        if self.helper_code != "ok":
            return {"code": self.helper_code, "version": None, "build": None, "detail": self.helper_code}
        return {"code": "ok", "version": 7, "build": self.build, "detail": ""}

    def investigation_arm(self, server, until, restore, jen=None, log_path=""):
        self.calls.append("host:arm")
        if self.host_down:
            return self._host_error()
        if self.build < self.MIN_BUILD:
            return self._too_old()
        if self.arm_fails:
            return {"ok": False, "code": "error", "detail": self.arm_fails}
        if self.state_bad:
            return {
                "ok": False,
                "code": "armed",
                "detail": "the host's investigation state file cannot be trusted",
                "existing": {"unreadable": True, "detail": "the state file is not valid JSON"},
            }
        existing = self.helper_state
        if existing is not None and not existing["restored_at"]:
            # build 16 (Q167, INV-008): an unresolved record is never overwritten - the same session is a no-op, the same restore with a later deadline an extension
            old_until, new_until = inv._edit._parse_until(existing["until"]), inv._edit._parse_until(until)
            same = existing["restore"] == restore
            if same and old_until == new_until:
                return {
                    "ok": True,
                    "code": "ok",
                    "timer": self.timer,
                    "until": existing["until"],
                    "idempotent": True,
                    "detail": "",
                }
            if not (same and old_until is not None and new_until is not None and new_until > old_until):
                return {
                    "ok": False,
                    "code": "armed",
                    "detail": "the Kea host reports an unresolved investigation session",
                    "existing": copy.deepcopy(existing),
                }
        self.helper_state = {
            "until": until,
            "restore": copy.deepcopy(restore),
            "restored_at": None,
            "how": None,
            "last_error": None,
            "restarts": 0,
            "attempts": 0,
            "needs_hand": False,
            "log_path": log_path,
            "armed_at": inv._now().isoformat(timespec="seconds"),
            "jen": jen or {},
        }
        return {
            "ok": True,
            "code": "ok",
            "timer": self.timer,
            "until": until,
            "detail": "" if self.timer == "systemd" else "no systemd here",
        }

    def investigation_timer(self, server):
        self.calls.append("host:timer")
        if self.host_down:
            return self._host_error()
        if self.build < self.MIN_BUILD:
            return self._too_old()
        if self.timer != "systemd":
            return {"ok": False, "code": "ok", "timer": "none", "detail": "no systemd here"}
        self.timer_running = True
        return {"ok": True, "code": "ok", "timer": "systemd", "detail": ""}

    def investigation_status(self, server):
        self.calls.append("host:status")
        if self.host_down:
            return self._host_error()
        if self.build < self.MIN_BUILD:
            return self._too_old()
        if self.state_bad:
            return self._bad_state()
        st = self.helper_state
        if st is None:
            return {"ok": True, "code": "ok", "armed": False}
        armed = not st["restored_at"]
        self._tells_jen()
        return {
            "ok": True,
            "code": "ok",
            "armed": armed,
            "timer_active": self.timer_running if armed else None,
            "timer_enabled": self.timer_running if armed else None,
            "timer_error": "Restoration timer is not active" if armed and not self.timer_running else None,
            **copy.deepcopy(st),
        }

    def _bad_state(self):
        return {
            "ok": False,
            "code": "bad-state",
            "detail": "the host's investigation state file exists and cannot be trusted (not valid JSON)",
            "state_file": f"/var/lib/jen-kea-helper/investigation-{self.service}.json",
        }

    def _answering(self):
        """Does the daemon answer at all during one verification? A flaky socket answers on some of its polls, so it counts: and once it has answered, its answer is the only evidence."""
        return self.socket == "unix" and not self.socket_silent

    def _hides_info(self):
        """The restored logger's level hides Kea's INFO completion line (WARN and above): the log then proves nothing about a reload that applied."""
        entry = helper()._logger_entry(self.file, self.service)
        return str((entry or {}).get("severity") or "").upper() in ("WARN", "ERROR", "FATAL", "NONE")

    def _hup_or_restart(self, st):
        """(how, evidence, error). The signal is taken (`loaded` moves) unless ignored; whether the host can SAY so is the evidence channel: the socket answering is `config-get`;
        without it the completion id in the log is `log` - only when the restored level shows it and the log was not lost. Anything else is unconfirmed, and an unconfirmed
        reload gets the ONE restart (confirmed by `config-get` when the socket answers, else by a NEW active process)."""
        self.sent = True
        entry, running = helper()._logger_entry(self.file, self.service), self.loaded.get(self.section)
        if (
            self._answering()
            and not self.stopped
            and kea_takes(self.file, self.service)
            and helper()._daemon_matches(helper()._logger_in(running, self.service), entry)
        ):
            self.sent = False  # (round 5) the daemon runs the file's logger already: accepted without a signal, and it commits nothing
            return "reload", "config-get", None
        if self.hup_refused or not kea_takes(self.file, self.service):
            return None, None, f"Kea refused the restored config: DHCP{self.service[-1]}_CONFIG_LOAD_FAIL"
        if self.stopped and self.leaves_stopped:
            # build 25: the unit is inactive or failed and no process of the daemon exists - no signal is sent and nothing is started
            st["unit_state"] = "failed" if self.unit_failed else "inactive"
            return "nothing", "not-running", None
        if not (self.reload_ignored or self.hup_ignored or self.stopped):
            self.reload_the_file()
            if self._answering():
                return "reload", "config-get", None
            if not self._hides_info() and not self.log_rotated:
                return "reload", "log", None
        if st["restarts"] >= 1:
            return (
                None,
                None,
                "the daemon did not stay active after the reload and it was already restarted once for this state: not restarting again",
            )
        st["restarts"] += 1
        if not self.restart_ok:
            return None, None, f"systemctl restart kea-{self.service}-server failed"
        if (
            self.stopping and self.leaves_stopped
        ):  # (build 26) `try-restart` does nothing to a unit that is being stopped
            return None, None, f"the unit of kea-{self.service} is being stopped and was not restarted"
        self._started_by("host")
        self.loaded = copy.deepcopy(
            self.file
        )  # a real restart re-reads the file (`restart_ignored` models an API that answers for a different daemon)
        self.list_unreachable = False
        return "restart", "config-get" if self._answering() else "process", None

    def _at_debug(self, of_state=None):
        """The running logger is at the investigation DEBUG with a marker; with `of_state`, only when that marker is the one of THAT session (build 20's re-verify)."""
        entry = helper()._logger_entry(self.loaded, self.service)
        context = (entry or {}).get("user-context")
        return (
            bool(entry)
            and str(entry.get("severity") or "").upper() == "DEBUG"
            and entry.get("debuglevel") == 55
            and isinstance(context, dict)
            and "jen-investigation" in context
            and (of_state is None or helper()._marker_is_the_states(context.get("jen-investigation"), of_state))
        )

    def host_restore(self):
        """The helper's restore routine (shared by disarm, the timer and boot): (ok, how, detail). The logger is put back from the STATE's `restore`, by the helper's
        own `_restore_logger`; the daemon is told by SIGHUP, with ONE restart as the fallback."""
        st = self.helper_state
        st.pop("unit_state", None)
        st.pop("commit", None)
        if self.host_restore_fails:
            st["last_error"] = f"kea-{self.service} -t refused the restored config"
            st["attempts"] += 1
            st["needs_hand"] = st["attempts"] >= 10
            return False, None, st["last_error"]
        new, code = helper()._restore_logger(self.file, st["restore"], self.service)
        if code == "ok":
            self.file = new
        how, evidence, error = self._hup_or_restart(st)
        if error:
            st["last_error"] = error
            st["attempts"] += 1
            st["needs_hand"] = st["attempts"] >= 10
            return False, None, error
        if self._at_debug():
            self.restored_while_debug = dict(st)  # I11: the host is about to record a restore the daemon has not made
        st.update(
            restored_at=inv._now().isoformat(timespec="seconds"),
            how=how,
            evidence=evidence,
            last_error=None,
            needs_hand=False,
        )
        if how == "reload" and evidence == "config-get" and self.signaled and self.sent and self.names_its_reload:
            # (Q291, build 28) which commit that reload was, read right after it on the daemon's own socket; whose, only where Kea's log can say it was the only configuration since the signal
            unsigned = self.nobody_can_sign() or self._hides_info() or self.log_rotated
            st["commit"] = {**self.numbers(), "now": HOST_NOW}
            if unsigned:
                st["commit"]["author"] = False
                self.unsigned.add((self.pid, self.commit_no))
            else:
                st["commit"]["stat"] = {"name": STAT_NAME[self.service], "time": self.stat_time()}
                self.signed.add((self.pid, self.stat_time()))
        return True, how, ""

    def _with_commit(self, reply):
        """(Q291, build 28) the answer of a disarm whose restore was a reload the daemon confirmed."""
        commit = (self.helper_state or {}).get("commit")
        return {**reply, "commit": dict(commit)} if commit else reply

    def investigation_disarm(self, server):
        self.calls.append("host:disarm")
        if self.host_down:
            return self._host_error()
        if self.build < self.MIN_BUILD:
            return self._too_old()
        if self.state_bad:
            return self._bad_state()
        st = self.helper_state
        if st is None:
            return {"ok": True, "code": "ok", "restored": False, "how": "nothing", "detail": "not armed"}
        if st["restored_at"]:
            self._tells_jen()
            return self._with_commit(
                {
                    "ok": True,
                    "code": "ok",
                    "restored": False,
                    "how": st["how"] or "nothing",
                    "detail": "already restored",
                }
            )
        ok, how, detail = self.host_restore()
        if not ok:
            return {"ok": False, "code": "error", "detail": detail}
        if how == "nothing":
            self._tells_jen()
            return {
                "ok": True,
                "code": "ok",
                "restored": True,
                "how": how,
                "evidence": "not-running",
                "unit_state": st.get("unit_state"),
                "detail": "the daemon was not running and was left stopped",
            }
        return self._with_commit(
            {
                "ok": True,
                "code": "ok",
                "restored": True,
                "how": how,
                "signalled": self.signaled and self.sent,
                "detail": "",
            }
        )

    REVERIFY = True
    REVERIFY_WINDOW = timedelta(minutes=15)

    def _reverify(self, st):
        """Build 19 (Q212): until Jen forgets the session or its deadline + 15 minutes, every tick asks again whether the FILE or the RUNNING daemon carries the marker, and restores again when it does -
        an API write that landed over the host's restore (or a `config-set` with no `config-write`) is put back by the host alone. None when there is nothing to do."""
        if not self.reverify:
            return None
        due = inv._edit._parse_until(st["until"])
        if due is None or inv._now() > due + self.REVERIFY_WINDOW:
            return None
        entry = helper()._logger_entry(self.file, self.service)
        context = (entry or {}).get("user-context")
        # build 20: only the marker of the session this record is of - a NEW session's marker (a different deadline) is not a stray to put back
        carried = isinstance(context, dict) and helper()._marker_is_the_states(context.get("jen-investigation"), st)
        if not carried:
            carried = self._at_debug(st)
        if not carried:
            return None
        st.update(restored_at=None, how=None, evidence=None)
        st["re_restores"] = int(st.get("re_restores") or 0) + 1
        return self.host_restore()

    def host_tick(self):
        """The host's timer firing (`jen-kea-helper --self-restore`): restores when an armed state's `until` has passed. Needs nothing of Jen."""
        st = self.helper_state
        if not self.timer_running or st is None:
            return None
        if st["restored_at"]:
            return self._reverify(st)
        due = inv._edit._parse_until(st["until"])
        if due is not None and due > inv._now():
            return None
        if self.state_bad:  # the tick cannot read its own record: nothing is restored by the host, and it says so (`--self-restore` exits 1)
            self.last_bad_state_tick = inv._now()
            return False, None, "the state file is not usable"
        return self.host_restore()


def _host_knob(name):
    def get(self):
        return getattr(self.beside, name) if self.beside is not None else self._own[name]

    def put(self, value):
        if self.beside is not None:
            setattr(self.beside, name, value)
        else:
            self._own[name] = value

    return property(get, put)


class FakeKea6(FakeKea):
    """(Q283) kea-dhcp6 of a Kea host: its own file, running config, control socket, faults and host record (`investigation-dhcp6.json`). What is the HOST's is one thing
    for both daemons and is read from the kea-dhcp4 fake it stands `beside`: the helper and its build, whether Jen reaches the host, and the ONE timer (build 24's
    `--self-restore` restores every armed record, each at its own deadline)."""

    HOST_KNOBS = ("build", "host_down", "helper_code", "timer", "timer_running")
    MIN_BUILD = 24

    def __init__(self, cfg, beside=None, **kw):
        self.beside, self._own = beside, {}
        kept = {name: getattr(beside, name) for name in self.HOST_KNOBS} if beside is not None else {}
        super().__init__(cfg, service="dhcp6", **kw)
        for name, value in kept.items():
            setattr(beside, name, value)

    def _too_old(self):
        return {
            "ok": False,
            "code": "old",
            "detail": "the Kea host helper on this host is older than build 24 - press Update helper",
        }


for _name in FakeKea6.HOST_KNOBS:
    setattr(FakeKea6, _name, _host_knob(_name))


@pytest.fixture
def world(monkeypatch):
    """Servers 1 and 2, each its own FakeKea (kea-dhcp4) and, beside it, a FakeKea6 (kea-dhcp6: `daemons6`); settings in a dict; the clock fixed. Jen's IPv6 switch is
    the settings row itself (`world.store["ipv6_enabled"] = "true"`), off as it is on a new install."""
    from jen import extensions

    store = {inv.ENABLED_KEY: "true"}  # (Q167) investigation logging on demand is opt-in; the world has it switched on
    db = {
        "fails": None
    }  # a predicate on the investigation record being written: True = the Jen database does not take THIS write

    def set_setting(key, value):
        if db.get("unavailable"):
            return False
        if key in (inv.RECORD_KEY, inv.RECORD6_KEY) and db["fails"] is not None and db["fails"](value):
            return (
                False  # what jen.models.user.set_global_setting answers when the write did not happen (v5.68.0-beta.22)
            )
        store[key] = value
        return True

    # `unavailable` (Q164): the settings table cannot be read at all - `get_global_setting` answers its default and `settings_ever_loaded` says it never read
    monkeypatch.setattr(
        "jen.models.user.get_global_setting", lambda k, d="": d if db.get("unavailable") else store.get(k, d)
    )
    monkeypatch.setattr("jen.models.user.settings_ever_loaded", lambda: not db.get("unavailable"), raising=False)
    monkeypatch.setattr("jen.models.user.set_global_setting", set_setting)

    def set_and_audit(key, value, action, entity, details=""):
        # the real one is ONE transaction: both rows or neither (v5.68.0-beta.27, Q162, item 3)
        if db.get("unavailable"):
            return False
        if key in (inv.RECORD_KEY, inv.RECORD6_KEY) and db["fails"] is not None and db["fails"](value):
            return False
        if db.get("audit_fails"):
            return False
        store[key] = value
        store.setdefault("_audit", []).append((action, entity, details))
        return True

    # (`raising=False`: tests/test_investigation_model.py runs its historical sequences against the releases they were found in, which lack some of these names)
    monkeypatch.setattr("jen.models.user.set_global_setting_and_audit", set_and_audit, raising=False)
    monkeypatch.setattr(inv, "_sleep", lambda seconds: None, raising=False)

    def audit(*a, **k):
        if db.get("audit_fails"):
            raise RuntimeError("the audit row could not be written")
        store.setdefault("_audit", []).append(a)

    monkeypatch.setattr("jen.models.user.audit", audit)
    servers = [{"id": 1, "name": "kea-a", "ssh_host": "10.0.0.1"}, {"id": 2, "name": "kea-b", "ssh_host": "10.0.0.2"}]
    monkeypatch.setattr(extensions, "KEA_SERVERS", servers)
    daemons = {1: FakeKea(_cfg([{"name": "kea-dhcp4", "severity": "INFO"}])), 2: FakeKea(_cfg())}
    daemons6 = {
        1: FakeKea6(_cfg([{"name": "kea-dhcp6", "severity": "INFO"}], "dhcp6"), beside=daemons[1]),
        2: FakeKea6(_cfg(service="dhcp6"), beside=daemons[2]),
    }

    def pick(server, service="dhcp4"):
        return (daemons6 if service == "dhcp6" else daemons)[server["id"]]

    monkeypatch.setattr(
        inv._kea,
        "kea_command",
        lambda command, server=None, service="dhcp4", **kw: pick(server, service).kea_command(command),
    )
    monkeypatch.setattr(
        inv._host,
        "service_action",
        lambda server, service, action: pick(server, service).service_action(server, service, action),
    )
    monkeypatch.setattr(
        inv._host,
        "read_config_versioned",
        lambda server, service, **_asked: pick(server, service).read_config_versioned(
            server, service
        ),  # (the real one takes errors=, timeout=, helper_only=; this host always answers)
    )
    monkeypatch.setattr(inv._host, "helper_build", lambda server: pick(server).helper_build_info(server))
    monkeypatch.setattr(
        inv._host,
        "investigation_arm",
        lambda server, until, restore, jen=None, log_path="", service="dhcp4": pick(server, service).investigation_arm(
            server, until, restore, jen, log_path
        ),
    )
    monkeypatch.setattr(
        inv._host,
        "investigation_disarm",
        lambda server, service="dhcp4": pick(server, service).investigation_disarm(server),
    )
    monkeypatch.setattr(inv._host, "investigation_timer", lambda server: pick(server).investigation_timer(server))
    monkeypatch.setattr(
        inv._host,
        "investigation_status",
        lambda server, service="dhcp4": pick(server, service).investigation_status(server),
    )

    def fake_apply(service, mutate_fn, summary, **kw):
        return pick(kw["servers"][0], service).apply_change(service, mutate_fn, summary, **kw)

    monkeypatch.setattr(inv._changeset, "apply_change", fake_apply)
    monkeypatch.setattr(inv, "_now", lambda: NOW)
    inv._runs["n"] = 0
    if hasattr(inv, "_recovery_status"):
        inv._recovery_status.update(
            at="", problems=[], rebuilt=None
        )  # module state: one test's rebuild attempt is not the next one's
    if hasattr(inv, "_legacy_logged"):
        inv._legacy_logged.clear()
    return type("World", (), {"store": store, "servers": servers, "daemons": daemons, "daemons6": daemons6, "db": db})


@pytest.fixture
def legacy_entries(world, monkeypatch):
    """Entries as beta.28 wrote them: nothing behind them on the Kea host (no state file, no timer), so Jen's own file-writing restore is the only one there is
    (v5.68.0-beta.29, Q165). That path is still the one for an entry made before build 15, and the fallback when the host cannot restore; the tests of its state
    machine run under this fixture, and the host's own restore has its own classes (TestTheKeaHostOwnsTheRestore)."""
    monkeypatch.setattr(inv, "_arm_host", lambda server, entry, until: (True, [], False, None))
    monkeypatch.setattr(inv, "_host_phase", lambda known, record, now, *_ended: set())
    return world

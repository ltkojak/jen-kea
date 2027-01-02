"""
tests/test_investigation_model.py
─────────────────────────────────
v5.68.0-beta.28 (Q163) — the MODEL test of investigation logging: a seeded random walk over every operation and every fault of the service, with the invariants
stated ONCE and checked after EVERY step against the STORED record.

Why it exists. Six reviews in a row found a P1 that was a SEQUENCE nobody had named - a reload applied with its reply lost; a lost reply, then a silent API, then
a sweep; a damaged record then one unreadable server; a damaged record then zero servers; an SSH host changed while an entry exists. Every test in the suite is a
path test: it checks the sequence its Q named, and the reviewer composes the ones it did not. This test composes them.

The world is the one of tests/_investigation_world.py (the same fake daemon, a settings table in a dict) with three differences that make a sequence mean what it
would mean on a real network: the Kea hosts are PHYSICAL fakes keyed by their address (a server id can be pointed at a different Kea - the identity changes the
guard exists for), a real jen.config on disk is written through the REAL `AppConfig`, and the writes to the Kea config file go through the REAL change set and the
REAL `kea_host.apply_config` (only `helper_call`, the wire, is fake). The clock and the random source are the test's own: a failure prints the seed and the whole
step log, and `JEN_MODEL_SEED=<n> pytest --noconftest tests/test_investigation_model.py` replays exactly that walk.

    pytest --noconftest tests/test_investigation_model.py -q                 # 40 seeds x 400 steps (CI's)
    JEN_MODEL_SEEDS=500 pytest --noconftest tests/test_investigation_model.py -q
    JEN_MODEL_SEED=17 JEN_MODEL_STEPS=400 pytest --noconftest tests/test_investigation_model.py -q -k walk

v5.68.0-beta.29 (Q165): the Kea HOST is part of the world. Each physical fake carries the state file and the timer of jen-kea-helper build 15 (the fake restores a logger with
the helper's OWN `_restore_logger`), a `HostTimer` actor fires every fake's timer every 60 s of the walk's clock WITHOUT any call from Jen, and invariant I10 says what the
guarantee now is: a daemon the host was armed for is never at investigation DEBUG more than 120 s after its deadline - however the rest of the walk went: Jen's database
unavailable or garbage, an identity changed under the entry, or Jen not running at all (`jen_dead_from`).

7.4.0-beta.4 (Q283): kea-dhcp6 is part of the world. Every host has a second daemon (its own file, logger, control socket and host record; the ONE host timer restores each at its
own deadline, as helper build 24 does), and about three steps in ten (`JEN_MODEL_V6_SHARE`, default 0.3; 0 draws the steps the walk drew before kea-dhcp6, in the same order, and the tests that count or pin walks of the default share skip at any other) are
about kea-dhcp6: every operation and every fault. Jen's IPv6 switch goes off and on during a walk. Five invariants were added: I18 Kea is never handed a file it does not take
(the fake refuses `"loggers": []` as kea-dhcp4 and kea-dhcp6 do); I19 kea-dhcp6 is never turned on with IPv6 off, and every stored session is shown under its own server and
daemon; I20 one SERVER at a time; I21 an operation on one daemon never changes its twin's file, running configuration or host record, and no call made for one daemon names the
file or the section of its twin; I22 a conflict stored for a daemon is one that daemon's own host record reported. `TestKeaDhcp6BesideKeaDhcp4` holds the mutation check of each.

7.4.0-beta.5 (Q284): the record is two settings (`investigation_logging` for kea-dhcp4 as every release wrote it, `investigation_logging6` for kea-dhcp6), and every
check of the STORED record reads both. The OPERATOR is part of the world: a daemon is stopped (or its unit fails) and started again, from a random source of its own
(`JEN_MODEL_STOP_SHARE`, default 0.03), and the host's restore of a daemon that is not running is helper build 25's: the file put back, the record closed with
`not-running`, nothing started. I23: nothing of the host and nothing of Jen starts a daemon its operator stopped, or cancels a stop in progress, whether or not the host
answers the unit question (`TestADaemonItsOperatorStoppedIsLeftStopped`: the sequences by name and the mutation checks). A restart that is part of a change a person asked for
(turning logging on, another configuration change) is that person's act and is not judged: the fake tells the two apart by `_restore_restart` on the stack.

7.4.0-beta.5 (Q286, JN, KD): Jen's restore restarts with `try-restart` and only a unit the host said is running; an unanswered question, a unit that is `deactivating` or
a daemon run by hand beside its unit restarts nothing and keeps the entry. Two more acts of the world, from a random source of their own (`JEN_MODEL_UNIT_SHARE`,
default 0.03): the operator's `systemctl stop` IN PROGRESS, and a host that for some steps does not answer the unit question.

7.4.4 (Q291, the gate's H1): Kea's own number of its last commit is part of the world (`FakeKea.commit_no`), the host's record names the commit of its own reload (helper build
28), and another program may commit between a reload and Jen's reading of the Kea host (`JEN_MODEL_COMMIT_SHARE`, default 0.4; a random source of its own, and it moves nothing
but that number). I26: what only the running Kea had ends by a turn-on only with a superadmin's box ticked for exactly that, and an audit row that names it. I25: what Jen has on record as a reload is one (`TestOnlyAReloadIsRecordedAsOne` holds the mutation checks).
I27: logging is never turned on over a text the host's helper misreads (a letter outside ASCII, a helper before build 28): nothing is written and the host is not armed.

Where it lives in the process (CLAUDE.md, "Test environment notes"): any change under jen/services/investigation_logging.py, jen/services/explain_context.py or the Kea
settings routes runs this file locally before the push, and a new operation, state or fault in those modules is added to the walk in the same commit.
"""

import concurrent.futures
import configparser
import copy
import json
import os
import random
import time
import types
from datetime import timedelta
from urllib.parse import urlparse

import pytest

from jen import extensions
from jen.config import AppConfig, ConfigChangeRefused, app_config
from jen.services import explain_context as ctx
from jen.services import investigation_logging as inv
from jen.services import kea_api_config as _api
from jen.services import kea_changeset as _changeset_mod
from jen.services import kea_config_edit as ed
from jen.services import kea_host
from jen.services import kea_log_trace as _klt
from jen.services import kea_only_running as _only
from tests import _kea_api_world as _api_world
from tests._investigation_world import CONF, FUTURE, HOST_NOW, NOW, SECTION, FakeKea, FakeKea6, _cfg, helper, kea_takes

pytest_plugins = ("tests._investigation_world",)

SEEDS = int(os.environ.get("JEN_MODEL_SEEDS", "40"))
STEPS = int(os.environ.get("JEN_MODEL_STEPS", "400"))
ONLY_SEED = os.environ.get("JEN_MODEL_SEED")

_REAL_APPLY_CHANGE = (
    _changeset_mod.apply_change
)  # the `world` fixture swaps in the fake daemon's; the walk wants the REAL change set
HOSTS = ("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.9")
IDENTITY_KEYS = ("api_url", "ssh_host", "ssh_user", "kea_conf")
_EVERY_ENDPOINT = frozenset(
    ["kea", "kea6", "d2", "kea_db", "kea6_db", "jen_db"]
    + [f"server_{n}{s}" for n in range(2, 40) for s in ("", "_v6", "_d2")]
)
DEFAULT_CONF = "/etc/kea/kea-dhcp4.conf"


class InvariantViolated(AssertionError):
    pass


# ── what the stored record, the fakes and the config on disk say, read independently of the code under test ─────────────────────────────────────


#: (Q283) a Kea host runs two daemons. A fake is ONE daemon; the walk names kea-dhcp4 of a host by the host's address (as it always did) and kea-dhcp6 by the address + V6
V6 = "#6"
HOSTS6 = tuple(h + V6 for h in HOSTS)


def host_part(daemon_key) -> str:
    return str(daemon_key or "").split("#")[0]


def entry_dkey(entry):
    """The daemon a stored entry is about, as the walk names its fakes - read from the entry's own fields, never through the service's key functions."""
    host = entry.get("ssh_host")
    return host + V6 if host and entry.get("service") == "dhcp6" else host


def key_sid(key) -> str:
    """The server id of a record key (`"2"` is kea-dhcp4 of server 2, `"2:dhcp6"` its kea-dhcp6) - the walk's own reading of the shape."""
    return str(key).split(":")[0]


def key_svc(key) -> str:
    return "dhcp6" if str(key).endswith(":dhcp6") else "dhcp4"


#: (Q284, M2) the two settings the record is stored in, and where the unreadable value of each is kept - the walk's own list, not the module's
STORES = (("investigation_logging", "dhcp4"), ("investigation_logging6", "dhcp6"))
KEPT = {
    "investigation_logging": "investigation_logging.damaged",
    "investigation_logging6": "investigation_logging6.damaged",
}


def stored_raw(store) -> tuple:
    """The stored record as text: (kea-dhcp4's setting, kea-dhcp6's). What "the record did not change" compares."""
    return tuple(store.get(setting, "") for setting, _service in STORES)


def half_state(raw: str, service: str):
    """("ok" | "damaged", {stored key: entry}) of ONE setting's text, read by the walk itself: an entry is the setting's own daemon's, a stored key is a server id
    (digits, for kea-dhcp6's) and never carries the daemon."""
    if raw == "":
        return "ok", {}
    try:
        data = json.loads(raw)
    except ValueError:
        return "damaged", {}
    if not isinstance(data, dict) or not isinstance(data.get("servers"), dict):
        return "damaged", {}
    if not all(inv._valid_entry(e) for e in data["servers"].values()):
        return "damaged", {}
    if any((e.get("service") == "dhcp6") != (service == "dhcp6") or ":" in str(k) for k, e in data["servers"].items()):
        return (
            "damaged",
            {},
        )  # an entry of one daemon in the other's setting, or a key that names a daemon, is not what Jen stores
    if service == "dhcp6" and not all(str(k).isdigit() for k in data["servers"]):
        return "damaged", {}
    return "ok", {str(k): v for k, v in data["servers"].items()}


def _logger_of(cfg):
    """The daemon's own logger entry of `cfg`: `kea-dhcp4` of a `Dhcp4` document, `kea-dhcp6` of a `Dhcp6` one."""
    for service, section_name in SECTION.items():
        section = (cfg or {}).get(section_name)
        if isinstance(section, dict):
            return next(
                (x for x in section.get("loggers") or [] if isinstance(x, dict) and x.get("name") == f"kea-{service}"),
                None,
            )
    return None


def at_debug(cfg) -> bool:
    """The daemon's logger of `cfg` (kea-dhcp4's or kea-dhcp6's) is at investigation DEBUG (severity DEBUG, debuglevel 55) AND carries Jen's marker."""
    entry = _logger_of(cfg)
    if not entry:
        return False
    context = entry.get("user-context")
    marker = context.get("jen-investigation") if isinstance(context, dict) else None
    return (
        str(entry.get("severity") or "").upper() == "DEBUG"
        and entry.get("debuglevel") == 55
        and isinstance(marker, dict)
    )


def has_marker(cfg) -> bool:
    entry = _logger_of(cfg)
    context = entry.get("user-context") if entry else None
    return isinstance(context, dict) and "jen-investigation" in context


def host_of(url) -> str:
    return urlparse(url or "").hostname or ""


_REAL_REPLACE = (
    os.replace
)  # captured once at import: every Walk of a 500-seed run installs a wrapper, and wrappers must not nest (Q217 AB4)


class Walk:
    """One seeded walk. `run()` raises InvariantViolated (with the seed and the step log) at the first step that breaks an invariant."""

    OPS = {
        "turn_on": 14,
        "turn_off": 7,
        "sweep": 8,
        "sweep_full": 8,
        "job": 8,
        "forget": 3,
        "acknowledge": 2,
        "removal": 2,
        "identity": 7,
        "file_write": 6,
        "views": 3,
        "reload": 2,
        "idle": 3,
    }

    #: Q212: how often (of the steps Jen is running) the step is followed by a write to a server over the daemon's own API.
    API_WRITE_SHARE = float(os.environ.get("JEN_MODEL_API_SHARE", "0.10"))  # 0 takes the API write out of every walk

    #: Q216 (BF1): how often (of the steps Jen is running) the step is followed by `op_turn_on_again_inside_the_window`. Its own random source, like the API write's.
    WINDOW_SHARE = float(
        os.environ.get("JEN_MODEL_WINDOW_SHARE", "0.06")
    )  # 0 takes the window operation out of every walk

    #: Q217 (AB-n): how often the step is followed by `op_extend` - a live session's deadline extended, with the fault `first_marker_left_behind`. Its own random source.
    #: Q284 (M3): how often the OPERATOR stops a daemon (`systemctl stop`, or its unit fails) - the operator's own act, drawn from its own random source so that
    #: no other draw of a seed moves. A stopped daemon is started again by the operator some steps later. 0 takes both out of every walk.
    STOP_SHARE = float(os.environ.get("JEN_MODEL_STOP_SHARE", "0.03"))
    #: Q286 (JN): how often the operator's stop of a daemon is IN PROGRESS for some steps (the unit `deactivating`), and how often the host stops answering the unit
    #: question for some steps. Their own random source. 0 takes both out of every walk.
    UNIT_SHARE = float(os.environ.get("JEN_MODEL_UNIT_SHARE", "0.03"))
    EXTEND_SHARE = float(os.environ.get("JEN_MODEL_EXTEND_SHARE", "0.05"))  # 0 takes the extension out of every walk

    #: Q288 (LF, LW): how often something happens to a session without this Jen - a second Jen on the same Kea extends it and turns it off, a person puts the Kea back by
    #: hand (with or without removing the host's record), or the operator stops the daemon inside Jen's watch of its own restart. Its own random source. 0 takes it out.
    OTHER_SHARE = float(os.environ.get("JEN_MODEL_OTHER_SHARE", "0.04"))

    #: Q214: how often the step is followed by `op_turn_on_of_an_api_server` - logging turned on for a server whose transport is the API, with the fault `hand_set`. Its own random source.
    UNSHOWN_SHARE = 0.4  # (Q291, round 5) of the turn-ons over the API: over an option Kea shows with no value
    LETTER_SHARE = 0.05  # (Q291) of the plain turn-ons: over a file with a letter outside ASCII
    API_ON_SHARE = float(os.environ.get("JEN_MODEL_API_ON_SHARE", "0.05"))  # 0 takes it out of every walk

    #: Q249: how often the step is followed by `op_log_output` - the Kea logging card's change of where a server writes its log. Its own random source.
    LOG_OUTPUT_SHARE = float(os.environ.get("JEN_MODEL_LOG_OUTPUT_SHARE", "0.05"))  # 0 takes it out of every walk

    #: Q283: how often a step's operation is about kea-dhcp6 of the server it picks (and how often a fault of kea-dhcp6's own is drawn). Its own random source. 0 is the walk
    #: as it was before kea-dhcp6 had investigation logging: IPv6 stays off in Jen, no operation and no fault touches a kea-dhcp6, and every seed draws what it drew.
    V6_SHARE = float(os.environ.get("JEN_MODEL_V6_SHARE", "0.3"))
    #: (Q291) how often another program commits on the daemon before Jen's reading of the Kea host answers. It moves nothing but the number of Kea's last commit
    COMMIT_SHARE = float(os.environ.get("JEN_MODEL_COMMIT_SHARE", "0.4"))
    #: (Q291, E11) how often the Kea host cannot say whose the last commit is after its own reload (a daemon that logs to stdout). Another program may have committed before it asked, too
    UNSIGNED_SHARE = float(os.environ.get("JEN_MODEL_UNSIGNED_SHARE", "0.4"))

    #: Q165: the HostTimer actor. False is the mutation check of I10 - the walk must go red without the host's timer.
    HOST_TIMER = True

    def __init__(self, seed, steps, world, tmp_path, monkeypatch, jen_dead_from=None):
        self.seed, self.steps = seed, steps
        self.jen_dead_from = (
            jen_dead_from  # from this step on Jen does NOTHING (no operation, no sweep): only the hosts' timers run
        )
        self.rng = random.Random(seed)
        # Q212: the API write is an extra step with a random source of its OWN, so the main stream - and every seed this suite pins - draws exactly what it drew before
        self.api_rng = random.Random(f"api-{seed}")
        self.window_rng = random.Random(
            f"window-{seed}"
        )  # Q216: the same for the turn-on inside the finished session's window
        self.stop_rng = random.Random(f"stop-{seed}")  # Q284: and for the operator's own stop and start of a daemon
        self.unit_rng = random.Random(
            f"unit-{seed}"
        )  # Q286: and for a stop in progress and an unanswered unit question
        self.extend_rng = random.Random(f"extend-{seed}")  # Q217: and for the extension of a live session
        self.api_on_rng = random.Random(f"api-on-{seed}")  # Q214: and for turning logging on over an API server
        self.log_rng = random.Random(f"log-output-{seed}")  # Q249: and for the Kea logging card's change
        self.v6_rng = random.Random(f"v6-{seed}")  # Q283: and for everything that is kea-dhcp6's
        self.other_rng = random.Random(f"other-{seed}")  # Q288: and for what happens to a session without this Jen
        self.unshown_rng = random.Random(
            f"unshown-{seed}"
        )  # Q291 (round 5): and for a value Kea does not show, under a turn-on over the API
        self.unshown = {
            "none": 0,
            "held": 0,
            "older": 0,
            "known": 0,
            "same-second": 0,
            "edited-after": 0,
            "known-refused": 0,
            "put-back": 0,
        }
        # (Q291, round 6) which side has what the other lacks under a turn-on over the API, and whether a page of Jen's had put it on record before; its own random source
        self.row_rng = random.Random(f"row-{seed}")
        self.outside = {"daemon": 0, "daemon, on record": 0, "file": 0, "file, on record": 0}
        # (Q291, B1-7) another program's set between the turn-on's comparison and its reload, from a random source of its own; `between` is (host, what it does) for one turn-on
        self.box_rng, self.boxes = random.Random(f"box-{seed}"), {}  # (Q291, E26) the box of a refused turn-on
        self.letter_rng, self.letters = random.Random(f"letter-{seed}"), 0  # (Q291) the turn-ons refused for a letter
        self.between_rng, self.between, self.betweens = random.Random(f"between-{seed}"), None, 0
        self.between_host = 0
        # (Q291, E26) the hosts where a person edited the file and nobody loaded it: its times say so
        self.edit_rng, self.edited, self.edits = random.Random(f"edit-{seed}"), set(), 0
        self.put_backs = 0  # what `note_the_put_back` recorded in this walk (E20)
        self.same_second = {}  # host: did the file come before Kea's pid file, in the second Kea started (E21)
        self.replaced = set()  # the hosts whose file is an older copy that kept its old time (E19): `config-loaded` says so by `ctime` alone
        self.commit_rng = random.Random(f"commit-{seed}")  # Q291: and for another program's commit after a reload
        self.sign_rng = random.Random(f"sign-{seed}")  # Q291: and for a reload whose author the host cannot name
        # what `_a_reload_is_recorded` did in this walk; `unsigned`: the loaded file recorded on a commit of nobody's
        self.recorded = {"asked": 0, "recorded": 0, "other": 0, "unsigned": 0}
        self.i24_breach: str | None = (
            None  # (Q288) the sweep armed a host over a file with no marker: noted by the wire, failed by `_invariants`
        )
        self.svc = "dhcp4"  # the daemon the step's operation is about
        self._pool = HOSTS  # the daemons a fault is drawn over (HOSTS6 while a fault of kea-dhcp6's is being drawn)
        self.i1_open6 = (
            True  # kea-dhcp6 is in the full scan's reach only while Jen's IPv6 switch is on (see `_faults6`)
        )
        self.kea_refused: list = []  # I18: (op, daemon, how) every time Jen handed a Kea a file it does not take
        self.cross: str | None = None  # I21: a wire call that named one daemon and carried the other's file or section
        self.said: dict = {}  # I22: daemon -> the (until, armed_at) of every session the host's own record of THAT daemon has reported to Jen
        self.both_on = 0  # the steps that ended with a live session Jen armed on BOTH daemons of one host
        self.ticks = 0  # how often a host's timer has fired (I21 does not judge an operation the timer fired inside)
        self.log_reads = 0
        # Q252: the stub's Kea WRITES its log when a command arrives, as the real daemon was measured to (`_kea_writes`). (host, path) -> lines; `kea_asked` is every value
        # the card's proof sent and where the stub's Kea wrote its line; `cannot_write` the hosts whose kea-dhcp4 may not write its log directory (their file is root's,
        # and another writer appends lines of Kea's shape to it between reads). Its own random source, so every seed this suite pins draws what it drew before.
        self.kea_log: dict = {}
        self.kea_asked: dict = {}
        self.cannot_write = {h for h in HOSTS if random.Random(f"log-writable-{seed}-{h}").random() < 0.3}
        self.stale_next: dict = {}  # host -> the earlier marker the NEXT file write must leave behind (the fault `first_marker_left_behind`)
        self.stale_marker: dict = {}  # host -> that marker's `until`, once a write has left it: I12 tolerates exactly it, and nothing else, below the extended deadline
        self.world, self.tmp_path = world, tmp_path
        self.log: list[str] = []
        self.step_no = 0
        self.now = NOW
        self.went_back = False
        self.faults: list[tuple] = []  # (expires at step, undo callable, text)
        self.db_fail_budget = 0
        self.unavailable_until = -1
        self.violations_ok = None
        # bookkeeping the invariants read
        self.writes: list[tuple] = []  # (op, key, ok) for every write of the record or its damaged copy that Jen made
        self.applies: list[tuple] = []  # (op, host) for every Kea config write the wire carried
        self.marker_removals: list[tuple] = []  # (host, writer flag) every time the wire removed a marker from a file
        self.answered_get: set = set()  # hosts that answered a config-get during the current step
        self.i1_open = False
        self.born: dict = {}
        self.frozen: dict | None = None
        self.prev_entries: dict = {}
        self.prev_kind = "ok"
        self.prev_raw = ""
        self.op = ""
        self.exempt_i7 = False
        self._life: dict = {}
        self.active_knobs: set = set()
        self._call_marks: dict = {}
        self._seen_hosts: dict = {}
        self._seen_entries: dict = {}
        self._seen_kind = "ok"
        self.hand_removed: set = set()  # server ids a person removed from jen.config by hand: the identity baseline of an id starts over when it is added again
        self.last_turn_on = (None, True)
        self.armed: dict = {}  # I12: host -> the deadline of a session Jen's turn-on armed and has not turned off (cleared by a disarm, a hand edit of the file or Forget)
        self.i12_breach: str | None = (
            None  # an arm that left its own session's marker out of the file: noted by the wire, failed by `_invariants` (an exception raised inside the service would be swallowed there)
        )
        self._turning_on = False
        self._armed_by_this_turn_on = None
        self.foreign: dict = {}  # host -> the foreign session a fault put there (INV-008: it is never overwritten)
        self.prev_ident, self.prev_mode = {}, "ca"
        self._build(monkeypatch)
        self.prev_ident, self.prev_mode = self.identity()

    # ── the world ──────────────────────────────────────────────────────────────────────────────────────────────────────────

    def _build(self, monkeypatch):
        w = self.world
        rng = self.rng
        self.physical = {
            "10.0.0.1": FakeKea(_cfg([{"name": "kea-dhcp4", "severity": "INFO"}])),
            "10.0.0.2": FakeKea(_cfg()),
            "10.0.0.3": FakeKea(
                _cfg(
                    [
                        {
                            "name": "kea-dhcp4",
                            "output-options": [{"output": "/var/log/kea/kea-dhcp4.log"}],
                            "severity": "WARN",
                            "debuglevel": 0,
                        },
                        {"name": "kea-dhcp4.hosts", "severity": "INFO"},
                    ]
                )
            ),
            "10.0.0.9": FakeKea(_cfg()),
        }
        for host, fake in self.physical.items():
            fake.host = host
            fake.next_tick = NOW + timedelta(
                seconds=rng.randint(1, 60)
            )  # when this host's timer fires next (the timer is the host's own clock)
            if rng.random() < 0.35:
                fake.commands = ["version-get"]  # a daemon that answers and lacks config-reload
        socket_rng = random.Random(self.seed ^ 0x168)
        for fake in self.physical.values():
            if socket_rng.random() < 0.25:
                fake.socket = (
                    None  # Kea 3.0+ with no local control socket: the host's evidence is then the log (or the process)
                )
        self.hosts = dict(self.physical)  # host -> its kea-dhcp4: the host's ONE timer hangs here
        # Q283: kea-dhcp6 of every host - its own file, logger, control socket, faults and host record - drawn from its own source
        v6 = random.Random(f"v6-world-{self.seed}")
        shapes = (
            lambda: _cfg(service="dhcp6"),
            lambda: _cfg([{"name": "kea-dhcp6", "severity": "INFO"}], "dhcp6"),
            lambda: _cfg(
                [
                    {
                        "name": "kea-dhcp6",
                        "output-options": [{"output": "/var/log/kea/kea-dhcp6.log"}],
                        "severity": "WARN",
                        "debuglevel": 0,
                    },
                    {"name": "kea-dhcp6.hosts", "severity": "INFO"},
                ],
                "dhcp6",
            ),
        )
        for host in HOSTS:
            fake = FakeKea6(v6.choice(shapes)(), beside=self.hosts[host])
            fake.host = host + V6
            if v6.random() < 0.35:
                fake.commands = ["version-get"]
            if v6.random() < 0.25:
                fake.socket = None
            self.physical[fake.host] = fake
        for fake in self.physical.values():
            fake.nobody_can_sign = lambda _fake=fake: self._nobody_can_sign(_fake)
        if self.V6_SHARE and v6.random() < 0.85:
            w.store["ipv6_enabled"] = (
                "true"  # Jen's IPv6 switch: the settings row itself (`kea6.is_ipv6_enabled` reads it)
            )
            self.i1_open6 = False
        self.original = {host: copy.deepcopy(f.file) for host, f in self.physical.items()}
        ini = configparser.ConfigParser(interpolation=None)
        ini["kea"] = {"name": "kea-a", "api_url": "http://10.0.0.1:8000", "api_user": "u", "api_pass": "p"}
        ini["kea_ssh"] = {"host": "10.0.0.1", "user": "jen", "kea_conf": DEFAULT_CONF}
        for n, host in ((2, "10.0.0.2"), (3, "10.0.0.3")):
            ini[f"kea_server_{n}"] = {
                "name": f"kea-{'abc'[n - 1]}",
                "api_url": f"http://{host}:8000",
                "ssh_host": host,
                "ssh_user": "jen",
                "kea_conf": DEFAULT_CONF,
            }
        ini["jen_db"] = {"host": "h", "user": "u", "password": "jp"}
        self.path = self.tmp_path / "jen.config"
        with open(self.path, "w", encoding="utf-8") as f:
            ini.write(f)
        monkeypatch.setattr(extensions, "CONFIG_FILE", str(self.path))
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca", raising=False)
        monkeypatch.setattr(app_config, "reload", self.sync)
        # Q217 AB4: on Windows the walk's own reader (`self.sync`) can hold jen.config open at the instant the product's atomic `os.replace` lands, and the replace answers WinError 5. The walk retries
        # that - five times at 50 ms, and only a PermissionError - so a 500-seed run measures the product's sequences and not the box's file locking. The product's write is unchanged.
        from jen.services import private_files as _private_files

        def replace_with_retry(src, dst, *a, **k):
            for attempt in range(5):
                try:
                    return _REAL_REPLACE(src, dst, *a, **k)
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.05)

        monkeypatch.setattr(_private_files.os, "replace", replace_with_retry)
        self.sync()
        # the wire: every Kea call is answered by the PHYSICAL fake at the address the server names
        monkeypatch.setattr(inv._kea, "kea_command", self._kea_command)
        self.rev_store = _api_world.install_store(
            monkeypatch
        )  # Q212: the module records its revisions (a pending row, a `kea` row) in memory
        _api_world.install_probes(monkeypatch)  # ... and reads the stored probe: every server's operator has consented
        monkeypatch.setattr(kea_host, "service_action", self._service_action)
        monkeypatch.setattr(kea_host, "read_config_versioned", self._read_config)
        monkeypatch.setattr(kea_host, "helper_call", self._helper_call)
        monkeypatch.setattr(kea_host, "helper_build", self._host_build)
        monkeypatch.setattr(kea_host, "investigation_arm", self._host_arm)
        monkeypatch.setattr(kea_host, "investigation_disarm", self._host_disarm)
        monkeypatch.setattr(kea_host, "investigation_status", self._host_status)
        monkeypatch.setattr(kea_host, "investigation_timer", self._host_timer_ensure)
        monkeypatch.setattr(kea_host, "test_config", self._test_config)
        monkeypatch.setattr(kea_host, "tail_log", self._tail_log)  # Q249: the log read of the Kea logging card's proof
        monkeypatch.setattr(_klt, "_proof_sleep", lambda seconds: None)
        monkeypatch.setattr(
            _klt, "_record_read", lambda server, path: None
        )  # Q251: the sweep's record is the database's; the walk has none
        monkeypatch.setattr(kea_host, "_record_from_resp", lambda *a, **k: None)
        monkeypatch.setattr(kea_host, "_record_revision_after_apply", lambda *a, **k: None)
        monkeypatch.setattr(kea_host, "_conf_path", lambda server, service: CONF.get(service, DEFAULT_CONF))
        monkeypatch.setattr(inv._changeset, "apply_change", _REAL_APPLY_CHANGE)
        monkeypatch.setattr(_changeset_mod._events, "emit", lambda *a, **k: None)
        monkeypatch.setattr(_changeset_mod, "record_outcome", lambda *a, **k: None)
        monkeypatch.setattr(inv, "_now", lambda: self.now)
        monkeypatch.setattr(inv, "OBSERVE_AFTER_RESTART_S", 0)
        # settings: the world's store, traced and with the database failures the walk injects
        real_set = (
            w.set_setting if hasattr(w, "set_setting") else None
        )  # (the world exposes the patched function through the module)
        from jen.models import user as usermod

        patched_set, patched_set_audit = usermod.set_global_setting, usermod.set_global_setting_and_audit

        def traced_set(key, value):
            ok = patched_set(key, value)
            if key in (inv.RECORD_KEY, inv.DAMAGED_KEY, inv.RECORD6_KEY, inv.DAMAGED6_KEY):
                self.writes.append((self.op, key, ok))
            return ok

        def traced_set_audit(key, value, action, entity, details=""):
            ok = patched_set_audit(key, value, action, entity, details)
            if key in (inv.RECORD_KEY, inv.DAMAGED_KEY, inv.RECORD6_KEY, inv.DAMAGED6_KEY):
                self.writes.append((self.op, key, ok))
            return ok

        put_back = _api.note_the_put_back

        def counted(server, service, before):
            noted = put_back(server, service, before)
            self.put_backs += noted
            return noted

        monkeypatch.setattr(_api, "note_the_put_back", counted)
        monkeypatch.setattr(usermod, "set_global_setting", traced_set)
        monkeypatch.setattr(usermod, "set_global_setting_and_audit", traced_set_audit)
        w.db["fails"] = self._db_fails
        _ = real_set

    def _db_fails(self, value):
        if self.db_fail_budget > 0:
            self.db_fail_budget -= 1
            self.i1_open = True
            return True
        return False

    def sync(self):
        """The reload: the server list follows the file (new dicts for the same ids), the mode follows the file."""
        parser = app_config._read_parser()
        self.world.servers[:] = AppConfig.derive_kea_servers(parser, quiet=True)
        mode = parser.get("kea", "connection_mode", fallback="ca").strip().lower()
        extensions.KEA_CONNECTION_MODE = mode if mode in ("ca", "direct") else "ca"

    def _suffix(self, service=None):
        return V6 if (service or self.svc) == "dhcp6" else ""

    def api_fake(self, server, service=None):
        """The daemon the server's API reaches: `service`'s, or the one the step's operation is about."""
        host = host_of((server or {}).get("api_url"))
        return self.physical.get(host + self._suffix(service)) if host else None

    def ssh_fake(self, server, service=None):
        host = (server or {}).get("ssh_host")
        return self.physical.get(host + self._suffix(service)) if host else None

    def kw(self):
        """What a call of the service carries for the step's daemon: nothing for kea-dhcp4 (the call it always was)."""
        return {} if self.svc == "dhcp4" else {"service": self.svc}

    def key(self, server):
        return f"{server['id']}:dhcp6" if self.svc == "dhcp6" else str(server["id"])

    def ipv6_on(self):
        return self.world.store.get("ipv6_enabled") == "true"

    def as_api_server(self, server):
        """`server` with the step's daemon on the API transport (each daemon has its own write mode)."""
        return {**server, "config_transport" if self.svc == "dhcp4" else "config_transport6": "api"}

    def _test_config(self, server, service, cfg, **kw):
        """The host's `kea-dhcpX -t`: it refuses what Kea refuses (`kea_takes`), and I18 is told."""
        if kea_takes(cfg, service):
            return {"ok": True, "code": "ok"}
        fake = self.ssh_fake(server, service)
        self.kea_refused.append((self.op, getattr(fake, "host", None), "test-config"))
        return {"ok": False, "code": "invalid", "detail": "syntax error, unexpected ], expecting {"}

    def _kea_command(self, command, *args, server=None, **kw):
        service = kw.get("service") or (args[0] if args else "dhcp4")
        fake = self.api_fake(server, service)
        if fake is None or (service == "dhcp6" and not (server or {}).get("api6_url")):
            # (Q283) kea-dhcp6 is asked at the server's `api6_url`: the Control Agent's in `ca` mode, and nothing at all in `direct` mode unless one is configured
            return {"result": 1, "text": "no route to host", "transport": "connect"}
        arguments = kw.get("arguments") if kw.get("arguments") is not None else (args[1] if len(args) > 1 else None)
        if (
            command in ("config-set", "config-test")
            and isinstance(arguments, dict)
            and SECTION[fake.service] not in arguments
        ):
            self.cross = f"{command} for {fake.service} on {fake.host} carried {sorted(arguments)}"
        proof = self._kea_writes(fake, command, arguments) if fake.service == "dhcp4" else None  # Q252
        if proof is not None:
            return proof
        reply = fake.kea_command(command, arguments=arguments)
        if command == "config-get" and reply.get("result") == 0:
            self.answered_get.add(fake.host)
        return reply

    def _service_action(self, server, service, action):
        fake = self.ssh_fake(server, service)
        if fake is None:
            return {"ok": False, "detail": "ssh: no route to host"}
        out = fake.service_action(server, service, action)
        if not out.get("ok"):
            fake._restart_failed = True
        else:
            fake._restart_failed = False
        return out

    def _kea_logger(self, fake):
        """(severity, file outputs) of the `kea-dhcp4` logger the stub's daemon RUNS (`loaded`): INFO and no file for a daemon with no such logger."""
        loggers = ((fake.loaded or {}).get("Dhcp4") or {}).get("loggers")
        for entry in loggers if isinstance(loggers, list) else []:
            if isinstance(entry, dict) and entry.get("name") == "kea-dhcp4":
                files = [
                    o["output"]
                    for o in entry.get("output-options") or []
                    if isinstance(o, dict) and str(o.get("output", "")).startswith("/")
                ]
                return str(entry.get("severity") or "INFO").strip().upper(), files
        return "INFO", []

    def _kea_writes(self, fake, command, arguments):
        """Q252 (BL29): the stub's kea-dhcp4 as the real one was measured (3.0.5 and 3.2.1, `pass/q252/b/out/measure.*.json`). A command it does not know, named with
        the proof's prefix, is answered `result 2` and writes `COMMAND_RECEIVED Received command '<name>'` at INFO and DEBUG; a `config-test` whose section carries a
        key of that name is answered `result 1`, applies nothing and writes `DHCP4_PARSER_FAIL ... <key> ...` at ERROR and lower. Each line goes ONLY to the files the
        daemon's running logger has, only when its severity lets that level through, and only on a host whose Kea can write them. A daemon whose control channel does
        not answer receives nothing. Returns the reply for those two, None for every other command (the fake's own answer)."""
        section = arguments.get("Dhcp4") if isinstance(arguments, dict) else None
        keys = (
            [k for k in section if isinstance(k, str) and k.startswith(_klt.PROOF_PREFIX)]
            if isinstance(section, dict)
            else []
        )
        if command.startswith(_klt.PROOF_PREFIX):
            value, level, part = command, "INFO", "commands"
            message = f"COMMAND_RECEIVED Received command '{command}'"
            reply = {"result": 2, "text": f"'{command}' command not supported."}
        elif command == "config-test" and keys:
            value, level, part = keys[0], "ERROR", "dhcp4"
            message = f"DHCP4_PARSER_FAIL failed to create or run parser for configuration element {value}: unsupported global configuration parameter: {value} (<string>:1:102)"
            reply = {"result": 1, "text": f"unsupported global configuration parameter: {value} (<string>:1:102)"}
        else:
            return None
        if fake.api_silent or fake.list_unreachable:
            return {"result": 1, "text": "connection refused", "transport": "connect"}
        severity, files = self._kea_logger(fake)
        through = {"INFO": ("DEBUG", "INFO"), "ERROR": ("DEBUG", "INFO", "WARN", "ERROR")}[level]
        wrote = self.kea_asked.setdefault(value, set())
        if severity in through and fake.host not in self.cannot_write:
            for path in files:
                stamp = f"2026-11-25 00:{len(self.kea_log) % 60:02d}:00.{len(wrote) % 1000:03d}"
                self.kea_log.setdefault((fake.host, path), []).append(
                    f"{stamp} {level:<5} [kea-dhcp4.{part}/1.140] {message}"
                )
                wrote.add((fake.host, path))
        return reply

    def _tail_log(self, server, path, lines=200, timeout=None, helper_only=False):
        """The host's log read: the file the stub's Kea on THAT host wrote (`_kea_writes`); "missing" when its logger does not name the file and nothing ever wrote it.
        On a host whose Kea cannot write (`cannot_write`) the file is root's and is there, and another writer adds a line of Kea's own shape on every read: a line
        that does not carry what Jen asked for (the worlds of BL1, BL2 and BL16)."""
        fake = self.ssh_fake(server, "dhcp4")
        if fake is None:
            return {"ok": False, "code": "error", "detail": "ssh: no route to host", "transport": True}
        self.log_reads += 1
        if fake.host in self.cannot_write:
            foreign = [
                f"2026-11-24 00:00:00.{n:03d} INFO  [kea-dhcp4.commands/1.140] COMMAND_RECEIVED Received command 'status-get'"
                for n in range(self.log_reads)
            ]
            return {"ok": True, "code": "ok", "lines": foreign[-int(lines) :], "via": "helper"}
        held = self.kea_log.get((fake.host, path))
        if held is None and path not in self._kea_logger(fake)[1]:
            return {"ok": False, "code": "missing", "detail": "", "via": "helper"}
        return {"ok": True, "code": "ok", "lines": list(held or [])[-int(lines) :], "via": "helper"}

    def _read_config(self, server, service, *, errors=None, **kw):
        fake = self.ssh_fake(server, service)
        if fake is None:
            if errors is not None:
                errors.append("ssh: no route to host")
            return None, None
        return copy.deepcopy(fake.file), "sha"

    # the Kea host's investigation ops (build 15): answered by the physical fake at the server's SSH host, or "no route" when there is none
    _NO_ROUTE = {"ok": False, "code": "error", "detail": "ssh: no route to host"}

    def _host_build(self, server):
        fake = self.ssh_fake(server, "dhcp4")
        if fake is None:
            return {"code": "unreachable", "version": None, "build": None, "detail": "ssh: no route to host"}
        return fake.helper_build_info(server)

    def _host_arm(self, server, until, restore, jen=None, log_path="", service="dhcp4"):
        fake = self.ssh_fake(server, service)
        if fake is None:
            return dict(self._NO_ROUTE)
        if fake.tick_before_arm:  # the fault `tick_between_write_and_arm`: the host's timer fires after Jen's file write and before this arm replaces the finished session's record
            fake.tick_before_arm = False
            self.ticks += 1
            result = fake.host_tick()
            self.twin(
                fake
            ).host_tick()  # ONE timer: the tick that fires for this daemon's record is the tick of the host's other record too
            self.say(f"  host timer on {fake.host} fired BETWEEN the file write and the arm: {result}")
        if self.between is not None and self.between[0] == fake.host:
            self.between[1]()
            self.between = None
        bare = not self._turning_on and not has_marker(fake.file)
        reply = fake.investigation_arm(server, until, restore, jen, log_path)
        if bare and reply.get("ok"):
            self.i24_breach = f"the host at {fake.host} was armed for {until} outside a turn-on while its file carries no investigation marker"
        self._heard(fake, reply.get("existing"))
        if reply.get("ok") and self._turning_on and not reply.get("idempotent"):
            self._armed_by_this_turn_on = (fake.host, until)
            theirs = ((_logger_of(fake.file) or {}).get("user-context") or {}).get("jen-investigation")
            mine = ed._parse_until(until)
            planted = self.stale_marker.get(
                fake.host
            )  # (Q217) the fault left the FIRST deadline's marker on purpose: I12 judges that session by the host's state (`_i12`)
            if not isinstance(theirs, dict) or (
                ed._parse_until(theirs.get("until")) != mine and ed._parse_until(theirs.get("until")) != planted
            ):
                self.i12_breach = (
                    f"the host at {fake.host} was armed for {until} and the file it holds no longer carries that session's marker ({theirs}): the host's own timer undid the session between "
                    f"Jen's write and Jen's arm"
                )
        return reply

    def twin(self, fake):
        """The host's other daemon."""
        return self.physical[host_part(fake.host) + ("" if fake.service == "dhcp6" else V6)]

    def _host_disarm(self, server, service="dhcp4"):
        fake = self.ssh_fake(server, service)
        if fake is not None:
            self.armed.pop(
                fake.host, None
            )  # Jen turned it off (or tried to): the host's restore is no longer a violation of a session Jen is keeping
        if fake is None:
            return dict(self._NO_ROUTE)
        reply = fake.investigation_disarm(server)
        self._a_reload_is_recorded(server, service, fake, reply)
        return reply

    def _a_reload_is_recorded(self, server, service, fake, reply):
        """(Q291, CFG-017) What Jen records of the Kea host's reload on a server whose changes go over the API, asked of every answer of the host (`investigation-disarm`, `-status`) whatever the
        write mode of the walk's server is: the hand-over of `_restore_via_host` and `_host_phase`, then the real `note_the_reload`. Another program may commit before Jen reads the host
        (`COMMIT_SHARE`). It changes nothing the walk's operations read; I25 judges what was written. Not asked where a fault counts the daemon's answers."""
        if (
            not reply.get("ok")
            or fake is not self.api_fake(server, service)
            or fake.api_silent
            or fake.list_unreachable
            or fake.silent_gets
            or fake.second is not None
        ):
            return
        made = inv._host_reload(reply)
        if made is None:
            return
        hashed, fake.include_hash, before = fake.include_hash, True, fake.commit_id
        try:
            noted = _api.note_the_reload(self.as_api_server(server), service, made)
        finally:
            fake.include_hash = hashed
        self.recorded["asked"] += 1
        self.recorded["recorded"] += bool(noted)
        loaded = _api.stored_loaded(server.get("id"), service) or {}
        self.recorded["unsigned"] += made.get("author") is False and loaded.get("commit") == made["commit"]
        self.recorded["other"] += fake.commit_id != before

    def _nobody_can_sign(self, fake):
        """(Q291, E11) Asked by the host's restore after its reload: True where Kea's log cannot say whose the last commit is, and then another program may have been first."""
        if self.sign_rng.random() >= self.UNSIGNED_SHARE:
            return False
        if self.sign_rng.random() < self.COMMIT_SHARE:
            fake.another_program_commits(same_second=self.sign_rng.random() < 0.5)
        return True

    def _host_timer_ensure(self, server):
        fake = self.ssh_fake(server, "dhcp4")
        return dict(self._NO_ROUTE) if fake is None else fake.investigation_timer(server)

    def _host_status(self, server, service="dhcp4"):
        fake = self.ssh_fake(server, service)
        if fake is None:
            return dict(self._NO_ROUTE)
        reply = fake.investigation_status(server)
        self._heard(fake, reply)
        self._a_reload_is_recorded(server, service, fake, reply)
        return reply

    def _heard(self, fake, said):
        """I22: what the host's record of THIS daemon has told Jen (a status, or the `existing` of a refused arm)."""
        if isinstance(said, dict) and said.get("until"):
            self.said.setdefault(fake.host, set()).add((said.get("until"), said.get("armed_at")))

    def _host_timers(self):
        """The HostTimer actor: every host's timer fires every 60 s of the walk's clock, at the moment it fires, whether or not Jen runs, is reachable or is right about
        anything (`jen-kea-helper --self-restore` reads only its own state file and the Kea config). Jen's clock is the host's clock, so the tick sees the time it fired at."""
        if not self.HOST_TIMER:
            return
        for host, first in self.hosts.items():
            while first.next_tick <= self.now:
                at, kept = first.next_tick, self.now
                self.now = at
                self.ticks += 1
                # (Q283, build 24) ONE timer and one tick for the host's two records: each is judged by its OWN deadline and restored through its own file and daemon
                for fake in (first, self.physical[host + V6]):
                    try:
                        result = fake.host_tick()
                    finally:
                        self.now = kept
                    if result is not None and not result[0]:
                        fake.last_failed_tick = at
                    if result is not None:
                        self.say(
                            f"  host timer on {fake.host} fired at {at.isoformat(timespec='seconds')}: restore ok={result[0]} how={result[1]}"
                        )
                    self.now = at
                self.now = kept
                first.next_tick = at + timedelta(seconds=60)

    def _helper_call(self, server, op, payload=None, timeout=60):
        service = (payload or {}).get("service") or "dhcp4"
        fake = self.ssh_fake(server, service)
        if fake is None:
            raise kea_host.HelperError("ssh: no route to host")
        if (payload or {}).get("path") not in (None, CONF[service]) or (
            op == "apply-config" and SECTION[service] not in (payload.get("config") or {})
        ):
            # I21: the helper was asked for one daemon with the other's file or the other's section
            self.cross = f"{op} for {service} on {fake.host} named {(payload or {}).get('path')} and carried {sorted((payload or {}).get('config') or {})}"
        if op == "config-loaded":
            # Q219: the host answers the proof's one call (`kea_host.read_config_proof`): the file, and the host's own clock. The file was written BEFORE the daemon's last load exactly when the daemon runs what the
            # file says about the logger (the host's restore wrote the file and the daemon has not taken it yet = after the load)
            loaded = at_debug(fake.loaded) == has_marker(fake.file) and fake.host not in self.edited
            now = HOST_NOW
            if self.commit_rng.random() < self.COMMIT_SHARE:
                # (Q291, the gate's H1) between a reload and this reading over SSH another program gave Kea a configuration that reads the same
                fake.another_program_commits(same_second=self.commit_rng.random() < 0.5)
                self.say(
                    f"FAULT another program committed on {fake.host} before Jen read the host (commit {fake.commit_no})"
                )
            exact = {}
            if fake.host in self.same_second:
                # Kea started, and its file changed, within one second: rounded up the file reads as written after the start; the exact times say which came first
                began = now - fake.numbers()["uptime"]
                exact = {
                    "mtime": began + 1,
                    "ctime": began + 1,
                    "file_ns": began * 10**9 + (300_000_000 if self.same_second[fake.host] else 700_000_000),
                    "started_ns": began * 10**9 + 500_000_000,
                }
            return {
                "ok": True,
                "config": copy.deepcopy(fake.file),
                "sha256": "a person's" if fake.host in self.edited else "sha",
                "size": 1,
                "mtime": now - 100 if loaded else now - 5,
                "ctime": now - 100 if loaded and fake.host not in self.replaced else now - 5,
                "now": now,
                "daemon": fake.numbers(),
                "socket_note": "",
                "helper_build": fake.build,  # the reply's envelope (Q282: kea-dhcp6's proof is made only from a helper that asks kea-dhcp6's own section)
                **exact,
            }
        if (
            op == "read-config"
        ):  # (Q291) asked before a write that carries a letter outside ASCII: what the file holds, and which helper read it
            return {"ok": True, "config": copy.deepcopy(fake.file), "helper_build": fake.build}
        assert op == "apply-config", op
        if fake.fail_writes_after is not None and fake.writes >= fake.fail_writes_after:
            return {"ok": False, "error": "write", "detail": "the helper could not write the file"}
        if getattr(fake, "rollback_fails", False) and getattr(fake, "_restart_failed", False):
            if fake.host in self.armed and has_marker(fake.file):
                # (Q291) an extension whose restart failed and whose old file could not be put back either: the page says ROLLBACK FAILED, the file keeps the marker of the LATER deadline, and the
                # host is armed for the first one, which is the one it restores at
                left = ((_logger_of(fake.file) or {}).get("user-context") or {})["jen-investigation"]
                self.stale_marker[fake.host] = ed._parse_until(left.get("until"))
            return {"ok": False, "error": "write", "detail": "the rollback could not be written"}
        if not kea_takes(payload["config"], service):
            # the helper runs the daemon's own `-t` before it writes: Kea does not take this file, nothing is written, and I18 is told
            self.kea_refused.append((self.op, fake.host, "apply-config"))
            return {"ok": False, "error": "testerror", "detail": "syntax error, unexpected ], expecting {"}
        before_marker = has_marker(fake.file)
        fake.file = copy.deepcopy(payload["config"])
        earlier = self.stale_next.pop(fake.host, None)
        if earlier is not None and has_marker(fake.file):
            # the fault `first_marker_left_behind` (Q217): the extension's write landed, and the FILE still carries the marker of the first deadline
            ((_logger_of(fake.file) or {}).get("user-context") or {})["jen-investigation"] = copy.deepcopy(earlier)
            self.stale_marker[fake.host] = ed._parse_until(earlier.get("until"))
            self.say(f"FAULT the file on {fake.host} kept the marker of the first deadline {earlier.get('until')}")
        fake.writes += 1
        self.applies.append((self.op, fake.host))
        if before_marker and not has_marker(fake.file):
            self.marker_removals.append((fake.host, bool(kea_host._investigation_write(service))))
            if self.marker_removals[-1][1]:
                self.armed.pop(
                    fake.host, None
                )  # Jen's own investigation write took it out (a restore, or the undo of a turn-on its database refused): Jen turned it off
        return {"ok": True, "sha256": "applied"}

    # ── independent readings ─────────────────────────────────────────────────────────────────────────────────────────────────

    def raw_state(self):
        """("ok" | "damaged" | "unavailable", {sid: entry}) read from the settings dict, not from `_record()`."""
        if self.world.db.get("unavailable"):
            return "unavailable", {}
        # (Q284, M2) two settings, one record: a half that cannot be read is the whole record damaged. A kea-dhcp6 session is handed on under `<id>:dhcp6`, the
        # handle every check of the walk keys a daemon by; nothing STORED carries it (`half_state`).
        entries: dict = {}
        for (setting, service), raw in zip(STORES, stored_raw(self.world.store), strict=True):
            assert setting in (inv.RECORD_KEY, inv.RECORD6_KEY)
            kind, half = half_state(raw, service)
            if kind != "ok":
                return "damaged", {}
            entries.update({(k if service == "dhcp4" else f"{k}:dhcp6"): v for k, v in half.items()})
        return "ok", entries

    def outstanding(self):
        kind, entries = self.raw_state()
        return kind, {sid: e for sid, e in entries.items() if not e.get("removed")}

    def identity(self):
        """{sid: (api_url, ssh_host, ssh_user, kea_conf)} and the mode, from the file on disk."""
        parser = app_config._read_parser()
        out = {}
        for s in AppConfig.derive_kea_servers(parser, quiet=True):
            out[str(s["id"])] = tuple(
                (str(s.get(k) or "").strip() or (DEFAULT_CONF if k == "kea_conf" else "")) for k in IDENTITY_KEYS
            )
        mode = parser.get("kea", "connection_mode", fallback="ca").strip().lower()
        return out, ("direct" if mode == "direct" else "ca")

    def audits(self, action):
        return len([a for a in self.world.store.get("_audit", []) if a[0] == action])

    def fail(self, name, detail):
        shown = int(os.environ.get("JEN_MODEL_LOG", "60"))
        tail = "\n".join(self.log[-shown:]) + "\n--- state at the failure ---\n" + self.state_dump()
        raise InvariantViolated(
            f"\n{name} violated at step {self.step_no} (seed {self.seed}, op {self.op!r}): {detail}\n"
            f"reproduce: JEN_MODEL_SEED={self.seed} JEN_MODEL_STEPS={self.steps} pytest --noconftest tests/test_investigation_model.py -q -k walk\n"
            f"--- the last {min(shown, len(self.log))} of {len(self.log)} log lines (JEN_MODEL_LOG=<n> shows more) ---\n{tail}"
        )

    def state_dump(self):
        ident, mode = self.identity()
        kind, entries = self.raw_state()
        lines = [f"mode={mode} record={kind}"]
        lines += [f"server {sid}: api={i[0]} ssh={i[1]} user={i[2]}" for sid, i in sorted(ident.items())]
        for sid, e in sorted(entries.items()):
            lines.append(
                f"entry {sid}: {e.get('name')} ssh={e.get('ssh_host')} file={e.get('file')} daemon={e.get('daemon')} pending={e.get('pending')} "
                f"removed={e.get('removed')} contradiction={e.get('contradiction')} tries={e.get('reload_tries')} restarted={e.get('restarted')}"
            )
        for host, f in self.physical.items():
            lines.append(
                f"kea {host}: loaded_debug={at_debug(f.loaded)} file_marker={has_marker(f.file)} reload={'config-reload' in f.commands} "
                f"restarts={f.calls.count('restart:' + f.service)} reloads={f.calls.count('config-reload')} faults="
                f"{[k for k in ('reload_applied_but_lost', 'api_silent', 'list_unreachable', 'reload_ignored', 'restart_ignored', 'rollback_fails') if getattr(f, k, False)]}"
                f"{'' if f.restart_ok else ' restart_ok=False'}{'' if not f.reload_result else ' reload_refused'} host_state="
                f"{None if f.helper_state is None else {k: f.helper_state[k] for k in ('until', 'restored_at', 'how', 'last_error')}} last calls: {f.calls[-10:]}"
            )
        return "\n".join(lines)

    def say(self, text):
        self.log.append(f"[{self.step_no:3d}] {text}")

    # ── the walk ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

    def run(self):
        names = list(self.OPS)
        weights = [self.OPS[n] for n in names]
        for n in range(self.steps):
            self.step_no = n
            self._tick()
            self._host_timers()
            self.answered_get = set()
            self.writes.clear()
            self.applies.clear()
            self.marker_removals.clear()
            self.kea_refused.clear()
            self.exempt_i7 = False
            self._faults()
            self._faults6()
            self._operator()
            self._unit_faults()
            self._outside_jen()
            self.op = self.rng.choices(names, weights)[0]
            if self.jen_dead_from is not None and n >= self.jen_dead_from:
                self.op = "idle"  # Jen is not running: no sweep, no page, no scheduler job - the clock moves and the hosts' timers fire
            # Q283: is this step's operation about kea-dhcp6 of the server it picks? (the sweep, the job and the views are about every daemon whatever is drawn)
            self.svc = "dhcp6" if self.V6_SHARE and self.v6_rng.random() < self.V6_SHARE else "dhcp4"
            self.start_kind, self.start_entries = self.raw_state()
            self.start_counts = {h: self._counts(f) for h, f in self.physical.items()}
            self.automatic = {}  # {host: (restarts, reloads)} the sweep or the job ITSELF asked for in this step (`_automatic`)
            self.start_audits = {
                a: self.audits(a)
                for a in (
                    "INVESTIGATION_LOGGING_RECORD_ACKNOWLEDGED",
                    "INVESTIGATION_LOGGING_REMOVAL_REFUSED",
                    "INVESTIGATION_LOGGING_IDENTITY_CHANGE_REFUSED",
                    "INVESTIGATION_LOGGING_FILE_WRITE_REFUSED",
                    "INVESTIGATION_LOGGING_FORGOTTEN",
                )
            }
            try:
                getattr(self, "op_" + self.op)()
                if self.op != "idle" and self.api_rng.random() < self.API_WRITE_SHARE:
                    self.op_api_write()
                if self.op != "idle" and self.window_rng.random() < self.WINDOW_SHARE:
                    self.op_turn_on_again_inside_the_window()
                elif (
                    self.op != "idle" and self.extend_rng.random() < self.EXTEND_SHARE
                ):  # (an elif: the window operation's turn-off and turn-on already restart the daemon twice, and I3 allows two per step)
                    self.op_extend()
                elif self.op != "idle" and self.api_on_rng.random() < self.API_ON_SHARE:
                    self.op_turn_on_of_an_api_server()
                elif (
                    self.op not in ("idle", "sweep", "sweep_full", "job")
                    and self.log_rng.random() < self.LOG_OUTPUT_SHARE
                ):  # (not after a sweep: I3 counts the restarts of a sweep's step as the sweep's own)
                    self.op_log_output()
            except InvariantViolated:
                raise
            except Exception as e:  # an operation must never raise: it is the page's route and the scheduler's job
                self.say(f"!! {self.op} RAISED {type(e).__name__}: {e}")
                import traceback

                self.log.append(traceback.format_exc())
                self.fail("no-raise", f"{self.op} raised {type(e).__name__}: {e}")
            self._invariants()

    def _counts(self, fake):
        return (fake.calls.count("restart:" + fake.service), fake.calls.count("config-reload"))

    def _operator(self):
        """(Q284, M3) The operator's own acts on a Kea host, needing nothing of Jen: a daemon stopped (three times in ten its unit FAILED instead) and, some steps
        later, started again. With the share of kea-dhcp6 steps at 0 no kea-dhcp6 is touched, as nothing else of the walk touches one."""
        rng = self.stop_rng
        if not self.STOP_SHARE:
            return
        for host in sorted(self.physical):
            if self.physical[host].stopped and rng.random() < 0.12:
                self.op_start_daemon(self.physical[host])
        if rng.random() < self.STOP_SHARE:
            running = [
                h
                for h in sorted(self.physical)
                if not self.physical[h].stopped and (self.V6_SHARE or not h.endswith(V6))
            ]
            if running:
                self.op_stop_daemon(self.physical[rng.choice(running)], failed=rng.random() < 0.3)

    def _unit_faults(self):
        """(Q286, JN; the new fault "the unit is stopping") The operator's `systemctl stop` that has not finished - the unit says `deactivating`, the daemon still runs, and
        after some steps it is stopped - and a host that for some steps does not answer what the unit's state is."""
        rng = self.unit_rng
        if not self.UNIT_SHARE:
            return
        hosts = [h for h in sorted(self.physical) if self.V6_SHARE or not h.endswith(V6)]
        if rng.random() < self.UNIT_SHARE:
            fake = self.physical[rng.choice(hosts)]
            if not (fake.stopped or fake.stopping):
                self.op_begin_stop(fake, rng.randint(1, 8))
        if rng.random() < self.UNIT_SHARE:
            fake = self.physical[rng.choice(hosts)]
            if not fake.status_unanswered:
                fake.status_unanswered = True
                text = f"the unit question is not answered on {fake.host}"
                self.faults.append(
                    (self.step_no + rng.randint(1, 10), lambda f=fake: setattr(f, "status_unanswered", False), text)
                )
                self.say(f"FAULT {text}")

    def _outside_jen(self):
        """(Q288) What happens to a session without this Jen (`OTHER_SHARE`)."""
        rng = self.other_rng
        if not self.OTHER_SHARE:
            return
        hosts = [h for h in sorted(self.physical) if self.V6_SHARE or not h.endswith(V6)]
        if rng.random() < self.OTHER_SHARE:
            held = [h for h in hosts if has_marker(self.physical[h].file)]
            if held:
                fake = self.physical[rng.choice(held)]
                if rng.random() < 0.5:
                    self.op_other_jen_turns_off(fake)
                else:
                    self.op_put_back_by_hand(fake, record_removed=rng.random() < 0.5)
        if rng.random() < self.OTHER_SHARE:
            fake = self.physical[rng.choice(hosts)]
            fake.stops_under_restart = True
            self.say(f"the operator will stop the daemon at {fake.host} just after its next restart by a restore")

    def op_other_jen_turns_off(self, fake):
        """(Q288, LF) A second Jen on this Kea adopts the session, extends it (the host takes the later deadline) and turns it off: the host restores the file, and
        keeps a restored record under a deadline this Jen never set. Nothing happens when the host cannot do all of it."""
        st = fake.helper_state
        if st is None or st["restored_at"] or fake.host_down or fake.state_bad or fake.build < fake.MIN_BUILD:
            return
        before = (copy.deepcopy(st), copy.deepcopy(fake.file), copy.deepcopy(fake.loaded))
        until = (inv._edit._parse_until(st["until"]) + timedelta(minutes=30)).isoformat(timespec="seconds")
        theirs = {"server_id": "9", "name": "kea-second-jen"}
        if not fake.investigation_arm({"id": 9}, until, st["restore"], theirs).get("ok"):
            return
        cfg, code = ed.set_investigation_logging(fake.file, until, fake.service)
        if code == "ok":
            fake.file = cfg
        if not fake.investigation_disarm({"id": 9}).get("ok"):
            fake.helper_state, fake.file, fake.loaded = before
            return
        self.armed.pop(fake.host, None)
        self.say(f"a SECOND Jen extends the session at {fake.host} to {until} and turns it off")

    def op_put_back_by_hand(self, fake, *, record_removed):
        """(Q288, LF) A person puts the Kea back (the file, and the daemon unless it is stopped), and may remove the host's record with the `sudo rm` the guide prints."""
        fake.file = copy.deepcopy(self.original[fake.host])
        if not fake.stopped:
            fake.loaded = copy.deepcopy(self.original[fake.host])
        if record_removed:
            fake.helper_state = None
        self.armed.pop(fake.host, None)
        self.say(f"a PERSON puts the Kea at {fake.host} back by hand (host record removed: {record_removed})")

    def op_begin_stop(self, fake, steps):
        fake.stopping = True

        def finishes(f=fake):
            if f.stopping:  # nothing canceled it
                f.stopping = False
                f.stop_daemon()

        self.faults.append((self.step_no + steps, finishes, f"the stop of the daemon on {fake.host} finishes"))
        self.say(f"OPERATOR's stop of the daemon at {fake.host} is in progress")

    def op_stop_daemon(self, fake, failed=False):
        fake.stop_daemon(failed=failed)
        self.say(f"OPERATOR stops the daemon at {fake.host}" + (" (its unit failed)" if failed else ""))

    def op_start_daemon(self, fake):
        fake.start_daemon()
        # (Q285, ID) a daemon that starts on a file at DEBUG is at DEBUG from this step on, as after every other step that brings one
        # into view: the next healthy full scan is what takes responsibility for it. Seed 111 at share 0 was red on I1 without this.
        self.i1_open = True
        self.say(f"OPERATOR starts the daemon at {fake.host}")

    def _tick(self):
        step = self.rng.randint(1, 120)
        if not self.went_back and self.rng.random() < 0.004:
            self.went_back = True
            step = -self.rng.randint(5, 900)  # the clock steps backwards once
            self.say(f"clock steps BACK {-step}s")
            for fake in self.hosts.values():
                fake.next_tick += timedelta(
                    seconds=step
                )  # a systemd timer is MONOTONIC: it fires 60 s of elapsed time after the last run, whatever the wall clock was set to
        self.now = self.now + timedelta(seconds=step)

    # ── faults ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────

    def _faults(self):
        for fault in [f for f in self.faults if f[0] <= self.step_no]:
            fault[1]()
            self.faults.remove(fault)
            self.say(f"fault over: {fault[2]}")
        if self.unavailable_until == self.step_no:
            self.world.db["unavailable"] = False
            self.say("settings available again")
            self.unavailable_until = -1
        if self.rng.random() > 0.30:
            return
        # weighted toward the faults that composed the reviews' P1s: a restart that fails, a server removed by hand, a database that refuses, an unreadable record
        weights = {
            "restart_fails": 4,
            "hand_remove_server": 3,
            "db_fails": 3,
            "garbage": 2,
            "bad_entry": 2,
            "unavailable": 2,
            "reload_ignored": 2,
            "reload_refused": 2,
            "restart_ignored": 2,
            "host_down": 2,
            "host_restore_fails": 2,
            "hup_ignored": 2,
            "hup_refused": 2,
            "foreign_session": 2,
            "socket_silent": 2,
            "state_bad": 2,
            "log_rotated": 2,
            "socket_flaky": 2,
        }
        kinds = [
            "reload_applied_but_lost",
            "api_silent",
            "list_unreachable",
            "silent_gets",
            "reload_ignored",
            "reload_refused",
            "restart_ignored",
            "restart_fails",
            "fail_writes",
            "rollback_fails",
            "second",
            "db_fails",
            "unavailable",
            "garbage",
            "bad_entry",
            "hand_file",
            "hand_reload",
            "rebuild_servers",
            "hand_remove_server",
            "host_down",
            "host_restore_fails",
            "hup_ignored",
            "hup_refused",
            "foreign_session",
            "socket_silent",
            "state_bad",
            "log_rotated",
            "socket_flaky",
        ]
        kind = self.rng.choices(kinds, [weights.get(k, 1) for k in kinds])[0]
        getattr(self, "fault_" + kind)()

    #: Q283: the faults a kea-dhcp6 has of its own (the daemon's, its file's, its control socket's, its record's). What is the HOST's (`host_down`) or Jen's (the database,
    #: the server list) is drawn once, by the main source, and is the same fact for both daemons.
    V6_FAULTS = (
        "reload_applied_but_lost",
        "api_silent",
        "list_unreachable",
        "silent_gets",
        "reload_ignored",
        "reload_refused",
        "restart_ignored",
        "restart_fails",
        "fail_writes",
        "rollback_fails",
        "second",
        "bad_entry",
        "hand_file",
        "hand_reload",
        "host_restore_fails",
        "hup_ignored",
        "hup_refused",
        "foreign_session",
        "socket_silent",
        "state_bad",
        "log_rotated",
        "socket_flaky",
    )

    def _faults6(self):
        """Q283: what happens to kea-dhcp6. Drawn from its own source, so the main stream is what it was; the fault functions are the ones kea-dhcp4 has, run over the
        kea-dhcp6 fakes. And Jen's IPv6 switch moves: a kea-dhcp6 session that is on must still be shown and restored with the switch off (D11)."""
        rng = self.v6_rng
        if not self.V6_SHARE:
            return
        if rng.random() < (0.01 if self.ipv6_on() else 0.10):  # (off for a while, not for the rest of the walk)
            on = not self.ipv6_on()
            self.world.store["ipv6_enabled"] = "true" if on else "false"
            # a kea-dhcp6 nobody has an entry for is in the full scan's reach only while the switch is on: the next healthy full scan with it on is what finds one
            self.i1_open6 = True
            self.say(f"FAULT Jen's IPv6 switch is turned {'on' if on else 'off'}")
        if rng.random() > 0.30 * min(1.0, 2 * self.V6_SHARE):
            return
        kind = rng.choice(self.V6_FAULTS)
        kept, self.rng, self._pool = self.rng, rng, HOSTS6
        try:
            getattr(self, "fault_" + kind)()
        finally:
            self.rng, self._pool = kept, HOSTS

    def _timed(self, fake, attr, value, text):
        """Switch a knob of one fake for a few steps and put it back. One fault per knob at a time: two overlapping ones would each restore the OTHER's value."""
        if (fake.host, attr) in self.active_knobs:
            return
        self.active_knobs.add((fake.host, attr))
        old = getattr(fake, attr, None)
        setattr(fake, attr, value)
        duration = self.rng.randint(1, 10)

        def undo(f=fake, a=attr, o=old):
            setattr(f, a, o)
            self.active_knobs.discard((f.host, a))

        self.faults.append((self.step_no + duration, undo, f"{text} on {fake.host}"))
        self.say(f"FAULT {text} on {fake.host} for {duration} steps")

    def _fake(self):
        return self.physical[self.rng.choice(self._pool)]

    def fault_reload_applied_but_lost(self):
        self._timed(self._fake(), "reload_applied_but_lost", True, "reload_applied_but_lost")

    def fault_api_silent(self):
        self._timed(self._fake(), "api_silent", True, "api_silent")

    def fault_list_unreachable(self):
        self._timed(self._fake(), "list_unreachable", True, "list_unreachable")

    def fault_silent_gets(self):
        self._timed(self._fake(), "silent_gets", self.rng.randint(1, 4), "silent_gets")

    def fault_reload_ignored(self):
        self._timed(self._fake(), "reload_ignored", True, "reload_ignored")

    def fault_reload_refused(self):
        fake = self._fake()
        self._timed(fake, "reload_result", 1, "reload refused")

    def fault_restart_ignored(self):
        self._timed(self._fake(), "restart_ignored", True, "restart_ignored")

    def fault_restart_fails(self):
        self._timed(self._fake(), "restart_ok", False, "restart_ok=False")

    def fault_fail_writes(self):
        fake = self._fake()
        self._timed(fake, "fail_writes_after", fake.writes + self.rng.randint(0, 2), "fail_writes_after")

    def fault_rollback_fails(self):
        self._timed(self._fake(), "rollback_fails", True, "rollback_fails")

    def fault_second(self):
        """The API answers for ANOTHER daemon - only for a Kea no entry is about (an entry made while it lies is the `contradiction` the code names)."""
        fake = self._fake()
        _kind, entries = self.raw_state()
        if any(entry_dkey(e) == fake.host for e in entries.values()):
            return
        self.i1_open = True  # a Kea that is reloaded while the API lies cannot be SEEN at DEBUG: the first healthy full scan afterward is what finds it
        other = self.physical[self.rng.choice([h for h in self._pool if h != fake.host])]
        self._timed(fake, "second", copy.deepcopy(other.loaded), "second (API answers for another daemon)")

    def fault_host_down(self):
        """The helper cannot be asked (SSH to the host fails for its investigation ops): arm is refused, status and disarm do not answer. The host's TIMER does not need Jen to reach it."""
        self._timed(self._fake(), "host_down", True, "host_down (the helper does not answer)")

    def fault_host_restore_fails(self):
        self._timed(self._fake(), "host_restore_fails", True, "host_restore_fails (-t refuses the restored config)")

    def fault_hup_ignored(self):
        self._timed(self._fake(), "hup_ignored", True, "hup_ignored (the daemon does not re-read on SIGHUP)")

    def fault_hup_refused(self):
        """Kea logs a failure for the restored file: the host reports it and keeps it pending (build 16: verified from Kea's own log; the file is the problem, so no restart)."""
        self._timed(self._fake(), "hup_refused", True, "hup_refused (Kea refuses the restored config)")

    def fault_socket_silent(self):
        """The daemon's control socket does not answer (Q168): the host's evidence falls to Kea's completion line, or - where the restored level hides it - to the one restart."""
        self._timed(self._fake(), "socket_silent", True, "socket_silent (the daemon's control socket does not answer)")

    def fault_socket_flaky(self):
        """A control socket that answers some questions and not others, on a daemon that does not take the reload (the audit's F2: the second instance, the stall): the host must judge
        it by its answer alone, never by a completion line that lands while the socket is silent."""
        fake = self._fake()
        self._timed(fake, "socket_flaky", True, "socket_flaky (the control socket answers some questions, not others)")
        self._timed(fake, "hup_ignored", True, "hup_ignored (the daemon does not re-read on SIGHUP)")

    def fault_state_bad(self):
        """The host's state file exists and cannot be read (Q168, INV-009): arm answers `armed`/unreadable, status and disarm answer `bad-state`, the tick fails and restores nothing."""
        self._timed(self._fake(), "state_bad", True, "state_bad (the host's state file cannot be read)")

    def fault_log_rotated(self):
        """The log evidence of a tick is lost (Q168, INV-010): rotated away, exhausted or unreadable - unconfirmed, never success."""
        self._timed(self._fake(), "log_rotated", True, "log_rotated (the log evidence is lost)")

    def fault_foreign_session(self):
        """The host holds an UNRESOLVED session Jen did not start (a second Jen, an older backup): Jen must refuse to turn on over it and never overwrite it (INV-008)."""
        fake = self._fake()
        if fake.helper_state is not None and not fake.helper_state["restored_at"]:
            return
        fake.helper_state = {
            "until": (self.now + timedelta(minutes=self.rng.randint(1, 20))).isoformat(timespec="seconds"),
            "restore": {"severity": "WARN", "debuglevel": 0},
            "restored_at": None,
            "how": None,
            "last_error": None,
            "restarts": 0,
            "attempts": 0,
            "needs_hand": False,
            "log_path": f"/var/log/kea/kea-{fake.service}.log",
            "armed_at": self.now.isoformat(timespec="seconds"),
            "jen": {"server_id": "9", "name": "another jen"},
        }
        self.foreign[fake.host] = dict(fake.helper_state)
        self.say(f"FAULT the host {fake.host} holds an unresolved session Jen did not start")

    def fault_db_fails(self):
        self.db_fail_budget = self.rng.randint(1, 4)
        self.say(f"FAULT the next {self.db_fail_budget} record write(s) fail")

    def fault_unavailable(self):
        self.world.db["unavailable"] = True
        self.unavailable_until = self.step_no + self.rng.randint(1, 5)
        self.say(f"FAULT settings unavailable until step {self.unavailable_until}")

    def fault_garbage(self):
        value = self.rng.choice(["{broken", "[]", '"x"', "null", '{"servers": []}', '{"servers": "no"}', "{}"])
        # (Q284) on a kea-dhcp6 step it is kea-dhcp6's setting that is lost: the half the older releases never read
        setting = inv.RECORD6_KEY if self._pool is HOSTS6 else inv.RECORD_KEY
        self.world.store[setting] = value
        self.exempt_i7 = True
        self.say(f"FAULT the stored record ({setting}) replaced by {value!r}")

    def fault_bad_entry(self):
        kind, entries = self.raw_state()
        if kind != "ok":
            return
        bad = self.rng.choice(
            [
                {"name": "x"},
                {"name": "x", "until": "not-a-date", "file": "debug", "daemon": "debug"},
                {"name": "x", "until": NOW.isoformat(), "file": "debug", "daemon": "debug", "reload_tries": -3},
                {"name": "x", "until": NOW.isoformat(), "file": "debug", "daemon": "debug", "restore": {}},
                None,
            ]
        )
        key = str(self.rng.choice([2, 3, 7]))
        setting, service = STORES[0]
        if self._pool is HOSTS6:
            # (Q284) the same in kea-dhcp6's own setting - or one of the three shapes that are no entry Jen stores: a kea-dhcp6 entry in kea-dhcp4's setting, the
            # in-memory handle as a stored key (what Q283 wrote for a day), a kea-dhcp4 entry in kea-dhcp6's setting
            said6 = {"name": "x", "until": NOW.isoformat(), "file": "debug", "daemon": "debug", "service": "dhcp6"}
            shape = self.rng.random()
            if shape < 0.2:
                bad = said6
            elif shape < 0.4:
                key, bad = key + ":dhcp6", said6
            elif shape < 0.55:
                setting, service = STORES[1]
                bad = {"name": "x", "until": NOW.isoformat(), "file": "debug", "daemon": "debug"}
            else:
                setting, service = STORES[1]
        _kind, half = half_state(self.world.store.get(setting, ""), service)
        data = {"servers": {**half, key: bad}}
        self.world.store[setting] = json.dumps(data)
        self.exempt_i7 = True
        self.say("FAULT the stored record gets an entry with a bad field")

    def fault_hand_file(self):
        fake = self._fake()
        how = self.rng.choice(["marker_removed", "severity_changed", "loggers_deleted"])
        section = fake.file.setdefault(fake.section, {})
        entry = _logger_of(fake.file)
        if how == "marker_removed" and entry is not None:
            fake.file, _code = ed.clear_investigation_logging(fake.file, service=fake.service)
        elif how == "severity_changed" and entry is not None:
            entry["severity"], entry["debuglevel"] = "INFO", 0
        elif how == "loggers_deleted":
            section.pop("loggers", None)
        self.armed.pop(fake.host, None)  # a person took the session's file into their own hands
        self.say(f"FAULT a person hand-edited the FILE on {fake.host}: {how}")

    def fault_hand_reload(self):
        fake = self._fake()
        if not fake.stopped:  # (Q284) a daemon that is not running re-reads nothing
            fake.loaded = copy.deepcopy(fake.file)
        self.say(f"FAULT a person reloaded {fake.host} by hand")

    def fault_rebuild_servers(self):
        self.sync()
        self.say("FAULT the server list rebuilt (new dicts, same ids)")

    def fault_hand_remove_server(self):
        """A person hand-edits jen.config and removes a server section (an additional server: the primary is `[kea]`), then Jen reloads. It bypasses every
        route - the removal guard cannot see it - and what the service must then do is flag the entry `removed` and say how to restore the Kea by hand."""
        extras = self._present_extras()
        if not extras:
            return
        gone = self.rng.choice(extras)
        parser = app_config._read_parser()
        parser.remove_section(f"kea_server_{gone['id']}")
        with open(self.path, "w", encoding="utf-8") as f:
            parser.write(f)
        self.sync()
        self.hand_removed.add(str(gone["id"]))
        self.born.pop(str(gone["id"]), None)
        self.say(f"FAULT a person removed server {gone['id']} from jen.config by hand and Jen reloaded")

    # ── operations ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

    def _pick_server(self):
        return self.rng.choice(self.world.servers) if self.world.servers else None

    def _started_damaged(self):
        return self.start_kind != "ok"

    def op_idle(self):
        self.say("idle")

    def op_reload(self):
        self.sync()
        self.say("reload: the server list follows the file")

    def op_turn_on(self):
        server = self._pick_server()
        if server is None:
            return
        minutes = self.rng.choice(inv.DURATIONS)
        fake = self.ssh_fake(server)
        if fake is not None and self.letter_rng.random() < self.LETTER_SHARE:
            return self._turn_on_over_a_letter(server, fake, minutes)
        self._turn_on(server, minutes)

    def _turn_on_over_a_letter(self, server, fake, minutes):
        """I27 (Q291, CFG-027): a person typed a letter outside ASCII into the file, and the host's helper is before build 28, which reads it wrong. The letter is gone after the step."""
        section, build = fake.file[SECTION[self.svc]], fake.build
        section["user-context"], fake.build = {"text": "\u00e9"}, min(build, 27)
        before, writes, ticks, armed = copy.deepcopy(fake.file), fake.writes, self.ticks, self.armed.get(fake.host)
        try:
            out = self._turn_on(server, minutes)
            self.letters += any("exactly" in line and "Update helper" in line for line in out["lines"])
            if out["ok"] or fake.writes != writes or self.armed.get(fake.host) != armed:
                self.fail("I27", f"logging went on over a text the helper misreads: ok={out['ok']} {out['lines']}")
            if self.ticks == ticks and fake.file != before:
                self.fail("I27", "a refused turn-on changed the file")
        finally:
            fake.build = build
            fake.file[SECTION[self.svc]].pop("user-context", None)

    def _snap(self, server):
        """I21: what the host's OTHER daemon is before an operation on this one - its file, what it runs and the host's record of it."""
        other = self.ssh_fake(server, "dhcp4" if self.svc == "dhcp6" else "dhcp6")
        if other is None:
            return None
        return (
            other,
            copy.deepcopy(other.file),
            copy.deepcopy(other.loaded),
            copy.deepcopy(other.helper_state),
            self.ticks,
        )

    def _unmoved(self, snap, what):
        """I21 - an operation on one daemon never changes the other daemon of the host: not its file, not what it runs, not the host's record of it. (An operation the
        host's own timer fired inside is not judged: the tick is the host's, for both records.)"""
        if snap is None or snap[4] != self.ticks:
            return
        other = snap[0]
        moved = [
            name
            for name, was, now in (
                ("file", snap[1], other.file),
                ("running configuration", snap[2], other.loaded),
                ("host record", snap[3], other.helper_state),
            )
            if was != now
        ]
        if moved:
            self.fail(
                "I21",
                f"{what} (kea-{self.svc}) changed the {' and the '.join(moved)} of kea-{other.service} on {other.host}",
            )

    def _turn_on(self, server, minutes, consent=""):
        sfake, afake = self.ssh_fake(server), self.api_fake(server)
        listed = bool(afake and "config-reload" in afake.commands and not afake.list_unreachable)
        restarts0 = sfake.calls.count("restart:" + self.svc) if sfake else 0
        self._turning_on, self._armed_by_this_turn_on = True, None
        kind0, entries0 = self.raw_state()
        applies0, snap = len(self.applies), self._snap(server)
        try:
            out = inv.turn_on(server, minutes, actor="walk", consent=consent, **self.kw())
        finally:
            self._turning_on = False
        self._unmoved(snap, f"turn_on of {server['id']}")
        if self.svc == "dhcp6" and not self.ipv6_on() and (out["ok"] or len(self.applies) != applies0):
            self.fail(
                "I19",
                f"investigation logging was turned on for kea-dhcp6 of {server['id']} (ok={out['ok']}, writes on the wire={self.applies[applies0:]}) with Jen's IPv6 switch off",
            )
        elsewhere = sorted(k for k in entries0 if key_sid(k) != str(server["id"]))
        if out["ok"] and kind0 == "ok" and elsewhere:
            self.fail(
                "I20",
                f"investigation logging was turned on for server {server['id']} (kea-{self.svc}) while another server has an entry: {elsewhere}",
            )
        out = self._after_turn_on(server, minutes, sfake, listed, restarts0, out)
        if out["ok"] and self._armed_by_this_turn_on is not None:
            # a session Jen SAYS is on: only that one is Jen's to keep (a turn-on that did not take reverts its own file)
            self.armed[self._armed_by_this_turn_on[0]] = self._armed_by_this_turn_on[1]
        return out

    def _after_turn_on(self, server, minutes, sfake, listed, restarts0, out):
        restarts = (sfake.calls.count("restart:" + self.svc) if sfake else 0) - restarts0
        self.say(
            f"turn_on {self.key(server)} {minutes}m -> ok={out['ok']} {out['lines'][-1][:90] if out['lines'] else ''}"
        )
        self.turn_on_listed = listed
        if out["ok"]:
            state = sfake.helper_state if sfake else None
            if (
                state is None
                or ed._parse_until(state["until"]) != ed._parse_until(out["until"])
                or state["restored_at"]
            ):
                self.fail(
                    "I10",
                    f"turn_on of {server['id']} succeeded and the Kea host is not armed for {out['until']}: {state}",
                )
        if listed and restarts:
            self.fail(
                "I3", f"turn_on of {server['id']} restarted the daemon {restarts}x although it lists config-reload"
            )
        if self._started_damaged() and (out["ok"] or self.applies):
            self.fail("I6/I9", f"turn_on succeeded or wrote to a Kea while the record was {self.start_kind}: {out}")
        self.last_turn_on = (server["id"], listed)
        self._life.pop(
            self.key(server), None
        )  # a person pressing Turn on writes a FRESH entry: its counters start over
        return out

    def fault_tick_between_write_and_arm(self, fake):
        """Q216 (BF1): the host's timer fires after Jen's file write and before Jen's arm. Armed for ONE turn-on by the operation below (not in the main fault draw, so every seed's main stream
        is what it was); `_host_arm` fires the tick."""
        fake.tick_before_arm = True
        self.say(f"FAULT the host's timer on {fake.host} will fire between the next file write and the arm")

    def op_turn_on_again_inside_the_window(self):
        """Q216 (BF1): the sequence System boundaries test_19 found on v7.0.0-beta.1 - a session turned off, the clock inside the old deadline + 15 minutes (the host's record of it is DONE and
        still re-verified), and a NEW session turned on with the host's timer firing between Jen's file write (the new marker) and Jen's arm (the new record). It draws from its own source."""
        rng = self.window_rng
        if not self.world.servers or self.raw_state()[0] != "ok" or self.start_kind != "ok":
            return
        server = rng.choice(self.world.servers)
        sfake = self.ssh_fake(server)
        if sfake is None or sfake.host_down or not sfake.timer_running:
            return
        if not self._turn_on(server, rng.choice(inv.DURATIONS))["ok"]:
            return
        off = inv.turn_off(server, actor="walk", **self.kw())
        state = sfake.helper_state
        self.say(f"window: turn_off {self.key(server)} -> ok={off['ok']}")
        if not off["ok"] or state is None or not state["restored_at"]:
            return
        self.now += timedelta(seconds=rng.randint(1, 240))  # still inside the finished session's deadline + 15 minutes
        self._host_timers()  # (Q286) the hosts' own timers fire while the clock moves, whoever moves it: without this a session due in the window is judged unrestored
        self.fault_tick_between_write_and_arm(sfake)
        try:
            out = self._turn_on(server, rng.choice(inv.DURATIONS))
        finally:
            sfake.tick_before_arm = False
        self.say(f"window: turn_on again {self.key(server)} -> ok={out['ok']}")

    def op_extend(self):
        """Q217 (AB-n), the cell nobody had built: a LIVE session's deadline is extended (`turn_on` with a later deadline is how Jen extends one) and the extension's file write leaves the marker of the FIRST
        deadline in the FILE. The properties are I12 (the host is armed for the longer session and does not restore it at the first deadline) and I10 (it is restored at the longer one); I12 tolerates
        exactly the planted marker and nothing else. Its own random source; drawn only while a session Jen armed is live."""
        rng = self.extend_rng
        live = [
            (host, until)
            for host, until in self.armed.items()
            if (ed._parse_until(until) or self.now) > self.now and self.physical[host].helper_state is not None
        ]
        if not live or self.raw_state()[0] != "ok" or self.start_kind != "ok":
            return
        host, until = rng.choice(live)
        server = next((s for s in self.world.servers if s.get("ssh_host") == host_part(host)), None)
        sfake = self.physical[host]
        self.svc = sfake.service  # the session's own daemon
        if server is None or sfake.host_down or sfake.helper_state["restored_at"]:
            return
        longer = [
            m for m in inv.DURATIONS if self.now + timedelta(minutes=m) > ed._parse_until(until) + timedelta(minutes=1)
        ]
        if not longer:
            return
        marker = ((_logger_of(sfake.file) or {}).get("user-context") or {}).get("jen-investigation")
        if not isinstance(marker, dict):
            return
        self.stale_next[host] = copy.deepcopy(marker)
        try:
            out = self._turn_on(server, rng.choice(longer))
        finally:
            self.stale_next.pop(host, None)
        self.say(f"extend: turn_on {server['id']} past {until} -> ok={out['ok']}")

    def op_turn_off(self):
        server = self._pick_server()
        if server is None:
            return
        snap = self._snap(server)
        out = inv.turn_off(server, actor="walk", **self.kw())
        self._unmoved(snap, f"turn_off of {server['id']}")
        self.say(f"turn_off {self.key(server)} -> ok={out['ok']} {out['lines'][-1][:90] if out['lines'] else ''}")
        if self._started_damaged() and (out["ok"] or self.applies or self.writes):
            self.fail(
                "I6/I9",
                f"turn_off acted while the record was {self.start_kind}: {out}, applies={self.applies}, writes={self.writes}",
            )

    def _sweep_checks(self, summary):
        if self.start_kind == "unavailable" and (self.writes or self.applies):
            self.fail("I9", f"a sweep wrote while the settings were unavailable: {self.writes} {self.applies}")
        if self.start_kind == "damaged":
            for setting in (inv.RECORD_KEY, inv.RECORD6_KEY):
                record_writes = [w for w in self.writes if w[1] == setting]
                if len(record_writes) > 1:
                    self.fail(
                        "I6",
                        f"a damaged record was written {len(record_writes)}x to {setting} in one sweep (the recovery makes ONE final write of each setting): {self.writes}",
                    )
            if self.applies:
                self.fail("I6", f"a sweep wrote to a Kea while the record was damaged: {self.applies}")
        if self.start_kind == "ok" and summary["adopted"]:
            pass

    def _automatic(self, call):
        """Run a sweep or the scheduler's job and count what IT asked of each daemon. (Q284, GD) I3 used the difference over the whole step, and a step also carries
        riders after its operation - a person's Turn on, Turn off and Turn on again inside the window among them - whose reloads were then counted as the sweep's:
        seed 87 with every step about kea-dhcp6 read 4 "automatic" reloads where the sweep had asked for 2."""
        before = {h: self._counts(f) for h, f in self.physical.items()}
        try:
            return call()
        finally:
            for host, fake in self.physical.items():
                now, was, had = self._counts(fake), before.get(host, (0, 0)), self.automatic.get(host, (0, 0))
                self.automatic[host] = (had[0] + now[0] - was[0], had[1] + now[1] - was[1])

    def op_sweep(self):
        summary = self._automatic(lambda: inv.sweep(now=self.now))
        self.say(
            f"sweep -> restored={summary['restored']} adopted={summary['adopted']} errors={len(summary['errors'])}"
        )
        self._sweep_checks(summary)

    def op_sweep_full(self):
        summary = self._automatic(lambda: inv.sweep(now=self.now, full=True))
        self.say(
            f"sweep(full) -> restored={summary['restored']} adopted={summary['adopted']} errors={len(summary['errors'])}"
        )
        self._sweep_checks(summary)
        faulted = any(
            f.api_silent or f.list_unreachable or f.silent_gets or f.second is not None for f in self.physical.values()
        )
        clean = self.start_kind != "unavailable" and not self.db_fail_budget and not faulted and not summary["errors"]
        if clean and not any(not ok for _op, _key, ok in self.writes) and self.ipv6_on():
            self.i1_open6 = (
                False  # ... and with Jen's IPv6 switch on, its chance to find a kea-dhcp6 nobody has an entry for
            )
        wrote_badly = any(
            not ok for _op, _key, ok in self.writes
        )  # (a write the database refused this very scan is not a scan that took responsibility)
        if (
            self.start_kind != "unavailable"
            and not self.db_fail_budget
            and not faulted
            and not wrote_badly
            and not summary["errors"]
        ):
            self.i1_open = False  # a full scan with a healthy database and every Kea answering has had its chance to take responsibility
        if self.start_kind == "ok" and not self.db_fail_budget and not wrote_badly:
            self._i24_after_a_full_scan()

    def op_job(self):
        summary = self._automatic(inv.run_sweep_job)
        self.say(f"job -> restored={summary['restored']} adopted={summary['adopted']} errors={len(summary['errors'])}")
        self._sweep_checks(summary)

    def op_forget(self):
        kind, entries = self.raw_state()
        sids = list(entries) or [str(self.rng.choice([1, 2, 3])) + (":dhcp6" if self.svc == "dhcp6" else "")]
        sid = self.rng.choice(sids)
        entry = entries.get(sid) or {}
        fixed = False
        host = entry_dkey(entry)
        honest = all(
            f.second is None for f in self.physical.values()
        )  # (while an API answers for another daemon a person's "look" through it proves nothing)
        if (
            entry
            and host in self.physical
            and (entry.get("removed") or entry.get("contradiction") or not honest or self.rng.random() < 0.6)
        ):
            # a person who restores the Kea BY HAND (file and daemon) and then presses Forget. For a server Jen no longer has (`removed`) Jen cannot look, so
            # Forget there is exactly the person's word: the walk never gives it without having done the work
            fake = self.physical[host]
            fake.file = copy.deepcopy(self.original[host])
            if not fake.stopped:  # (Q284) a stopped daemon runs nothing; started, it reads the file the person restored
                fake.loaded = copy.deepcopy(self.original[host])
            fixed = True
        if host is not None:
            self.armed.pop(host, None)  # Forget is the person taking the session over
        out = inv.forget(key_sid(sid), actor="walk", **({"service": "dhcp6"} if key_svc(sid) == "dhcp6" else {}))
        self.say(f"forget {sid} (by hand first: {fixed}) -> {out}")
        if out:
            self.exempt_i7 = True
            host = entry_dkey(entry)
            if host in self.physical and at_debug(self.physical[host].loaded) and not entry.get("removed"):
                self.fail("I7", f"forget dropped the entry of {sid} while its Kea is at investigation DEBUG")
        if kind != "ok" and out:
            self.fail("I6", "forget succeeded on an unreadable record")
        rows = self.audits("INVESTIGATION_LOGGING_FORGOTTEN") - self.start_audits["INVESTIGATION_LOGGING_FORGOTTEN"]
        if rows != (1 if out else 0):
            self.fail("I5", f"forget returned {out} and wrote {rows} audit row(s)")

    def op_acknowledge(self):
        if any(at_debug(f.loaded) for f in self.physical.values()):
            self.say("acknowledge: skipped - a person checks every Kea by hand first, and one is at DEBUG")
            return
        all_subnets = self.rng.random() < 0.85
        raw_before = stored_raw(self.world.store)
        unreadable = [
            (setting, raw)
            for (setting, service), raw in zip(STORES, raw_before, strict=True)
            if half_state(raw, service)[0] != "ok"
        ]
        out = inv.acknowledge_damaged("alice", all_subnets=all_subnets)
        rows = (
            self.audits("INVESTIGATION_LOGGING_RECORD_ACKNOWLEDGED")
            - self.start_audits["INVESTIGATION_LOGGING_RECORD_ACKNOWLEDGED"]
        )
        self.say(f"acknowledge(all_subnets={all_subnets}) -> {out}")
        self.exempt_i7 = True
        if rows != (1 if out else 0):
            self.fail("I5", f"acknowledge_damaged returned {out} and wrote {rows} audit row(s)")
        if out:
            # (Q284) every half that could not be read is empty now and its old value is kept; a half that read is as it was
            for setting, raw in unreadable:
                if self.world.store.get(setting) != "" or (raw and not self.world.store.get(KEPT[setting])):
                    self.fail(
                        "I5",
                        f"an acknowledged record ({setting}) was not replaced by the empty one, or the old value was not kept",
                    )
            if self.raw_state()[0] != "ok":
                self.fail("I5", "an acknowledged record is still one that cannot be read")
            for (setting, _service), raw in zip(STORES, raw_before, strict=True):
                if setting not in dict(unreadable) and self.world.store.get(setting, "") != raw:
                    self.fail("I5", f"an acknowledgment replaced {setting}, which could be read")
        elif stored_raw(self.world.store) != raw_before and not (
            # kea-dhcp6's unreadable half is emptied (its value kept) BEFORE the one transaction that carries the decision; with that transaction refused the record
            # is still unreadable and the decision is still not made - only what was unreadable changed
            unreadable
            and self.raw_state()[0] != "ok"
            and all(
                self.world.store.get(setting, "") == raw
                or (setting == inv.RECORD6_KEY and self.world.store.get(KEPT[setting]))
                for (setting, _service), raw in zip(STORES, raw_before, strict=True)
            )
        ):
            self.fail("I5", "a refused acknowledgment changed the record")
        if self.start_kind == "unavailable" and out:
            self.fail("I9", "an acknowledgment succeeded while the settings were unavailable")

    def _present_extras(self):
        return [s for s in AppConfig.derive_kea_servers(app_config._read_parser(), quiet=True) if s["id"] != 1]

    def op_removal(self):
        extras = self._present_extras()
        if not extras:
            return self.op_identity()
        server = self.rng.choice(extras)
        sid = server["id"]
        text = inv.removal_refusal([sid], actor="walk")
        rows = (
            self.audits("INVESTIGATION_LOGGING_REMOVAL_REFUSED")
            - self.start_audits["INVESTIGATION_LOGGING_REMOVAL_REFUSED"]
        )
        kind, outstanding = (
            self.raw_state()
        )  # (every entry blocks the removal - a `removed` one too: Jen still owes that Kea its restore)
        expected = kind != "ok" or any(
            key_sid(k) == str(sid) for k in outstanding
        )  # (Q283, D10: an entry of EITHER daemon of the server blocks its removal)
        self.say(f"removal of {sid}: refusal={'yes' if text else 'no'}")
        if bool(text) != expected:
            self.fail(
                "I6",
                f"removal_refusal said {'refuse' if text else 'ok'} for {sid}; the record ({kind}, entries {sorted(outstanding)}) says {'refuse' if expected else 'ok'}",
            )
        if rows != (1 if text else 0):
            self.fail(
                "I5", f"removal_refusal returned {'a sentence' if text else 'nothing'} and wrote {rows} audit row(s)"
            )
        if not text:
            before = self.path.read_bytes()
            try:
                app_config.mutate(lambda p, n=sid: p.remove_section(f"kea_server_{n}"))
            except ConfigChangeRefused as e:
                self.fail("I4", f"removal_refusal allowed removing {sid} and the config writer refused it: {e}")
            if self.path.read_bytes() == before:
                self.fail("walk", "the removal wrote nothing")
            self.say(f"  server {sid} removed from the config")

    def op_identity(self):
        known_before = {s.get("ssh_host") for s in self.world.servers}
        parser = app_config._read_parser()
        before, mode_before = self.identity()
        used = {s["ssh_host"] for s in AppConfig.derive_kea_servers(parser, quiet=True)}
        free = [h for h in HOSTS if h not in used]
        servers = AppConfig.derive_kea_servers(parser, quiet=True)
        target = self.rng.choice(servers)
        sid = target["id"]
        sec_kea, sec_ssh = ("kea", "kea_ssh") if sid == 1 else (f"kea_server_{sid}", f"kea_server_{sid}")
        kind = self.rng.choice(
            ["ssh_host", "ssh_user", "kea_conf", "api_url", "mode", "socket", "remove", "add", "credentials", "same"]
        )
        edits = []  # (section, key, value) - applied through the writer's own callable form

        def put(section, key, value):
            edits.append((section, key, value))

        if kind == "ssh_host" and free:
            # the server is MOVED to another Kea: its API and its SSH host change together (a Kea reached by two different addresses is a misconfiguration the
            # contradiction check names; this walk is about the changes an operator means to make)
            new_host = self.rng.choice(free)
            put(sec_ssh, "host" if sid == 1 else "ssh_host", new_host)
            put(sec_kea, "api_url", f"http://{new_host}:8000")
        elif kind == "ssh_user":
            put(sec_ssh, "user" if sid == 1 else "ssh_user", self.rng.choice(["jen", "kea", "ops"]))
        elif kind == "kea_conf":
            put(sec_ssh, "kea_conf", self.rng.choice([DEFAULT_CONF, "/opt/kea/kea-dhcp4.conf", ""]))
        elif kind == "api_url":
            put(sec_kea, "api_url", f"http://{host_of(target['api_url'])}:{self.rng.choice([8000, 8001, 8002])}")
        elif kind == "mode":
            put("kea", "connection_mode", self.rng.choice(["ca", "direct", "direct"]))
        elif kind == "socket":
            put("kea", "connection_mode", "direct")
            put(sec_kea, "api_url", f"http://{host_of(target['api_url'])}:8004")
        elif kind == "credentials":
            put(sec_kea, "api_pass", "new-" + str(self.step_no))
            put(sec_kea, "name", f"renamed-{self.step_no}")
        elif kind == "add":
            missing = [n for n in (2, 3) if n not in {s["id"] for s in servers}]
            if missing and free:
                n = missing[0]
                put(f"kea_server_{n}", "name", f"kea-{'abc'[n - 1]}")
                put(f"kea_server_{n}", "api_url", f"http://{free[0]}:8000")
                put(f"kea_server_{n}", "ssh_host", free[0])
                put(f"kea_server_{n}", "ssh_user", "jen")
        elif kind == "remove" and sid != 1:
            pass
        if not edits and kind != "remove":
            return self.say(f"identity {kind}: nothing to change")

        def change(p):
            if kind == "remove":
                if p.has_section(f"kea_server_{sid}"):
                    p.remove_section(f"kea_server_{sid}")
                return
            for section, key, value in edits:
                if not p.has_section(section):
                    p.add_section(section)
                p.set(section, key, value)

        # what an INDEPENDENT reading of the stored record says about this change
        probe = configparser.ConfigParser(interpolation=None)
        probe.read_dict({s: dict(parser.items(s)) for s in parser.sections()})
        change(probe)
        after_ids = {str(s["id"]): s for s in AppConfig.derive_kea_servers(probe, quiet=True)}
        after = {
            k: tuple((str(s.get(x) or "").strip() or (DEFAULT_CONF if x == "kea_conf" else "")) for x in IDENTITY_KEYS)
            for k, s in after_ids.items()
        }
        mode_after = probe.get("kea", "connection_mode", fallback="ca").strip().lower()
        mode_after = "direct" if mode_after == "direct" else "ca"
        touched = [k for k in before if k not in after or before[k] != after[k]]
        state, outstanding = self.outstanding()
        owing: dict = {}  # server id -> its outstanding entries (Q283: one per daemon)
        for k, e in outstanding.items():
            owing.setdefault(key_sid(k), []).append(e)
        if state != "ok":
            expected = bool(touched) or mode_after != mode_before
        else:
            # (a server ADDED under the number of a live entry must name the Kea that entry is about: its recorded SSH host and config path)
            readded = any(
                (e.get("ssh_host") or after[k][1]) != after[k][1] or (e.get("kea_conf") or after[k][3]) != after[k][3]
                for k in after
                if k not in before
                for e in owing.get(k, [])
            )
            expected = (mode_after != mode_before and bool(outstanding)) or any(k in owing for k in touched) or readded
        try:
            # (Q182: the preflight now asks CRED-004's question too, with the route's typed set - the walk's operator types every password, for the preflight as for the write, so
            # I4's "the preflight and the write agree" is still about the investigation record and nothing else)
            app_config.preflight_identity_change(change, typed=_EVERY_ENDPOINT)
            preflight_refused = False
        except ConfigChangeRefused:
            preflight_refused = True
        file_before = self.path.read_bytes()
        refused = False
        try:
            # (Q180: the walk models an operator who TYPED each password, so CRED-004's "a saved password does not follow an endpoint" is not in its way - it is tested in
            # tests/test_credential_destinations.py)
            app_config.mutate(change, typed=_EVERY_ENDPOINT)
        except ConfigChangeRefused:
            refused = True
        rows = (
            self.audits("INVESTIGATION_LOGGING_IDENTITY_CHANGE_REFUSED")
            + self.audits("INVESTIGATION_LOGGING_REMOVAL_REFUSED")
            - self.start_audits["INVESTIGATION_LOGGING_IDENTITY_CHANGE_REFUSED"]
            - self.start_audits["INVESTIGATION_LOGGING_REMOVAL_REFUSED"]
        )
        self.say(
            f"identity {kind} on {sid}: preflight_refused={preflight_refused} refused={refused} expected={expected} audit_rows={rows}"
        )
        if preflight_refused != refused:
            self.fail(
                "I4",
                f"preflight said {'refuse' if preflight_refused else 'ok'} and the write {'refused' if refused else 'went through'}",
            )
        if refused != expected:
            self.fail(
                "I4",
                f"{kind} on server {sid}: the writer {'refused' if refused else 'allowed'} it; the record ({state}, entries {sorted(outstanding)}) "
                f"says it should be {'refused' if expected else 'allowed'}",
            )
        if refused and self.path.read_bytes() != file_before:
            self.fail("I4", "a refused change wrote the file")
        if refused and rows < 2:  # preflight + write each audit
            self.fail("I5", f"a refused identity change wrote {rows} audit rows (expected one per refusal)")
        if not refused and rows != 0:
            self.fail("I5", f"an allowed identity change wrote {rows} refusal audit rows")
        if state == "unavailable" and not refused and touched:
            self.fail("I9", "an identity change went through while the settings were unavailable")
        self.sync()
        if {s.get("ssh_host") for s in self.world.servers} - known_before:
            self.i1_open = True  # a Kea that no server reached has just come into scope: the next healthy full scan is what finds a marker nobody indexed

    def op_file_write(self):
        server = self._pick_server()
        if server is None or not server.get("ssh_host"):
            return
        fake = self.ssh_fake(server)
        if fake is None:
            return
        flavor = self.rng.choice(["without_marker", "keep_marker", "old_config"])
        if flavor == "without_marker":
            candidate, _code = ed.clear_investigation_logging(copy.deepcopy(fake.file), service=self.svc)
        elif flavor == "keep_marker":
            candidate = copy.deepcopy(fake.file)
            candidate[fake.section]["subnet" + self.svc[-1]] = [
                {"id": self.rng.randint(1, 9), "subnet": "10.1.0.0/24" if self.svc == "dhcp4" else "2001:db8:1::/64"}
            ]
        else:
            candidate = copy.deepcopy(self.original[fake.host])
        state, everything = self.raw_state()
        sid_here = self.key(server)

        def same_kea(e):
            # (Q283) a Kea is its SSH host, its config path AND its daemon: a session of kea-dhcp6 is nothing a write of kea-dhcp4's file owes anything
            conf = e.get("kea_conf") or ""
            return (
                e.get("ssh_host") == server.get("ssh_host")
                and (e.get("service") or "dhcp4") == self.svc
                and (not conf or conf == (server.get("kea_conf") or DEFAULT_CONF))
            )

        # (Q165, found by the walk) the entry is about a KEA: this server's own live entry, or one under another id that names the same SSH host and config path
        owed = [
            e
            for k, e in everything.items()
            if (k == sid_here and not e.get("removed")) or (k != sid_here and same_kea(e))
        ]
        entry = next((e for e in owed if e.get("file", "debug") == "debug"), None)
        carries = has_marker(candidate)
        # (Q165, edge 2) a candidate that carries a marker whose restore object or deadline is not the one the entry recorded is refused too - compared, not validated
        theirs = (_logger_of(candidate).get("user-context") or {}).get("jen-investigation") if carries else None
        differs = bool(
            entry
            and isinstance(theirs, dict)
            and not ed.validate_investigation_marker(candidate)
            and not entry.get("marker_invalid")
            and (
                ("restore" in entry and theirs.get("restore") != entry["restore"])
                or (
                    not entry.get("deadline_malformed")
                    and ed._parse_until(entry.get("until")) is not None
                    and ed._parse_until(theirs.get("until")) != ed._parse_until(entry.get("until"))
                )
            )
        )
        expected = state != "ok" or bool(entry and entry.get("file", "debug") == "debug" and (not carries or differs))
        snap = self._snap(server)
        res = kea_host.apply_config(
            server, self.svc, candidate, summary="walk", source=self.rng.choice(["jen", "restore"])
        )
        self._unmoved(snap, f"a file write to {server['id']}")
        refused = res.get("code") == "investigation-on"
        rows = (
            self.audits("INVESTIGATION_LOGGING_FILE_WRITE_REFUSED")
            - self.start_audits["INVESTIGATION_LOGGING_FILE_WRITE_REFUSED"]
        )
        self.say(f"file_write {flavor} on {self.key(server)}: code={res.get('code')} expected_refusal={expected}")
        if refused != expected:
            self.fail(
                "I8",
                f"a non-investigation write ({flavor}) to server {self.key(server)} was {'refused' if refused else 'allowed'}; it should be {'refused' if expected else 'allowed'}",
            )
        if rows != (1 if refused else 0):
            self.fail("I5", f"a file write {'refused' if refused else 'allowed'} wrote {rows} audit row(s)")
        if refused and self.applies:
            self.fail("I8", "a refused write reached the wire")

    def op_api_write(self):
        """Q212 (BB9 d): a change written to a server over the daemon's OWN API (`kea_api_config.apply`) - the second writer of a Kea configuration. The same refusal the file path owes (INV-005) is
        owed here, and the fault is the one only this path has: the HOST's restore landing between Jen's `config-hash-get` and its `config-set` (Kea has no compare-and-set), so a stale candidate that
        still carries the marker would put DEBUG 55 back over a resolved session. `restore_window` keeps Jen out of the window and the host keeps verifying after a restore (build 19); I10 and I11
        are checked after the step like any other."""
        server = self._pick_server()
        if server is None:
            return
        fake = self.api_fake(server)
        if fake is None or fake.api_silent or fake.list_unreachable or fake.silent_gets or fake.second is not None:
            return
        api_server = self.as_api_server(server)
        flavor = self.api_rng.choice(
            os.environ.get(
                "JEN_MODEL_API_FLAVORS", "without_marker,keep_marker,old_config,landing_over_the_restore"
            ).split(",")
        )  # (the env knob narrows a replay to one flavor)
        fake.include_hash = True
        try:
            cfg, digest, _why = _api._get(api_server, self.svc)
            if cfg is None:
                self.say(f"api_write on {self.key(server)}: the daemon did not give its configuration")
                return
            if flavor == "without_marker":
                candidate, _code = ed.clear_investigation_logging(copy.deepcopy(cfg), service=self.svc)
            elif flavor == "old_config":
                candidate = copy.deepcopy(self.original[fake.host])
            else:
                candidate = copy.deepcopy(cfg)
                candidate[fake.section]["subnet" + self.svc[-1]] = [
                    {
                        "id": self.api_rng.randint(1, 9),
                        "subnet": "10.1.0.0/24" if self.svc == "dhcp4" else "2001:db8:1::/64",
                    }
                ]
            if flavor == "landing_over_the_restore":
                # the host's timer fires (when it is due) at the moment Jen's `config-set` arrives
                fake.before_command["config-set"] = lambda f: self._host_timers_for(f)
            state, everything = self.raw_state()
            sid_here = self.key(server)

            def same_kea(
                e,
            ):  # (the file write's definition above: a Kea is its SSH host, its config path AND its daemon)
                conf = e.get("kea_conf") or ""
                return (
                    e.get("ssh_host") == server.get("ssh_host")
                    and (e.get("service") or "dhcp4") == self.svc
                    and (not conf or conf == (server.get("kea_conf") or DEFAULT_CONF))
                )

            owed = [
                e
                for k, e in everything.items()
                if (k == sid_here and not e.get("removed")) or (k != sid_here and e.get("ssh_host") and same_kea(e))
            ]
            entry = next((e for e in owed if e.get("file", "debug") == "debug"), None)
            erases = bool(entry and not has_marker(candidate))
            # Q216 (AA11) the fault `store_unreadable`: the record of pending changes cannot be READ for this one write. Its own draw on the API source, after every other.
            unreadable = self.api_rng.random() < 0.15
            sent_before = list(fake.calls)
            self.rev_store.unreadable = unreadable
            try:
                with _changeset_mod.change_lock():
                    res = _api.apply(api_server, self.svc, candidate, digest, "walk", before_cfg=cfg)
            finally:
                self.rev_store.unreadable = False
            if unreadable:
                self.say(
                    f"api_write {flavor} on {self.key(server)}: the revision store could not be read: code={res.get('code')}"
                )
                sent = [c for c in fake.calls[len(sent_before) :] if c in ("config-set", "config-write")]
                refused_elsewhere = res.get("code") in (
                    "guard",
                    "investigation-on",
                    "conflict",
                    "noanswer",
                )  # an earlier, legitimate refusal (the marker, the window, the digest)
                if (
                    res.get("ok")
                    or sent
                    or (not refused_elsewhere and "cannot be read" not in str(res.get("detail", "")))
                ):
                    self.fail(
                        "I13",
                        f"an API write ({flavor}) to server {server['id']} while the record of pending changes could not be read was not refused (ok={res.get('ok')}, sent={sent}, detail={res.get('detail')!r})",
                    )
                return
            self.say(f"api_write {flavor} on {self.key(server)}: code={res.get('code')} erases_marker={erases}")
            if res.get("ok") and (erases or state != "ok"):
                self.fail(
                    "I8",
                    f"an API write ({flavor}) to server {server['id']} that erases the marker (or was made while the record is unreadable) was allowed",
                )
        finally:
            fake.include_hash = False
            fake.before_command.pop("config-set", None)

    def op_log_output(self):
        """Q249 (INV-017): the Kea logging card changes where a server's kea-dhcp4 writes its log (`kea_log_trace.change_log_output`). The restore of a session that CREATED the logger
        entry removes the whole entry, so the change is refused while the config carries a marker or a session for that server is not finished - Jen's record or the Kea host's. I15: in
        such a state it never succeeds and nothing reaches the wire; in ANY state the stored investigation record is exactly what it was. The choice is `journal` or the journal and a
        file. Since Q252 the stub's Kea writes the line the proof asks for only where the real daemon would (`_kea_writes`), so the change is proven on some hosts and put back
        on the rest, and I17 says which: a change that stands as proven is one whose asked line the stub's Kea really wrote to the file Jen reads."""
        rng = self.log_rng
        self.svc = "dhcp4"  # the Kea logging card is kea-dhcp4's
        candidates = [s for s in self.world.servers if s.get("ssh_host")]
        if not candidates:
            return
        server = rng.choice(candidates)
        choice = rng.choice(["journal", "both"])
        fake, api = self.ssh_fake(server), self.api_fake(server)
        if fake is None:
            return
        state, everything = self.raw_state()
        host_session = (
            not fake.host_down
            and fake.build >= 16
            and (fake.state_bad or (fake.helper_state is not None and not fake.helper_state["restored_at"]))
        )
        must_refuse = (
            state != "ok"
            or str(server["id"]) in everything
            or has_marker(fake.file)
            or (api is not None and has_marker(api.loaded))
            or host_session
        )
        raw_before = stored_raw(self.world.store)
        applies_before = len(self.applies)
        self.held_refuses(server, choice, raw_before)
        asked_before = set(self.kea_asked)
        out = _klt.change_log_output(server, choice, "/var/log/kea/kea-dhcp4.log", 10 * 1024 * 1024, 4)
        self.say(f"log_output {choice} on {server['id']}: code={out['code']} must_refuse={must_refuse}")
        # Q252, I17: a change to a file stands as PROVEN only when the stub's Kea wrote the line it was asked for, during this change, into the file Jen reads
        if out["ok"] and out["code"] == "ok" and choice != "journal":
            read_from = (fake.host, "/var/log/kea/kea-dhcp4.log")
            if not any(read_from in self.kea_asked[value] for value in set(self.kea_asked) - asked_before):
                self.fail(
                    "I17",
                    f"the log output of server {server['id']} stands as proven and the Kea of {fake.host} wrote no line it was asked for in this change to the file Jen "
                    f"reads (asked: {len(set(self.kea_asked) - asked_before)} value(s); that Kea can write its log: {fake.host not in self.cannot_write})",
                )
        if must_refuse and (out["ok"] or len(self.applies) != applies_before):
            self.fail(
                "I15",
                f"the log output of server {server['id']} was changed (ok={out['ok']}, code={out['code']}, writes on the wire={self.applies[applies_before:]}) while investigation "
                f"logging is on or unresolved there (record {state}, entry={str(server['id']) in everything}, file marker={has_marker(fake.file)}, host session={host_session})",
            )
        if stored_raw(self.world.store) != raw_before:
            self.fail(
                "I15", f"changing the log output of server {server['id']} changed the stored investigation record"
            )

    def held_refuses(self, server, choice, raw_before):
        """Q250, I16: while a server's logger is HELD (a change of its output between its first read and its last write, or a turn-on in flight), a second change and a
        turn-on of investigation logging are both refused at once, send nothing and leave the stored record as it was - in every state the walk reaches. It changes nothing,
        so the walk goes on from the same world."""
        applies_before = len(self.applies)
        assert _klt.hold_log_output(server), "the walk found the logger held between two steps"
        try:
            change = _klt.change_log_output(server, choice, "/var/log/kea/kea-dhcp4.log", 10 * 1024 * 1024, 4)
            turned = inv.turn_on(server, 5, actor="walk")
        finally:
            _klt.release_log_output(server)
        busy = [_klt.busy_sentence(server.get("name") or server.get("ssh_host") or f"Server {server.get('id')}")]
        if (
            change["code"] != "busy"
            or turned["ok"]
            or turned["lines"] != busy
            or len(self.applies) != applies_before
            or stored_raw(self.world.store) != raw_before
        ):
            self.fail(
                "I16",
                f"with the logger of server {server['id']} held: the change answered {change['code']}, the turn-on answered ok={turned['ok']} {turned['lines']}, "
                f"writes on the wire={self.applies[applies_before:]}, record changed={stored_raw(self.world.store) != raw_before}",
            )

    def op_turn_on_of_an_api_server(self):
        """Q214: investigation logging turned ON for a server whose configuration transport is the API. The write stays on the file path (INV-001) and is followed by a reload of that
        file, so the fault only this has is `hand_set`: the daemon runs a change its file does not carry (a `config-set` by hand, an apply whose `config-write` did not land). A turn-on
        that went ahead would take that change out of the daemon. I14: after the step the daemon still runs it - the turn-on was refused before anything was sent, or the change was in
        the file by then (a pending change settled). (Q291, round 6; E24) Or the other way round: the FILE has a subnet the daemon does not run. That is the older questions'
        (E26): an edit nobody loaded is refused by the file's times, and let go where the file is on record as Jen's own rendering, as in 7.4.3. In half of either, a page of Jen's was opened first: what the daemon runs is
        then the newest row of its history, "changed outside Jen", and the file is on record as Jen's own last rendering, which together let the reload go up to 7.4.3 (reader B1, real Kea).
        I26 (E26): a turn-on that was refused this way offers a superadmin one box; half of them tick it (`op_tick_the_box`). The server has a `kea` row for what it ran before the fault, as a server switched to the API has (`record_daemon_after_file_change`
        is what the switch calls)."""
        rng = self.api_on_rng
        candidates = [s for s in self.world.servers if s.get("ssh_host")]
        if not candidates or self._started_damaged():
            return  # (a step that began with a damaged record is judged by I6/I9 as a whole: no second turn-on rides on it)
        server = rng.choice(candidates)
        minutes = rng.choice(inv.DURATIONS)
        hand = rng.random() < 0.6
        fake = self.api_fake(server)
        if (
            fake is None
            or fake is not self.ssh_fake(server)
            or fake.api_silent
            or fake.list_unreachable
            or fake.second is not None
            or fake.host_down
        ):
            return  # a daemon nobody can reach at all is the walk's other faults. (Q236, AU3) One whose `config-get` alone is silent is NOT skipped: the turn-on is refused there
        api_server = self.as_api_server(server)
        sub = "subnet" + self.svc[-1]
        section = fake.loaded.get(fake.section) if isinstance(fake.loaded, dict) else None
        if not isinstance(section, dict):
            return
        fake.include_hash = True
        unshown = "" if hand else self._a_value_kea_does_not_show(fake, section)
        try:
            _api.record_daemon_after_file_change(api_server, self.svc, "walk: what the daemon ran when it was switched")
            had = copy.deepcopy(section.get(sub))
            change = {
                "id": 4000 + self.step_no,
                "subnet": "10.250.0.0/24" if self.svc == "dhcp4" else "2001:db8:250::/64",
            }
            side, seen, filed = "daemon", False, None
            if hand:
                side = (
                    "file"
                    if self.row_rng.random() < 0.3 and isinstance(fake.file.get(fake.section), dict)
                    else "daemon"
                )
                seen = self.row_rng.random() < 0.5
                if seen:
                    _api.record_rendering_after_write(api_server, self.svc, "walk: a change of Jen's before it")
                if side == "daemon":
                    section[sub] = [*(had or []), change]
                    self.say(f"FAULT hand_set: the daemon on {fake.host} runs a subnet its file does not carry")
                else:
                    filed = copy.deepcopy(fake.file[fake.section].get(sub))
                    fake.file[fake.section][sub] = [*(filed or []), change]
                    self.say(f"FAULT hand_set: the file on {fake.host} says a subnet its daemon does not run")
                    if seen:
                        _api.record_rendering_after_write(api_server, self.svc, "walk: Jen's own last rendering")
                    elif self.edit_rng.random() < 0.7:
                        self.edited.add(fake.host)
                        self.edits += 1
                        self.say("  a person wrote it there, and nobody loaded it")
                if seen:
                    _api.read(api_server, self.svc)  # a page of Jen's is opened
                    self.say("  and a page of Jen's had put what the daemon runs on record")
                self.outside[side + (", on record" if seen else "")] += 1
            between: list = []
            if not hand and not unshown and self.between_rng.random() < 0.4:

                def another_program_sets():
                    fake.loaded[fake.section][sub] = [*(had or []), change]
                    fake.another_program_commits()
                    between.append(change)
                    self.betweens += 1
                    self.say(
                        f"FAULT set between: another program gave the daemon on {fake.host} a subnet after Jen compared it with its file"
                    )

                self.between = (fake.host, another_program_sets)
            before = copy.deepcopy((fake.file, fake.loaded))
            asked_before, put_backs = len(fake.reloads), self.put_backs
            sent_before = fake.calls.count("config-reload")
            refused_reload = not hand and not unshown and self.unshown_rng.random() < 0.3
            kept_result, fake.reload_result = fake.reload_result, 1 if refused_reload else fake.reload_result
            if refused_reload:
                self.say(f"FAULT Kea on {fake.host} refuses the reload of this turn-on")
            try:
                out = self._turn_on(api_server, minutes)
            finally:
                fake.reload_result, self.between = kept_result, None
                edited = fake.host in self.edited
                self.edited.discard(fake.host)
            ticked = None
            if hand and side == "daemon" and out.get("box") and self.box_rng.random() < 0.5:
                out, ticked = self.op_tick_the_box(api_server, fake, sub, change, minutes, out)
            self._the_put_back_is_recorded(server, fake, before, out, self.put_backs - put_backs)
            if unshown:
                self._the_value_is_still_there(server, fake, section, unshown, out, len(fake.reloads) - asked_before)
            refused = (not out["ok"]) and any(
                "restore or resolve it from Config history first" in x
                or "runs what its file does not hold" in x
                or "is not the one Jen last recorded" in x
                for x in out["lines"]
            )
            self.say(
                f"api_turn_on on {self.key(server)} hand_set={hand}: ok={out['ok']} refused_for_the_difference={refused} {out['lines'][-1][:230] if out['lines'] else ''}"
            )
            if hand or between:
                now = fake.loaded.get(fake.section) if isinstance(fake.loaded, dict) else None
                runs = isinstance(now, dict) and change in (now.get(sub) or [])
                if edited:
                    if out["ok"] or runs:
                        self.fail(
                            "I14",
                            f"turning logging on for API server {self.key(server)} made Kea read an edit nobody had loaded, which the file's times say (ok={out['ok']}, lines={out['lines'][-2:]})",
                        )
                elif ticked or side == "file":
                    pass  # a ticked box is judged by I26, where it was ticked; what only the FILE has is the older questions', which let it go where no time of the file moved (`tests/test_q291_old_answers.py`)
                elif between and not runs and not out["ok"] and fake.calls.count("config-reload") == sent_before:
                    # registered (INV-016): the Kea host settles its record of the turn-on that did not take, and one that cannot ask Kea on its control socket sends a signal for it
                    self.between_host += 1
                elif not runs:
                    self.fail(
                        "I14",
                        f"turning logging on for API server {self.key(server)} took a change out of the daemon that its file did not carry (ok={out['ok']}, lines={out['lines'][-2:]})",
                    )
                # the fault is undone: the daemon runs what it ran, in the file's terms, for every later step of the main stream
                if side == "file" and isinstance(fake.file, dict) and isinstance(fake.file.get(fake.section), dict):
                    if filed is None:
                        fake.file[fake.section].pop(sub, None)
                    elif change in (fake.file[fake.section].get(sub) or []):
                        fake.file[fake.section][sub] = filed
                for cfg in (fake.loaded, fake.file):
                    sec = cfg.get(fake.section) if isinstance(cfg, dict) else None
                    if isinstance(sec, dict) and change in (sec.get(sub) or []):
                        if had is None:
                            sec.pop(sub, None)
                        else:
                            sec[sub] = copy.deepcopy(had)
        finally:
            fake.include_hash = False

    def op_tick_the_box(self, server, fake, sub, change, minutes, refused):
        """(Q291, E26) A superadmin ticks the box the refusal offered and turns logging on again. I26: what only the daemon ran ends by nothing but that: the turn-on goes on, and an audit row names the
        place; a box that was ticked for what is no longer so (another program set one thing more in between) ends nothing and writes nothing. Returns the last answer and True."""
        number = str(change["id"])
        if number not in refused["box"]["places"]:
            self.fail("I26", f"the box does not name what only the daemon runs: {refused['box']['places'][:200]}")

        def runs():
            return change in (((fake.loaded or {}).get(fake.section) or {}).get(sub) or [])

        stale = self.box_rng.random() < 0.4
        extra = {"id": change["id"] + 1000, "subnet": "10.251.0.0/24" if self.svc == "dhcp4" else "2001:db8:251::/64"}
        if stale:
            fake.loaded[fake.section][sub].append(extra)
            fake.another_program_commits()
        rows, file_before = self.audits("INVESTIGATION_LOGGING_ENDS"), copy.deepcopy(fake.file)
        out = self._turn_on(server, minutes, consent=refused["box"]["token"])
        new = [a for a in self.world.store.get("_audit", []) if a[0] == "INVESTIGATION_LOGGING_ENDS"][rows:]
        kind = "stale" if stale else "on" if out["ok"] else "not taken"
        self.boxes[kind] = self.boxes.get(kind, 0) + 1
        self.say(
            f"tick_the_box on {self.key(server)} ({kind}): ok={out['ok']} {out['lines'][-1][:200] if out['lines'] else ''}"
        )
        if stale:
            if out["ok"] or new or not runs() or fake.file != file_before:
                self.fail("I26", f"a box ticked for another state was taken (ok={out['ok']}, {len(new)} audit row(s))")
            for cfg in (fake.loaded,):
                cfg[fake.section][sub] = [e for e in cfg[fake.section][sub] if e != extra]
        elif not runs() and not any(number in str(a) for a in new):
            self.fail("I26", f"what only the daemon ran is gone and no audit row names it (ok={out['ok']}, rows {new})")
        return out, True

    def _a_value_kea_does_not_show(self, fake, section):
        """(Q291, E18 and E19) For the length of one turn-on: the daemon shows option 43 at a subnet with no value. "none"/"held": another program set it, and Kea's file has none there, or another
        value; "older": Kea started from a file that had it, and an older copy stands there now, its old time kept; "known": Kea started from the file that is there, so its value is the daemon's.
        "same-second" (E21) is "known" with the file written less than a second before Kea started; "edited-after" is an edit in that second after Kea opened its file (in either, Kea's first commit
        comes in that second or in the next, which is the second the file's time rounds up to: `_loaded_since`).
        Only kea-dhcp4 (the option that is served and not shown is its own), and only where the daemon runs its file: a start is one of that file. Returns what was played, or ""."""
        rng = self.unshown_rng
        if self.svc != "dhcp4" or rng.random() >= self.UNSHOWN_SHARE or fake.loaded != fake.file or fake.stopped:
            return ""
        what = rng.choice(("none", "held", "older", "known", "same-second", "edited-after"))
        empty = {"code": 43, "space": "dhcp4", "csv-format": False, "data": ""}
        said = "" if what in ("none", "older") else "0104C0A8010A"
        for cfg, data in ((fake.loaded, ""), (fake.file, said)):
            cfg[fake.section]["option-data"] = [{**empty, "data": data}]
        if what in ("older", "known", "same-second", "edited-after"):
            fake.pid, fake.commit_no = fake.pid + 100_000, 0  # Kea was started, and has committed nothing since
        else:
            fake.commit_no += 3 * _api.BOOT_COMMIT_SECONDS  # another program's set, long after the start
            fake.commit_id += 1
        if what == "older":
            self.replaced.add(fake.host)
        if what in ("same-second", "edited-after"):
            self.same_second[fake.host] = what == "same-second"
            fake.commit_no += (
                rng.random() < 0.5
            )  # half of the starts commit in the next second: the file's rounded second is then the second of the load itself
        self.say(f"FAULT unshown ({what}): the daemon on {fake.host} shows option 43 with no value")
        return what

    def _the_value_is_still_there(self, server, fake, section, what, out, reloads):
        """I14 for a value Kea does not show: the turn-on never made Kea read its file again where nobody knew that the file says what the daemon holds. The layout is taken out afterward."""
        self.replaced.discard(fake.host)
        self.same_second.pop(fake.host, None)
        self.unshown[what] += 1
        known = what in ("known", "same-second")
        self.unshown["known-refused"] += known and any("with no value over its API" in x for x in out["lines"])
        if not known and (reloads or out["ok"]):
            self.fail(
                "I14",
                f"turning logging on for API server {self.key(server)} made Kea read its file again over a value nobody knew ({what}; ok={out['ok']}, lines={out['lines'][-2:]})",
            )
        for cfg in (fake.loaded, fake.file):
            sec = cfg.get(fake.section) if isinstance(cfg, dict) else None
            if isinstance(sec, dict):
                sec.pop("option-data", None)

    def _the_put_back_is_recorded(self, server, fake, before, out, noted):
        """(Q291, E20) A turn-on that did not take and put the file back: the daemon still runs that file, at the commit it had, and Jen's record says so, or the next change is refused until Kea is
        restarted. Its commit is allowed to I25 only here, where the file IS the one there was and the daemon took nothing since (`file_proof` compares the two again at every use)."""
        record = _api.stored_loaded(server["id"], self.svc) or {}
        if not noted:
            return
        now = (fake.pid, fake.commit_no)  # another program's commit before Jen's own question is no commit since it
        back = (fake.file, fake.loaded) == before  # the file as it was, and the daemon as it was
        named = (record.get("pid"), record.get("commit")) == now
        self.say(f"  the file was put back: {back}, and that is on record: {named}")
        if out["ok"] or not back:
            self.fail(
                "I25",
                f"server {server['id']}, {self.svc}: the file is on record as put back (turn-on ok={out['ok']}), and the file or the daemon is not what it was",
            )
        if named:
            fake.unsigned.add(now)
            self.unshown["put-back"] += 1

    def _host_timers_for(self, fake):
        """The host's restore, landing NOW - between Jen's `config-hash-get` and its `config-set`: an armed state whose deadline has passed and which the host has not yet restored (its next tick is
        still ahead of the clock) is restored at the moment Jen's command arrives. Needs nothing of Jen."""
        state = fake.helper_state
        if not self.HOST_TIMER or not fake.timer_running or state is None or state["restored_at"] or fake.state_bad:
            return
        due = ed._parse_until(state["until"])
        if due is not None and due <= self.now:
            self.ticks += 1
            fake.host_restore()

    def op_views(self):
        from jen.services import health

        rows = inv.active(self.now)
        blocked = inv.blocking_removal([1, 2, 3])
        check = health._debug_logging_left_on({})
        kind, _entries = self.raw_state()
        # Q283 (D11, I19): every stored session is SHOWN - under its own server and its own daemon, whatever Jen's IPv6 switch says now - and none is shown as the other daemon's
        shown = inv.by_server()
        where = {(sid, svc): row for sid, per in shown.items() for svc, row in per.items()}
        if kind == "ok" and set(where) != {(key_sid(k), key_svc(k)) for k in _entries}:
            self.fail(
                "I19",
                f"the pages show the sessions {sorted(where)} and the stored record holds {sorted(_entries)} (IPv6 switch on: {self.ipv6_on()})",
            )
        for (sid, svc), row in where.items():
            if (row.get("service") or "dhcp4") != svc or str(row.get("server_id")) != sid:
                self.fail("I21", f"the session shown for server {sid} kea-{svc} is the row of {row.get('key')}")
        self.say(f"views: {len(rows)} active, {len(blocked)} blocking, health={check.status}")
        if kind != "ok" and check.status != "fail":
            self.fail("I6", f"Health is {check.status} while the record is {kind}")
        if kind != "ok" and not blocked:
            self.fail("I6", "blocking_removal is empty while the record is unreadable")
        # every sentence a person reads is built from an entry, and must be buildable from ANY entry the service can write
        banner, status = inv.record_banner(), inv.recovery_status()
        if banner["damaged"] != (kind != "ok") or not isinstance(status["problems"], list):
            self.fail("I2", f"the Servers page banner says damaged={banner['damaged']} while the record is {kind}")
        for row in rows:
            for text in (
                inv.hand_text(row),
                inv.by_hand(row),
                inv.by_hand_damaged(row),
                inv.by_hand_daemon(row),
                inv.by_hand_running(row),
            ):
                if not isinstance(text, str) or not text:
                    self.fail("no-raise", f"a by-hand sentence for {row['name']} is empty")

    # ── invariants, after EVERY step ───────────────────────────────────────────────────────────────────────────────────────────

    def _narrate(self, kind, entries):
        """What changed this step, in the log: which Kea went to or from investigation DEBUG, which entries appeared or went, how the record's state moved."""
        seen = {h: (at_debug(f.loaded), has_marker(f.file)) for h, f in self.physical.items()}
        for host, now in seen.items():
            was = self._seen_hosts.get(host, (False, False))
            if now != was:
                self.say(f"  > kea {host}: running DEBUG {was[0]}->{now[0]}, file marker {was[1]}->{now[1]}")
        self._seen_hosts = seen
        for host, fake in self.physical.items():
            fresh = fake.calls[self._call_marks.get(host, 0) :]
            self._call_marks[host] = len(fake.calls)
            interesting = [c for c in fresh if c != "config-get" and c != "list-commands"]
            if interesting:
                self.say(f"  > {host} was asked: {interesting}")
        mine = {
            sid: (
                entry_dkey(e),
                e.get("file"),
                e.get("daemon"),
                bool(e.get("removed")),
                bool(e.get("contradiction")),
            )
            for sid, e in entries.items()
        }
        for sid in sorted(set(mine) | set(self._seen_entries)):
            if mine.get(sid) != self._seen_entries.get(sid):
                self.say(f"  > entry {sid}: {self._seen_entries.get(sid)} -> {mine.get(sid)}")
        self._seen_entries = mine
        if kind != self._seen_kind:
            self.say(f"  > record: {self._seen_kind} -> {kind}")
            self._seen_kind = kind

    def _i24_after_a_full_scan(self):
        """I24 (Q288, LF), the second half - after a full scan that could write its record, no live entry says its server's file carries DEBUG while the file carries no
        marker (an entry that says why it could not be finished is excused)."""
        kind, entries = self.raw_state()
        if kind != "ok":
            return
        hosts_of = {str(s.get("id")): s.get("ssh_host") for s in self.world.servers}
        for key, e in entries.items():
            if e.get("removed") or e.get("marker_invalid") or e.get("error") or e.get("file", "debug") != "debug":
                continue
            host = entry_dkey(e)
            fake = self.physical.get(host)
            if fake is None or hosts_of.get(key_sid(key)) != e.get("ssh_host") or has_marker(fake.file):
                continue
            self.fail(
                "I24",
                f"after a full scan the entry {key} still says the file at {host} carries investigation DEBUG; it carries no marker",
            )

    def _i25(self):
        """I25 (Q291, the gate's H1) - what Jen has on record as a reload of Kea's file IS a reload of it: the two records `note_the_reload` writes (the vouch of way `reload`, the loaded file)
        name a commit some daemon made by reading its file again, never one another program made. A record on that program's commit is what let Jen's next change erase the bytes it had
        brought (8 of 8 on real Kea). The vouch is judged by the time of Kea's statistic, which another commit in the reload's own second does not have; the loaded file by the commit's number:
        a file the daemon has loaded stays one whatever it is given next, and it is one, too, at a commit the Kea host answered after its reload without knowing whose it is (`unsigned`: the
        vouch may never name such a commit). (E15) Jen's own `config-reload` is always one of those: over the API nobody can say whose the last commit is."""
        reloads = set().union(*(f.reloads for f in self.physical.values()))
        signed = set().union(*(f.signed for f in self.physical.values()))
        unsigned = set().union(*(f.unsigned for f in self.physical.values()))
        for sid in (1, 2):
            for service in ("dhcp4", "dhcp6"):
                vouch = _api.stored_vouch(sid, service) or {}
                loaded = _api.stored_loaded(sid, service) or {}
                for record, named, right in (
                    (vouch if vouch.get("way") == "reload" else {}, (vouch.get("stat") or {}).get("time"), signed),
                    (loaded, loaded.get("commit"), reloads | unsigned),
                ):
                    if record and (record.get("pid"), named) not in right:
                        self.fail(
                            "I25",
                            f"server {sid}, {service}: commit {record.get('commit')} ({named}) of process {record.get('pid')} is on record as a reload; it was not one",
                        )

    def _invariants(self):
        kind, entries = self.raw_state()
        self._narrate(kind, entries)
        # I24 (Q288, LF) - the sweep never arms a Kea host over a file that carries no investigation marker
        if self.i24_breach is not None:
            breach, self.i24_breach = self.i24_breach, None
            self.fail("I24", breach)
        self._i25()
        # I18 - Kea is never handed a file it does not take (Q283: `"loggers": []` is a syntax error to kea-dhcp4 and to kea-dhcp6)
        if self.kea_refused:
            self.fail(
                "I18",
                f"Jen handed a Kea a configuration it does not take (an empty `loggers` list): {self.kea_refused}",
            )
        for host, fake in self.physical.items():
            if not kea_takes(fake.file, fake.service) or not kea_takes(fake.loaded, fake.service):
                self.fail("I18", f"the Kea at {host} holds a configuration it does not take (an empty `loggers` list)")
        # I23 (Q284, M3) - nothing of Jen or of the host starts a daemon its operator stopped: the host's restore puts the FILE back and leaves it stopped, and
        # once the host has ANSWERED Jen that it closed the session as `not-running` Jen's restore of that session asks nothing of the daemon (an entry Jen holds
        # no arm for is restored without asking the host: `FakeKea._started_by`)
        for host, fake in self.physical.items():
            if fake.started:
                self.fail("I23", f"the daemon at {host}, stopped by its operator, was started by {fake.started}")
        # I21 - one daemon's call never carries the other's file or section
        if self.cross is not None:
            cross, self.cross = self.cross, None
            self.fail("I21", cross)
        # I22 - what an entry says of the Kea host is that daemon's own record: a session another daemon's record reported is never stored as this one's conflict
        for key, entry in entries.items() if kind == "ok" else ():
            conflict = entry.get("host_conflict")
            if (
                isinstance(conflict, dict)
                and conflict.get("until")
                and (conflict.get("until"), conflict.get("armed_at")) not in self.said.get(entry_dkey(entry), ())
            ):
                self.fail(
                    "I22",
                    f"the entry {key} holds a host session ({conflict.get('until')}, armed {conflict.get('armed_at')}) that the host's record of {entry_dkey(entry)} never reported",
                )
        self.both_on += any(h + V6 in self.armed for h in self.armed if "#" not in h)
        rec = inv._record()
        # I2 - the record is valid or damaged, and a damaged value is kept before anything overwrites it
        if bool(rec["damaged"] or rec.get("unavailable")) != (kind != "ok"):
            self.fail(
                "I2",
                f"_record() says damaged={rec['damaged']} unavailable={rec.get('unavailable')}; the stored value says {kind}",
            )
        raw = stored_raw(self.world.store)
        if self.prev_kind == "damaged" and not self.exempt_i7:
            # (Q284) asked of each setting: the half that could not be read is the one whose value is owed, in its own `.damaged`
            for (setting, service), was, now in zip(STORES, self.prev_raw or ("", ""), raw, strict=True):
                if (
                    was
                    and now != was
                    and half_state(was, service)[0] != "ok"
                    and not self.world.store.get(KEPT[setting])
                ):
                    self.fail(
                        "I2",
                        f"a damaged record {was!r} ({setting}) was overwritten and its value was not kept in {KEPT[setting]}",
                    )
        # I9 - nothing is written while the settings cannot be read
        if kind == "unavailable" and self.start_kind == "unavailable" and (self.writes or self.applies):
            self.fail("I9", f"writes while the settings were unavailable: {self.writes} {self.applies}")
        # I8 - the marker leaves a file only inside investigation_writer()
        # ... on a Kea some entry is about. (A marker that NO entry knows - the record was rebuilt without the server, which then came into scope - is the
        # ten-minute scan's to find; until it does, a restore/import/authoring write could erase it. That window is named in ARCHITECTURE, not closed here.)
        owed = {
            entry_dkey(e)
            for e in self.start_entries.values()
            if not e.get("removed") and e.get("file", "debug") == "debug"
        }
        for host, flag in self.marker_removals:
            if flag:
                continue
            if host in owed:
                self.fail(
                    "I8",
                    f"a non-investigation write (op {self.op}) removed the marker from {host}, which an entry says Jen owes a restore",
                )
            self.say(f"  > a non-investigation write removed a marker no entry knows from {host} (the scan's to find)")
            self.armed.pop(
                host, None
            )  # no entry owes this Kea any more (a server removed by hand): the window ARCHITECTURE names, not a session Jen is keeping
        # I4 - identity is frozen while state is outstanding
        ident, mode = self.identity()
        for key, entry in entries.items():
            sid = key_sid(key)  # (Q283) the identity is the SERVER's: an entry of either daemon holds it
            if entry.get("removed"):
                self.born.pop(key, None)
                continue
            if ident.get(sid) is None:
                continue  # an entry whose server is not in the config: nothing to hold the identity of
            born = self.born.setdefault(key, {"ident": ident.get(sid), "mode": mode, "step": self.step_no})
            # (Q286) a server a person removed from jen.config BY HAND and added again has whatever identity they wrote: no guard of Jen's saw it (as below for `frozen`)
            if ident.get(sid) != born["ident"] and ident.get(sid) is not None and sid not in self.hand_removed:
                self.fail(
                    "I4",
                    f"server {sid}'s identity {ident.get(sid)} differs from {born['ident']} when its entry {key} was created (step {born['step']})",
                )
            if ident.get(sid) is not None and entry.get("ssh_host") != ident[sid][1]:
                self.fail(
                    "I4",
                    f"the entry for {key} was recorded against {entry.get('ssh_host')} and the server now points at {ident[sid][1]}",
                )
        if kind == "ok":
            for sid in [s for s in self.born if s not in entries]:
                del self.born[sid]
        if kind != "ok":
            if self.frozen is None:
                self.frozen = (self.prev_ident, self.prev_mode)
            for sid, was in self.frozen[0].items():
                if ident.get(sid) is not None and ident.get(sid) != was and sid not in self.hand_removed:
                    self.fail(
                        "I4", f"server {sid}'s identity changed while the record was {kind}: {was} -> {ident.get(sid)}"
                    )
            if mode != self.frozen[1]:
                self.fail("I4", f"the connection mode changed while the record was {kind}")
        else:
            self.frozen = None
        self.prev_ident, self.prev_mode = ident, mode
        # I7 - an entry that disappears means a daemon that was seen restored
        if kind == "ok" and self.prev_kind == "ok" and not self.exempt_i7:
            for sid, was in self.prev_entries.items():
                if sid in entries:
                    continue
                host = entry_dkey(was)
                fake = self.physical.get(host)
                if fake is None:
                    continue
                if at_debug(fake.loaded):
                    self.fail(
                        "I7",
                        f"the entry for server {sid} ({host}) was dropped while that Kea is at investigation DEBUG",
                    )
                if fake._closed_as_not_running() and not at_debug(fake.file):
                    # (Q284, M3) the one drop that rests on the HOST's evidence, not the daemon's answer: the host restored the file and found no daemon running.
                    # There is no daemon to see restored, and when one is started it reads the restored file.
                    continue
                if fake.stopped and not fake.status_unanswered and not at_debug(fake.file):
                    # (Q285, HS) and the same end by Jen's own path: the file is restored, the Kea host answered that the unit does not run, and Jen issued no restart.
                    # The evidence is the host's answer about the unit; there is no daemon to see restored.
                    continue
                if host not in self.answered_get and self.op not in ("forget",):
                    self.fail(
                        "I7",
                        f"the entry for server {sid} ({host}) was dropped in a step in which that Kea answered no config-get (op {self.op})",
                    )
        # I1 - no DEBUG without responsibility
        if kind == "ok" and not self.i1_open:
            known_hosts = {s.get("ssh_host") for s in self.world.servers}
            for host, fake in self.physical.items():
                if not at_debug(fake.loaded):
                    continue
                mine = [e for e in entries.values() if entry_dkey(e) == host]
                if not mine and host_part(host) not in known_hosts:
                    continue  # a Kea no server of Jen's reaches any more: a rebuilt record cannot find what it was never told about (the old value is kept)
                if (
                    not mine
                    and fake.service == "dhcp6"
                    and (
                        self.i1_open6
                        or not self.ipv6_on()
                        or not any(
                            s.get("api6_url") for s in self.world.servers if s.get("ssh_host") == host_part(host)
                        )
                    )
                ):
                    # (Q283) a kea-dhcp6 NO entry names is in the full scan's reach only while Jen's IPv6 switch is on and Jen has an address to ask it at; the host's
                    # timer restores it whatever Jen sees (I10)
                    continue
                if not mine:
                    self.fail(
                        "I1",
                        f"the Kea at {host} runs investigation DEBUG and no stored entry is responsible for it (entries: {sorted(entries)})",
                    )
                flagged = [e for e in mine if e.get("removed") or e.get("contradiction")]
                if flagged and len(flagged) == len(mine):
                    from jen.services import health

                    check = health._debug_logging_left_on({})
                    if check.status != "fail" or not any(e["name"] in check.detail for e in flagged):
                        self.fail(
                            "I1",
                            f"{host} is at DEBUG under a removed/contradiction entry and Health does not fail naming it: {check.status} {check.detail[:200]}",
                        )
        # I3 - the daemon step is bounded
        self._i3(entries, kind)
        # I11 - a host record marked restored is about a daemon that is not at DEBUG 55 (v5.68.0-beta.31, Q168). Asked BEFORE I10: a restore recorded for a daemon that is still at DEBUG is the
        # more specific finding, and I10 would otherwise name the same sequence a step later as "DEBUG past its deadline"
        self._i11()
        # I10 - DEBUG never outlives its deadline (v5.68.0-beta.29, Q165)
        self._i10()
        # I12 - a session Jen armed is not undone by the host before its own deadline (Q216)
        self._i12(kind, entries)
        self.prev_entries = entries if kind == "ok" else {}
        self.prev_kind, self.prev_raw = kind, raw

    def _i12(self, kind, entries):
        """I12 - a session Jen armed keeps its marker in the FILE, at DEBUG 55, with the host armed for it, until its own deadline - unless Jen turned it off (a disarm), a person took the file
        (a hand edit) or took the session (Forget). The host's re-verify is for a STRAY of a FINISHED session (build 19 judged by the presence of a marker, and took a NEW session's out between Jen's
        write and Jen's arm - System boundaries test_19 on v7.0.0-beta.1); this is the invariant that says the other half: it is never for a live one. Checked against the stored record and the
        fake host's file, after every step, and at the moment of every turn-on's arm (`_host_arm`)."""
        if self.i12_breach is not None:
            breach, self.i12_breach = self.i12_breach, None
            self.fail("I12", breach)
        for host, until in list(self.armed.items()):
            fake = self.physical[host]
            due = ed._parse_until(until)
            if due is None or self.now >= due:
                del self.armed[
                    host
                ]  # the deadline: from here the restore is the host's to make (I10 asks that it does)
                continue
            if kind != "ok":
                continue  # the record cannot be read: nothing is known about who owes this Kea (I1, I6 and I9 are about that step)
            if not any(entry_dkey(e) == host and not e.get("removed") for e in entries.values()):
                del self.armed[
                    host
                ]  # no live entry owes it any more (the record was rebuilt, the server removed by hand): the window ARCHITECTURE names - the scan's to find, not a session Jen is keeping
                continue
            marker = ((_logger_of(fake.file) or {}).get("user-context") or {}).get("jen-investigation")
            state = fake.helper_state
            marker_until = ed._parse_until(marker.get("until")) if isinstance(marker, dict) else None
            stale = self.stale_marker.get(host)
            if stale is not None and marker_until != stale:
                self.stale_marker.pop(
                    host, None
                )  # something rewrote the marker: the planted one is gone, and the plain rule applies again
                stale = None
            if stale is not None and state is not None and ed._parse_until(state["until"]) is not None:
                # (Q217) the extension's write left the FIRST deadline's marker in the file: the session is still the one the host is armed for (its state is the longer deadline), and it is still
                # at DEBUG 55 and not restored - which is what this invariant is for
                marker_until = ed._parse_until(state["until"])
            if (
                not at_debug(fake.file)
                or not isinstance(marker, dict)
                or marker_until is None
                or marker_until
                < due  # (an EXTENSION that did not finish - its arm took and its record did not - leaves a LATER deadline in both: the same session, longer)
                or state is None
                or ed._parse_until(state["until"]) != marker_until
                or state["restored_at"]
            ):
                self.fail(
                    "I12",
                    f"the session Jen armed on {host} for {until} is not intact before its deadline (now {self.now.isoformat(timespec='seconds')}): file at DEBUG={at_debug(fake.file)}, marker={marker}, host state={state}",
                )

    I10_GRACE_S = 120  # the host's timer fires every 60 s; this is the allowance past the deadline

    def _i11(self):
        """I11 - a host record marked restored is about a daemon that is not at DEBUG 55. The fake notes the moment the host RECORDS a restore (`restored_at` with its `evidence`) while its
        running config is still at investigation DEBUG - the beta.30 defect, where a reload-START line in Kea's log was taken for completion. A record may never say restored about a daemon
        that has not restored; and every recorded restore names the evidence it rests on."""
        for host, fake in self.physical.items():
            if fake.restored_while_debug is not None:
                self.fail(
                    "I11",
                    f"the Kea host at {host} recorded a restore ({fake.restored_while_debug}) while its daemon was still at investigation DEBUG 55",
                )
            state = fake.helper_state
            if (
                state is not None
                and state["restored_at"]
                and state.get("evidence") not in ("config-get", "log", "process")
                # (Q284, build 25) the one more completion: no daemon was running - beside `how: "nothing"` and the unit's state, never beside another
                and not (
                    state.get("evidence") == "not-running"
                    and state.get("how") == "nothing"
                    and state.get("unit_state") in ("inactive", "failed")
                )
            ):
                self.fail("I11", f"the Kea host at {host} recorded a restore without evidence: {state}")

    def _i10(self):
        """I10 - DEBUG never outlives its deadline. A daemon whose RUNNING config is at investigation DEBUG with the marker, for a session the Kea host was armed for, is
        restored within `I10_GRACE_S` of the marker's own `until` - read from the daemon, not from Jen's record - whatever happened to Jen: its database unavailable or
        holding garbage, an identity changed under the entry, no sweep at all. The one thing that excuses a late restore is the host itself failing (its `-t` refuses the
        restored config, the daemon ignores SIGHUP and cannot be restarted), and then the host's state file must SAY so (`last_error`): a failure is reported, never silent."""
        for host, fake in self.physical.items():
            if not at_debug(fake.loaded):
                continue
            context = _logger_of(fake.loaded).get("user-context") or {}
            due = ed._parse_until((context.get("jen-investigation") or {}).get("until"))
            state = fake.helper_state
            if due is None or state is None or ed._parse_until(state["until"]) != due:
                continue  # a session the host was never armed for: the host has no promise to keep
            late = (self.now - due).total_seconds()
            if late <= self.I10_GRACE_S:
                continue
            bad_tick = fake.last_bad_state_tick
            if fake.state_bad or (bad_tick is not None and (self.now - bad_tick).total_seconds() <= self.I10_GRACE_S):
                continue  # INV-009: the host cannot read its record, says `bad-state` (Health fails), and Jen's own sweep restores at the deadline; its next tick after the file reads again does too
            failing = (
                fake.host_restore_fails
                or fake.hup_refused
                or ((fake.reload_ignored or fake.hup_ignored) and (state["restarts"] >= 1 or not fake.restart_ok))
            )
            retrying = getattr(fake, "last_failed_tick", None)
            retrying = (
                retrying is not None and (self.now - retrying).total_seconds() <= self.I10_GRACE_S
            )  # (the fault just ended: the next tick retries)
            if (failing or retrying) and state["last_error"] and not state["restored_at"]:
                continue
            self.fail(
                "I10",
                f"the Kea at {host} is still at investigation DEBUG {late:.0f} s after its deadline {due.isoformat()}; the host's state: {state}, host timer running: "
                f"{fake.timer_running and self.HOST_TIMER}",
            )

    def _new_life(self, entry):
        return {"host": entry_dkey(entry), "auto_restarts": 0, "auto_reloads": 0}

    def _i3(self, entries, kind):
        """The daemon step is bounded. What the AUTOMATIC operations (the sweep and the scheduler job) ask of one daemon during one entry's lifetime: at most
        ONE restore attempt (a failed one is two restart calls: the restart and the change set's rollback restart) and at most RELOAD_TRIES reloads - "Jen keeps trying every minute" is for a person to read, never a restart a minute. A person pressing Turn on
        or Turn off is not counted (each press is the person's act); a turn-on of a daemon that lists config-reload never restarts it (checked in `op_turn_on`)."""
        if kind != "ok":
            return
        for sid in [s for s in self._life if s not in entries]:
            del self._life[sid]
        for sid, entry in entries.items():
            life = self._life.setdefault(sid, self._new_life(entry))
            fake = self.physical.get(life["host"])
            if any(not ok for _op, _key, ok in self.writes):
                life["db_failed"] = (
                    True  # the bound is read from the STORED entry: an attempt the database did not record is not counted by the next one
                )
            if fake is None or life.get("db_failed") or self.op not in ("sweep", "sweep_full", "job"):
                continue
            restarts, reloads = self.automatic.get(
                life["host"], (0, 0)
            )  # the sweep's own, never a rider's of the same step
            life["auto_restarts"] += restarts
            life["auto_reloads"] += reloads
            if life["auto_restarts"] > 2:
                self.fail(
                    "I3",
                    f"server {sid} ({life['host']}): the sweep restarted the daemon {life['auto_restarts']}x for one entry (allowed 2: one restore attempt and, when it fails, the change set's rollback restart)",
                )
            if life["auto_reloads"] > inv.RELOAD_TRIES:
                self.fail(
                    "I3",
                    f"server {sid} ({life['host']}): the sweep asked for {life['auto_reloads']} config-reloads for one entry (allowed {inv.RELOAD_TRIES})",
                )


#: (Q284, GD) The share of kea-dhcp6 steps the counts and the pinned seeds of this file were taken at.
DEFAULT_V6_SHARE = 0.3
_ENV_V6_SHARE = Walk.V6_SHARE  # what `JEN_MODEL_V6_SHARE` asked for, read before any test changes the class attribute


def only_at_the_default_share():
    """A test that COUNTS walks (how many of N seeds go red with a rule taken away) or PINS one (seed 0 composes this sequence) is about the walks drawn at the default
    share of kea-dhcp6 steps: another share draws other walks, and such a test then says nothing about the product. It skips there, saying so; the walk itself
    (`TestTheWalk`) and every invariant run at any share."""
    if _ENV_V6_SHARE != DEFAULT_V6_SHARE:
        pytest.skip(
            f"counts or pins walks drawn at JEN_MODEL_V6_SHARE={DEFAULT_V6_SHARE}; this run is at {_ENV_V6_SHARE:g}, whose walks are other walks"
        )


@pytest.fixture
def walk_world(world, monkeypatch, tmp_path):
    return lambda seed, steps, **kw: Walk(seed, steps, world, tmp_path, monkeypatch, **kw)


def _seeds():
    if ONLY_SEED is not None:
        return [int(ONLY_SEED)]
    return list(range(SEEDS))


_WALK_CLOCK = {"seconds": 0.0, "seeds": 0}


class TestTheWalk:
    @pytest.mark.parametrize("seed", _seeds())
    def test_walk(self, seed, walk_world):
        started = time.monotonic()
        walk_world(seed, STEPS).run()
        _WALK_CLOCK["seconds"] += time.monotonic() - started
        _WALK_CLOCK["seeds"] += 1

    def test_the_walk_fits_its_budget(self):
        """CI runs 40 seeds x 400 steps and the budget is 60 s (drop steps before seeds if it grows): the elapsed time of the walks above, printed so a slow
        creep shows in the log. The assertion has a 2x margin for a slow runner and only applies to the default scale."""
        print(
            f"MODEL WALK: {_WALK_CLOCK['seeds']} seeds x {STEPS} steps in {_WALK_CLOCK['seconds']:.1f} s (budget 60 s)"
        )
        if _WALK_CLOCK["seeds"] == 40 and STEPS == 400:
            assert _WALK_CLOCK["seconds"] < 120, f"the walk took {_WALK_CLOCK['seconds']:.0f} s"

    #: Every public function of the service, and how the walk reaches it: an operation (`op_<name>` mentions it) or the reason it is reached only through another.
    COVERAGE = {
        "active": "op:views",
        "by_server": "op:views",
        "hand_text": "op:views",
        "banner_text": "through active(), which puts its sentence on every row (op:views, and the banner of every page)",
        "daemon_logger": "through observe, which every turn_on, turn_off and sweep calls",
        "observe": "through turn_on / turn_off / sweep",
        "observe_from": "through the damaged-record recovery (sweep while damaged)",
        "turn_on": "op:turn_on",
        "turn_off": "op:turn_off",
        "helper_gate": "through turn_on (the build check and the unresolved-session check before anything is written)",
        "host_session_refusal": "through helper_gate (turn_on), and op:log_output asks it through kea_log_trace.change_log_output (Q249)",
        "conflict_sentence": "through helper_gate and the sweep's host phase (op:sweep, the foreign_session fault)",
        "enabled": "through turn_on (the opt-in); tests/test_investigation_host.py::TestInvestigationLoggingIsOptIn",
        "kea_log_path": "through turn_on (the file the host verifies its restore from)",
        "host_log_path": "through kea_log_path and _arm_host (turn_on): the rule the helper applies to a log it reads",
        "blocking_removal": "op:views",
        "removal_refusal": "op:removal",
        "identity_guard": "through the config writer: op:identity (preflight_identity_change and mutate)",
        "endpoint_change_refusal": "the same engine as the writer's guard; driven by tests/test_investigation_logging.py::TestAnEndpointChangeKeepsTheServerIdentity",
        "file_write_refusal": "through kea_host.apply_config: op:file_write",
        "file_write_refusal_for": "through kea_host.apply_config for either daemon: op:file_write on a step that is kea-dhcp6's (Q283)",
        "restore_window": "through kea_api_config.apply: op:api_write (the host's restore landing between hash-get and set)",
        "restore_window_for": "through kea_api_config.apply for kea-dhcp6: op:api_write on a step that is kea-dhcp6's (Q283)",
        "forget": "op:forget",
        "marker_invalid_text": "through the sweep's full scan and the restore of a damaged marker",
        "by_hand_damaged": "op:views",
        "by_hand": "op:views",
        "by_hand_daemon": "op:views",
        "by_hand_running": "op:views",
        "record_banner": "op:views",
        "recovery_status": "op:views",
        "acknowledge_damaged": "op:acknowledge",
        "sweep": "op:sweep",
        "run_sweep_job": "op:job",
    }

    def test_every_public_function_of_the_service_is_reached_by_the_walk_or_says_how(self):
        import ast
        import inspect
        import pathlib

        tree = ast.parse((pathlib.Path(inv.__file__)).read_text(encoding="utf-8"))
        public = {n.name for n in tree.body if isinstance(n, ast.FunctionDef) and not n.name.startswith("_")}
        print(f"PUBLIC FUNCTIONS of investigation_logging.py ({len(public)}): {', '.join(sorted(public))}")
        missing = public - set(self.COVERAGE)
        assert not missing, (
            f"new public functions the walk does not know about - add an operation or say how it is reached: {sorted(missing)}"
        )
        stale = set(self.COVERAGE) - public
        assert not stale, f"coverage entries for functions that no longer exist: {sorted(stale)}"
        walk_source = inspect.getsource(Walk)
        for name, how in self.COVERAGE.items():
            if how.startswith("op:"):
                op = how[3:].split()[0]
                assert f"def op_{op}(" in walk_source, f"{name}: the walk has no operation {op!r}"
                body = inspect.getsource(getattr(Walk, f"op_{op}"))
                assert name in body or name in (
                    "hand_text",
                    "by_hand",
                    "by_hand_damaged",
                    "by_hand_daemon",
                    "by_hand_running",
                    "identity_guard",
                    "file_write_refusal",
                ), f"{name}: op_{op} does not call it"


class TestTheKeaHostKeepsTheDeadline:
    """I10 (v5.68.0-beta.29, Q165): a daemon the Kea host was armed for is never at investigation DEBUG more than 120 s past its deadline - with Jen alive, or not running at all.
    The mutation check is the first test: take the HostTimer actor away and the same walks go red."""

    STEPS = 400
    RED = []  # the seeds (of the first sixty) that went red without the timer, filled by the parametrised test below and read by the one after it

    @pytest.mark.parametrize("seed", range(60))
    def test_i10_is_red_when_the_hosts_timer_is_taken_away(self, seed, walk_world, monkeypatch):
        """The mutation check: with the HostTimer actor taken away (and Jen stopped a third of the way through) a walk either never has a session on or goes red on I10 and on nothing else."""
        monkeypatch.setattr(Walk, "HOST_TIMER", False)
        monkeypatch.setattr(
            Walk, "fault_foreign_session", lambda self: None
        )  # (a foreign session nothing restores would block every later turn-on: not what this check is about)
        try:
            walk_world(seed, self.STEPS, jen_dead_from=self.STEPS // 3).run()
        except InvariantViolated as red:
            assert "I10 violated" in str(red), "without the timer the walk may only break the deadline invariant"
            TestTheKeaHostKeepsTheDeadline.RED.append(seed)

    def test_without_the_timer_the_deadline_invariant_goes_red_often_enough_to_mean_something(self):
        """Of the first sixty seeds at least ten break I10 once the timer is gone (about a fifth do: the rest never get a session on, or Jen's own sweep happens to restore it in time)."""
        print(
            f"MODEL I10 MUTATION: {len(TestTheKeaHostKeepsTheDeadline.RED)} of 60 seeds red without the timer: {TestTheKeaHostKeepsTheDeadline.RED}"
        )
        assert len(TestTheKeaHostKeepsTheDeadline.RED) >= 10, TestTheKeaHostKeepsTheDeadline.RED

    @pytest.mark.parametrize("seed", range(24))
    def test_with_jen_stopped_after_a_third_of_the_walk_every_session_is_still_restored(self, seed, walk_world):
        walk_world(seed, self.STEPS, jen_dead_from=self.STEPS // 3).run()

    def test_the_grace_is_two_timer_periods_not_a_loophole(self):
        assert Walk.I10_GRACE_S == 120 and Walk.HOST_TIMER is True


class TestTheLogOutputChangeIsRefusedWhileASessionIsOpen:
    """I15 (Q249, INV-017): the Kea logging card never changes a logger's output while investigation logging is on or unresolved for that server, and never touches the stored record.
    The mutation check is the first test: take the refusal away and the same walks go red on I15."""

    STEPS = 300
    RED = []

    @pytest.mark.parametrize("seed", range(30))
    def test_i15_is_red_when_the_refusal_is_taken_away(self, seed, walk_world, monkeypatch):
        monkeypatch.setattr(_klt, "investigation_blocks_log_output", lambda server, cfg: False)
        monkeypatch.setattr(Walk, "LOG_OUTPUT_SHARE", 0.5)
        try:
            walk_world(seed, self.STEPS).run()
        except InvariantViolated as red:
            if "I15 violated" in str(red):
                TestTheLogOutputChangeIsRefusedWhileASessionIsOpen.RED.append(seed)

    def test_without_the_refusal_i15_goes_red_often_enough_to_mean_something(self):
        red = TestTheLogOutputChangeIsRefusedWhileASessionIsOpen.RED
        print(f"MODEL I15 MUTATION: {len(red)} of 30 seeds red without the refusal: {red}")
        assert len(red) >= 15, red

    @pytest.mark.parametrize("seed", range(12))
    def test_with_the_refusal_the_same_walks_are_green_at_ten_times_the_share(self, seed, walk_world, monkeypatch):
        monkeypatch.setattr(Walk, "LOG_OUTPUT_SHARE", 0.5)
        walk_world(seed, self.STEPS).run()

    def test_i16_is_red_when_a_turn_on_does_not_take_the_hold(self, walk_world, monkeypatch):
        """The mutation check of I16 (Q250): a `turn_on` that does not hold the logger is found by the first walk whose step changes a log output."""
        monkeypatch.setattr(inv, "turn_on", inv.turn_on.__wrapped__)
        monkeypatch.setattr(Walk, "LOG_OUTPUT_SHARE", 0.5)
        with pytest.raises(InvariantViolated, match="I16 violated"):
            walk_world(0, self.STEPS).run()

    I17_RED = []

    @pytest.mark.parametrize("seed", range(12))
    def test_i17_is_red_when_any_line_of_keas_shape_is_taken_for_the_proof(self, seed, walk_world, monkeypatch):
        """The mutation check of I17 (Q252, BL29): a proof that accepts any line of Kea's shape - whoever wrote it, whatever it carries - is found by the walk, whose
        stub writes the asked line only where the real daemon would and lets another writer add lines of Kea's shape to a file Kea cannot write."""
        monkeypatch.setattr(
            _klt,
            "_kea_wrote",
            lambda tail, value: any(isinstance(line, str) and _klt._KEA_LINE.fullmatch(line) for line in tail),
        )
        monkeypatch.setattr(Walk, "LOG_OUTPUT_SHARE", 0.5)
        try:
            walk_world(seed, self.STEPS).run()
        except InvariantViolated as red:
            if "I17 violated" in str(red):
                TestTheLogOutputChangeIsRefusedWhileASessionIsOpen.I17_RED.append(seed)

    def test_with_that_proof_i17_goes_red_often_enough_to_mean_something(self):
        red = TestTheLogOutputChangeIsRefusedWhileASessionIsOpen.I17_RED
        print(f"MODEL I17 MUTATION: {len(red)} of 12 seeds red with a proof that takes any line of Kea's shape: {red}")
        assert len(red) >= 4, red

    def test_a_session_refuses_the_change_and_the_record_is_what_it_was(self, world):
        server = world.servers[0]
        fake = world.daemons[1]
        entry = {"name": "kea-dhcp4", "severity": "INFO", "output-options": [{"output": "/var/log/kea/kea-dhcp4.log"}]}
        fake.file = _cfg([copy.deepcopy(entry)])
        fake.loaded = copy.deepcopy(fake.file)
        assert inv.turn_on(server, 5, actor="alice")["ok"]
        stored = world.store[inv.RECORD_KEY]
        writes = fake.writes
        out = _klt.change_log_output(server, "journal")
        assert (out["ok"], out["code"]) == (False, "investigation")
        assert out["lines"] == [_klt.investigation_sentence("kea-a")]
        assert fake.writes == writes and world.store[inv.RECORD_KEY] == stored
        # ... and once the session is over the same change goes through, and the record is still not its business
        assert inv.turn_off(server, actor="alice")["ok"]
        stored = world.store.get(inv.RECORD_KEY, "")
        out = _klt.change_log_output(server, "journal")
        assert (out["ok"], out["code"]) == (True, "ok"), out
        assert ed.describe_logger_output(fake.file)["choice"] == "journal"
        assert world.store.get(inv.RECORD_KEY, "") == stored


class TestLoggingIsNotTurnedOnOverATextAnOlderHelperMisreads:
    """I27 (Q291, CFG-027), on both daemons, with its mutation check."""

    REFUSED = {"dhcp4": 0, "dhcp6": 0}
    RED = []

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    @pytest.mark.parametrize("seed", range(6))
    def test_the_walk_is_green(self, seed, service, walk_world, monkeypatch):
        monkeypatch.setattr(Walk, "LETTER_SHARE", 0.5)
        monkeypatch.setattr(Walk, "V6_SHARE", 1.0 if service == "dhcp6" else 0)
        walk = walk_world(seed, STEPS)
        walk.run()
        self.REFUSED[service] += walk.letters

    def test_the_refusals_were_real(self):
        print(f"MODEL I27: refused for a letter {self.REFUSED}")
        assert min(self.REFUSED.values()) >= 5, self.REFUSED

    @pytest.mark.parametrize("seed", range(6))
    def test_i27_is_red_when_logging_s_own_write_is_let_through(self, seed, walk_world, monkeypatch):
        monkeypatch.setattr(Walk, "LETTER_SHARE", 0.5)
        monkeypatch.setattr(kea_host, "_text_an_older_helper_changes", lambda *a: None)
        try:
            walk_world(seed, STEPS).run()
        except InvariantViolated as red:
            assert "I27 violated" in str(red), str(red)[:400]
            self.RED.append(seed)

    def test_without_the_refusal_it_goes_red_often_enough_to_mean_something(self):
        assert len(self.RED) >= 4, self.RED


class TestTheApiWriteCannotLandOverTheHostsRestore:
    """Q212 (BB9 d): the second writer of a Kea configuration. `op_api_write` follows about one step in ten; its fault is the host's restore landing between Jen's `config-hash-get` and its `config-set`.
    Two defenses hold I10 and I11 - Jen stays out of the deadline's window (`restore_window`) and the host keeps verifying after a restore (build 19) - and the mutation check takes BOTH away."""

    OUTCOMES = {}
    RED = []

    @pytest.mark.parametrize("seed", range(24))
    def test_the_walk_with_api_writes_is_green_and_the_writes_are_both_refused_and_allowed(self, seed, walk_world):
        walk = walk_world(seed, STEPS)
        walk.run()
        for line in walk.log:
            if "api_write" in line and "code=" in line:
                code = line.split("code=")[1].split(" ")[0]
                TestTheApiWriteCannotLandOverTheHostsRestore.OUTCOMES[code] = (
                    TestTheApiWriteCannotLandOverTheHostsRestore.OUTCOMES.get(code, 0) + 1
                )

    def test_the_writes_were_real(self):
        outcomes = TestTheApiWriteCannotLandOverTheHostsRestore.OUTCOMES
        print(f"MODEL API WRITES over 24 seeds: {outcomes}")
        assert outcomes.get("ok", 0) >= 20, outcomes
        assert outcomes.get("guard", 0) + outcomes.get("investigation-on", 0) >= 5, outcomes

    @pytest.mark.parametrize("seed", range(120))
    def test_i10_is_red_without_the_deadline_defenses(self, seed, walk_world, monkeypatch):
        """The mutation check: no restore window and a host that does not keep verifying - an API write landing over the host's restore leaves DEBUG 55 past the deadline.

        120 seeds since Q288: two in them go red (seeds 80 and 109); over 400 seeds, 6 of 340 past the sixtieth did."""
        monkeypatch.setattr(
            Walk, "UNIT_SHARE", 0.0
        )  # (Q286) see `_mutated`: the floor is over walks without the unit faults
        monkeypatch.setattr(inv, "restore_window", lambda server, now=None: "")
        monkeypatch.setattr(
            FakeKea, "REVERIFY", False
        )  # the host that does not keep verifying (build 18): the fake's own switch, not a replaced method (Q216 BF1)
        monkeypatch.setattr(
            Walk, "STOP_SHARE", 0.0
        )  # (Q284) the count below is of the walks drawn before the operator stopped daemons: one landing in sixty
        monkeypatch.setattr(Walk, "API_WRITE_SHARE", 0.5)
        monkeypatch.setattr(
            Walk, "OTHER_SHARE", 0.0
        )  # (Q288) likewise: one fault is measured, not what happens to a session without this Jen
        monkeypatch.setattr(
            Walk, "EXTEND_SHARE", 0.0
        )  # (Q217) this check measures ONE fault; an extended session lives past the deadline the fault needs, so the extension is taken out of THESE walks (its own check follows the class below)
        monkeypatch.setattr(
            Walk, "V6_SHARE", 0.0
        )  # (Q283) and for the same reason the steps about kea-dhcp6 are taken out: the fault is one seed in sixty of the walk as it was, and that walk is the one measured
        try:
            walk_world(seed, STEPS).run()
        except InvariantViolated as red:
            assert "I10 violated" in str(red) or "I11 violated" in str(red), str(red)[:400]
            TestTheApiWriteCannotLandOverTheHostsRestore.RED.append(seed)

    def test_without_the_defenses_the_deadline_invariant_goes_red_at_least_once(self):
        print(
            f"MODEL API MUTATION: {len(TestTheApiWriteCannotLandOverTheHostsRestore.RED)} of 120 seeds red: {TestTheApiWriteCannotLandOverTheHostsRestore.RED}"
        )
        assert TestTheApiWriteCannotLandOverTheHostsRestore.RED, (
            "the walk never found the API write landing over the restore - its fault does not bite"
        )


class TestOnlyAReloadIsRecordedAsOne:
    """(Q291, the gate's H1; CFG-017) I25. The mutation checks: a reload named by its age, as 7.4.4 did before the gate ("the daemon's last commit is young enough"), and the reading of
    the Kea host taken for the reload whatever number it shows, and the reload named by its second alone, which another program's commit in that second has too."""

    COUNTS = {"asked": 0, "recorded": 0, "other": 0, "unsigned": 0}
    RED = {"any-commit": [], "asked-late": [], "its-second-only": [], "unsigned-is-signed": [], "turn-on-is-signed": []}
    TURN_ONS = []

    @pytest.mark.parametrize("seed", range(24))
    def test_the_walk_records_reloads_and_never_another_programs_commit(self, seed, walk_world, monkeypatch):
        monkeypatch.setattr(Walk, "API_ON_SHARE", 0.3)
        walk, noted = walk_world(seed, STEPS), []
        real = _api.note_the_reload
        monkeypatch.setattr(
            _api, "note_the_reload", lambda s, svc, made=None: noted.append(real(s, svc, made)) or noted[-1]
        )
        walk.run()
        for name, n in walk.recorded.items():
            self.COUNTS[name] += n
        self.TURN_ONS.append(len(noted) - walk.recorded["asked"])

    def test_both_were_real(self):
        print(f"MODEL RELOAD RECORDS over 24 seeds: {self.COUNTS}, after a turn-on over the API: {sum(self.TURN_ONS)}")
        assert self.COUNTS["recorded"] >= 40 and self.COUNTS["other"] >= 40, self.COUNTS
        assert self.COUNTS["unsigned"] >= 20, self.COUNTS
        assert sum(self.TURN_ONS) >= 20, self.TURN_ONS

    @pytest.mark.parametrize("seed", range(12))
    @pytest.mark.parametrize(
        "name", ["any-commit", "asked-late", "its-second-only", "unsigned-is-signed", "turn-on-is-signed"]
    )
    def test_i25_is_red_when_the_reload_is_not_named_by_the_one_who_made_it(self, name, seed, walk_world, monkeypatch):
        monkeypatch.setattr(Walk, "API_ON_SHARE", 0.3)
        if name == "unsigned-is-signed":
            # a commit the host says nobody can sign is taken for the reload all the same: Jen asks for the statistic it lacks, and writes the vouch
            whole = _api.note_the_reload

            def signed(server, service, made=None):
                if (made or {}).get("author") is False:
                    asked = f"subnet[1].total-{'addresses' if service == 'dhcp4' else 'nas'}"
                    made = {k: v for k, v in made.items() if k != "author"}
                    made["stat"] = {"name": asked, "time": _api._stat_time(server, service, asked)}
                return whole(server, service, made)

            monkeypatch.setattr(_api, "note_the_reload", signed)
        elif name == "turn-on-is-signed":
            # (E15) Jen names the commit after its own `config-reload`, as this release was first built: nobody else in between, or somebody, it is a vouch on a commit nobody signed
            asked_now = inv._reload_made

            def signed_by_jen(server):
                made = asked_now(server)
                if made is None:
                    return None
                asked = f"subnet[1].total-{'addresses' if inv._svc(server) == 'dhcp4' else 'nas'}"
                stat = {"name": asked, "time": _api._stat_time(inv._srv(server), inv._svc(server), asked)}
                return {"pid": made["pid"], "commit": made["commit"], "stat": stat}

            monkeypatch.setattr(inv, "_reload_made", signed_by_jen)
        elif name == "any-commit":
            # Kea's statistic is not asked: whatever time the reload has is taken for the daemon's own
            statistic, whole = _api._stat_time, _api.note_the_reload

            def unasked(server, service, made=None):
                monkeypatch.setattr(_api, "_stat_time", lambda *a: ((made or {}).get("stat") or {}).get("time"))
                try:
                    return whole(server, service, made)
                finally:
                    monkeypatch.setattr(_api, "_stat_time", statistic)

            monkeypatch.setattr(_api, "note_the_reload", unasked)
            monkeypatch.setattr(_api, "_same_commit", lambda record, status: status is not None)
        else:  # Jen names the commit from its own reading, whenever that is, as before the gate; or it keeps the maker's whole second and reads the rest of the name itself
            real = _api._host.read_config_proof

            def note(server, service, made=None, _real=_api.note_the_reload, name_of=name):
                answer = _api._host.read_config_proof(server, service, capture=False)
                monkeypatch.setattr(_api._host, "read_config_proof", lambda *a, **k: answer)
                asked = f"subnet[1].total-{'addresses' if service == 'dhcp4' else 'nas'}"
                stat = {"name": asked, "time": _api._stat_time(server, service, asked)}
                try:
                    if name_of == "its-second-only":
                        return _real(server, service, dict(made, stat=stat) if made else None)
                    return _real(
                        server, service, _api.reload_made(dict((answer[2] or {}).get("daemon") or {}, stat=stat))
                    )
                finally:
                    monkeypatch.setattr(_api._host, "read_config_proof", real)

            monkeypatch.setattr(_api, "note_the_reload", note)
        try:
            walk_world(seed, STEPS).run()
        except InvariantViolated as red:
            assert "I25 violated" in str(red), str(red)[:400]
            self.RED[name].append(seed)

    def test_it_goes_red_often_enough_to_mean_something(self):
        print(f"MODEL I25 MUTATIONS: { ({k: len(v) for k, v in self.RED.items()}) } of 12 seeds red")
        assert all(len(v) >= 6 for v in self.RED.values()), self.RED


class TestTurningLoggingOnNeverTakesAChangeOutOfAnApiDaemon:
    """Q214 (I14). Logging's own write stays on the file path and is followed by a reload of the file; on a server whose transport is the API the turn-on is asked the choke point's
    question first (`kea_host.investigation_writer(compare=True)`). The mutation check takes the question away."""

    OUTCOMES = {"on": 0, "refused": 0, "hand": 0, "refused_over_another_difference": []}
    OUTSIDE = {}
    BOXES = {}
    RED = []

    @pytest.mark.parametrize("seed", range(24))
    def test_the_walk_with_api_turn_ons_is_green(self, seed, walk_world, monkeypatch):
        monkeypatch.setattr(Walk, "API_ON_SHARE", 0.3)
        walk = walk_world(seed, STEPS)
        walk.run()
        out = TestTurningLoggingOnNeverTakesAChangeOutOfAnApiDaemon.OUTCOMES
        for line in walk.log:
            if "api_turn_on on" in line:
                out["on"] += "ok=True" in line
                out["refused"] += "refused_for_the_difference=True" in line
                out["hand"] += "hand_set=True" in line
                if "hand_set=False" in line and "refused_for_the_difference=True" in line:
                    out["refused_over_another_difference"].append((seed, line[:420]))

        for side, n in {
            **walk.outside,
            "between": walk.betweens,
            "an edit nobody loaded": walk.edits,
            "between, ended by the host": walk.between_host,
        }.items():
            self.OUTSIDE[side] = self.OUTSIDE.get(side, 0) + n
        for kind, n in walk.boxes.items():
            self.BOXES[kind] = self.BOXES.get(kind, 0) + n

    def test_the_turn_ons_were_real(self):
        out = TestTurningLoggingOnNeverTakesAChangeOutOfAnApiDaemon.OUTCOMES
        print(f"MODEL WHAT ONE SIDE HAS over 24 seeds: {self.OUTSIDE}")
        assert all(
            self.OUTSIDE[k] >= 5
            for k in ("daemon", "daemon, on record", "file", "file, on record", "between", "an edit nobody loaded")
        ), self.OUTSIDE
        print(f"MODEL THE BOX over 24 seeds: {self.BOXES}")
        assert self.BOXES.get("on", 0) >= 5 and self.BOXES.get("stale", 0) >= 5, self.BOXES
        print(f"MODEL API TURN-ONS over 24 seeds: {out}")
        assert out["on"] >= 20 and out["refused"] >= 20 and out["hand"] >= out["refused"], out

    @pytest.mark.parametrize("seed", range(24))
    def test_i14_is_red_when_the_question_is_not_asked(self, seed, walk_world, monkeypatch):
        monkeypatch.setattr(
            _api, "api_daemon_differs", lambda server, service, restore=False, must_answer=False, proved=None: ""
        )
        monkeypatch.setattr(Walk, "API_ON_SHARE", 0.3)
        try:
            walk_world(seed, STEPS).run()
        except InvariantViolated as red:
            assert "I14 violated" in str(red), str(red)[:400]
            TestTurningLoggingOnNeverTakesAChangeOutOfAnApiDaemon.RED.append(seed)

    def test_without_the_question_it_goes_red_often_enough_to_mean_something(self):
        red = TestTurningLoggingOnNeverTakesAChangeOutOfAnApiDaemon.RED
        print(f"MODEL I14 MUTATION: {len(red)} of 24 seeds red: {red}")
        assert len(red) >= 12, red

    ROW_RED = []

    @pytest.mark.parametrize("seed", range(24))
    def test_i14_is_red_when_the_newest_row_says_what_the_daemon_should_run(self, seed, walk_world, monkeypatch):
        """(Q291; reader B1) Up to 7.4.3: where the daemon runs the newest configuration on record, and that is the one a page of Jen's put there, nothing is compared."""
        monkeypatch.setattr(_api, "only_running", lambda *a: [])
        monkeypatch.setattr(Walk, "API_ON_SHARE", 0.3)
        try:
            walk_world(seed, STEPS).run()
        except InvariantViolated as red:
            # I26: the older question refuses, and the box it offers then names nothing
            assert "I14 violated" in str(red) or "I26 violated" in str(red), str(red)[:400]
            self.ROW_RED.append(seed)

    def test_with_the_newest_row_it_goes_red_often_enough_to_mean_something(self):
        print(f"MODEL I14 MUTATION (the newest row decides): {len(self.ROW_RED)} of 24 seeds red: {self.ROW_RED}")
        assert len(self.ROW_RED) >= 6, self.ROW_RED

    RULES_RED: dict = {"the-comparison-permits": [], "a-rule-by-type": [], "any-box": [], "no-row": []}

    @pytest.mark.parametrize("name", sorted(RULES_RED))
    @pytest.mark.parametrize("seed", range(16))
    def test_it_is_red_when_a_rule_of_the_comparison_or_of_its_box_is_taken_away(
        self, name, seed, walk_world, monkeypatch
    ):
        """(Q291, E26) R1: a comparison that sees nothing overrules the older questions. R2: a list is let through by its kind. R3: any ticked box is the right one; what it ended is in no audit row."""
        monkeypatch.setattr(Walk, "API_ON_SHARE", 0.3)
        if name == "the-comparison-permits":
            real = _api.file_proof

            def permits(server, service, **kw):
                proof, seen = real(server, service, **kw), kw.get("seen") or {}
                live = _api._get(server, service)[0]
                if "file" in seen and live is not None and not _api.only_running(server, service, seen["file"], live):
                    return {**proof, "how": "rendering"}
                return proof

            monkeypatch.setattr(_api, "file_proof", permits)
        elif name == "a-rule-by-type":
            real_absent = _only._Asked.absent
            monkeypatch.setattr(
                _only._Asked,
                "absent",
                lambda self, value, *a: None if isinstance(value, list) else real_absent(self, value, *a),
            )
            real_lists = _only._Asked.lists
            monkeypatch.setattr(
                _only._Asked,
                "lists",
                lambda self, running, said, *a: (
                    None if len(running) > len(said) else real_lists(self, running, said, *a)
                ),
            )
        elif name == "any-box":
            monkeypatch.setattr(_api, "ends_token", lambda *a: "one-token")
        else:
            monkeypatch.setattr(_api, "ends_audit", lambda places: "")
        try:
            walk_world(seed, STEPS).run()
        except InvariantViolated as red:
            assert "I14 violated" in str(red) or "I26 violated" in str(red), str(red)[:400]
            self.RULES_RED[name].append(seed)

    def test_each_rule_goes_red_often_enough_to_mean_something(self):
        only_at_the_default_share()
        print(f"MODEL I14/I26 MUTATIONS: { ({k: len(v) for k, v in self.RULES_RED.items()}) } of 16 seeds red")
        assert all(len(v) >= 3 for v in self.RULES_RED.values()), self.RULES_RED

    BETWEEN_RED = []

    @pytest.mark.parametrize("seed", range(24))
    def test_i14_is_red_when_the_last_question_before_the_reload_is_not_asked(self, seed, walk_world, monkeypatch):
        """(Q291, B1-7) The comparison is made and the reload is not asked again: another program's set in the SSH round trips between the two is ended, as up to 7.4.3."""
        monkeypatch.setattr(_api, "moved_since", lambda *a: "")
        monkeypatch.setattr(Walk, "API_ON_SHARE", 0.3)
        try:
            walk_world(seed, STEPS).run()
        except InvariantViolated as red:
            assert "I14 violated" in str(red), str(red)[:400]
            self.BETWEEN_RED.append(seed)

    def test_without_it_the_walk_goes_red_often_enough_to_mean_something(self):
        print(f"MODEL I14 MUTATION (no last question): {len(self.BETWEEN_RED)} of 24 seeds red: {self.BETWEEN_RED}")
        assert len(self.BETWEEN_RED) >= 6, self.BETWEEN_RED

    UNANSWERED = []

    @pytest.mark.parametrize("seed", range(24))
    def test_i14_is_red_when_a_silent_daemon_reads_as_no_difference(self, seed, walk_world, monkeypatch):
        """(Q236, AU3) The question itself is asked; only `must_answer` is taken away, which is the code of 7.1.0-beta.4. The fault `silent_gets` then lets a turn-on through."""
        real = _api.api_daemon_differs
        monkeypatch.setattr(
            _api,
            "api_daemon_differs",
            lambda server, service, restore=False, must_answer=False, proved=None, **_kw: real(
                server, service, restore=restore
            ),
        )
        monkeypatch.setattr(Walk, "API_ON_SHARE", 0.3)
        monkeypatch.setattr(
            Walk, "UNIT_SHARE", 0.0
        )  # (Q286) see `_mutated`: the floor is over walks without the unit faults
        try:
            walk_world(seed, STEPS).run()
        except InvariantViolated as red:
            assert "I14 violated" in str(red), str(red)[:400]
            TestTurningLoggingOnNeverTakesAChangeOutOfAnApiDaemon.UNANSWERED.append(seed)

    UNSHOWN, UNSHOWN_RED = {}, {"never-asked": [], "a-file-with-a-value": [], "mtime-alone": [], "any-start": []}

    @pytest.mark.parametrize("seed", range(24))
    def test_the_walk_over_values_kea_does_not_show_is_green(self, seed, walk_world, monkeypatch):
        monkeypatch.setattr(Walk, "API_ON_SHARE", 0.3)
        walk = walk_world(seed, STEPS)
        walk.run()
        for name, n in walk.unshown.items():
            self.UNSHOWN[name] = self.UNSHOWN.get(name, 0) + n

    def test_those_turn_ons_were_real(self):
        """And a turn-on whose witness knows is never refused for want of one, and a file that was put back is recorded as loaded."""
        only_at_the_default_share()
        print(f"MODEL VALUES KEA DOES NOT SHOW over 24 seeds: {self.UNSHOWN}")
        assert all(
            self.UNSHOWN[k] >= 5 for k in ("none", "held", "older", "known", "same-second", "edited-after", "put-back")
        ), self.UNSHOWN
        assert self.UNSHOWN["known-refused"] == 0, self.UNSHOWN

    @pytest.mark.parametrize(
        "name,seed",  # "any-start" is about one of the six layouts, so it gets twice the walks
        [
            (name, seed)
            for name, seeds in (
                ("never-asked", 12),
                ("a-file-with-a-value", 12),
                ("mtime-alone", 12),
                ("any-start", 24),
            )
            for seed in range(seeds)
        ],
    )
    def test_i14_is_red_when_the_reload_is_let_go_over_a_value_nobody_knows(self, name, seed, walk_world, monkeypatch):
        monkeypatch.setattr(Walk, "API_ON_SHARE", 0.3)
        if name == "never-asked":  # 7.4.3
            monkeypatch.setattr(_api, "reload_refusal", lambda *a: "")
        elif (
            name == "a-file-with-a-value"
        ):  # 7.4.4 as reader A4 found it: every place where the FILE has a value is passed
            real = _api.reload_refusal
            monkeypatch.setattr(
                _api,
                "reload_refusal",
                lambda *a: "" if _api.RELOAD_HELD.format(**_api.TURNING_ON) in real(*a) else real(*a),
            )
        elif name == "any-start":  # a file of the second Kea started is Kea's, whichever came first
            monkeypatch.setattr(_api, "_started_after_the_file", lambda times: bool((times or {}).get("started_ns")))
        else:  # the file's `mtime` alone, which a copy sets back
            monkeypatch.setattr(_api, "_came_to_be", lambda times: _api._int_or_none((times or {}).get("mtime")))
        try:
            walk_world(seed, STEPS).run()
        except InvariantViolated as red:
            assert "I14 violated" in str(red), str(red)[:400]
            self.UNSHOWN_RED[name].append(seed)

    def test_each_of_them_goes_red_often_enough_to_mean_something(self):
        only_at_the_default_share()
        print(
            f"MODEL I14 MUTATIONS (values not shown): { ({k: len(v) for k, v in self.UNSHOWN_RED.items()}) } of 12 seeds red (24 for any-start)"
        )
        assert all(len(v) >= 3 for v in self.UNSHOWN_RED.values()), self.UNSHOWN_RED

    def test_without_must_answer_the_walk_finds_the_silent_daemon(self):
        only_at_the_default_share()
        red = TestTurningLoggingOnNeverTakesAChangeOutOfAnApiDaemon.UNANSWERED
        print(f"MODEL I14 MUTATION (must_answer): {len(red)} of 24 seeds red: {red}")
        assert red, "no walk of the 24 reached a turn-on over a daemon whose config-get is silent"


class TestAnExtendedSessionKeepsTheFirstMarkerHarmlessly:
    """Q217 (AB-n), the cell nobody had built: a live session's deadline is extended and the extension's file write leaves the marker of the FIRST deadline in the file (`op_extend`, the fault
    `first_marker_left_behind`). I12 judges the session by the host's state (armed for the longer deadline, not restored, the logger at DEBUG 55 until THAT deadline) and I10 asks that it is
    restored at the longer one. The walk found nothing at 500 seeds; this check says the operation RUNS, so a walk that stops drawing it is not read as green."""

    RAN = []

    @pytest.mark.parametrize("seed", range(40))
    def test_the_walk_with_extensions_is_green(self, seed, walk_world, monkeypatch):
        monkeypatch.setattr(Walk, "EXTEND_SHARE", 0.3)
        walk = walk_world(seed, STEPS)
        walk.run()
        TestAnExtendedSessionKeepsTheFirstMarkerHarmlessly.RAN.append(
            (
                sum("extend: turn_on" in line and "ok=True" in line for line in walk.log),
                sum("kept the marker of the first deadline" in line for line in walk.log),
            )
        )

    def test_the_extension_and_its_fault_were_real(self):
        ran = TestAnExtendedSessionKeepsTheFirstMarkerHarmlessly.RAN
        print(
            f"MODEL EXTENSIONS over {len(ran)} seeds: extended={sum(r[0] for r in ran)} stale markers left={sum(r[1] for r in ran)}"
        )
        assert sum(r[0] for r in ran) >= 10 and sum(r[1] for r in ran) >= 10, ran


def _build19_reverify(self, st):
    """The helper's re-verify as BUILD 19 had it: ANY investigation marker in the file or in the running daemon after a restore is a stray to put back. Presence is not identity (Q216 BF1)."""
    if not self.reverify:
        return None
    due = ed._parse_until(st["until"])
    if due is None or self_now() > due + self.REVERIFY_WINDOW:
        return None
    entry = helper()._logger_entry(self.file)
    context = (entry or {}).get("user-context")
    carried = isinstance(context, dict) and "jen-investigation" in context
    if not carried:
        carried = self._at_debug()
    if not carried:
        return None
    st.update(restored_at=None, how=None, evidence=None)
    st["re_restores"] = int(st.get("re_restores") or 0) + 1
    return self.host_restore()


def self_now():
    return inv._now()


class TestTheWalkFindsTheBuild19Race:
    """Q216 BF1: the walk composes the sequence System boundaries test_19 found on v7.0.0-beta.1 - a session turned off, a NEW one turned on inside the finished session's re-verify window, the
    host's timer firing between Jen's file write and Jen's arm (`op_turn_on_again_inside_the_window`, the fault `tick_between_write_and_arm`) - and I12 is what goes red when the re-verify is
    build 19's. The mutation check: put build 19's rule back and the window operation, raised to one step in two, must break I12 (and nothing the invariants do not name)."""

    RED = []

    @pytest.mark.parametrize("seed", range(40))
    def test_i12_is_red_when_the_reverify_takes_any_marker(self, seed, walk_world, monkeypatch):
        monkeypatch.setattr(FakeKea, "_reverify", _build19_reverify)
        monkeypatch.setattr(Walk, "WINDOW_SHARE", 0.5)
        try:
            walk_world(seed, STEPS).run()
        except InvariantViolated as red:
            assert "I12 violated" in str(red), str(red)[:600]
            TestTheWalkFindsTheBuild19Race.RED.append(seed)

    def test_it_goes_red_often_enough_to_mean_something(self):
        print(
            f"MODEL I12 MUTATION: {len(TestTheWalkFindsTheBuild19Race.RED)} of 40 seeds red: {TestTheWalkFindsTheBuild19Race.RED}"
        )
        assert len(TestTheWalkFindsTheBuild19Race.RED) >= 10, TestTheWalkFindsTheBuild19Race.RED

    @pytest.mark.parametrize("seed", range(24))
    def test_with_build_20_the_same_walks_are_green(self, seed, walk_world, monkeypatch):
        monkeypatch.setattr(Walk, "WINDOW_SHARE", 0.5)
        walk_world(seed, STEPS).run()


class TestTheStoreFaultBites:
    """Q216 AA11: the walk's `store_unreadable` fault (a revision store that cannot be READ for one API write) goes red when `pending()` answers None for it - the old behavior."""

    RED = []

    @pytest.mark.parametrize("seed", range(24))
    def test_i13_is_red_when_an_unreadable_store_reads_as_nothing_pending(self, seed, walk_world, monkeypatch):
        from tests import _kea_api_world as api_world

        def old_pending(self, server_id, service):
            rows = [r for r in self._of(server_id, service) if r["source"] == "pending"]
            return copy.deepcopy(rows[-1]) if rows else None

        monkeypatch.setattr(api_world.Store, "pending", old_pending)
        monkeypatch.setattr(Walk, "API_WRITE_SHARE", 0.6)
        try:
            walk_world(seed, STEPS).run()
        except InvariantViolated as red:
            assert "I13 violated" in str(red), str(red)[:500]
            TestTheStoreFaultBites.RED.append(seed)

    def test_it_goes_red_at_least_once(self):
        print(f"MODEL I13 MUTATION: {len(TestTheStoreFaultBites.RED)} of 24 seeds red: {TestTheStoreFaultBites.RED}")
        assert TestTheStoreFaultBites.RED


def _restore_that_leaves_an_empty_list(real):
    """`kea_config_edit.clear_investigation_logging` as 7.3.2 had it for kea-dhcp4: a `loggers` list the restore emptied stays in the file as `[]`."""

    def clear(cfg, now=None, service="dhcp4"):
        new, code = real(cfg, now, service=service)
        section = SECTION[service]
        if code == "ok" and "loggers" in (cfg.get(section) or {}) and "loggers" not in (new.get(section) or {}):
            new[section]["loggers"] = []
        return new, code

    return clear


class TestKeaDhcp6BesideKeaDhcp4:
    """Q283: every host of the walk runs kea-dhcp6 beside kea-dhcp4 - its own file, logger, control socket, faults and host record, and ONE host timer for both records - and
    about three steps in ten are kea-dhcp6's (`Walk.V6_SHARE`, its own random source). The invariants that were kea-dhcp4's are asked of each daemon (I1, I3, I7, I8, I10,
    I11, I12 and I14 are keyed by the daemon), and five are new:

      I18  Kea is never handed a file it does not take: no restore leaves `"loggers": []`, which kea-dhcp4 and kea-dhcp6 both refuse to load
      I19  kea-dhcp6 is never turned on with Jen's IPv6 switch off, and nothing is written; a session that exists is still shown under its own server and daemon
      I20  one SERVER at a time: a turn-on never succeeds while another server has an entry (both daemons of one server may be on)
      I21  an operation on one daemon never changes the other daemon of the host - not its file, not what it runs, not the host's record of it - and no call for one
           daemon carries the other's file or section
      I22  what an entry says of the Kea host is that daemon's own record, never the other daemon's

    Each has its mutation check below: the rule is taken away and the same walks must go red on that invariant."""

    SEEDS = 16
    RAN: list = []
    RED: dict = {}

    @pytest.mark.parametrize("seed", range(SEEDS))
    def test_with_no_step_about_kea_dhcp6_nothing_of_kea_dhcp6_is_touched(self, seed, walk_world, monkeypatch):
        """`V6_SHARE` 0 is the walk as it was before this Q (its step log was compared line for line with the walk of 7.4.0-beta.3 for twelve seeds when this was written):
        Jen's IPv6 switch is never set and no kea-dhcp6 is asked, read, written or armed, by Jen or by the host's timer."""
        monkeypatch.setattr(Walk, "V6_SHARE", 0.0)
        walk = walk_world(seed, STEPS)
        walk.run()
        assert "ipv6_enabled" not in walk.world.store
        for host in HOSTS6:
            fake = walk.physical[host]
            assert not fake.calls and not fake.writes and fake.helper_state is None, (host, fake.calls[:5])
            assert fake.file == walk.original[host] and fake.loaded == walk.original[host]

    @pytest.mark.parametrize("seed", range(24))
    def test_the_walk_with_half_its_steps_about_kea_dhcp6_is_green(self, seed, walk_world, monkeypatch):
        monkeypatch.setattr(Walk, "V6_SHARE", 0.5)
        walk = walk_world(seed, STEPS)
        walk.run()
        log = walk.log
        TestKeaDhcp6BesideKeaDhcp4.RAN.append(
            {
                "on6": sum("turn_on " in x and ":dhcp6 " in x and "ok=True" in x for x in log),
                "off6": sum("turn_off " in x and ":dhcp6 " in x and "ok=True" in x for x in log),
                "host6": sum("host timer on " in x and V6 + " fired" in x and "ok=True" in x for x in log),
                "both": walk.both_on,
                "refused6": sum("file_write" in x and ":dhcp6:" in x and "code=investigation-on" in x for x in log),
                "written6": sum("file_write" in x and ":dhcp6:" in x and "code=ok" in x for x in log),
                "api6": sum("api_write" in x and ":dhcp6:" in x and "code=ok" in x for x in log),
                "api_on6": sum("api_turn_on on " in x and ":dhcp6 " in x and "ok=True" in x for x in log),
                "api_refused6": sum(
                    "api_turn_on on " in x and ":dhcp6 " in x and "refused_for_the_difference=True" in x for x in log
                ),
                "ipv6_off": sum("needs IPv6 switched on" in x for x in log),
            }
        )

    def test_the_steps_about_kea_dhcp6_were_real(self):
        """A walk that stopped drawing kea-dhcp6 would read as green: over the 24 walks above kea-dhcp6 was turned on and off, restored by the host's timer, on together
        with kea-dhcp4 of the same host, refused and allowed a file write, written over its own API, turned on over the API transport and refused there (I14 for both
        transports of kea-dhcp6), and refused with the IPv6 switch off."""
        ran = TestKeaDhcp6BesideKeaDhcp4.RAN
        total = {k: sum(r[k] for r in ran) for k in (ran[0] if ran else {})}
        print(f"MODEL KEA-DHCP6 over {len(ran)} seeds at half the steps: {total}")
        assert len(ran) == 24
        floors = {
            "on6": 150,
            "off6": 40,
            "host6": 60,
            "both": 150,
            "refused6": 20,
            "written6": 60,
            "api6": 30,
            "api_on6": 5,
            "api_refused6": 5,
            "ipv6_off": 20,
        }
        assert all(total[k] >= floor for k, floor in floors.items()), (total, floors)

    def _mutated(self, name, seed, walk_world, monkeypatch, mutate):
        # (Q286) the floors below were set over walks without the unit faults; a check of another rule does not draw them
        monkeypatch.setattr(Walk, "UNIT_SHARE", 0.0)
        walk = walk_world(seed, STEPS)
        mutate(walk)
        try:
            walk.run()
        except InvariantViolated as red:
            TestKeaDhcp6BesideKeaDhcp4.RED.setdefault(name, []).append((seed, str(red).strip().split(" ")[0]))

    @pytest.mark.parametrize("seed", range(SEEDS))
    def test_i18_is_red_when_a_restore_leaves_an_empty_loggers_list(self, seed, walk_world, monkeypatch):
        """The defect of 7.3.2 put back: Jen's own file-writing restore of a kea-dhcp4 file that had no `loggers` key left `"loggers": []`."""
        monkeypatch.setattr(
            ed, "clear_investigation_logging", _restore_that_leaves_an_empty_list(ed.clear_investigation_logging)
        )
        self._mutated("I18", seed, walk_world, monkeypatch, lambda walk: None)

    @pytest.mark.parametrize(
        "seed", range(2 * SEEDS)
    )  # (a turn-on for kea-dhcp6 with IPv6 off is rare: 2 of the first 16 seeds reach one)
    def test_i19_is_red_when_the_ipv6_switch_is_not_asked(self, seed, walk_world, monkeypatch):
        monkeypatch.setattr(inv, "_ipv6_on", lambda: True)
        self._mutated("I19", seed, walk_world, monkeypatch, lambda walk: None)

    @pytest.mark.parametrize("seed", range(SEEDS))
    def test_i20_is_red_when_another_servers_session_does_not_refuse_a_turn_on(self, seed, walk_world, monkeypatch):
        monkeypatch.setattr(inv, "_on_elsewhere", lambda record, server: [])
        self._mutated("I20", seed, walk_world, monkeypatch, lambda walk: None)

    @pytest.mark.parametrize("seed", range(SEEDS))
    def test_i21_is_red_when_turning_one_daemon_off_disarms_the_host_for_kea_dhcp4(self, seed, walk_world, monkeypatch):
        self._mutated(
            "I21 (disarm)",
            seed,
            walk_world,
            monkeypatch,
            lambda walk: monkeypatch.setattr(
                kea_host, "investigation_disarm", lambda server, service="dhcp4": walk._host_disarm(server, "dhcp4")
            ),
        )

    @pytest.mark.parametrize("seed", range(SEEDS))
    def test_i21_is_red_when_both_daemons_are_written_to_kea_dhcp4s_file(self, seed, walk_world, monkeypatch):
        self._mutated(
            "I21 (path)",
            seed,
            walk_world,
            monkeypatch,
            lambda walk: monkeypatch.setattr(kea_host, "_conf_path", lambda server, service: DEFAULT_CONF),
        )

    @pytest.mark.parametrize("seed", range(SEEDS))
    def test_i22_is_red_when_kea_dhcp4s_host_record_is_read_for_kea_dhcp6(self, seed, walk_world, monkeypatch):
        self._mutated(
            "I22",
            seed,
            walk_world,
            monkeypatch,
            lambda walk: monkeypatch.setattr(
                kea_host, "investigation_status", lambda server, service="dhcp4": walk._host_status(server, "dhcp4")
            ),
        )

    def test_each_rule_taken_away_goes_red_on_its_own_invariant_often_enough_to_mean_something(self):
        only_at_the_default_share()
        red = TestKeaDhcp6BesideKeaDhcp4.RED
        floors = {"I18": 8, "I19": 3, "I20": 10, "I21 (disarm)": 4, "I21 (path)": 12, "I22": 5}
        for name, floor in floors.items():
            seeds = red.get(name, [])
            own = [seed for seed, which in seeds if which == name.split(" ")[0]]
            print(
                f"MODEL {name} MUTATION: {len(own)} of {self.SEEDS * (1 + (name == 'I19'))} seeds red on {name.split(' ')[0]}: {own}; red on another invariant: {[x for x in seeds if x[1] != name.split(' ')[0]]}"
            )
            assert len(own) >= floor, (name, seeds)
        # the rules whose absence can break nothing but their own invariant
        for name in ("I18", "I19", "I20", "I21 (path)"):
            assert all(which == name.split(" ")[0] for _seed, which in red.get(name, [])), (name, red.get(name))


class TestSeedsThatCaughtARealDefect:
    """A seed that failed during development stays as a fixed regression (Q163 self-check c). Under the harness as shipped these four are the walks that go red
    when the fix of a defect the walk found is taken out again (the mutation check): 13 and 165 when the restore's one restart is unbounded, 24 and 98 when
    an entry is acted on through whichever server now has its id. 98 and 165 lie outside the 40 seeds CI runs, which is why they are named here."""

    @pytest.mark.parametrize("seed", [13, 24, 98, 165, 280])
    def test_the_walk_that_found_it_stays_green(self, seed, walk_world):
        walk_world(seed, STEPS).run()

    @pytest.mark.parametrize("seed", [13, 24, 98, 165, 280])
    def test_and_stays_green_as_the_walk_it_was_when_it_was_found(self, seed, walk_world, monkeypatch):
        """(Q283) Since kea-dhcp6 joined the walk a seed draws other steps; with no step about kea-dhcp6 it is the walk that found the defect."""
        monkeypatch.setattr(Walk, "V6_SHARE", 0.0)
        walk_world(seed, STEPS).run()


# ── the Explain walk (E1): the log evidence of ONE request is one coherent snapshot, however the configuration moves under it ─────────────────────


def _log_head(ts, level, msg_id, mac, cid, tid):
    return f"2026-10-04 {ts} {level:<5} [kea-dhcp4.test/1.1] {msg_id} [hwtype=1 {mac}], cid=[{cid}], tid={tid}"


def _exchange_lines(mac, host, complete=True, stale=False):
    """One client's exchange as host `host`'s log shows it. Everything that names the host - the class list, the packet dump's hostname, the client id, the
    tid - carries it, so a view assembled from two servers' lines is visible in the view itself."""
    n = host.rsplit(".", 1)[-1]
    tid, cid = f"0x{int(n):x}", f"01:aa:bb:cc:dd:{int(n):02x}"
    at = "10:00:00.110" if not stale else "09:00:00.110"
    lines = [
        _log_head(at, "INFO", "DHCP4_PACKET_RECEIVED", mac, cid, tid)
        + ": DHCPREQUEST (type 3) received from 0.0.0.0 to 255.255.255.255"
    ]
    if complete:
        lines.append(
            _log_head(at, "DEBUG", "DHCP4_CLASSES_ASSIGNED", mac, cid, tid)
            + f": client packet has been assigned on DHCPREQUEST message to the following classes: ALL, SRV-{host}"
        )
        lines += [
            _log_head(at, "DEBUG", "DHCP4_QUERY_DATA", mac, cid, tid)
            + ", packet details: local_address=10.1.0.218:67,",
            "msg_type=DHCPREQUEST (3), trans_id=0x1,",
            "options:",
            f'  type=012, len={len(host) + 5:03d}: "host-{host}" (string)',
        ]
    return lines, tid, cid


class ExplainWalk:
    """A seeded walk over `explain_context.read_log`: servers come, go and move between hosts; each host's log answers well, fails in one of four ways, or hangs
    past the budget; and the configuration is RELOADED (new dicts, same ids, possibly different hosts or names) from inside a tail - while `read_log` is in the
    middle of its request. After every request, E1: the view's server, its class list, its packet hostname, its client id and its tid all come from ONE host and
    that host is the one the SNAPSHOT of the request named for that server id; every server whose read failed or hung is named, and no healthy one is."""

    MAC = "aa:bb:cc:dd:ee:01"

    def __init__(self, seed, steps, monkeypatch):
        import threading

        self.seed, self.steps = seed, steps
        self.rng = random.Random(seed)
        self.log: list[str] = []
        self.gate = threading.Event()
        self.lock = threading.Lock()
        self.inflight = 0
        self.mode: dict = {}
        self.reload_plan = None
        self.step_no = 0
        self.gen = 0
        self._build(monkeypatch)

    def _build(self, monkeypatch):
        from jen.services import log_tail

        ctx.clear_log_cache()
        log_tail.clear()
        monkeypatch.setattr(ctx, "EVIDENCE_BUDGET_S", 0.3)
        monkeypatch.setattr(ctx, "HA_PROBE_BUDGET_S", 0.2)
        monkeypatch.setattr(ctx, "_clock_offset_s", lambda server: None)
        monkeypatch.setattr("jen.services.config_revisions.latest", lambda server_id, service: None)
        monkeypatch.setattr("jen.services.kea_host.tail_log", self._tail)
        # Q175: Explain asks `log_tail.path_for` where each server's log is, which reads the server's config file. The walk models the LOG's reads (its answers, silences and
        # reloads); a config read that fails is the configured path - the same file the walk's tail answers for - so the read is stubbed, never a real SSH attempt
        monkeypatch.setattr(log_tail, "_read_server_config", lambda server: None)
        monkeypatch.setattr("jen.services.kea_ha.ha_status", self._ha)
        # (Q291) the budget is counted in READS, not in seconds of the machine: what `read_log` takes for the time stands still until every read and probe that does answer has answered, so only a host
        # that hangs can run out of it. With seconds alone a loaded machine, where a pool thread did not run for 0.3 s, read as "a server that answered is named as failed" (v7.4.3 too, budget 0.02 s)
        self.answering, self.stood_still = [], 0.0
        monkeypatch.setattr(ctx, "time", types.SimpleNamespace(monotonic=self._clock))
        self.hosts = [f"10.0.0.{n}" for n in range(1, 7)]
        count = self.rng.randint(1, 4)
        chosen = self.rng.sample(self.hosts, count)
        self.servers = [self._server(i + 1, h) for i, h in enumerate(chosen)]
        monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(s) for s in self.servers])
        self.monkeypatch = monkeypatch
        real_pool = ctx._pool

        def pool(ssh_servers=0):
            # the first thing `read_log` does AFTER it took its snapshot of the configuration is hand the tails to the pool - on the request's own thread, so a reload
            # here is exactly "the configuration changed in the middle of a request", deterministically (a reload from a pool thread races the code that reads it)
            if self.reload_plan == "pool":
                self.reload_plan = None
                self._reload()
            return types.SimpleNamespace(submit=lambda fn, server: self._submit(real_pool(ssh_servers), fn, server))

        monkeypatch.setattr(ctx, "_pool", pool)

    def _submit(self, pool, fn, server):
        future = pool.submit(fn, server)
        if fn is ctx._serves_clients or self.mode.get(server.get("ssh_host"), "ok") != "hang":
            self.answering.append(future)
        return future

    def _clock(self):
        before = time.monotonic()
        concurrent.futures.wait(self.answering, timeout=60)
        self.stood_still += time.monotonic() - before
        return time.monotonic() - self.stood_still

    def _server(self, sid, host):
        self.gen += 1
        return {"id": sid, "name": f"kea-{sid}-g{self.gen}", "ssh_host": host}

    def _ha(self, server):
        pick = self.rng.random()
        if pick < 0.3:
            return None
        return {
            "local": {"role": "primary", "scopes": ["server1"] if pick < 0.6 else [], "state": "hot-standby"},
            "remote": {},
        }

    def _reload(self):
        """Replace the loaded configuration - a new list of new dicts, ids kept, hosts and names possibly changed, a server possibly gone or added."""
        current = [dict(s) for s in extensions.KEA_SERVERS]
        kind = self.rng.choice(["rebuild", "move", "rename", "drop", "add"])
        if kind == "move" and current:
            s = self.rng.choice(current)
            free = [h for h in self.hosts if h not in {x["ssh_host"] for x in current}]
            if free:
                s["ssh_host"] = self.rng.choice(free)
        elif kind == "rename" and current:
            self.rng.choice(current)["name"] += "-renamed"
        elif kind == "drop" and len(current) > 1:
            current.pop(self.rng.randrange(len(current)))
        elif kind == "add":
            free = [h for h in self.hosts if h not in {x["ssh_host"] for x in current}]
            if free:
                current.append(self._server(max([s["id"] for s in current] + [0]) + 1, free[0]))
        self.say(f"  RELOAD ({kind}) while the request is in flight: {[(s['id'], s['ssh_host']) for s in current]}")
        extensions.KEA_SERVERS = current

    def _tail(self, server, path, lines, timeout=None, helper_only=False):
        with self.lock:
            self.inflight += 1
            plan = self.reload_plan == "tail"
            if plan:
                self.reload_plan = None
        try:
            if plan:
                self._reload()
            host = server.get("ssh_host")
            mode = self.mode.get(host, "ok")
            if mode == "hang":
                self.gate.wait(10)
                return {"ok": False, "code": "error", "detail": "released"}
            if mode == "ok":
                body, _tid, _cid = self._lines(host, complete=self.complete.get(host, True))
                return {"ok": True, "code": "ok", "lines": body}
            if mode == "no-exchange":
                return {"ok": True, "code": "ok", "lines": []}
            if mode == "no-helper":
                return {"ok": False, "code": "no-helper", "detail": "not installed"}
            if mode == "missing":
                return {"ok": False, "code": "missing", "detail": "no log"}
            if mode == "transport":
                return {"ok": False, "code": "error", "detail": "ssh refused", "transport": True}
            return {"ok": False, "code": "error", "detail": "read failed"}
        finally:
            with self.lock:
                self.inflight -= 1

    def say(self, text):
        self.log.append(f"[{self.step_no:3d}] {text}")

    def fail(self, name, detail):
        raise InvariantViolated(
            f"\n{name} violated at step {self.step_no} (explain seed {self.seed}): {detail}\n"
            f"reproduce: JEN_MODEL_SEED={self.seed} pytest --noconftest tests/test_investigation_model.py -q -k explain\n--- log ---\n"
            + "\n".join(self.log[-40:])
        )

    def run(self):
        for n in range(self.steps):
            self.step_no = n
            ctx.clear_log_cache()
            from jen.services import log_tail

            log_tail.clear()
            self.gate.clear()
            self.answering = []
            snap = {s["id"]: dict(s) for s in extensions.KEA_SERVERS}
            self.mode = {}
            self.complete = {}
            for host in self.hosts:
                roll = self.rng.random()
                self.mode[host] = (
                    "ok"
                    if roll < 0.55
                    else "no-exchange"
                    if roll < 0.65
                    else "error"
                    if roll < 0.75
                    else "no-helper"
                    if roll < 0.82
                    else "missing"
                    if roll < 0.9
                    else "transport"
                    if roll < 0.99
                    else "hang"
                )
                self.complete[host] = self.rng.random() < 0.8
            self.reload_plan = self.rng.choice([None, "pool", "pool", "tail"])
            self.say(
                f"request: {sorted((i, s['ssh_host'], self.mode[s['ssh_host']]) for i, s in snap.items())} reload_planned={self.reload_plan}"
            )
            view = self._ask()
            self.gate.set()
            deadline = time.monotonic() + 5
            while self.inflight and time.monotonic() < deadline:
                time.sleep(0.002)
            self._e1(view, snap)

    def _e1(self, view, snap):
        by_host = {s["ssh_host"]: s for s in snap.values()}
        failed = {
            s["name"]
            for s in snap.values()
            if self.mode[s["ssh_host"]] in ("error", "no-helper", "missing", "transport")
        }
        slow = {s["name"] for s in snap.values() if self.mode[s["ssh_host"]] == "hang"}
        named_failed = {f["server"] for f in view.get("read_failures", [])}
        named_slow = set(view.get("not_checked", []))
        if not failed <= named_failed:
            self.fail(
                "E1", f"servers whose read failed are not named: missing {sorted(failed - named_failed)}; view {view}"
            )
        if not slow <= named_slow:
            self.fail(
                "E1",
                f"servers that did not answer in time are not named: missing {sorted(slow - named_slow)}; view {view}",
            )
        healthy = {s["name"] for s in snap.values() if self.mode[s["ssh_host"]] in ("ok", "no-exchange")}
        if (named_failed | named_slow) & healthy:
            self.fail(
                "E1", f"a server that answered is named as failed: {sorted((named_failed | named_slow) & healthy)}"
            )
        tx = view.get("transaction")
        if not tx:
            return
        server = view.get("server") or {}
        mine = snap.get(server.get("id"))
        if mine is None:
            self.fail("E1", f"the view names server {server} which the request's snapshot does not have")
        host = mine["ssh_host"]
        if server.get("name") != mine["name"]:
            self.fail(
                "E1",
                f"the view names {server.get('name')!r}; the snapshot's name for server {server['id']} is {mine['name']!r}",
            )
        self._e1_fields(view, tx, host)
        _ = by_host

    def _lines(self, host, complete=True):
        return _exchange_lines(self.MAC, host, complete=complete)

    def _ask(self):
        return ctx.read_log(self.MAC, allowed=True)

    def _e1_fields(self, view, tx, host):
        _lines, tid, cid = _exchange_lines(self.MAC, host)
        if tx["tid"] != tid:
            self.fail(
                "E1",
                f"the view's transaction {tx['tid']} is not the one host {host} logged ({tid}): a view from two servers",
            )
        if view.get("classes") and f"SRV-{host}" not in view["classes"]["classes"]:
            self.fail("E1", f"the class list {view['classes']['classes']} is not host {host}'s")
        if view.get("query") and view["query"].get("hostname") != f"host-{host}":
            self.fail("E1", f"the packet's hostname {view['query'].get('hostname')!r} is not host {host}'s")
        if view.get("cid") and view["cid"].get("client_id") != cid:
            self.fail("E1", f"the client id {view['cid']} is not host {host}'s ({cid})")


def _exchange_lines6(duid, host, complete=True):
    """(Q283) One DHCPv6 client's exchange as host `host`'s kea-dhcp6 log shows it, in the shapes measured on kea-dhcp6 3.0.5, 3.2.1 and 3.3.4
    (tests/vectors/q283_log6.json). Everything that names the host carries it: the tid, the interface, the subnet id, the class list and the packet
    dump's user class - so a view assembled from two servers' lines is visible in the view itself."""
    n = int(host.rsplit(".", 1)[-1])
    tid = f"0x{n:x}"
    colon = ":".join(duid[i : i + 2] for i in range(0, len(duid), 2))

    def head(level, msg_id, hw="no hwaddr info"):
        return f"2026-10-04 10:00:00.110 {level:<5} [kea-dhcp6.test/1.1] {msg_id} duid=[{colon}], [{hw}], tid={tid}"

    lines = [
        head("INFO", "DHCP6_PACKET_RECEIVED")
        + f": SOLICIT (type 1) received from fe80::1 to ff02::1:2 on interface eth{n}"
    ]
    if complete:
        user_class = ":".join(f"{b:02x}" for b in f"host-{host}".encode())
        lines += [
            head("DEBUG", "DHCP6_QUERY_DATA")
            + ", packet details: local_address=[ff02::1:2]:0, remote_address=[fe80::1]:546,",
            "msg_type=SOLICIT (1), trans_id=0x1,",
            "options:",
            f"  type=00001, len=00010: {colon}",
            "  type=00003(IA_NA), len=00012: iaid=1, t1=0, t2=0",
            f"  type=00015, len=000{len(host) + 5:02d}: {user_class}",
            "No relays traversed.",
            head("DEBUG", "DHCP6_SUBNET_SELECTED", "hwtype=1 aa:bb:cc:dd:ee:06")
            + f": the subnet with ID {n} was selected for client assignments",
            head("DEBUG", "DHCP6_CLASSES_ASSIGNED")
            + f": client packet has been assigned on SOLICIT message to the following classes: ALL, SRV-{host}, UNKNOWN",
        ]
    return lines, tid, n


class ExplainWalk6(ExplainWalk):
    """(Q283) The same walk over `explain_context.read_log6`: the evidence of a DHCPv6 client, found by its DUID in kea-dhcp6's log. E1 is the same
    invariant: the view's server, its transaction, its class list, its selected subnet, its interface and its packet dump all come from ONE host, the
    one the request's snapshot named for that server id."""

    DUID = "000300010283070000e1"

    def _lines(self, host, complete=True):
        return _exchange_lines6(self.DUID, host, complete=complete)

    def _ask(self):
        return ctx.read_log6(":".join(self.DUID[i : i + 2] for i in range(0, 20, 2)).upper(), allowed=True)

    def _e1_fields(self, view, tx, host):
        _lines, tid, n = _exchange_lines6(self.DUID, host)
        if tx["tid"] != tid:
            self.fail(
                "E1",
                f"the view's transaction {tx['tid']} is not the one host {host} logged ({tid}): a view from two servers",
            )
        if view.get("interface") != f"eth{n}":
            self.fail("E1", f"the interface {view.get('interface')!r} is not host {host}'s")
        if view.get("classes") and f"SRV-{host}" not in view["classes"]["classes"]:
            self.fail("E1", f"the class list {view['classes']['classes']} is not host {host}'s")
        if view.get("subnet") and view["subnet"].get("subnet_id") != n:
            self.fail("E1", f"the selected subnet {view['subnet']} is not host {host}'s ({n})")
        if view.get("query") and view["query"]["options"].get(15) != f"host-{host}".encode().hex():
            self.fail("E1", f"the packet dump's user class {view['query']['options'].get(15)!r} is not host {host}'s")
        if bool(view.get("classes")) != bool(view.get("query")) or bool(view.get("classes")) != bool(
            view.get("subnet")
        ):
            self.fail("E1", f"the class list, the subnet and the dump are not from one exchange: {view}")
        if view.get("cid"):
            self.fail("E1", f"a DHCPv6 view carries a client id: {view['cid']}")


@pytest.fixture
def explain_world(monkeypatch):
    holder = {}

    def make(seed, steps, walk=ExplainWalk):
        w = walk(seed, steps, monkeypatch)
        holder["w"] = w
        return w

    yield make
    w = holder.get("w")
    if w is not None:
        w.gate.set()
        deadline = time.monotonic() + 5
        while w.inflight and time.monotonic() < deadline:
            time.sleep(0.002)
    ctx.clear_log_cache()
    from jen.services import log_tail

    log_tail.clear()


EXPLAIN_SEEDS = int(os.environ.get("JEN_MODEL_EXPLAIN_SEEDS", "16"))
EXPLAIN_STEPS = int(os.environ.get("JEN_MODEL_EXPLAIN_STEPS", "50"))


class TestTheExplainWalk:
    @pytest.mark.parametrize("seed", [int(ONLY_SEED)] if ONLY_SEED is not None else list(range(EXPLAIN_SEEDS)))
    def test_explain_walk(self, seed, explain_world):
        explain_world(seed, EXPLAIN_STEPS).run()

    @pytest.mark.parametrize("seed", [int(ONLY_SEED)] if ONLY_SEED is not None else list(range(EXPLAIN_SEEDS)))
    def test_explain_walk_of_a_dhcpv6_client(self, seed, explain_world):
        """(Q283) E1 for the evidence read from kea-dhcp6's log by DUID."""
        explain_world(seed, EXPLAIN_STEPS, ExplainWalk6).run()

    def test_the_dhcpv6_walk_asks_for_kea_dhcp6s_log_and_never_kea_dhcp4s(self, explain_world, monkeypatch):
        """(Q283, D14) The path the tail is asked for is kea-dhcp6's own."""
        w = explain_world(3, 1, ExplainWalk6)
        asked = []
        real = w._tail
        monkeypatch.setattr(
            "jen.services.kea_host.tail_log",
            lambda server, path, lines, **kw: asked.append(path) or real(server, path, lines, **kw),
        )
        w.run()
        assert asked and all("dhcp6" in path for path in asked), asked


# ── the six reviews, as sequences: what the walk would have caught ────────────────────────────────────────────────────────────────────────────────


class TestTheWalkWouldHaveCaught:
    """Six reviews in a row found a P1 that was a SEQUENCE. Each is written here as the hand sequence that composes it, asserting the INVARIANT it broke
    (named in the docstring). Each was RUN against the release it was found in (a git worktree of the tag, this class copied in) and FAILED there; the
    report lists which. They pass on this code."""

    @staticmethod
    def _on_at_debug(fake):
        return at_debug(fake.loaded)

    def test_beta21_a_failed_reload_is_never_followed_by_a_restart__I3(self, world):
        """beta.21 (Q156): `list-commands` answered, `config-reload` failed, and the NEXT call to the same API failing made turn-on restart kea-dhcp4 over SSH.
        I3: turning logging ON never restarts a daemon that lists config-reload."""
        kea = world.daemons[1]
        kea.reload_result = 1
        out = inv.turn_on(world.servers[0], 5, actor="alice")
        assert out["ok"] is False
        assert kea.calls.count("restart:dhcp4") == 0, (
            f"turn-on restarted a daemon that lists config-reload: {kea.calls}"
        )
        assert not has_marker(kea.file) and not inv.active(), (
            "the file is back and there is no entry for a change that never happened"
        )

    def test_beta22_a_reload_that_applied_with_its_reply_lost_leaves_an_entry__I1(self, world):
        """beta.22 (Q157): Kea APPLIED the reload and the reply was lost; Jen called it a failure, put the file back and dropped the entry - the daemon stayed at
        DEBUG 55 with nothing that knew. I1: a Kea running investigation DEBUG always has a stored entry responsible for it."""
        kea = world.daemons[1]
        kea.reload_applied_but_lost = True
        inv.turn_on(world.servers[0], 5, actor="alice")
        assert self._on_at_debug(kea), "the lost-reply reload took effect"
        entries = _stored_servers(world)
        assert "1" in entries, "I1: the daemon is at DEBUG and no stored entry is responsible for it"
        kea.reload_applied_but_lost = False
        out = inv.sweep(now=NOW + timedelta(minutes=10))
        assert out["restored"] == ["kea-a"] and not self._on_at_debug(kea) and not inv.active()
        assert kea.calls.count("restart:dhcp4") == 0, "and finishing it never needed a restart"

    @pytest.mark.usefixtures("legacy_entries")
    def test_beta23_a_daemon_that_ignores_reloads_and_restarts_is_not_asked_every_minute__I3(self, world):
        """beta.23 (Q158, before its fixup): the file was restored, the daemon ignored both a reload and a restart and stayed at DEBUG 55 - and the sweep asked
        again every minute, for ever. I3: the daemon step is bounded (RELOAD_TRIES reloads, ONE restart per entry), then a person is told."""
        kea = world.daemons[1]
        assert inv.turn_on(world.servers[0], 5)["ok"]
        kea.reload_ignored = kea.restart_ignored = True
        before = (kea.calls.count("config-reload"), kea.calls.count("restart:dhcp4"))
        inv.turn_off(world.servers[0])
        for minute in range(1, 16):
            inv.sweep(now=NOW + timedelta(minutes=10 + minute))
        reloads = kea.calls.count("config-reload") - before[0]
        restarts = kea.calls.count("restart:dhcp4") - before[1]
        assert restarts <= 1, f"{restarts} restarts of a daemon that ignores them"
        assert reloads <= getattr(inv, "RELOAD_TRIES", 3) + 1, f"{reloads} reloads"
        assert self._on_at_debug(kea) and inv.active()[0]["needs_hand"], (
            "and the entry stays, saying a person has to act"
        )

    def test_beta24_a_damaged_record_is_not_rebuilt_from_the_servers_that_could_be_read__I1_I2(self, world):
        """beta.24 (Q159): the rebuild adopted what it found as it found it, and the first write cleared the damage - one adopted server plus one unreadable
        server left a healthy record with ONE entry while the unreadable one might be at DEBUG 55; and a clean file whose daemon could not be read counted as
        examined. I2 + I1: the record stays unreadable until every server's file AND daemon were examined, then ONE write stores everything."""
        damaged = "{this was the record"
        world.store[inv.RECORD_KEY] = damaged
        a, b = world.daemons[1], world.daemons[2]
        cfg, _ = ed.set_investigation_logging(a.file, FUTURE)
        a.file = a.loaded = cfg  # server A is at DEBUG with the marker in its file
        real = inv._host.read_config_versioned

        def b_unreadable(server, service):
            if server["id"] == 2:
                raise OSError("no route to host")
            return real(server, service)

        inv._host.read_config_versioned = b_unreadable
        try:
            out = inv.sweep(now=NOW, full=True)
        finally:
            inv._host.read_config_versioned = real
        assert world.store[inv.RECORD_KEY] == damaged, "nothing was written: server B could not be examined"
        assert inv._record()["damaged"] is True and out["errors"]
        b.api_silent = True  # B readable again, but its daemon cannot be seen: not examined either
        inv.sweep(now=NOW + timedelta(minutes=1), full=True)
        assert world.store[inv.RECORD_KEY] == damaged, "a daemon that could not be read is not an examined one"
        b.api_silent = False
        inv.sweep(now=NOW + timedelta(minutes=2), full=True)
        assert inv._record()["damaged"] is False and "1" in _stored_servers(world), (
            "now every server was examined: ONE write stores what was found"
        )

    def test_beta25_a_server_cannot_be_removed_while_the_record_is_unreadable_and_zero_servers_is_not_a_clean_bill__I6_I1(
        self, world
    ):
        """beta.25 (Q160): `blocking_removal` read the damaged record's EMPTY server map and let a server that might be at DEBUG 55 be removed; and with no
        SSH server at all the rebuild examined nothing and wrote an empty healthy record. I6: an unreadable record refuses removal. I1: 'nothing examined' is
        never 'nothing found'."""
        damaged = "{broken"
        world.store[inv.RECORD_KEY] = damaged
        assert inv.removal_refusal([2]) != "", (
            "I6: removal was allowed while the record cannot say whether the server is at DEBUG"
        )
        world.servers.clear()
        inv.sweep(now=NOW, full=True)
        assert world.store[inv.RECORD_KEY] == damaged and inv._record()["damaged"] is True, (
            "I1: zero servers examined is not a healthy empty record"
        )

    def test_beta26_a_server_with_an_entry_keeps_its_identity_and_the_recovery_writes_only_what_it_can_read__I4_I2_I5(
        self, world, tmp_path, monkeypatch
    ):
        """beta.26 (Q161): (I4) the same server id pointed at a different SSH host passed the removal guard, so every later restore went to a different Kea;
        (I2) a rebuilt entry whose deadline did not parse was written and then read back as damaged, for ever; (I5) the acknowledgment of an unreadable
        record and its audit row were two commits, so the record could be replaced with no durable note of who said so."""
        import jen.config as jconfig

        ini = configparser.ConfigParser(interpolation=None)
        ini["kea"] = {"api_url": "http://10.0.0.1:8000", "api_user": "u", "api_pass": "p"}
        ini["kea_ssh"] = {"host": "10.0.0.1", "user": "jen"}
        ini["jen_db"] = {"host": "h", "user": "u", "password": "jp"}
        path = tmp_path / "jen.config"
        with open(path, "w", encoding="utf-8") as f:
            ini.write(f)
        monkeypatch.setattr(extensions, "CONFIG_FILE", str(path))
        monkeypatch.setattr(app_config, "reload", lambda: None)
        assert inv.turn_on(world.servers[0], 5)["ok"]
        refused = getattr(jconfig, "ConfigChangeRefused", ())
        try:
            app_config.write_values([("kea_ssh", "host", "10.9.9.9")])
            wrote = True
        except refused:
            wrote = False
        assert wrote is False, "I4: the SSH host of a server with an entry was pointed at a different Kea"
        assert inv.turn_off(world.servers[0])["ok"]
        # (I2) a marker whose deadline is not a date, in a server's file, with the record unreadable
        world.store[inv.RECORD_KEY] = "{broken"
        cfg, _ = ed.set_investigation_logging(world.daemons[2].file, FUTURE)
        next(x for x in cfg["Dhcp4"]["loggers"] if x["name"] == "kea-dhcp4")["user-context"]["jen-investigation"][
            "until"
        ] = "not-a-date"
        world.daemons[2].file = world.daemons[2].loaded = cfg
        inv.sweep(now=NOW, full=True)
        inv.sweep(now=NOW + timedelta(minutes=1), full=True)
        assert inv._record()["damaged"] is False, "I2: the recovery wrote an entry its own reader rejects"
        # (I5) an acknowledgment whose audit row cannot be written does not replace the record
        world.store[inv.RECORD_KEY] = "{broken again"
        world.servers.clear()
        inv.sweep(now=NOW + timedelta(minutes=2), full=True)
        world.db["audit_fails"] = True
        done = inv.acknowledge_damaged("alice", all_subnets=True) if hasattr(inv, "acknowledge_damaged") else False
        assert not done and world.store[inv.RECORD_KEY] == "{broken again", (
            "I5: the record was replaced and the decision is on no record"
        )


def _stored_servers(world):
    """The sessions the two settings hold; a kea-dhcp6 one under `<id>:dhcp6` (Q284: nothing stored carries that handle)."""
    out = {}
    for (setting, service), raw in zip(STORES, stored_raw(world.store), strict=True):
        try:
            half = json.loads(raw).get("servers", {}) if raw else {}
        except ValueError:
            half = {}
        assert setting in KEPT and not any(":" in str(k) for k in half), half
        out.update({(k if service == "dhcp4" else f"{k}:dhcp6"): v for k, v in half.items()})
    return out


# ── what the walk found on this code (v5.68.0-beta.28), each pinned as the sequence that exposed it ───────────────────────────────────────────────


class TestWhatTheWalkFound:
    """The first 500-seed run of the walk over beta.27 + Q164 found two defects in code nobody had touched in this Q. Each is the failing sequence, named."""

    @pytest.mark.usefixtures("legacy_entries")
    def test_a_restore_restart_that_fails_is_spent_once__seed_449_and_ten_more(self, world):
        """I3. A daemon with no `config-reload` is restored by one restart; when it was folded into the change set, a restart that failed was rolled back (the marker
        written back, the daemon restarted AGAIN) and the entry stayed due - and the sweep did the same every minute: two restarts a minute of a production
        daemon whose unit will not start. The restore's restart is spent once per entry, whether or not it worked, and the entry says a person has to act. Since
        Q286 the restart is not inside the change set: the file stays restored and DEBUG is never written back."""
        kea = world.daemons[1]
        kea.commands = ["version-get"]
        assert inv.turn_on(world.servers[0], 5)["ok"]
        kea.restart_ok = False  # the unit will not start
        attempts = lambda: [c for c in kea.calls if c == "restart:dhcp4"]  # noqa: E731
        before = len(attempts())
        inv.sweep(now=NOW + timedelta(minutes=6))
        assert len(attempts()) == before + 1, "the first sweep tries the restore once, with its restart"
        stored = _stored_servers(world)["1"]
        assert stored["restore_restarted"] is True and not has_marker(kea.file), (
            "the file stays restored; the entry remembers the restart was spent"
        )
        for minute in range(7, 14):
            inv.sweep(now=NOW + timedelta(minutes=minute))
        assert len(attempts()) == before + 1, "no later sweep restarts the daemon again"
        assert not has_marker(kea.file) and at_debug(kea.loaded), (
            "the file was restored without a restart; the running daemon is still at DEBUG"
        )
        (row,) = inv.active(NOW + timedelta(minutes=13))
        assert row["file"] == "restored" and row["needs_hand"], "and the row says a person has to restore it by hand"

    def _finished_session(self, world, monkeypatch):
        """Turn logging on, let the deadline pass and the host's tick restore it: the host's record is DONE (restored_at set) and inside the re-verify window."""
        kea = world.daemons[1]
        assert inv.turn_on(world.servers[0], 5)["ok"]
        first_deadline = kea.helper_state["until"]
        monkeypatch.setattr(inv, "_now", lambda: NOW + timedelta(minutes=6))
        assert kea.host_tick() and not has_marker(kea.file) and kea.helper_state["restored_at"]
        return kea, first_deadline

    def test_a_new_sessions_marker_is_not_a_stray_to_the_finished_sessions_tick__system_test_19(
        self, world, monkeypatch
    ):
        """Build 20. System boundaries test_19 on v7.0.0-beta.1: Jen writes a NEW session's marker, and the host's timer ticks for the FINISHED session's record before the new arm replaces it. Build 19's
        re-verify took ANY marker out; the new session was silently off with the host armed (file restored, daemon other). The marker of a new session carries a new deadline: it is not the record's."""
        kea, _first = self._finished_session(world, monkeypatch)
        later = (NOW + timedelta(minutes=11)).isoformat(timespec="seconds")
        cfg, code = inv._edit.set_investigation_logging(kea.file, later)
        assert code == "ok"
        kea.file = cfg
        assert kea.host_tick() is None, "the tick found a marker that is not the finished session's and left it"
        assert has_marker(kea.file)

    def test_a_turn_on_that_does_not_take_never_drops_a_session_the_daemon_still_runs__seed_207(self, world):
        """Q216 AA22 (the walk's I7 at seed 207, found by Opus's pass, reproduced twice). A session is on and observed at DEBUG; a person deletes the file's loggers by hand; a turn-on to extend it
        is refused by the host (the new entry's restore object is not the recorded one) and Jen's look at the daemon goes through an API that answers for ANOTHER Kea - 'restored'. The old code dropped
        the entry of the session that was still running; it is kept, saying what happened to the attempt."""
        kea = world.daemons[1]
        assert inv.turn_on(world.servers[0], 5)["ok"]
        assert _stored_servers(world)["1"]["daemon"] == "debug"
        kea.file["Dhcp4"].pop("loggers")  # a person deleted the file's loggers by hand
        kea.second = _cfg()  # the API now answers for a Kea with no loggers: "restored", as far as a new entry whose restore object is "created" can tell
        out = inv.turn_on(world.servers[0], 15)
        assert not out["ok"]
        stored = _stored_servers(world).get("1")
        assert stored is not None and stored["daemon"] == "debug", (
            "the entry of a session the daemon still runs is kept"
        )
        assert "still on" in stored["error"]

    def test_the_guard_is_what_keeps_it__mutation(self, world, monkeypatch):
        monkeypatch.setattr(inv, "_still_running", lambda held: False)
        kea = world.daemons[1]
        assert inv.turn_on(world.servers[0], 5)["ok"]
        kea.file["Dhcp4"].pop("loggers")
        kea.second = _cfg()
        inv.turn_on(world.servers[0], 15)
        assert "1" not in _stored_servers(world), "without the guard the old drop is back"

    def test_the_walk_composes_the_window__seed_0_goes_red_on_build_19s_rule_and_green_on_build_20s(
        self, walk_world, monkeypatch
    ):
        """Q216 BF1. The two tests around this one replay the sequence by hand; the walk composes it: `op_turn_on_again_inside_the_window` (a session turned off, the clock inside the old deadline + 15
        minutes, a new turn-on) with the fault `tick_between_write_and_arm`, and I12 says the session Jen armed is intact before its own deadline. Seed 0 with the window raised to one step in two is
        red on I12 under build 19's rule (presence of a marker) and green under build 20's."""
        only_at_the_default_share()
        monkeypatch.setattr(Walk, "WINDOW_SHARE", 0.5)
        with monkeypatch.context() as old:
            old.setattr(FakeKea, "_reverify", _build19_reverify)
            with pytest.raises(InvariantViolated, match="I12 violated"):
                walk_world(0, STEPS).run()
        walk_world(0, STEPS).run()

    def test_the_finished_sessions_own_marker_written_back_is_still_put_back_again(self, world, monkeypatch):
        """The other half: a stray of the FINISHED session (its candidate was built before the restore, so its marker has the old deadline) is what the re-verify exists for."""
        kea, first = self._finished_session(world, monkeypatch)
        cfg, code = inv._edit.set_investigation_logging(kea.file, first)
        assert code == "ok"
        kea.file = cfg
        assert kea.host_tick(), "the tick put it back"
        assert not has_marker(kea.file)

    def test_a_person_pressing_turn_off_is_never_held_back_by_that_bound(self, world):
        kea = world.daemons[1]
        kea.commands = ["version-get"]
        assert inv.turn_on(world.servers[0], 5)["ok"]
        kea.restart_ok = False
        inv.sweep(now=NOW + timedelta(minutes=6))
        kea.restart_ok = True
        out = inv.turn_off(world.servers[0])
        assert out["ok"] is True and not at_debug(kea.loaded) and not inv.active(), (
            "the person's own act restarts the daemon, as it always did"
        )

    def test_a_server_id_that_now_names_another_kea_is_not_restored_through_it__seed_32(self, world):
        """I7/I1. A server removed by hand-editing jen.config and the next one added are given the same id (the next free one is often the same number). The
        entry for the first Kea was then restored THROUGH the second server: no marker there, so it was 'seen restored' and the entry dropped - while the first
        Kea stayed at DEBUG 55. An entry is about the Kea it was made for (its SSH host and config path); a different one leaves it orphaned, said so."""
        kea = world.daemons[1]
        assert inv.turn_on(world.servers[0], 5)["ok"]
        world.servers[0] = {"id": 1, "name": "kea-new", "ssh_host": "10.0.0.9"}  # id 1 now names a different Kea
        calls = list(kea.calls)
        out = inv.sweep(now=NOW + timedelta(minutes=30), full=True)
        assert kea.calls == calls, f"the sweep reached through the new server: {kea.calls[len(calls) :]}"
        assert out["restored"] == [] and at_debug(kea.loaded)
        stored = _stored_servers(world)["1"]
        assert stored["removed"] is True and stored["ssh_host"] == "10.0.0.1", (
            "the entry stays, about the Kea it was made for, saying so"
        )
        assert "now names 10.0.0.9" in stored["error"] and "10.0.0.1" in stored["error"]
        orphaned = [a for a in world.store["_audit"] if a[0] == "INVESTIGATION_LOGGING_ORPHANED"]
        assert len(orphaned) == 1 and "another Kea" in orphaned[0][2]
        assert (
            inv.sweep(now=NOW + timedelta(minutes=31), full=True)["restored"] == []
            and len([a for a in world.store["_audit"] if a[0] == "INVESTIGATION_LOGGING_ORPHANED"]) == 1
        ), "and it is not audited again every minute"

    def test_a_server_that_comes_back_resumes_its_entry_and_is_protected_again__seed_38(self, world):
        """I4/I8. The sweep flags an entry `removed` when its server is gone and never cleared the flag when the same server came back; the identity guard and
        the file guard both exclude `removed` entries, so a server with DEBUG running was unprotected until the entry happened to fall due."""
        kea = world.daemons[1]
        server = world.servers[0]
        assert inv.turn_on(server, 15)["ok"]
        world.servers.pop(0)
        inv.sweep(now=NOW + timedelta(minutes=1))
        assert _stored_servers(world)["1"]["removed"] is True
        world.servers.insert(0, server)  # the same Kea, back
        inv.sweep(now=NOW + timedelta(minutes=2))
        stored = _stored_servers(world)["1"]
        assert "removed" not in stored and "error" not in stored, "the entry is live again"
        assert [a for a in world.store["_audit"] if a[0] == "INVESTIGATION_LOGGING_RESUMED"]
        assert "turn it off from Servers first" in inv.endpoint_change_refusal(1, {"ssh_host": "10.9.9.9"}), (
            "and the identity guard protects it again"
        )
        candidate, _code = ed.clear_investigation_logging(copy.deepcopy(kea.file))
        assert "would remove the marker" in inv.file_write_refusal(server, candidate), "and so does the file guard"
        assert at_debug(kea.loaded)

    def test_a_server_id_re_pointed_at_another_kea_is_refused_everywhere_an_entry_would_be_lost__seed_165(self, world):
        """I4/I1. The same hand-removal and re-add, BEFORE any sweep has flagged the entry: the guard let the addition through (an addition is not a change of
        anything it compares), and Turn off or Turn on pressed for the new server acted on the entry through the wrong Kea - the first found nothing to put back and
        dropped it, the second wrote a fresh entry over it - while the first Kea stayed at DEBUG 55. An added server number must name the Kea a live entry is about,
        and turn-on and turn-off refuse a server the entry is not about."""
        kea = world.daemons[2]
        assert inv.turn_on(world.servers[1], 5)["ok"] and at_debug(kea.loaded)

        def ident(host):
            return {
                "api_url": f"http://{host}:8000",
                "ssh_host": host,
                "ssh_user": "jen",
                "kea_conf": "/etc/kea/kea-dhcp4.conf",
            }

        before = {"1": ident("10.0.0.1"), "__mode__": "ca"}
        assert inv.identity_guard(before, {**before, "2": ident("10.0.0.9")}) != "", (
            "a DIFFERENT Kea under the number of a live entry is refused"
        )
        assert inv.identity_guard(before, {**before, "2": ident("10.0.0.2")}) == "", "the same Kea is fine"
        new_server = {"id": 2, "name": "kea-new", "ssh_host": "10.0.0.9"}
        world.servers[1] = new_server
        calls = list(kea.calls)
        off = inv.turn_off(new_server)
        on = inv.turn_on(new_server, 15)
        assert (
            off["ok"] is False
            and on["ok"] is False
            and "10.0.0.2" in off["lines"][0]
            and "new server a new number" in on["lines"][0]
        )
        assert kea.calls == calls and at_debug(kea.loaded), "nothing was sent anywhere"
        stored = _stored_servers(world)["2"]
        assert stored["ssh_host"] == "10.0.0.2" and "removed" not in stored, (
            "the entry is untouched, still about the Kea it was made for"
        )

    def test_turn_on_does_not_replace_an_unfinished_restore__seed_486(self, world):
        """I7/I1. An entry flagged `contradiction` (the API answers for another Kea than SSH edits) was REPLACED by a fresh one when Turn on was pressed again; the
        fresh entry was judged by the same lying observation, found 'restored' and dropped - while the real Kea ran DEBUG 55. An unfinished restore, a contradiction
        and a damaged marker are finished (or forgotten) before logging is turned on again."""
        kea = world.daemons[1]
        kea.second = copy.deepcopy(kea.loaded)  # the API answers for a different daemon, which is at the original level
        out = inv.turn_on(world.servers[0], 5)
        assert out["ok"] is False and _stored_servers(world)["1"]["contradiction"] is True
        again = inv.turn_on(world.servers[0], 5)
        assert again["ok"] is False and "not finished" in again["lines"][0]
        stored = _stored_servers(world)
        assert stored["1"]["contradiction"] is True, "the entry is still there, still a contradiction"
        assert at_debug(kea.loaded), "and the real Kea is still at DEBUG"

    @pytest.mark.parametrize("record_removed", [False, True])
    def test_q288_lf__a_session_ended_outside_jen_is_never_armed_again__i24(self, world, record_removed):
        """I24. The pass on 7.4.0-beta.5 (reader H, H1; the branch is in 7.3.2 too): a second Jen on one Kea extended the session and turned it off, or a person
        put the Kea back and removed the host's record. The host then said "no session that is this one", the deadline was still ahead, and the sweep ARMED THE HOST AGAIN over a
        file with no marker: the page said logging was on and Health was green over a daemon at its own level."""
        kea = world.daemons[1]
        original = copy.deepcopy(kea.file)
        assert inv.turn_on(world.servers[0], 15)["ok"]
        if record_removed:
            kea.file, kea.loaded, kea.helper_state = copy.deepcopy(original), copy.deepcopy(original), None
        else:
            later = (inv._edit._parse_until(kea.helper_state["until"]) + timedelta(minutes=30)).isoformat(
                timespec="seconds"
            )
            assert kea.investigation_arm({"id": 9}, later, kea.helper_state["restore"], {"server_id": "9"})["ok"]
            kea.file, code = ed.set_investigation_logging(kea.file, later, "dhcp4")
            assert code == "ok" and kea.investigation_disarm({"id": 9})["ok"] and not has_marker(kea.file)
        before = len(kea.calls)
        inv.sweep(now=NOW + timedelta(minutes=1))
        assert "host:arm" not in kea.calls[before:], kea.calls[before:]
        assert _stored_servers(world) == {} and not has_marker(kea.file) and kea.loaded == original


class TestTheDaemonsAnswerIsTheEvidence:
    """I11 (v5.68.0-beta.31, Q168): a host record marked restored is about a daemon that is not at DEBUG 55. The first test is the beta.30 defect put back, so the invariant is shown to be
    able to go red; the rest are what the walk's evidence channel found."""

    RED = []

    @staticmethod
    def _beta30_rule(monkeypatch):
        """The beta.30 rule: Kea's reload-START line is completion. A daemon that began the reload and never applied it (`hup_ignored`) is recorded as restored, from the log, while
        `loaded` stays at DEBUG."""
        original = FakeKea._hup_or_restart

        def started_line_is_completion(self, st):
            if (self.hup_ignored or self.reload_ignored) and not self.hup_refused:
                return "reload", "log", None
            return original(self, st)

        monkeypatch.setattr(FakeKea, "_hup_or_restart", started_line_is_completion)

    @pytest.mark.parametrize("seed", range(60))
    def test_beta30_a_started_line_is_not_completion(self, seed, walk_world, monkeypatch):
        """The mutation check: with the beta.30 rule put back, a walk goes red on I11 and on nothing else (or never has the sequence)."""
        self._beta30_rule(monkeypatch)
        try:
            walk_world(seed, 400).run()
        except InvariantViolated as red:
            assert "I11 violated" in str(red), f"seed {seed}: the beta.30 rule may only break I11:\n{str(red)[:600]}"
            TestTheDaemonsAnswerIsTheEvidence.RED.append(seed)

    RED_PER_POLL = []

    @staticmethod
    def _per_poll_rule(monkeypatch):
        """The committed (pre-fixup) per-poll rule: the evidence is judged on the LAST poll only. A daemon that answered at DEBUG and then went silent as a completion line landed (another
        instance wrote it) is recorded as restored from the log while `loaded` is still at DEBUG - the release audit's F2."""
        original = FakeKea._hup_or_restart

        def judged_on_the_last_poll(self, st):
            if (self.hup_ignored or self.reload_ignored) and self.socket_flaky and not self.hup_refused:
                return "reload", "log", None
            return original(self, st)

        monkeypatch.setattr(FakeKea, "_hup_or_restart", judged_on_the_last_poll)

    @pytest.mark.parametrize("seed", range(60))
    def test_beta31_a_daemon_that_answered_once_is_judged_by_its_answer(self, seed, walk_world, monkeypatch):
        """The second mutation check: with the per-poll rule put back a walk goes red on I11 and on nothing else (or never has the sequence)."""
        self._per_poll_rule(monkeypatch)
        try:
            walk_world(seed, 400).run()
        except InvariantViolated as red:
            assert "I11 violated" in str(red), f"seed {seed}: the per-poll rule may only break I11:\n{str(red)[:600]}"
            TestTheDaemonsAnswerIsTheEvidence.RED_PER_POLL.append(seed)

    def test_the_per_poll_rule_goes_red_often_enough_to_mean_something(self):
        print(
            f"MODEL I11 PER-POLL MUTATION: {len(TestTheDaemonsAnswerIsTheEvidence.RED_PER_POLL)} of 60 seeds red: {TestTheDaemonsAnswerIsTheEvidence.RED_PER_POLL}"
        )
        assert len(TestTheDaemonsAnswerIsTheEvidence.RED_PER_POLL) >= 1, TestTheDaemonsAnswerIsTheEvidence.RED_PER_POLL

    def test_the_beta30_rule_goes_red_often_enough_to_mean_something(self):
        print(
            f"MODEL I11 MUTATION: {len(TestTheDaemonsAnswerIsTheEvidence.RED)} of 60 seeds red: {TestTheDaemonsAnswerIsTheEvidence.RED}"
        )
        assert len(TestTheDaemonsAnswerIsTheEvidence.RED) >= 1, TestTheDaemonsAnswerIsTheEvidence.RED


class TestADaemonItsOperatorStoppedIsLeftStopped:
    """Q284 (M3, I23; helper build 25). A daemon the operator stopped during a session is left stopped by the Kea host: the file is restored and the host's record
    closed with `how: "nothing"`, `evidence: "not-running"` and the unit's state. Measured with Jen on such a host before this Q: Turn off answered "The Kea host
    had already put the logger back." / "Jen could not read Kea's running log level", KEPT the entry, and the next sweep asked for a restart - which STARTED the
    daemon. The sequences are pinned by name here; the walk composes them (`Walk._operator`, I23) and the two mutation checks say it would notice."""

    RED: dict = {}
    SEEDS = 24

    @staticmethod
    def _on(world, service):
        world.store["ipv6_enabled"] = "true"
        out = inv.turn_on(world.servers[0], 15, actor="alice", service=service)
        assert out["ok"], out
        return (world.daemons6 if service == "dhcp6" else world.daemons)[1], out["until"]

    @staticmethod
    def _asked_of_the_daemon(kea, since):
        return [c for c in kea.calls[since:] if not c.startswith("host:")]

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    @pytest.mark.parametrize("failed", [False, True])
    def test_stopped__the_hosts_timer_closes_the_session__the_sweep_drops_the_entry_and_starts_nothing(
        self, world, monkeypatch, service, failed
    ):
        kea, until = self._on(world, service)
        kea.stop_daemon(failed=failed)
        due = ed._parse_until(until) + timedelta(seconds=30)
        monkeypatch.setattr(inv, "_now", lambda: due)
        assert kea.host_tick() == (True, "nothing", "")
        state = kea.helper_state
        assert (state["how"], state["evidence"], state["unit_state"]) == (
            "nothing",
            "not-running",
            "failed" if failed else "inactive",
        )
        assert not at_debug(kea.file)
        mark = len(kea.calls)
        summary = inv.sweep(now=due)
        assert summary["errors"] == [] and len(summary["restored"]) == 1, summary
        assert inv._record()["servers"] == {}
        assert kea.stopped and kea.started == []
        assert self._asked_of_the_daemon(kea, mark) == [], (
            "nothing is asked of a daemon that is not running: no config-get, no reload, no restart"
        )
        audit = [a for a in world.store.get("_audit", []) if a[0] == "INVESTIGATION_LOGGING_OFF"]
        assert audit and "restored by the sweep (nothing)" in audit[-1][-1]
        for _ in range(3):  # and the sweeps after it have nothing to finish
            assert inv.sweep(now=due + timedelta(minutes=1))["restored"] == []
        assert kea.stopped and kea.started == []

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    @pytest.mark.parametrize("failed", [False, True])
    def test_stopped__turn_off__the_host_restores_the_file_and_jen_says_so_in_these_words(self, world, service, failed):
        kea, _until = self._on(world, service)
        kea.stop_daemon(failed=failed)
        mark = len(kea.calls)
        out = inv.turn_off(world.servers[0], actor="alice", service=service)
        said = "The Kea host put the logger back in the file; the daemon was not running and was left stopped."
        assert out["ok"] and out["lines"] == [said + (" Its unit had failed." if failed else "")], out
        assert inv._record()["servers"] == {} and not at_debug(kea.file)
        assert kea.stopped and kea.started == [] and self._asked_of_the_daemon(kea, mark) == []
        kea.start_daemon()  # the operator's own start: the daemon reads the restored file
        assert not at_debug(kea.loaded)

    def test_stopped__the_timer_first__then_turn_off__reads_the_hosts_record_once_and_says_the_same(
        self, world, monkeypatch
    ):
        kea, until = self._on(world, "dhcp4")
        kea.stop_daemon(failed=True)
        due = ed._parse_until(until) + timedelta(seconds=30)
        monkeypatch.setattr(inv, "_now", lambda: due)
        assert kea.host_tick()[0]
        mark = len(kea.calls)
        out = inv.turn_off(world.servers[0], actor="alice")
        assert out["ok"] and out["lines"] == [inv.LEFT_STOPPED + inv.UNIT_HAD_FAILED], out
        assert kea.calls[mark:].count("host:disarm") == 1 and kea.calls[mark:].count("host:status") == 1
        assert self._asked_of_the_daemon(kea, mark) == [] and kea.stopped and inv._record()["servers"] == {}

    def test_a_record_the_database_does_not_drop_is_dropped_by_the_next_sweep_and_still_nothing_is_started(self, world):
        kea, _until = self._on(world, "dhcp4")
        kea.stop_daemon()
        world.db["fails"] = lambda value: True
        out = inv.turn_off(world.servers[0], actor="alice")
        assert out["ok"] and out["lines"][0] == inv.LEFT_STOPPED and "the next sweep does" in out["lines"][1]
        assert list(inv._record()["servers"]) == ["1"]
        world.db["fails"] = None
        inv.sweep(now=NOW + timedelta(minutes=1))
        assert inv._record()["servers"] == {} and kea.stopped and kea.started == []

    def test_control__a_running_daemon_is_restored_as_ever(self, world):
        kea, _until = self._on(world, "dhcp4")
        out = inv.turn_off(world.servers[0], actor="alice")
        assert out["ok"] and out["lines"] == ["The Kea host put the logger back and told Kea to re-read its config."]
        assert "config-get" in kea.calls and not kea.stopped

    def test_control__the_host_before_build_25_starts_it__which_is_what_the_fake_counts(self, world, monkeypatch):
        kea, until = self._on(world, "dhcp4")
        kea.leaves_stopped = False
        kea.stop_daemon()
        monkeypatch.setattr(inv, "_now", lambda: ed._parse_until(until) + timedelta(seconds=30))
        kea.host_tick()
        assert kea.started == ["host"] and not kea.stopped

    # ── Q285 (the pass on Q284, HS): Jen's OWN restart asks the unit's state first ──────────────────────────────────────────────────────────────────────────────────
    # The walk found it under the mutation (seeds 3, 4, 9): the host's disarm failed while the daemon was stopped, the file was restored, and a later Turn off with Kea's
    # API silent went to Jen's own `systemctl restart` - which starts a stopped unit.

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    @pytest.mark.parametrize("failed", [False, True])
    @pytest.mark.parametrize("use_reload", [False, True])
    def test_jens_own_restart_step_leaves_a_stopped_daemon_stopped(self, world, service, failed, use_reload):
        kea, _until = self._on(world, service)
        kea.stop_daemon(failed=failed)
        mark = len(kea.calls)
        step = inv._daemon_step(inv._for_daemon(world.servers[0], service), use_reload, allow_restart=True)
        assert step == {"ok": True, "mode": "", "lines": [], "left_stopped": "failed" if failed else "inactive"}
        assert kea.stopped and kea.started == []
        assert not [c for c in kea.calls[mark:] if c.startswith("restart:")]
        assert f"status:{service}" in kea.calls[mark:]

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_control__a_running_daemon_is_restarted_by_the_same_step(self, world, service):
        kea, _until = self._on(world, service)
        mark = len(kea.calls)
        step = inv._daemon_step(inv._for_daemon(world.servers[0], service), False, allow_restart=True)
        assert step["ok"] and step["mode"] == "restart" and "left_stopped" not in step
        assert kea.calls[mark:] == [f"status:{service}", f"restart:{service}"]

    # ── Q286 (JN): try-restart, and nothing at all when the host did not say the unit runs ─────────────────────────────────────────────────────────────────────

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_jn__a_restores_restart_is_try_restart(self, world, service):
        kea, _until = self._on(world, service)
        step = inv._daemon_step(inv._for_daemon(world.servers[0], service), False, allow_restart=True)
        assert step["ok"] and step["mode"] == "restart" and kea.verbs == ["try-restart"]

    @pytest.mark.parametrize("word", ["unanswered", "deactivating"])
    @pytest.mark.parametrize("use_reload", [False, True])
    def test_jn__a_host_that_does_not_say_the_unit_runs_gets_no_restart(self, world, word, use_reload):
        """JN (reader H, a, b, d): a lost answer or a unit that is being stopped restarted - that is, started - the daemon."""
        kea, _until = self._on(world, "dhcp4")
        if word == "unanswered":
            kea.status_unanswered = True
        else:
            kea.stopping = True
        kea.reload_result = 1
        step = inv._daemon_step(world.servers[0], use_reload, allow_restart=True)
        assert not step["ok"] and step["mode"] == "" and kea.verbs == [] and kea.started == []
        assert step["not_restarted"] == step["lines"][0]
        said = "it gave no answer" if word == "unanswered" else 'it said "deactivating"'
        assert said in step["lines"][0] and "nothing was restarted" in step["lines"][0]
        assert "not proved" in step["lines"][0] and "systemctl try-restart" in step["lines"][0]
        assert "legacy sudoers line" not in step["lines"][0]

    def test_jn__turn_off_with_the_question_unanswered_keeps_the_entry_and_the_restart_unspent__then_finishes(
        self, world
    ):
        kea, _until = self._on(world, "dhcp4")
        kea.commands = ["version-get"]  # no config-reload: the restore needs the restart
        kea.helper_state = None  # the host holds no record: Jen's own path
        kea.status_unanswered = True
        out = inv.turn_off(world.servers[0], actor="alice")
        assert not out["ok"] and kea.verbs == [] and "nothing was restarted" in out["lines"][-1], out
        stored = inv._record()["servers"]["1"]
        assert stored["file"] == "restored" and not stored.get("restarted") and not stored.get("restore_restarted")
        assert stored["not_restarted"] == out["lines"][-1] and inv._valid_entry(stored)
        (row,) = inv.active()
        assert inv.hand_text(row) == stored["not_restarted"]
        assert not has_marker(kea.file)
        kea.status_unanswered = False
        inv.sweep(now=NOW + timedelta(minutes=1))
        assert kea.verbs == ["try-restart"] and inv._record()["servers"] == {}

    def test_jn__a_stop_in_progress_is_not_canceled_and_the_session_closes_when_it_is_done(self, world):
        kea, _until = self._on(world, "dhcp4")
        kea.commands, kea.helper_state = ["version-get"], None
        kea.stopping = kea.api_silent = True
        out = inv.turn_off(world.servers[0], actor="alice")
        assert not out["ok"] and kea.stopping and kea.verbs == [], out
        kea.stopping = False
        kea.stop_daemon()
        inv.sweep(now=NOW + timedelta(minutes=1))
        assert inv._record()["servers"] == {} and kea.stopped and kea.started == [] and kea.verbs == []

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_kd__a_daemon_run_by_hand_beside_its_stopped_unit_is_not_closed_green(self, world, monkeypatch, service):
        """KD (reader H, H3): Jen said the daemon was not running, closed the session and showed Health green while it ran at DEBUG 55."""
        from jen.services import health

        kea, _until = self._on(world, service)
        kea.commands, kea.helper_state = ["version-get"], None
        kea.stopped, kea.hand_run, kea.api_silent = True, True, True
        server = inv._for_daemon(world.servers[0], service)
        out = inv.turn_off(world.servers[0], actor="alice", service=service)
        assert not out["ok"] and kea.verbs == [] and kea.started == [], out
        assert "runs on the Kea host all the same" in out["lines"][-1] and inv._record()["servers"]
        check = health._debug_logging_left_on({})
        assert check.status == "warn" and "runs on the Kea host all the same" in check.detail, (
            check.status,
            check.detail,
        )
        later = NOW + timedelta(minutes=45)
        monkeypatch.setattr(inv, "_now", lambda: later)
        inv.sweep(now=later)
        assert health._debug_logging_left_on({}).status == "warn" and kea.verbs == []
        kea.hand_run = False  # the hand-run process is stopped
        inv.sweep(now=later + timedelta(minutes=1))
        assert inv._record()["servers"] == {} and kea.started == [] and server

    def test_jn__the_legacy_grants_sentence_says_what_the_line_does_not_grant(self, world, monkeypatch):
        kea, _until = self._on(world, "dhcp4")
        monkeypatch.setattr(
            inv._host, "service_action", lambda server, svc, action: {"ok": False, "via": "legacy", "detail": "sudo"}
        )
        step = inv._daemon_step(world.servers[0], False, allow_restart=True)
        assert "under the legacy sudoers line" in step["lines"][0] and not step["ok"]

    def test_the_words_of_a_turn_off_that_left_it_stopped_by_jens_own_path(self):
        assert inv._left_stopped_sentence("inactive", by_jen=True) == inv.LEFT_STOPPED_BY_JEN
        assert inv._left_stopped_sentence("failed", by_jen=True) == inv.LEFT_STOPPED_BY_JEN + inv.UNIT_HAD_FAILED
        assert inv.LEFT_STOPPED_BY_JEN == (
            "The logger is back in the file; the daemon was not running and was left stopped, so nothing was restarted."
        )

    def _walk(self, name, seed, walk_world, monkeypatch, mutate):
        monkeypatch.setattr(Walk, "STOP_SHARE", 0.25)
        walk = walk_world(seed, STEPS)
        mutate(walk)
        try:
            walk.run()
        except InvariantViolated as red:
            self.RED.setdefault(name, []).append((seed, str(red).split(" violated")[0].split()[-1]))

    @pytest.mark.parametrize("seed", range(SEEDS))
    def test_the_walk_with_many_stops_is_green(self, seed, walk_world, monkeypatch):
        monkeypatch.setattr(Walk, "STOP_SHARE", 0.25)
        walk = walk_world(seed, STEPS)
        walk.run()
        self.RED.setdefault("ran", []).append(
            (sum("OPERATOR stops" in x for x in walk.log), sum("how=nothing" in x for x in walk.log))
        )

    @pytest.mark.parametrize("seed", range(SEEDS))
    def test_i23_is_red_when_jen_does_not_read_the_hosts_not_running(self, seed, walk_world, monkeypatch):
        """Jen as it was before Q284: the host's `not-running` is read as any other completion - and (Q285, HS) as it was before it asked the unit's state ahead of every restart
        of its own. With the second question in place the first mutation alone starts nothing, which is the point of the question: both are taken out here."""

        def old_jen(walk):
            monkeypatch.setattr(inv, "_host_left_stopped", lambda server, entry, reply: None)
            monkeypatch.setattr(inv, "_unit_question", lambda server: ("running", "active", "helper"))
            monkeypatch.setattr(inv, "RESTORE_RESTART", "restart")

        self._walk("jen", seed, walk_world, monkeypatch, old_jen)

    @pytest.mark.parametrize("seed", range(SEEDS))
    def test_i23_is_red_when_jen_restarts_without_asking_the_units_state(self, seed, walk_world, monkeypatch):
        """Q285 (the pass on Q284, HS). Jen as Q284 shipped it: it reads the host's `not-running`, and its own restart (a host that cannot reload, a legacy host, a sweep's
        fallback) is issued without asking whether the unit runs - `systemctl restart` starts a stopped unit."""

        def unasked(walk):
            monkeypatch.setattr(inv, "_unit_question", lambda server: ("running", "active", "helper"))
            monkeypatch.setattr(inv, "RESTORE_RESTART", "restart")

        self._walk("jen-asks", seed, walk_world, monkeypatch, unasked)

    @pytest.mark.parametrize("seed", range(SEEDS))
    def test_jn__try_restart_alone_never_starts_a_daemon_even_unasked(self, seed, walk_world, monkeypatch):
        """Q286: the control of the mutation above - the same unasked restart with the verb Jen sends now is green, so the verb alone holds I23."""
        monkeypatch.setattr(Walk, "STOP_SHARE", 0.25)
        monkeypatch.setattr(inv, "_unit_question", lambda server: ("running", "active", "helper"))
        walk = walk_world(seed, STEPS)
        try:
            walk.run()
        except InvariantViolated as red:
            assert " I23 violated" not in str(red), str(red)

    @pytest.mark.parametrize("seed", range(SEEDS))
    def test_i23_is_red_when_an_unanswered_question_goes_ahead_with_restart(self, seed, walk_world, monkeypatch):
        """Q286 (JN; D7, gone): Jen as 7.4.0-beta.4 shipped it - only the words `inactive` and `failed` stop it, and the verb is `restart`."""
        real = inv._unit_question

        def beta4(server):
            verdict, word, via = real(server)
            return ("running" if verdict == "unproved" else verdict), word, via

        monkeypatch.setattr(Walk, "UNIT_SHARE", 0.25)

        def mutate(walk):
            monkeypatch.setattr(inv, "_unit_question", beta4)
            monkeypatch.setattr(inv, "RESTORE_RESTART", "restart")

        self._walk("beta4", seed, walk_world, monkeypatch, mutate)

    @pytest.mark.parametrize("seed", range(SEEDS))
    def test_i23_is_red_when_the_host_restarts_a_daemon_that_was_not_running(self, seed, walk_world, monkeypatch):
        """The helper before build 25: its fallback restart starts the daemon."""

        def old_helper(walk):
            for fake in walk.physical.values():
                fake.leaves_stopped = False

        self._walk("host", seed, walk_world, monkeypatch, old_helper)

    def test_each_goes_red_on_i23_often_enough_to_mean_something(self):
        only_at_the_default_share()
        ran = self.RED.get("ran", [])
        print(
            f"MODEL I23: {len(ran)} walks, {sum(a for a, _b in ran)} stops, {sum(b for _a, b in ran)} sessions the host closed as not-running"
        )
        assert sum(b for _a, b in ran) >= 10, ran
        for name, floor in (("jen", 2), ("jen-asks", 1), ("host", 6), ("beta4", 1)):
            seeds = self.RED.get(name, [])
            own = [seed for seed, which in seeds if which == "I23"]
            print(
                f"MODEL I23 MUTATION ({name}): {len(own)} of {self.SEEDS} seeds red on I23: {own}; red on another invariant: {[x for x in seeds if x[1] != 'I23']}"
            )
            assert len(own) >= floor, (name, seeds)

"""
jen/services/kea_changeset.py
──────────────────────────────
v5.28.0 (Q24, C1) — a shared multi-server "change set" for every
push-a-config-edit-to-every-SSH-server flow (subnets, shared networks,
DDNS naming, D2 domains/keys). Read → mutate → PREFLIGHT every target
→ commit sequentially → revert already-committed targets if a later
one fails → restart.

This replaces an identical read/mutate/apply/restart loop that used to
be duplicated (and drifting) across subnets.py and ddns.py: each
server was handled independently, so server A could succeed and
server B could fail with no attempt to undo A — "Kea A = new config,
Kea B = old config", sometimes with Jen's own SUBNET_MAP updated to
match neither. Preflighting every target with `kea_host.test_config()`
before the first real write, and reverting on a later failure, closes
that gap. This module never touches Jen's own metadata (SUBNET_MAP,
audit log) — callers do that only when `ChangeSetResult.status` is
not in `NOT_APPLIED` ("aborted", "rolled_back", "rollback_failed";
see kea_changeset's callers in subnets.py/ddns.py/infrastructure.py):
"ok", "nothing" and "noservers" all mean nothing was left
half-written, so a metadata write is safe in each of those cases.

v5.65.1 (Q90) — a restart that fails after the config was written no
longer leaves the new config on disk and the daemon down. Every target
is put back on its previous config and restarted again: "rolled_back"
when that worked everywhere (the change did not happen — same rule as
"aborted"), "rollback_failed" when a revert or the second restart did
not (a mixed or stopped state that needs a person). The old
"restart_failed" status is retired: it rested on "the config is still
live and valid", which is false when the daemon cannot start from the
config it was just handed. And nothing in here raises any more: an SSH
failure in the preflight, the commit, the revert or the restart is a
recorded failure, so a transport error can no longer skip the revert
and leave the first server on the new config.

v5.68.0-beta.15 (Q150) — Author Kea Config goes through here too. It used to loop `for server in KEA_SERVERS` in its route,
calling `apply_config` per server with no expected sha, no preflight of the OTHER targets, no rollback, and Jen's own `[subnets]`
written when ANY server succeeded; with "overwrite" ticked it replaced whatever was on each host at commit time, whatever the
preview had shown. Two additions make the four phases fit it unchanged: a PER-TARGET CANDIDATE (`candidate_for(server, cfg)` -
the authored config for THAT server) and an "ABSENT IS THE EXPECTED STATE" target (`absent_is_expected=True`: a host with no config
file is a normal target whose expected sha is "" - what `apply_config`'s own `expect_sha256=""` already means - not a failure, and
its write may never overwrite a file that appeared in the meantime). A target that was absent is rolled back by REMOVING the file
Jen wrote (`kea_host.remove_config`, guarded by the sha Jen's own write produced), the only way "put it back as it was" is true.

Q212 (7.0.0-beta.1) — each target is changed over ITS OWN transport, chosen per server (`_transport`): `api` (the daemon's own API through `kea_api_config`: compare, `config-set`,
`config-write`, verify - live at once, no restart), `file` (everything above) or `off` (read-only). The four phases are unchanged in meaning: Plan reads each target through its
transport, Preflight tests through it (`config-test` over the API; `-t` on the host), Commit applies through it - file targets first (written, not yet live), then api targets (live at
once), so the window in which servers disagree is the restarts only - and Restart ranges over the file targets. A target that was changed over the API is put back over the API.
One change runs at a time on a box (`change_lock`): the API path's compare-then-set is two round trips and a second change set would otherwise fall inside it.

Pure orchestration over `kea_host` — no Flask imports. Callers build
the flash lines from `ChangeSetResult.lines` themselves; this module
never calls `flash()`.
"""

import contextlib
import copy
import logging
import os
import threading
import time
from dataclasses import dataclass, field

from jen import extensions
from jen.services import events as _events
from jen.services import kea_api_config as _api
from jen.services import kea_config_view as _view
from jen.services import kea_host as _host
from jen.services.kea_authoring import conf_path_for as _conf_path_for
from jen.services.reltime import plural as _plural
from jen.services.text import whole

logger = logging.getLogger(__name__)


@dataclass
class Target:
    """One server that will (or did) receive the mutated config."""

    server: dict
    name: str
    before_cfg: dict
    before_sha: str | None
    after_cfg: dict | None = None
    code: str = "ok"
    applied_sha: str | None = None
    note: str = ""
    # v5.68.0-beta.15 (Q150): an ABSENT target (before_cfg is None, expected sha "") may only ever create the file; its own
    # tls material (an authored https control socket's cert/key/trust anchor) is per target, not one list for every server
    allow_overwrite: bool = True
    tls_paths: tuple = ()
    # v5.69.0-beta.19 (Q188, AD9): the revert of this target FAILED, so its file still carries the NEW config. A route that put certificate material on the host before the change must not
    # reinstall the OLD material under the new entry.
    revert_failed: bool = False
    # (Q234, AQ10) ... and that revert RAISED: it reported nothing, so which config the target holds is not known. `not_known_ids`, never `still_new_ids`
    restore_raised: bool = False
    # Q212: how THIS target is read, tested, written and put back - "file" (the host's config file, then a restart) or "api" (the daemon's own API, live at once, no restart)
    transport: str = "file"
    # Q219: the sha256 of the FILE the Plan proved on this server before any `config-set` (an api target with an SSH host): the pending row carries it and step (6) of `apply` checks the file is still that one
    planned_sha: str | None = None

    @property
    def key(self):
        """What identifies this target in every piece of bookkeeping (v5.69.0-beta.3, Q172): the server's id, which Jen assigns and keeps unique. The
        `name` is free text an operator types - two servers may carry the same one - so a dict, a set or an `in` test keyed by it merges two targets
        into one and a failed restart on the first is read as the second's success. The name is for the lines a person reads, never for the bookkeeping."""
        sid = self.server.get("id")
        return sid if sid is not None else self.name


@dataclass
class ChangeSetResult:
    # "ok" | "nothing" | "noservers" | "aborted" | "rolled_back" | "rollback_failed"
    status: str
    last_code: str  # the last mutate code seen — callers map it to their own message
    lines: list[tuple[str, str]] = field(default_factory=list)  # ("success"|"warning"|"error", text), in order
    restart_failures: list[str] = field(default_factory=list)  # server names whose restart failed
    # servers a person has to look at: the ones a failed revert / second restart left wrong
    needs_hands: list[str] = field(default_factory=list)
    # the servers an "ok" run actually changed and restarted (v5.65.8): what record_outcome checks
    # before it lets a run clear a rollback_failed banner
    covered: list[str] = field(default_factory=list)
    # the same two lists by server id (v5.69.0-beta.3, Q172): names are what a person reads, ids are what is compared - two servers may share a name
    needs_hands_ids: list = field(default_factory=list)
    covered_ids: list = field(default_factory=list)
    # the ids of the targets whose revert failed - they still carry the NEW config (`rollback_failed` also covers "the previous config is back but the daemon would not restart on it", which is NOT this)
    still_new_ids: list = field(default_factory=list)
    # (Q230, AP3) the ids of the FILE targets whose restore raised: nothing read the file back, so whether it carries the new or the previous config is not known. Q229 took them out
    # of `still_new_ids` (they are not known to be new) and a reader that DECIDES on that list then read them as "the previous config is back". A decision asks both lists
    not_known_ids: list = field(default_factory=list)
    # (Q286, KU) the targets whose own write was sent and not proved (NOT PROVED), and that line: the Servers banner says what the flash says, and the notice goes when they are settled
    unproved: list = field(default_factory=list)
    unproved_ids: list = field(default_factory=list)
    not_proved_line: str = ""
    # (Q288, MD 3) names of the servers put back while another one's change is not proved: finishing that change later leaves these without it
    put_back: list = field(default_factory=list)
    # (Q288, LZ) the targets whose ROLLBACK over the API left its own record: the settlement that finishes it ends their part of the notice
    rolled_unproved_ids: list = field(default_factory=list)
    # (Q286, KW) names of the File targets of whose file it is not known what it holds: that notice is never cleared by a later change
    file_unknown: list = field(default_factory=list)
    # (Q286, KA) the subnet this change adds (the mutator's `Code.added`), for Jen's own list when the change is finished later
    added: dict | None = None


# The statuses after which the change did NOT happen (or is half-applied): callers must not write
# Jen's own metadata (SUBNET_MAP, audit "done" lines) for these.
NOT_APPLIED = ("aborted", "rolled_back", "rollback_failed")

# ── the transport of one server (Q212, BB2 a) ─────────────────────────────────────────────────────────────────────────


TRANSPORTS = _api.TRANSPORTS
_declared = (
    _api.declared_transport
)  # one definition of the setting's reading (BB3 a), shared with the file path's choke point


def _transport(server: dict, service: str) -> str:
    """`"api" | "file" | "off"` - a PURE function of the server dict and the service. It never calls `capabilities.for_server` (that resolves from `extensions.KEA_SERVERS`, fires `version-get` and
    would turn every change-set test whose server dict is not in KEA_SERVERS into `noservers`); `capabilities.derive` calls this for the badge, never the reverse. `file` with no SSH host is `off`;
    `api` is `api` whatever the last probe said (reachability is runtime: a chosen transport that cannot be used aborts the set, it is never silently "not a target"); D2 is `file` where SSH exists
    and `off` where it does not (no row proves `config-set` with TSIG keys). (Q282) kea-dhcp6 is served over the API exactly as kea-dhcp4 is: where its own write mode (`declared_transport(server, "dhcp6")`) says so."""
    declared = _declared(
        server, **_api._for(service)
    )  # (Q282, T1) each daemon has its own write mode: kea-dhcp6's is `config_transport6` where the server is not Read-only
    if declared == "off":
        return "off"
    ssh = bool(server.get("ssh_host"))
    if service not in _api.SERVICE_KEY:  # d2: the file path (no row proves `config-set` with TSIG keys)
        return "file" if ssh else "off"
    if declared == "file":
        return "file" if ssh else "off"
    return "api"


def _gate_for_reader(gated: str) -> str:
    """The gate's sentence names the daemon's unix account, a file's mode, an include's path and whether an endpoint has authentication: a superadmin's to read (Q218 D2, the second pass: the line a
    change set flashes to its actor reached an ADMIN with them). A signed-in admin or viewer reads the mode's sentence and that a change will stop until a superadmin has read the card; a context with
    no signed-in user (the scheduler, a test) keeps the full sentence for the log."""
    from flask import has_request_context
    from flask_login import current_user

    from jen.services.write_mode import MODE_SENTENCES

    if has_request_context() and current_user.is_authenticated and not getattr(current_user, "is_superadmin", False):
        return (
            MODE_SENTENCES["api"].rstrip(".")
            + ", and a change to it over the API will stop until a superadmin has read its Write mode card."
        )
    return gated


def first_write_target(service: str = "dhcp4") -> dict | None:
    """The first server, in configuration order, whose write mode for `service` is not Read-only (Q218 BH6 h, AC27): the one an import is read from, validated against and applied to. `None` when
    the whole fleet is Read-only (or there is no server). Never `KEA_SERVERS[0]` - a fleet whose first server is Read-only and whose second is on Live API has a write target, and the import
    must find it."""
    return next((s for s in extensions.KEA_SERVERS or [] if _transport(s, service) != "off"), None)


def _transport_for_run(server: dict, service: str, force: str | None) -> str:
    """`_transport`, or - for a caller that passed `transport="file"` - the file path for a server that has SSH and is not switched off: a change to the control sockets is never sent over the
    socket it changes, and investigation logging's marker is restored by the HOST from the file (INV-001)."""
    if force == "file":
        return "file" if _declared(server, **_api._for(service)) != "off" and server.get("ssh_host") else "off"
    return _transport(server, service)


# ── one change at a time (Q212, BB9 b) ────────────────────────────────────────────────────────────────────────────────


CHANGE_WAIT_SECONDS = 120
_CHANGE_LOCK = (
    threading.Lock()
)  # NOT reentrant: no callee of `_run_change` may start a change set (an `ast` test counts them)
BUSY_SENTENCE = "another change is running on this box; try again in a moment"


class ChangeBusy(Exception):
    """The change lock could not be had inside the wait."""


@contextlib.contextmanager
def change_lock(wait: float | None = None):
    """Hold the one process-wide lock a change takes from its first Plan read through its last verify; the switch of a transport, the restore and the import take it too. A second change waits
    up to `wait` seconds (CHANGE_WAIT_SECONDS) and then raises `ChangeBusy` - a request thread is never parked for minutes. Yields the seconds it waited."""
    started = time.monotonic()
    if not _CHANGE_LOCK.acquire(timeout=CHANGE_WAIT_SECONDS if wait is None else wait):
        raise ChangeBusy(BUSY_SENTENCE)
    try:
        yield time.monotonic() - started
    finally:
        _CHANGE_LOCK.release()


# (Q269, plan R36) A change to one server of an HA pair puts THAT server in WAITING for about two seconds (no DHCP from it, and its partner does not take over
# meanwhile), and two at once left the pair with no DHCP at all for 4.5 to 6.5 s (measured on kea-dhcp4 3.0.5, `docs/ARCHITECTURE.md` section 3.18). So between one
# target's commit (an API `config-set`, or a restart) and the next target's, Jen asks the committed server's `ha-heartbeat` until it is back in a state it rests in.
HA_SETTLE_SECONDS = 15.0
HA_SETTLE_STEP = 0.5
HA_RESTING_STATES = ("hot-standby", "load-balancing", "partner-down", "passive-backup", "backup")
_ha_clock = time.monotonic  # a test replaces these two names: no test sleeps for real
_ha_sleep = time.sleep


def _restart(t, service: str, daemon_label: str, lines: list) -> dict:
    """THE restart of a target's daemon. `kea_host.service_action` paces restarts so that systemd's start limit on the Kea host is never reached by Jen's own (Q269, BR1); when this one
    waited, a line says so and for how long."""
    answer = _safe(_host.service_action, t.server, service, "restart")
    if answer.get("waited"):
        lines.append(("warning", _host.waited_sentence(t.name, daemon_label, answer["waited"])))
    if answer.get("hold_unknown"):
        lines.append(
            ("warning", f"⚠️ {t.name}: Jen could not ask whether {daemon_label} stayed running after the restart")
        )
    return answer


def _wait_for_ha(t, service: str, lines: list) -> None:
    """Wait (at most `HA_SETTLE_SECONDS`, polling every `HA_SETTLE_STEP`) until `t`'s server reports an HA state it rests in. A server that answers with no
    HA state (HA is not configured on it) is not waited for. A timeout does not stop the change - the config is already proved by the phases before - and
    adds one warning line. Never called for a single target.

    (Q282) For `dhcp6` the same wait asks kea-dhcp6's own `ha-heartbeat`, with the same bound and the same states; a kea-dhcp6 that is not an HA member (Kea's
    own "no such command", or no address for kea-dhcp6 at all) returns at once. `d2` has no HA and is not waited for."""
    if service not in ("dhcp4", "dhcp6"):
        return
    from jen.services import kea as _kea

    deadline = _ha_clock() + HA_SETTLE_SECONDS
    while True:
        reply = _kea.kea_command("ha-heartbeat", service, server=t.server, timeout=3)
        args = _kea.ha_arguments(reply)
        if args is not None:
            state = _kea.ha_text(args, "state", "")
            if not state or state in HA_RESTING_STATES:
                return
        elif not reply.get("transport"):
            return  # Kea answered, and has no HA command (or refused it): it is not in a pair
        if _ha_clock() >= deadline:
            lines.append(("warning", f"⚠️ {t.name} had not returned to its HA state after {HA_SETTLE_SECONDS:.0f} s"))
            return
        _ha_sleep(HA_SETTLE_STEP)


_DETAIL_TAIL = 300
#: (Q227, AM14) the part of the ROLLBACK FAILED line for an api target whose rollback raised before it reported anything
ROLLBACK_NOT_KNOWN = "the rollback over the API stopped before it reported what was sent, so what the daemon and the file hold is not known (the Write mode card shows it; a pending change there is settled with Settle it now)"
#: (Q228, AN21) and the same for a File over SSH target: `_restore_target` wraps the file restore in `_safe` too, and the helper's replace may have put the old file back before the raise
RESTORE_NOT_KNOWN = "the restore of the file stopped before it reported what was written, so which config the file holds is not known (Servers → Config history shows the file as it is now)"


def _safe(fn, *args, **kwargs) -> dict:
    """Call a kea_host operation; a raised exception (paramiko refusing the
    connection, a socket timeout ...) becomes a not-ok result instead of
    escaping — kea_host.apply_config / test_config / service_action catch only
    the helper's own errors, so a dead sshd used to raise straight through
    Phase 3 with the first server already committed.

    (Q227, AM14) The result says it was RAISED: a caller that sorts results by what they report (`needs_hands`, `sent`) must not read a result that reports nothing as
    "nothing was sent". (Q227, AM15, decided) The exception's own text stays in `detail`: for a Kea-host call it is the diagnosis the operator needs (which host, which port,
    refused or timed out), two tests have pinned it since Q26, and it is paramiko's, the socket's or urllib's message about an address Jen validated on save."""
    try:
        return fn(*args, **kwargs)
    except Exception as e:
        logger.warning(f"kea_changeset: {getattr(fn, '__name__', 'call')} raised {type(e).__name__}: {e}")
        return {"ok": False, "code": "error", "detail": f"{type(e).__name__}: {e}", "raised": True}


def _tail(text) -> str:
    text = str(text or "").strip()
    return text if len(text) <= _DETAIL_TAIL else "…" + text[-_DETAIL_TAIL:]


def _by_hand(names) -> str:
    return (
        f"{', '.join(names)} need attention: check the config on the host, restore the last good one from "
        "Servers → Config history, and restart Kea there by hand."
    )


def _by_hand_for(targets) -> str:
    """`_by_hand` for a list of TARGETS: a file target's sentence is today's (restart Kea there); an api target's names what that target actually needs - the daemon's own answer is the record, and
    the way back is a `config-set` of the previous revision from Config history (or a restart, which reloads the file the change never touched)."""
    files = [t.name for t in targets if t.transport != "api"]
    apis = [t.name for t in targets if t.transport == "api"]
    parts = []
    if files:
        parts.append(_by_hand(files))
    if apis:
        parts.append(
            f"{', '.join(apis)} need attention: ask the daemon what it runs, config-set the previous revision from Servers → Config history, or restart Kea on that host."
        )
    return " ".join(parts)


def _not_proved_line(targets, *, shown=None, put_back: bool = False, written: bool = False) -> str:
    """(Q285; the pass on Q284, HY A1) The line for a target whose own write was sent and got no answer (the result says `unanswered`). It read "ROLLBACK FAILED ... config-set the previous revision ... or restart Kea"
    for an api target: no rollback of THAT server was tried, the change may be live there, and the line sent the operator to undo it by hand beside a card that offers to settle it. An
    api target is named for what it is, with the one action that asks Kea; a file target keeps the by-hand sentence.

    (Q288, LZ) `written`: a `config-write` of the change was sent (the step after the set failed or could not be read), so the file may hold it and the daemon may or may not run it."""
    files = [t for t in targets if t.transport != "api"]
    apis = [t.name for t in targets if t.transport == "api"]
    parts = []
    if apis:
        # (Q286, KC) where Jen read that the daemon runs the change, no restore is named; with nothing put back (one server, or the first one) no sentence speaks of those servers
        way = (
            "Settle it now on the server's Write mode card finishes it there."
            if shown is True
            else "Where the daemon runs the change, Settle it now on the server's Write mode card finishes it there. "
            "Where it does not, restore the revision you want from Config history."
        )
        again = (
            " Until then they differ, because the servers this change set put back do not have it: make the change again afterward "
            "(if a server refuses it, restore the revision before this change from that server's Config history, then make it again)."
            if put_back
            else ""
        )
        said = (
            "the change was sent and is not proved, so the daemon may or may not run it, and its file may or may not hold it."
            if written
            else "the change was sent and Kea's answer did not prove it, so the daemon may run it and its file does not hold it."
        )
        parts.append(
            f"🛑 NOT PROVED — {', '.join(apis)}: {said} Its own line above says what Jen read there. {way}{again}"
        )
    if files:
        parts.append("🛑 ROLLBACK FAILED — " + _by_hand_for(files))
    return " ".join(parts)


def _default_conflict_phrase(name: str) -> str:
    return f"the config on {name} changed since you started"


ENDPOINT_NOTE = " (two servers name one Kea endpoint)"  # Q219 BI5 b (AD8): what a conflict line adds when the Doctor's `kea_duplicate_endpoint` finding is true of the target


def _conflict_line(t, phrase: str, service: str = "dhcp4") -> str:
    """The conflict line of one target, with the endpoint note when another configured server names the same Kea endpoint (for kea-dhcp6, the same kea-dhcp6 address)."""
    note = ENDPOINT_NOTE if _api.shares_endpoint(t.server, extensions.KEA_SERVERS, service) else ""
    return f"❌ {t.name}: {phrase}{note}"


def _failure_line(name: str, res: dict, daemon_label: str) -> str:
    """The existing per-code phrase every converted loop already used,
    for a `test_config`/`apply_config` result that came back not-ok.
    `conflict` is handled by the caller (see `conflict_phrase` below) —
    this never sees a conflict result."""
    code = res.get("code")
    if code == "missingbinary":
        from jen.services.kea_host import missing_binary_text

        return f"❌ {name}: {missing_binary_text(res, advice=True)}."
    if code == "investigation-on":
        # v5.68.0-beta.28 (Q164): kea_host.apply_config refused a write that would erase the investigation-logging marker; nothing was sent to this host
        return f"❌ {name}: {res.get('detail')} (nothing was written to {name})"
    if code == "testerror":
        return (
            f"❌ {name}: config validation failed — {daemon_label} NOT restarted, "
            f"original config preserved. Error: {res.get('detail')}"
        )
    return f"❌ {name}: {res.get('detail', code)}"


#: (Q288, MW 1) how long a read-back that still shows the old file waits before it asks again
READ_BACK_WAIT_SECONDS = 5.0
_read_back_sleep = time.sleep  # a test replaces this name: no test sleeps for real


def _file_state(t: Target, service: str, helper_only: bool = False) -> tuple[str, str | None]:
    """(Q286, KW; the pass on Q285) The answer to a write of this File target's config was lost (the result says `raised`): the file is read back, because the write may have landed.
    `("new"|"old"|"both"|"neither"|"unknown", sha)` - it holds the config this change wrote, the one it had (or is absent, as it was), the two are the same, it was read and holds neither,
    or it could not be read.

    (Q288, MW 1; the pass on Q286) "old" is asked twice: the helper may still be at its work (waiting for its lock, a slow `kea -t`) when the connection is gone, and `read-config` takes no lock.
    So Jen waits, then asks the host to test the new document - a test takes the helper's lock of that file and so waits behind an apply that holds it - and reads again. A helper that
    starts its write later than that is not seen."""
    state, sha = _read_state(t, service, helper_only)
    if state == "old":
        _read_back_sleep(READ_BACK_WAIT_SECONDS)
        _safe(
            _host.test_config,
            t.server,
            service,
            t.after_cfg,
            tls_paths=t.tls_paths,
            **({"helper_only": True} if helper_only else {}),
        )
        state, sha = _read_state(t, service, helper_only)
    return state, sha


def _read_state(t: Target, service: str, helper_only: bool) -> tuple[str, str | None]:
    """One read of the file, for `_file_state`."""
    errors: list = []
    try:
        cfg, sha = _host.read_config_versioned(
            t.server, service, errors=errors, capture=False, **({"helper_only": True} if helper_only else {})
        )
    except Exception as e:
        logger.warning("kea_changeset: the read-back of a lost write raised %s", type(e).__name__)
        return "unknown", None
    if cfg is None:
        return ("old", None) if t.before_cfg is None and not errors else ("unknown", None)
    new, old = cfg == t.after_cfg, t.before_cfg is not None and cfg == t.before_cfg
    return ("both" if new and old else "new" if new else "old" if old else "neither"), sha


def _restore_target(t: Target, service: str, summary: str, helper_only: bool = False) -> dict:
    """Put one already-committed target back as it was (v5.68.0-beta.15, Q150): the previous config re-applied, or - for a target that
    had no config file before - the file Jen wrote removed again, guarded by the sha that write produced. A result dict like
    `kea_host.apply_config`'s; never raises. An api target is put back over the API (`kea_api_config.revert`, guarded by the digest its own write returned)."""
    if t.transport == "api":
        return _safe(
            _api.revert, t.server, service, t.before_cfg, t.applied_sha, f"rollback: {summary}", before_cfg=t.after_cfg
        )
    if t.before_cfg is None:
        return _safe(_host.remove_config, t.server, service, expect_sha256=t.applied_sha)
    return _safe(
        _host.apply_config,
        t.server,
        service,
        t.before_cfg,
        expect_sha256=t.applied_sha,
        summary=f"rollback: {summary}",
        source="rollback",
        **({"helper_only": True} if helper_only else {}),
    )


def _say_left_out(t: Target, res: dict, lines: list) -> None:
    """(Q289, D6) A server put back over the API to a configuration that held an option Kea did not report: the line says what is not there (`kea_api_config._put_back`)."""
    if res.get("left_out"):
        lines.append(("warning", f"⚠️ {t.name}: {res['left_out']}"))


def _run_change(service: str, mutate_fn, summary: str, **kwargs) -> ChangeSetResult:
    """`_run_change_unlocked` under the one change lock (Q212, BB9 b): a second change waits up to CHANGE_WAIT_SECONDS and then answers that another change is running; a change that waited
    says so in its first line."""
    try:
        with change_lock() as waited:
            return _run_change_unlocked(service, mutate_fn, summary, waited=waited, **kwargs)
    except ChangeBusy:
        return ChangeSetResult("aborted", "busy", [("error", f"❌ {BUSY_SENTENCE}")])


def _unloaded_edit(server: dict, service: str, cfg: dict, name: str) -> tuple[str, str | None]:
    """For an api target WITH SSH: the file on the host must be one the daemon has loaded, Jen's own rendering - the proof (`kea_api_config.file_proof`) - or `config-write` would overwrite a hand edit
    without a word (the F8 hazard). `(sentence, sha256)`: `""` and the sha256 of the file the Plan proved when it is, else the proof's sentence and None. Asked BEFORE any `config-set`: the daemon's
    last commit is then not Jen's own, and the time the daemon last loaded a configuration proves what it proves (Q219)."""
    if not server.get("ssh_host") or service not in _api.SERVICE_KEY:
        return "", None
    proof = _api.file_proof(server, service)
    if not proof["ok"]:
        return proof["why"], None
    return "", proof["sha256"]


def _run_change_unlocked(
    service: str,
    mutate_fn,
    summary: str,
    *,
    servers: list[dict] | None = None,
    expected_sha_for=None,
    restart: bool = True,
    skip_codes=("notfound", "nochange"),
    code_messages: dict[str, str] | None = None,
    conflict_phrase=None,
    daemon_label: str = "Kea",
    tls_paths=(),
    candidate_for=None,
    absent_is_expected: bool = False,
    tls_paths_for=None,
    finalize=None,
    helper_only: bool = False,
    transport: str | None = None,
    waited: float = 0.0,
) -> ChangeSetResult:
    """Push one config mutation to every Kea server that is a write target for
    `service` ("dhcp4" | "dhcp6" | "d2"), preflighting all of them
    before the first real write and reverting already-applied targets
    if a later one fails.

    `mutate_fn(cfg) -> (after_cfg, code)` — `code == "ok"` means apply
    this target; a code in `skip_codes` means skip this ONE target
    (the changeset continues with the rest, a line is still added,
    using `code_messages.get(code, code)` as the phrase after
    "{name}: " and rendered as a success-shaped "ℹ️ {name}: {phrase}"
    line — every current skip case (delete_subnet's "not in Kea's
    config", edit's "nothing to change", D2's "not found"/"still
    referenced") is exactly this shape: informational, not a failure,
    and never blocks the OTHER servers); any other code ABORTS THE
    WHOLE CHANGE SET before any write happens — a subnet ID that
    already exists on server B, say, must not let server A get created
    while B is skipped, leaving the two servers disagreeing.

    `expected_sha_for(server)` overrides the sha this function guards
    a write with (edit_subnet_post's form carries a `base_sha_<id>`
    per server, read when the FORM was opened, not now); defaults to
    the sha this function just read for that server.

    `code_messages` also supplies the phrase for the abort case (any
    non-ok, non-skip mutate code) — e.g. `{"exists": 'a shared network
    named "x" already exists'}` — matching the pre-Q24
    `_apply_dhcp4_change(mutate_fn, done_phrase, code_messages, ...)`
    signature exactly, so its existing callers' dicts keep working
    unchanged.

    `conflict_phrase(name) -> str` lets a caller supply its own exact
    wording for a `code == "conflict"` result (`_conflict_flash()` and
    its ddns.py equivalents live in the routes layer, not here); it
    defaults to a generic phrase.

    `tls_paths` (v5.29.0, Q29) — `[(remote_path, "file"), ...]` the
    mutated config references (an https control socket's trust-anchor,
    cert-file, key-file); passed through to both the preflight and the
    commit so the helper refuses with `tlsmissing` BEFORE the daemon is
    restarted into a config it can't load. The rollback re-applies the
    pre-change config, which referenced none of them.

    `candidate_for(server, cfg) -> (after_cfg, code)` (v5.68.0-beta.15, Q150) replaces `mutate_fn` when the config each target
    receives is its OWN rather than one mutation of what it has: Author Kea Config builds a different file per server. `cfg` is the
    config read from that host, or None when `absent_is_expected` and the host has no config file. `absent_is_expected=True` makes
    a missing config file a normal target - expected sha "" (the helper's "must not exist"), `allow_overwrite=False` at commit, and
    rolled back by removing what Jen wrote - while a host that cannot be READ at all (SSH down, a helper that answers badly) still
    aborts: only a read that succeeded and found nothing is "absent". `tls_paths_for(server)` gives each target its own TLS files.

    `helper_only=True` (v5.68.0-beta.16, Q151) is passed through to every `test_config` / `apply_config` the change makes (never the legacy
    script): a change whose rollback exists only in the helper must not be written through an engine that cannot roll back.

    `finalize(result)` (v5.68.0-beta.16, Q151) runs once every target has committed (and restarted, when `restart`): the place for what
    Jen does LOCALLY because of this change (Author Kea Config's `[subnets]` record). If it raises, the change did not stand: every
    target is put back exactly as for a failed restart, a revert that fails is `rollback_failed`, and the result is `rolled_back`
    with `last_code == "finalize-failed"` - never ok.

    Q212: `transport="file"` forces the file path (the three control-socket routes and investigation logging's two callers pass it: a change to `control-sockets` is never sent over the
    socket it changes, and the host restores the marker from the FILE); None lets each server's own transport decide (`_transport`).

    Never raises — a per-server exception during planning aborts the
    whole change set with that exception's text as the line, matching
    every converted loop's existing `except Exception as e:
    errors.append(f"❌ {name}: {e}")` shape exactly (so
    tests/test_no_raw_exception_leaks.py's allowlist state doesn't
    need a new entry — this is the identical pattern, just moved)."""
    code_messages = code_messages or {}
    conflict_phrase = conflict_phrase or _default_conflict_phrase

    candidates = servers if servers is not None else extensions.KEA_SERVERS
    planned: list[tuple[dict, str]] = []
    lines: list[tuple[str, str]] = []
    for s in candidates:
        kind = _transport_for_run(s, service, transport)
        if kind != "off":
            planned.append((s, kind))
        elif str(s.get("config_transport") or "").strip() == "off":
            lines.append(
                (
                    "success",
                    f"ℹ️ {s.get('name') or s.get('ssh_host') or '?'}: read-only - Jen never changes its configuration",
                )
            )
    if not planned:
        return ChangeSetResult(status="noservers", last_code="noservers", lines=lines)
    if waited >= 1:
        lines.insert(0, ("success", f"ℹ️ waited {round(waited)} s for another change"))

    targets: list[Target] = []
    last_code = "ok"
    added = None

    # ── Phase 1: plan ────────────────────────────────────────────────
    for server, kind in planned:
        name = server.get("name") or server.get("ssh_host") or f"Server {server.get('id')}"
        try:
            read_errors: list[str] = []
            planned_sha: str | None = None
            if kind == "api":
                _api.refresh_if_stale(
                    server, service
                )  # (Q216 AA12) facts older than a day are re-read before the gate is asked; consent is never re-asked
                gated = _api.probe_gate(
                    server, **_api._for(service)
                )  # no write without the probe's facts and the operator's consent; a remembered refusal (BB9 a) is needs-hands BEFORE the first read
                if gated:
                    lines.append(("error", f"❌ {name}: {_gate_for_reader(gated)}"))
                    refused = bool(_api.refusal_sentence(server, **_api._for(service)))
                    return ChangeSetResult(
                        "aborted",
                        "needs-hands" if refused else "needs-probe",
                        lines,
                        needs_hands=[name] if refused else [],
                        needs_hands_ids=[server.get("id")] if refused else [],
                    )
                if service in ("dhcp4", "dhcp6"):
                    # (Q216 BF6) the host's restore window is asked at PLAN, as the probe gate is: a mixed set inside it would write its file targets and then be refused by the api target
                    # (Q283) kea-dhcp6 has a session of its own, so its window is asked of ITS entry
                    from jen.services import investigation_logging as _inv  # lazy: that module imports this one

                    window = (
                        _inv.restore_window(server) if service == "dhcp4" else _inv.restore_window_for(server, service)
                    )
                    if window:
                        lines.append(("error", f"❌ {name}: {window} (nothing was written to any server)"))
                        return ChangeSetResult("aborted", "investigation-on", lines)
                notes: list[str] = []
                cfg, sha = _api.read(server, service, errors=read_errors, notes=notes)
                lines.extend(("warning", f"ℹ️ {name}: {note}") for note in notes)
                if cfg is None:  # a chosen transport that cannot be used aborts the set; it is never "not a target"
                    lines.append(
                        ("error", f"❌ {name}: {read_errors[0] if read_errors else 'the daemon did not answer'}")
                    )
                    return ChangeSetResult("aborted", "error", lines)
                unreadable = _api.record_unreadable(server, service)
                if unreadable:  # (Q217 AB9) a record that cannot be read needs no hands: it needs the store back, so it is its own code
                    lines.append(("error", f"❌ {name}: {unreadable}"))
                    return ChangeSetResult("aborted", "unreadable", lines)
                told: list = []
                unresolved = _api.pending_block(server, service, told=told)
                lines.extend(("warning", f"⚠️ {name}: {said}") for said in told)
                if unresolved:  # (fix row 2) an earlier change that nothing settled: stop before a file target is written for a change no api target will take
                    lines.append(("error", f"❌ {name}: {unresolved}"))
                    return ChangeSetResult(
                        "aborted", "needs-hands", lines, needs_hands=[name], needs_hands_ids=[server.get("id")]
                    )
                unloaded, planned_sha = _unloaded_edit(server, service, cfg, name)
                if unloaded:
                    lines.append(("error", f"❌ {name}: {unloaded}"))
                    return ChangeSetResult("aborted", "error", lines)
            else:  # say WHY nothing came back (an unreachable host is not an absent file)
                cfg, sha = _host.read_config_versioned(server, service, errors=read_errors)
            if cfg is None:
                if absent_is_expected and not read_errors:
                    cfg, sha = (
                        None,
                        "",
                    )  # the host answered and has no config file: the expected state of a target to author
                elif read_errors:  # (Q291, B1-6) a read that failed is not a file that is not there: SSH that dropped used to read "kea-dhcp4.conf not found on this server"
                    lines.append(("error", f"❌ {name}: its config could not be read ({read_errors[0]})"))
                    return ChangeSetResult("aborted", "error", lines)
                else:
                    conf_name = os.path.basename(
                        _conf_path_for(server, service)
                    )  # the file Jen looked for, which is the configured one
                    lines.append(("error", f"❌ {name}: {conf_name} not found on this server"))
                    return ChangeSetResult("aborted", "notfound-conf", lines)

            after_cfg, code = candidate_for(server, cfg) if candidate_for else mutate_fn(cfg)
            # (Q286, KA; the pass on Q285) "make the change again" after a split pair: a server that already holds EXACTLY the object asked for (its document, Kea's written-out defaults
            # aside) is done there - it is written again as it is, like any other target. A DIFFERENT object under that id or name is refused below as before
            wanted = getattr(code, "wanted", None)
            if wanted is not None and _api._is_the_change(server, service, cfg, wanted) is True:
                after_cfg, code = copy.deepcopy(cfg), "ok"
                lines.append(("success", f"ℹ️ {name}: it already has exactly this; it is written again as it is"))
            added = getattr(code, "added", None) or added
            last_code = code
            if code == "ok" and kind == "api":
                # (Q288) a value the daemon does not report would be lost: asked at PLAN, so a mixed set writes no server
                lost = _api.unreported_guard(service, cfg, after_cfg, server, digest=sha)
                if lost:
                    lines.append(("error", f"❌ {name}: {lost} (nothing was written to any server)"))
                    return ChangeSetResult("aborted", "guard", lines)
            if code == "ok":
                # before_sha doubles as "the sha this target's write is
                # guarded against" — expected_sha_for() overrides what
                # was actually just read (edit_subnet_post's form
                # carries a sha from when the form was OPENED, not now).
                expected = expected_sha_for(server) if expected_sha_for else sha
                if kind == "api" and not expected:
                    expected = sha  # (fix row 8) a blank form digest never turns the only compare the API path has into "no compare"
                targets.append(
                    Target(
                        server,
                        name,
                        cfg,
                        expected,
                        after_cfg,
                        code,
                        allow_overwrite=cfg is not None,
                        tls_paths=(
                            ()
                            if kind == "api"
                            else tuple(tls_paths_for(server))
                            if tls_paths_for
                            else tuple(tls_paths or ())
                        ),
                        transport=kind,
                        planned_sha=planned_sha if kind == "api" else None,
                    )
                )
                continue
            if code in skip_codes:
                lines.append(("success", f"ℹ️ {name}: {code_messages.get(code, code)}"))
                continue
            # Any other code aborts the whole change set before any write.
            lines.append(("error", f"❌ {name}: {code_messages.get(code, code)}"))
            return ChangeSetResult("aborted", code, lines)
        except Exception as e:
            lines.append(("error", f"❌ {name}: {e}"))
            return ChangeSetResult("aborted", "error", lines)

    if not targets:
        return ChangeSetResult("nothing", last_code, lines)

    # ── Phase 2: preflight every target before touching anything ─────
    preflight_failed = False
    for t in targets:
        if t.transport == "api":
            res = _safe(_api.test, t.server, service, t.after_cfg)
        else:
            res = _safe(
                _host.test_config,
                t.server,
                service,
                t.after_cfg,
                tls_paths=t.tls_paths,
                **({"helper_only": True} if helper_only else {}),
            )
        if not res.get("ok"):
            preflight_failed = True
            if res.get("code") == "conflict":
                lines.append(("error", _conflict_line(t, conflict_phrase(t.name), service)))
            else:
                lines.append(("error", _failure_line(t.name, res, daemon_label)))
    if preflight_failed:
        lines.append(("error", "ℹ️ nothing was changed on any server"))
        return ChangeSetResult("aborted", "testerror", lines)

    # ── Phase 3: commit sequentially, revert on the first failure ────
    committed: list[Target] = []
    # file targets first (written, not yet live), then api targets (live at once): the window in which servers disagree is the restarts only
    commit_order = [t for t in targets if t.transport != "api"] + [t for t in targets if t.transport == "api"]
    for at, t in enumerate(commit_order):
        if t.transport == "api":
            res = _safe(
                _api.apply,
                t.server,
                service,
                t.after_cfg,
                t.before_sha,
                summary,
                before_cfg=t.before_cfg,
                planned_sha=t.planned_sha,
                refreshed=True,  # (Q222, AG6) the Plan asked `refresh_if_stale` for this change; one change, one re-read
            )
        else:
            res = _safe(
                _host.apply_config,
                t.server,
                service,
                t.after_cfg,
                tls_paths=t.tls_paths,
                allow_overwrite=t.allow_overwrite,
                expect_sha256=t.before_sha,
                summary=summary,
                **({"helper_only": True} if helper_only else {}),
            )
        if res.get("ok"):
            t.applied_sha = res.get("sha256")
            t.note = str(res.get("note") or "") if t.transport == "api" else ""
            committed.append(t)
            if t.transport == "api" and at < len(commit_order) - 1:
                _wait_for_ha(
                    t, service, lines
                )  # (Q269) the next target's change waits for this one's server to be steady
            continue

        # First failure — revert every already-committed target.
        if res.get("code") == "conflict":
            lines.append(("error", _conflict_line(t, conflict_phrase(t.name), service)))
        else:
            lines.append(("error", _failure_line(t.name, res, daemon_label)))

        # (Q286, KW) the answer to this File target's write was lost: what its file holds is read, never assumed. A write that landed is rolled back with the others; a file that
        # cannot be read is a stored notice. "was never changed" is said only when the read says so.
        landed = write_not_known = holds_neither = False
        if t.transport != "api" and res.get("raised"):
            state, sha = _file_state(t, service, helper_only)
            if state in ("new", "both"):
                landed, t.applied_sha = True, sha
                committed.append(t)
                lines.append(
                    (
                        "error",
                        f"↩️ {t.name}: the answer to the write was lost, and its file holds the change, so it is put back",
                    )
                )
            elif state in ("unknown", "neither"):
                write_not_known, holds_neither = True, state == "neither"

        revert_failed: list[Target] = []  # the revert call itself failed: still on the NEW config
        api_refused: set = set()  # (Q224, AJ9) an api target whose rollback was refused before anything was sent: daemon AND file keep the new config, no row
        api_unknown: set = set()  # (Q227, AM14) an api target whose rollback RAISED: it reported neither what was sent nor what stood, so neither is claimed
        file_unknown: set = set()  # (Q228, AN21) a file target whose restore RAISED: "still have the NEW config" is a claim about a file nothing read back
        rolled_unproved: list = []  # (Q288, LZ) api targets whose rollback left its own record
        restart_stuck: list[Target] = []  # the previous config is back but the daemon would not restart on it
        for done in reversed(committed):
            rres = _restore_target(done, service, summary, helper_only)
            if not rres.get("ok"):
                revert_failed.append(done)
                if done.transport != "api" and rres.get("raised"):
                    file_unknown.add(done.key)
                if done.transport == "api":
                    if rres.get("record_stays"):
                        rolled_unproved.append(done.key)
                    if rres.get("raised"):
                        # (Q227, AM14) `_safe` turned a raise into a result with neither `needs_hands` nor `sent`, which satisfied the first disjunct below: a rollback that had
                        # SUCCEEDED and then raised in its bookkeeping read "still have the NEW config ... restore"
                        api_unknown.add(done.key)
                    elif not rres.get("needs_hands") or rres.get("sent") is False:
                        # (Q226, AL27) and a refusal BEFORE the send that carries `needs_hands` (`pending_block`: an EARLIER change's row is unresolved) says `sent: False` - the daemon
                        # and the file keep the change, and the line must not call a rollback that never started "half done"
                        # (Q225, AK5) every rollback result WITHOUT `needs_hands` leaves the daemon in ONE state, the change still standing: a refusal before the set (`guard`, `noanswer`,
                        # `conflict`, `unreadable` - nothing was sent), a set Kea refused (`set-failed`), or a write refused and the set proved undone (`write-failed`). Only a `guard`
                        # was counted, and the three other nothing-sent refusals read "did not complete ... Settle it now" with no pending row for the button to settle
                        api_refused.add(done.key)
                    # (Q223, AH2) an api target's rollback is judged by the daemon's own answer, and its result says which half stood: the line carries it instead of "still have the NEW config",
                    # which is true of a file target whose restore failed and may be false of a daemon that went back while its file did not
                    lines.append(
                        (
                            "error",
                            f"❌ {done.name}: rollback over the API: {_tail(rres.get('detail')) or rres.get('code') or 'no answer'}",
                        )
                    )
                continue
            _say_left_out(done, rres, lines)
            if done.transport == "api" and done is not committed[0]:
                _wait_for_ha(
                    done, service, lines
                )  # (Q269) an api target put back is live at once: the next one waits for it
            if restart and done.transport == "file":
                rres_restart = _restart(done, service, daemon_label, lines)
                if rres_restart.get("ok") and done is not committed[0]:
                    _wait_for_ha(
                        done, service, lines
                    )  # (Q269) the next target put back waits for this server to be steady
                if not rres_restart.get("ok"):
                    # v5.65.6 (Q95) - this was a warning line and the status stayed "aborted", which is
                    # never persisted: the Servers banner never showed it and the operator could miss
                    # that Kea is DOWN on a server that was rolled back. It is the same state as the
                    # restart-phase rollback below, so it gets the same treatment: an error line,
                    # rollback_failed, needs_hands, and the persisted banner.
                    restart_stuck.append(done)
                    lines.append(
                        (
                            "error",
                            f"❌ {done.name}: previous config restored but {daemon_label} did not restart on it "
                            f"({_tail(rres_restart.get('detail'))})",
                        )
                    )

        # Q212: an api write whose outcome the daemon's own answer could not prove may carry the change. (Q288, LZ) one that was never sent (`sent: False`) does not
        unproved = [t] if res.get("needs_hands") and res.get("sent") is not False else []
        if revert_failed or restart_stuck or unproved or write_not_known:
            # v5.28.1 (Q26, A1) — name all three groups correctly.
            # `revert_failed` holds targets whose REVERT call itself
            # failed, meaning THEY still carry the new config — the
            # previous wording had this exactly backwards, telling an
            # operator reading it for recovery instructions the
            # opposite of reality.
            if revert_failed:
                failed_keys = {d.key for d in revert_failed}  # by id: two servers may share a name
                still_new = [
                    d.name
                    for d in revert_failed
                    if (d.transport != "api" and d.key not in file_unknown) or d.key in api_refused
                ]
                file_not_known = [d.name for d in revert_failed if d.key in file_unknown]
                api_half = [
                    d.name
                    for d in revert_failed
                    if d.transport == "api" and d.key not in api_refused and d.key not in api_unknown
                ]
                api_not_known = [d.name for d in revert_failed if d.key in api_unknown]
                rolled_back = [d.name for d in committed if d.key not in failed_keys]
                if write_not_known:
                    untouched = f"which config {t.name}'s file holds is not known (below)"
                elif landed:
                    # (Q288, MD 1) a file whose restore raised was read by nobody: the line that says so is the only one about it
                    held = t.key in failed_keys and t.key not in file_unknown
                    untouched = f"{t.name}'s file holds the change its write made" if held else ""
                else:
                    untouched = (
                        f"{t.name} was never changed" if not unproved else f"{t.name} may carry the change (below)"
                    )
                parts = []
                if still_new:
                    parts.append(
                        f"{', '.join(still_new)} still have the NEW config (their rollback failed)"
                    )  # true of a file target, and (Q224, AJ9) of an api target refused before its set: daemon and file alike
                if api_half:
                    parts.append(
                        f"{', '.join(api_half)}: the rollback over the API did not complete (what the daemon and the file hold is in the line above; Settle it now on the Write mode card)"
                    )
                if api_not_known:
                    parts.append(f"{', '.join(api_not_known)}: {ROLLBACK_NOT_KNOWN}")
                if file_not_known:
                    parts.append(f"{', '.join(file_not_known)}: {RESTORE_NOT_KNOWN}")
                lines.append(
                    (
                        "error",
                        f"🛑 ROLLBACK FAILED — {'; '.join(parts)}; {', '.join(rolled_back) or '(none)'} were rolled back to the old config"
                        f"{'; ' + untouched if untouched else ''}. Fix by hand: Servers → Config history → restore.",
                    )
                )
            if restart_stuck:
                lines.append(("error", "🛑 ROLLBACK FAILED — " + _by_hand_for(restart_stuck)))
            not_proved_line = ""
            kept_record: list = []
            if unproved:
                # (Q285; Q288, LZ) NOT PROVED is for a change that is not proved and whose record stays - no answer to the set, or an answered set whose write or read-back was not proved. A change
                # Kea REFUSED keeps the by-hand line. The record decides whether the settlement can end the notice, so both are remembered when it stays
                if res.get("unanswered") or res.get("record_stays"):
                    kept_record = unproved
                    if res.get("unanswered") or not res.get("refused"):
                        not_proved_line = _not_proved_line(
                            unproved,
                            shown=res.get("shown"),
                            put_back=bool(committed),
                            written=not (res.get("unanswered") or res.get("file_untouched")),
                        )
                lines.append(("error", not_proved_line or "🛑 ROLLBACK FAILED — " + _by_hand_for(unproved)))
            unread = [t] if write_not_known else []
            still = {d.key for d in revert_failed + restart_stuck}
            others = [d.name for d in committed if d.key not in still]
            if unread:
                conf = os.path.basename(_conf_path_for(t.server, service))
                lines.append(
                    (
                        "error",
                        f"🛑 NOT KNOWN for {t.name}: the answer to the write of {conf} was lost and "
                        + (
                            "the file as it was read afterward holds neither this change nor what it had before. "
                            if holds_neither
                            else "the file could not be read back, so it may carry the change. "
                        )
                        + "Check that file on the host before Kea restarts there (Servers → Config history shows the file as it is now)."
                        + (
                            f" The servers changed before it were put back: {', '.join(others)}."
                            if others and not revert_failed
                            else ""
                        ),
                    )
                )
            needs = revert_failed + restart_stuck + unproved + unread
            return ChangeSetResult(
                "rollback_failed",
                res.get("code", "error"),
                lines,
                needs_hands=[d.name for d in needs],
                needs_hands_ids=[d.key for d in needs],
                # (Q229, AO26) the definition Q228 gave the line above: a file target whose restore RAISED is not known, so it is not named as still carrying the new config
                # (Q234, AQ16) an api target whose rollback raised is not known either: the line above says so, and the list said "still new"
                still_new_ids=[d.key for d in revert_failed if d.key not in file_unknown and d.key not in api_unknown],
                not_known_ids=[d.key for d in unread]
                + [d.key for d in revert_failed if d.key in file_unknown or d.key in api_unknown],
                unproved=[d.name for d in kept_record],
                unproved_ids=[d.key for d in kept_record],
                not_proved_line=not_proved_line,
                put_back=[d.name for d in committed if d.key not in still] if kept_record else [],
                rolled_unproved_ids=rolled_unproved,
                file_unknown=[d.name for d in unread] + [d.name for d in revert_failed if d.key in file_unknown],
                added=added,
            )

        if committed:
            names = ", ".join(d.name for d in committed)
            lines.append(
                ("error", f"↩️ reverted {_plural(len(committed), 'server')} that had already been updated: {names}")
            )
        return ChangeSetResult("aborted", res.get("code", "error"), lines)

    # ── Phase 4: restart (every apply succeeded) ──────────────────────
    # `config.applied` is emitted only once the change stands: a restart failure below (or a finalize
    # failure, phase 5) rolls it back, and a timeline entry saying it was applied would be false.
    restartable = [
        t for t in targets if t.transport == "file"
    ]  # an api target is live already and has nothing to restart
    if restart and restartable:
        restarts = {}  # by id, never by the free-text name
        for at, t in enumerate(restartable):
            restarts[t.key] = _restart(t, service, daemon_label, lines)
            if restarts[t.key].get("ok") and at < len(restartable) - 1:
                _wait_for_ha(t, service, lines)  # (Q269) the next restart waits for this server to be steady
        failed = [t for t in restartable if not restarts[t.key].get("ok")]
        if failed:
            # A restart failed although the config passed preflight and was written: the daemon
            # cannot start from what it was just handed (and the restart already stopped the old
            # process). "The config is valid, restart it by hand" is not an honest state to leave a
            # server in, so EVERY target goes back to what it had and is restarted again — putting
            # only the failed one back would leave the servers disagreeing, the very state this
            # module exists to prevent.
            for t in failed:
                lines.append(
                    (
                        "error",
                        f"❌ {t.name}: {daemon_label} did NOT restart on the new config "
                        f"({_tail(restarts[t.key].get('detail'))})",
                    )
                )
            stuck = _put_everything_back(
                targets, service, summary, daemon_label, lines, restart=True, helper_only=helper_only
            )
            names = [t.name for t in failed]
            if stuck:
                lines.append(("error", "🛑 ROLLBACK FAILED — " + _by_hand_for(stuck)))
                return ChangeSetResult(
                    "rollback_failed",
                    "restart-failed",
                    lines,
                    names,
                    [s.name for s in stuck],
                    needs_hands_ids=[s.key for s in stuck],
                    # (Q234, AQ10) the two lists, as the multi-target block fills them: this is the return a ONE-server change set reaches
                    still_new_ids=[s.key for s in stuck if s.revert_failed and not s.restore_raised],
                    not_known_ids=[s.key for s in stuck if s.revert_failed and s.restore_raised],
                )
            lines.append(
                (
                    "error",
                    f"↩️ rolled back: {', '.join(t.name for t in targets)} {'is' if len(targets) == 1 else 'are'} "
                    f"on the previous config and {daemon_label} restarted; the change was NOT applied.",
                )
            )
            return ChangeSetResult("rolled_back", "restart-failed", lines, names)

    # ── Phase 5: finalize (v5.68.0-beta.16, Q151) ─────────────────────
    # Everything Jen does LOCALLY on the strength of this change (Author Kea Config's `[subnets]` record) joins the
    # transaction: it runs after every target committed, and an exception from it is a failure of the whole change,
    # exactly like a failed restart - every target is put back, a revert that fails is `rollback_failed` (an incident
    # on the Servers page), and the change is reported `rolled_back`, never ok. It used to run after the "ok" in the
    # route, where an OSError left Kea changed and Jen's map old and a Kea-valid, Jen-invalid name failed after every
    # server had already committed.
    if finalize is not None:
        try:
            finalize(
                ChangeSetResult(
                    "ok", "ok", list(lines), covered=[t.name for t in targets], covered_ids=[t.key for t in targets]
                )
            )
        except Exception as e:
            logger.warning(f"kea_changeset: finalize raised {type(e).__name__}: {e}")
            lines.append(
                (
                    "error",
                    f"❌ Jen could not record this change on its own side ({type(e).__name__}); "
                    "every server is being put back as it was.",
                )
            )
            stuck = _put_everything_back(
                targets, service, summary, daemon_label, lines, restart=restart, helper_only=helper_only
            )
            if stuck:
                lines.append(("error", "🛑 ROLLBACK FAILED — " + _by_hand_for(stuck)))
                return ChangeSetResult(
                    "rollback_failed",
                    "finalize-failed",
                    lines,
                    [],
                    [s.name for s in stuck],
                    needs_hands_ids=[s.key for s in stuck],
                    # (Q234, AQ10) the two lists, as the multi-target block fills them: this is the return a ONE-server change set reaches
                    still_new_ids=[s.key for s in stuck if s.revert_failed and not s.restore_raised],
                    not_known_ids=[s.key for s in stuck if s.revert_failed and s.restore_raised],
                )
            lines.append(
                (
                    "error",
                    f"↩️ rolled back: {', '.join(t.name for t in targets)} "
                    f"{'is' if len(targets) == 1 else 'are'} on the previous config; the change was NOT applied.",
                )
            )
            return ChangeSetResult("rolled_back", "finalize-failed", lines, [t.name for t in targets])

    for t in targets:
        _events.emit("config.applied", server=t.name, detail=summary)
        if t.transport == "api":
            lines.append(("success", f"✅ {t.name}: {summary}, over the API, no restart"))
            if t.note:  # (Q291, B1-5) what the write could not do after the change stood was said to nobody, and the next change was refused for it
                lines.append(("warning", f"⚠️ {t.name}: {t.note}"))
            continue
        lines.append(("success", f"✅ {t.name}: {summary}" + (f", {daemon_label} restarted" if restart else "")))
        if (
            _declared(t.server, **_api._for(service)) == "api" and restart
        ):  # a FILE write onto a server whose transport is api: record what its daemon runs now, so the next API write is not read as external
            _safe(_api.record_daemon_after_file_change, t.server, service, summary)
    return ChangeSetResult(
        "ok", "ok", lines, covered=[t.name for t in targets], covered_ids=[t.key for t in targets], added=added
    )


def _put_everything_back(targets, service, summary, daemon_label, lines, *, restart, helper_only=False) -> list[Target]:
    """Put EVERY target back as it was (reverse order): the previous config re-applied, or the file Jen created removed again; with
    `restart` the daemon is restarted on it. Appends one error line per target that could not be put back. Returns the TARGETS that are
    stuck (a revert or the second restart that failed) - the caller names them for a person and keys them by id."""
    stuck: list[Target] = []
    for t in reversed(targets):
        rres = _restore_target(t, service, summary, helper_only)
        if not rres.get("ok"):
            t.revert_failed = True
            t.restore_raised = bool(rres.get("raised"))
            stuck.append(t)
            not_known = ""
            if t.restore_raised:
                not_known = "; " + (ROLLBACK_NOT_KNOWN if t.transport == "api" else RESTORE_NOT_KNOWN)
            lines.append(
                (
                    "error",
                    f"❌ {t.name}: could not put the previous config back ({_tail(rres.get('detail'))}){not_known}",
                )
            )
            continue
        _say_left_out(t, rres, lines)
        if not restart or t.transport != "file":
            if t.transport == "api" and t is not targets[0]:
                _wait_for_ha(
                    t, service, lines
                )  # (Q269) an api target put back is live at once: the next one waits for it
            continue
        again = _restart(t, service, daemon_label, lines)
        if again.get("ok") and t is not targets[0]:
            _wait_for_ha(t, service, lines)  # (Q269) the next target put back waits for this server to be steady
        if not again.get("ok"):
            stuck.append(t)
            lines.append(
                (
                    "error",
                    f"❌ {t.name}: previous config restored but {daemon_label} did not restart on it "
                    f"({_tail(again.get('detail'))})",
                )
            )
    return stuck


# ── what a person must be told about (v5.65.1, Q90) ──────────────────────────
# A change set that ended "rolled_back" or "rollback_failed" is shown once, in the flash lines
# of the request that made it. The Servers page keeps it in front of the operator until they
# dismiss it (or a later change set succeeds), because a "rollback_failed" is a server that may
# be on the wrong config or stopped, and a flash is easy to miss.

ATTENTION_KEY = "changeset_attention"

# The banner's most incidents at once; the oldest clean-rollback notes go first when it is full.
_MAX_INCIDENTS = 20

# v5.66.0-beta.3 (Q105 a) — a `rollback_failed` incident is the only persistent record that a
# daemon may be STOPPED; losing one to make room for a newer note would be worse than the note
# never existing. The soft cap above is never enforced against one — if every incident on the
# list is an unresolved `rollback_failed`, the list is allowed to exceed it. This hard ceiling
# is the only real bound: twenty unresolved stopped daemons is a human's problem long before it
# is a storage one, but the stored note itself still can't be allowed to grow forever.
_INCIDENTS_HARD_CEILING = 200


class MalformedNote(ValueError):
    """The stored recovery note is text that is not a note (Q189, AE3). A read that must not turn it into "nothing is waiting" raises this; a write that would put a new incident over it refuses."""


_OUTCOME_STATUSES = ("rolled_back", "rollback_failed")
_OUTCOME_OPTIONAL_LISTS = (
    "needs_hands",
    "needs_hands_ids",
    "lines",
    "failed_restart",
    "unproved",
    "unproved_ids",
    "file_unknown",
    "put_back",
    "rolled_unproved_ids",
)


def _is_server_id(value) -> bool:
    """A server id as Jen writes one: an int (not a bool) or a non-blank string (second pass, Q190: `server_id: false` and `[]` were 'a server id')."""
    return (isinstance(value, int) and not isinstance(value, bool)) or (isinstance(value, str) and bool(value.strip()))


def _is_timestamp(value) -> bool:
    """`at` as Jen writes it (an ISO-8601 time) - text that does not parse is not a time Jen wrote."""
    if not isinstance(value, str):
        return False
    from datetime import datetime

    try:
        datetime.fromisoformat(value.strip())
    except ValueError:
        return False
    return True


def recognized_incident(entry) -> bool:
    """Is `entry` an incident Jen wrote (Q190, AF3)? An ATTENTION incident is `kind == "attention"` with a known `category`, a `service` of dhcp4 / dhcp6 / d2, a `server_id` and a `summary` and
    `at` that are text. An OUTCOME incident (a rolled-back or failed-rollback change, and the single note of 5.65.x) is a `status` of `rolled_back` or `rollback_failed` with a `service` and an
    `at` that are text; `needs_hands`, `needs_hands_ids`, `lines` and `failed_restart` are optional, and when present are lists - a record from before ids were kept stays valid. Anything else is an
    entry Jen cannot read: it is KEPT (never cleared by a clean run, never written over) until a superadmin sets the note aside."""
    if not isinstance(entry, dict):
        return False
    if entry.get("kind") == ATTENTION_KIND:
        return (
            entry.get("category") in ATTENTION_CATEGORIES
            and entry.get("service") in ("dhcp4", "dhcp6", "d2")
            and _is_server_id(entry.get("server_id"))
            and isinstance(entry.get("summary"), str)
            and _is_timestamp(entry.get("at"))
        )
    return (
        entry.get("status") in _OUTCOME_STATUSES
        and isinstance(entry.get("service"), str)
        and _is_timestamp(entry.get("at"))
        and all(isinstance(entry[k], list) for k in _OUTCOME_OPTIONAL_LISTS if k in entry)
    )


def _incidents_of(raw, strict: bool = False) -> list[dict]:
    """The unresolved incidents in a stored note (v5.65.10, Q99). The note is `{"incidents": [...]}`; the
    single-note shape written by 5.65.1 to 5.65.9 (`{"status": ..., "service": ...}`) is read as a list of
    one, so a note recorded before an upgrade is neither lost nor misread.

    `strict` (Q189, AE3; Q190, AF3): the only shapes are (a) nothing - `None` or `""`, (b) a dict whose `incidents` is a list of RECOGNIZED incidents (`recognized_incident`), (c) the 5.65.x
    single note, which is one recognized outcome incident. Anything else raises `MalformedNote` naming the entry's INDEX, never its text - a writer that read it as `[]` would write its new
    incident over text it never understood, and "a list of dicts" is not a shape: `{"incidents": [{}]}` was accepted, and a clean run deleted the empty entry as "resolved".
    Without `strict` the reader stays forgiving (the Servers banner reads the note on every page load): anything unreadable is no incidents, and an entry that is a dict is kept in the list
    (`_incident_cleared` keeps it, and the banner says an incident Jen cannot read is on record)."""
    import json

    if raw is None or raw == "":
        return []
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except Exception:
        if strict:
            raise MalformedNote("the incident note is not readable") from None
        return []
    if not isinstance(data, dict):
        if strict:
            raise MalformedNote("the incident note is not readable")
        return []
    if "incidents" in data and strict:
        listed = data["incidents"]
        if not isinstance(listed, list):
            raise MalformedNote("the incident note is not readable")
        for index, entry in enumerate(listed):
            if not recognized_incident(entry):
                raise MalformedNote(f"entry {index} of the incident note is not an incident Jen recognizes")
        return list(listed)
    if isinstance(data.get("incidents"), list):
        return [i for i in data["incidents"] if isinstance(i, dict)]
    if strict:
        if data.get("status") and recognized_incident(data):
            return [data]  # the single note of 5.65.x is one outcome incident by the same rule
        raise MalformedNote("the incident note is not readable")
    if data.get("status"):
        return [data]
    return []


def _incident_servers(incident: dict) -> list[str]:
    """The servers an incident is about, as a sortable list of strings: their ids when the incident carries them (v5.69.0-beta.3, Q172), else the names."""
    return sorted(str(x) for x in (incident.get("needs_hands_ids") or incident.get("needs_hands") or []))


def _incident_cleared(incident: dict, result: ChangeSetResult, service: str) -> bool:
    """Does this clean run resolve `incident`? (v5.65.8, Q97; per incident since v5.65.10.)

    A `rolled_back` incident says every server was put back and is running, so any later clean run
    clears it. A `rollback_failed` incident is the only persistent sign that a daemon may be STOPPED: a
    clean run clears it only when it was for the same service and covered every server in its
    `needs_hands` (a clean restart of each is proof it is running); otherwise it stays until an admin
    dismisses it."""
    if not recognized_incident(incident):
        return False  # Q190 (AF3): FAIL CLOSED - an entry Jen cannot read is kept, never cleared by a clean run (an empty dict used to read as 'a rolled_back note' and be deleted)
    if incident.get("kind") == ATTENTION_KIND:
        return False  # Q187: an unproved recovery is cleared by a verified recovery of THAT server and service, or acknowledged - never by an unrelated change
    if incident.get("status") != "rollback_failed":
        return True
    if incident.get("file_unknown"):
        return False  # (Q286, KW) a later change reads that file and writes it again, lost change and all: only a person who has looked at it ends this notice
    if incident.get("service") != service:
        return False
    needs_ids = incident.get("needs_hands_ids")
    if needs_ids and result.covered_ids:  # compared by server id (v5.69.0-beta.3, Q172): two servers may share a name
        return set(needs_ids) <= set(result.covered_ids)
    return set(incident.get("needs_hands") or []) <= set(
        result.covered
    )  # an incident recorded before ids were kept, or a result built without them


def _with_attention(fn, strict: bool = True) -> bool:
    """Read-modify-write the incident note as ONE locked transaction (v5.69.0-beta.19, Q188, AD5). `fn(incidents: list[dict]) -> list[dict] | None` receives the incidents as the note holds them
    UNDER the row lock and returns the new list (None: leave the note alone); the note is the settings row `changeset_attention`, read `FOR UPDATE` and written in the same transaction, so two workers
    recording two incidents (or one recording while another acknowledges) both land. Returns False - never raises, never reports as done what is not - when the transaction could not complete.

    Q189 (AE3): the stored note is parsed STRICTLY. A value that is not a note makes the transaction refuse (nothing is written, False comes back) - it is never read as `[]` and written over.
    `strict=False` is the one sanctioned reset, used by `set_aside_unreadable_note` after the raw value has been copied to a key of its own."""
    import json

    from jen.models import user as _user

    def mutate(raw):
        new = fn(_incidents_of(raw, strict=strict))
        if new is None:
            return None
        return json.dumps({"incidents": new}) if new else ""

    try:
        return bool(_user.update_global_setting(ATTENTION_KEY, mutate))
    except Exception as e:
        logger.error(f"kea_changeset: the incident note transaction failed: {type(e).__name__}")
        return False


def record_outcome(result: ChangeSetResult, service: str, summary: str) -> bool:
    """Remember a rolled-back / failed-rollback outcome for the Servers page; resolve incidents after a
    clean run. Best-effort telemetry: never raises, never changes the result.

    v5.65.10 (Q99): the note is a LIST of unresolved incidents. It used to be one slot that every new
    rolled-back / failed-rollback result overwrote, so a `rolled_back` on kea-b replaced an unresolved
    `rollback_failed` on kea-a ("nothing was changed", and the next clean run cleared it while a daemon
    was still stopped), and a second `rollback_failed` replaced the first one's `needs_hands`. Now each
    outcome is appended; a clean run drops the incidents it covers and the key is cleared only when none
    is left. v5.69.0-beta.19 (Q188, AD5): through `_with_attention` - one locked transaction.

    Q189 (AE3): returns False when the note could not be updated (an unreadable stored note is refused, never overwritten); True otherwise."""
    done = True
    try:
        from datetime import datetime, timezone

        from jen.models import user as _user

        if result.status in ("rolled_back", "rollback_failed"):
            incident = {
                "status": result.status,
                "service": service,
                "summary": summary,
                "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "failed_restart": list(result.restart_failures),
                "needs_hands": list(result.needs_hands),
                "needs_hands_ids": list(result.needs_hands_ids),
                "lines": [text for kind, text in result.lines if kind == "error"][-6:],
            }
            if result.not_proved_line:
                incident["not_proved"] = result.not_proved_line
            if result.unproved_ids:
                incident.update(unproved=list(result.unproved), unproved_ids=list(result.unproved_ids))
            if result.put_back:
                incident["put_back"] = list(result.put_back)
            if result.rolled_unproved_ids:
                incident["rolled_unproved_ids"] = list(result.rolled_unproved_ids)
            if result.file_unknown:
                incident["file_unknown"] = list(result.file_unknown)

            def add(incidents):
                # the same trouble again (same kind, service and servers) refreshes its incident, it does not pile up
                same = (incident["status"], service, _incident_servers(incident))
                incidents = [i for i in incidents if (i.get("status"), i.get("service"), _incident_servers(i)) != same]
                incidents.append(incident)
                while len(incidents) > _MAX_INCIDENTS:
                    # v5.65.10 (Q99) preferred evicting a resolved `rolled_back` note; v5.66.0-beta.3 (Q105 a) makes that literal: an unresolved `rollback_failed` is NEVER evicted to stay under this
                    # soft cap - only the hard ceiling below can drop one (Q187: nor is an unproved recovery, for the same reason: the daemon may be stopped)
                    drop = next(
                        (
                            i
                            for i in incidents
                            if i.get("status") != "rollback_failed" and i.get("kind") != ATTENTION_KIND
                        ),
                        None,
                    )
                    if drop is None:
                        break
                    incidents.remove(drop)
                if len(incidents) > _INCIDENTS_HARD_CEILING:
                    logger.error(
                        f"kea_changeset: {len(incidents)} unresolved incidents on record - past the {_INCIDENTS_HARD_CEILING}-incident hard ceiling; the oldest are being dropped from the "
                        "stored note (the newest 200 are kept). Each one may mean a server is still stopped; this many unresolved at once needs a human, not a bigger list."
                    )
                    del incidents[: len(incidents) - _INCIDENTS_HARD_CEILING]
                return incidents

            done = _with_attention(add)
            # v5.65.8 (Q97): the audit log used to record only that someone DISMISSED the notice. A rollback
            # is an event in its own right (and a rollback_failed is a server that may be stopped).
            _user.audit(
                "CONFIG_ROLLBACK_FAILED" if result.status == "rollback_failed" else "CONFIG_ROLLED_BACK",
                service,
                f"{summary}"
                + (f"; needs attention: {', '.join(result.needs_hands)}" if result.needs_hands else "")
                + (f"; restart failed on: {', '.join(result.restart_failures)}" if result.restart_failures else ""),
            )
        elif result.status == "ok":

            def clear(incidents):
                left = [i for i in incidents if not _incident_cleared(i, result, service)]
                return left if len(left) != len(incidents) else None

            done = _with_attention(clear)
    except Exception as e:
        logger.debug(f"kea_changeset: could not record the outcome: {e}")
        return False
    return done


# ── an unproved recovery is a persistent incident (v5.69.0-beta.18, Q187, AC3) ───────────────────────────────────────────────────────────────
# A direct-socket operation changes the Kea host and then Jen's own settings; when it fails, the route puts the host back - and says "undone" only when that is PROVED. What could not be
# proved (a restore that found the file already matching, a restart that did not verify, material that could not be reinstalled, a socket that never answered) is a state a flash and an audit
# row nobody reads do not keep in front of anyone. It is the same persistent note as `rolled_back` / `rollback_failed`, with a category, a server and a service, and it is cleared by
# a verified recovery of that server and service (a later successful operation on it that probed the endpoint) or acknowledged by a superadmin. It never carries a socket entry or a credential.

ATTENTION_KIND = "attention"
ATTENTION_CATEGORIES = {
    "remote-unknown": "Jen could not read what the daemon's control sockets were before the change, so it could not put them back.",
    "restored-restart-unverified": "The daemon's config file is back as it was, but Jen did not restart the daemon on it, so it may still be running the change.",
    "restart-failed": "The previous config was put back but the daemon did not restart on it, so it may be stopped or running the change.",
    "tls-not-restored": "The certificate Jen installed for the control socket could not be put back, so a restored socket may meet a certificate issued for another address.",
    "tls-local-stale": "The certificate on the Kea host is the one it had, but Jen's own copy of it may not be the one on the host: its expiry warning and the next recovery read that copy.",
    "restored-endpoint-unreachable": "The daemon's sockets and certificate were put back and it was restarted, but the endpoint Jen uses did not answer as the right daemon afterward.",
    "probe-pending": "The new control socket was added but has not answered Jen yet. It stays in the daemon's config and Jen's settings are unchanged; run the setup again to probe it.",
    "aborted": "The recovery could not be applied, so the daemon may still carry the failed change.",
    "tls-superseded": 'A server that is not dialed over https now may still run a certificate from a CA Jen has since replaced. When it is dialed over https again, remove its direct socket and set it up again. On Kea 3.2 and later do not remove it: "Changing a socket by hand" in the admin guide has the steps.',
    "record-forgotten": "Jen's record of a certificate was forgotten on the operator's word while the daemon may still present it; its expiry is not watched. A later setup of the socket, or its removal, ends this.",
    "config-api-unverified": "A configuration Jen wrote over the daemon's own API (a change, a restored revision, or an import) was not confirmed by the daemon's own answer, or the daemon took it and its file was not written, so the daemon may or may not be running it, and its file may or may not carry it. Ask the daemon. If it runs the change and the file waits, an edit on the host the daemon never loaded is the way out of it: restart Kea there (or reload its configuration), then Settle it now on the server's Write mode card; after a write Kea itself REFUSED, restore the revision you want from Config history.",
    "config-restart-failed": "A config Jen wrote to the Kea host (a restored revision, or an import) is on disk, but the daemon did not restart on it, so it may be stopped or still running the config it had before. A restart that works ends this.",
    "rotation-pending": "A CA rotation changed what this server's daemon depends on and has not finished recording it. Health names it; the next Rotate, or Forget stale records, finishes it from Jen's files - it is not acknowledged away.",
}


def _same_server(incident: dict, server_id) -> bool:
    return str(incident.get("server_id")) == str(
        server_id
    )  # (ids are compared as strings: a stored 1 and a posted "1" are one server)


def record_attention(
    server_id,
    service: str,
    operation: str,
    category: str,
    when=None,
    *,
    server_name: str = "",
    detail: str = "",
    ca_fingerprint: str = "",
    file_untouched: bool = False,
) -> bool:
    """Record an unproved recovery for the Servers page and Health (Q187, AC3). `category` is one of `ATTENTION_CATEGORIES`; `operation` is a short sentence about what was being done
    ("setup of the https control socket on 10.0.0.5:8014"), never a socket entry; `detail` is a fixed sentence. The same category for the same server and service refreshes its incident - except a `rotation-pending` note written under another CA fingerprint (Q202 AR1: refused, False).
    Returns whether it was stored (a locked transaction since Q188) - the caller already told the person in a flash, so a failure here is logged at ERROR, never raised.

    (Q288, MD 2) `file_untouched`: what is not proved never reached the host's file, so a settlement that finds the daemon without it ends the notice (`settled`). A refreshed notice keeps it
    only when the one it replaces had it too."""
    if category not in ATTENTION_CATEGORIES:
        raise ValueError(f"unknown attention category {category!r}")
    try:
        from datetime import datetime, timezone

        from jen.models import user as _user

        at = (when or datetime.now(timezone.utc)).isoformat(timespec="seconds")
        incident = {
            "kind": ATTENTION_KIND,
            "status": category,
            "category": category,
            "service": service,
            "server_id": server_id,
            "server_name": server_name,
            "summary": operation,
            "detail": detail or ATTENTION_CATEGORIES[category],
            "at": at,
            "needs_hands": [],
            "needs_hands_ids": [],
            "lines": [],
        }
        if file_untouched:
            incident["file_untouched"] = True
        if ca_fingerprint:
            incident["ca_fingerprint"] = (
                ca_fingerprint  # (Q201 second pass F2: the live CA when a `rotation-pending` note was written)
            )
        if not recognized_incident(incident):
            # Q204 (AT8 b): the writer never stores what the strict reader refuses - an incident with a server id of `None` or "" (or a service that is no daemon) was written and made
            # every later strict read raise `MalformedNote` ("kept until a superadmin sets the note aside"). Refused here instead, and the caller says so (False).
            logger.error(
                f"kea_changeset: the {category} incident was not stored: it would not be an incident Jen can read back (server id {type(server_id).__name__}, service {service!r})"
            )
            return False

        other_generation = [False]

        def add(incidents):
            kept = []
            for i in incidents:
                same = (
                    i.get("kind") == ATTENTION_KIND
                    and i.get("category") == category
                    and i.get("service") == service
                    and _same_server(i, server_id)
                )
                if (
                    same
                    and category == "rotation-pending"
                    and (i.get("ca_fingerprint") or "") not in ("", ca_fingerprint)
                ):
                    # Q202 (AR1): a `rotation-pending` note belongs to the CA generation it was written under; a different generation is a different fact, and the dedupe key (server, service,
                    # category) is exactly where the overwrite happened. The earlier note stays byte for byte until the files finish it.
                    other_generation[0] = True
                    return None
                if same and not i.get("file_untouched"):
                    incident.pop("file_untouched", None)
                if not same:
                    kept.append(i)
            kept.append(incident)
            return kept

        stored = _with_attention(add)
        if other_generation[0]:
            logger.error(
                f"kea_changeset: the {category} incident for server {server_id} was not refreshed: an earlier CA generation's note is still open"
            )
            return False
        if not stored:
            logger.error(f"kea_changeset: the {category} incident for server {server_id} could not be stored")
            return False
        _user.audit(
            "DIRECT_SOCKET_INCIDENT",
            service,
            f"server={server_name or server_id} category={category}; {operation}"[:500],
        )
        return True
    except Exception as e:
        logger.error(
            f"kea_changeset: could not record the {category} incident for server {server_id}: {type(e).__name__}"
        )
        return False


def resolve_attention(server_id, service: str, *, categories=None) -> int:
    """A verified recovery of THAT server and service clears its recovery incidents (Q187, AC3): called by an operation that probed the endpoint and got the answer it needs. An incident of
    another server or service, and every `rolled_back` / `rollback_failed` incident, is left alone. Returns how many were cleared; best-effort."""
    cleared = [0]

    def clear(incidents):
        left = [
            i
            for i in incidents
            if not (
                i.get("kind") == ATTENTION_KIND
                and i.get("service") == service
                and _same_server(i, server_id)
                and (categories is None or i.get("category") in categories)
            )
        ]
        cleared[0] = len(incidents) - len(left)
        return left if cleared[0] else None

    try:
        if not _with_attention(clear):
            logger.error(f"kea_changeset: the recovery incidents of server {server_id} could not be cleared")
            return 0
        return cleared[0]
    except Exception as e:
        logger.error(
            f"kea_changeset: could not resolve the recovery incidents of server {server_id}: {type(e).__name__}"
        )
        return 0


def recovery_incidents(strict: bool = False) -> list[dict]:
    """The unresolved recovery incidents (Q187) - what Health shows. Never raises, unless `strict`: then a note that cannot be READ (the settings table unreachable, stored text that is not the
    note) raises ValueError instead of reading as "none" - Health says "unknown", not "ok". Strict reads the table itself (`get_global_setting(strict=True)`): the cache's cold-start default and
    its stale copy are exactly what must not answer "nothing is waiting" when the database is down."""
    if strict:
        from jen.models import user as _user

        try:
            raw = _user.get_global_setting(ATTENTION_KEY, "", strict=True)
        except Exception as e:
            raise ValueError(f"the incident note could not be read ({type(e).__name__})") from e
        incidents = _incidents_of(raw, strict=True)  # (raises MalformedNote for stored text that is not a note)
        return [i for i in incidents if i.get("kind") == ATTENTION_KIND]
    note = attention()
    return [i for i in (note or {}).get("incidents", []) if i.get("kind") == ATTENTION_KIND]


def unsettled_changes(strict: bool = False) -> list[dict]:
    """(Q286, KV) The change-set incidents that left a server in doubt (`rollback_failed`, NOT PROVED included), for Health - which said "nothing is waiting" beside a banner that said
    otherwise. Same reading and same `strict` meaning as `recovery_incidents`."""
    if strict:
        from jen.models import user as _user

        try:
            raw = _user.get_global_setting(ATTENTION_KEY, "", strict=True)
        except Exception as e:
            raise ValueError(f"the incident note could not be read ({type(e).__name__})") from e
        incidents = _incidents_of(raw, strict=True)
    else:
        incidents = (attention() or {}).get("incidents", [])
    return [i for i in incidents if i.get("kind") != ATTENTION_KIND and i.get("status") == "rollback_failed"]


def acknowledge_recovery(server_id=None, service: str | None = None, category: str | None = None) -> int | None:
    """A superadmin's acknowledgment (Q187): clears the recovery incidents matching the filters (None = any) and returns how many. None means the note could not be written - the incidents are
    still shown, and the caller says so. The old `rolled_back` / `rollback_failed` incidents are not touched. Q202 (AR7): nor is a `rotation-pending` note - it is Jen's own bookkeeping of what a rotation owes
    (the next Rotate or Forget stale records finishes it from Jen's files), and acknowledging it would drop the obligation."""
    cleared = [0]

    def matches(i):
        return (
            i.get("kind") == ATTENTION_KIND
            and i.get("category")
            != "rotation-pending"  # (Q202 AR7: Jen's own bookkeeping is finished from Jen's files, never acknowledged away)
            and (server_id is None or _same_server(i, server_id))
            and (service is None or i.get("service") == service)
            and (category is None or i.get("category") == category)
        )

    def clear(incidents):
        left = [i for i in incidents if not matches(i)]
        cleared[0] = len(incidents) - len(left)
        return left if cleared[0] else None

    try:
        if not _with_attention(clear):
            logger.error("kea_changeset: the recovery incidents could not be cleared")
            return None
        return cleared[0]
    except Exception as e:
        logger.error(f"kea_changeset: could not acknowledge the recovery incidents: {type(e).__name__}")
        return None


def dismiss_rollback_notes() -> bool:
    """The Servers page's old Dismiss button (rolled_back / rollback_failed): leaves the recovery incidents, which a superadmin acknowledges (Q187). False when the note could not be updated (Q189)."""
    try:
        return _with_attention(lambda incidents: [i for i in incidents if i.get("kind") == ATTENTION_KIND])
    except Exception as e:
        logger.debug(f"kea_changeset: could not dismiss the rollback notes: {e}")
        return False


def _listed_count(raw) -> int:
    """How many entries the stored note LISTS, of any type (the lenient reader drops what is not a dict)."""
    import json

    try:
        data = json.loads(raw) if isinstance(raw, str) and raw else raw
    except Exception:
        return 0
    listed = data.get("incidents") if isinstance(data, dict) else None
    return len(listed) if isinstance(listed, list) else 0


def attention() -> dict | None:
    """The unresolved incidents for the Servers page banner, `{"incidents": [...], "unrecognized": n}` oldest first, or None. `incidents` holds only the entries Jen recognizes (the banner renders
    those); `unrecognized` counts the dicts it does not (Q190, AF3) - the banner says an incident Jen cannot read is on record, with the set-aside for a superadmin."""
    try:
        from jen.models import user as _user

        raw = _user.get_global_setting(ATTENTION_KEY, "")
        entries = _incidents_of(raw)
        incidents = [i for i in entries if recognized_incident(i)]
        unrecognized = max(len(entries), _listed_count(raw)) - len(
            incidents
        )  # (an entry that is not even a dict is on record too)
        return {"incidents": incidents, "unrecognized": unrecognized} if entries or unrecognized else None
    except Exception:
        return None


def clear_attention() -> bool:
    try:
        return _with_attention(
            lambda incidents: []
        )  # (a locked transaction like every other writer of the note; an unreadable note is refused, not cleared)
    except Exception as e:
        logger.debug(f"kea_changeset: could not clear the outcome: {e}")
        return False


def note_state() -> str:
    """'ok' | 'malformed' | 'unavailable': can the stored recovery note be read as a note (Q189, AE3)? The Servers page offers a superadmin the set-aside only for 'malformed'."""
    try:
        recovery_incidents(strict=True)
        return "ok"
    except MalformedNote:
        return "malformed"
    except ValueError:
        return "unavailable"


def set_aside_unreadable_note() -> tuple[str, str, int]:
    """The ONE sanctioned reset of an unreadable recovery note (Q189, AE3), for a superadmin's explicit request: copy the raw stored value to the settings row
    `changeset_attention_set_aside_<utc timestamp>` (one locked `update_global_setting`), then clear the note through `_with_attention(strict=False)`. Returns `(status, key, length)`:
    'not-needed' (the note reads fine - nothing is touched), 'done', 'changed' (the stored value changed while it was being set aside: nothing was cleared, the copy is a spare) or 'failed' (the copy
    or the clear did not happen: the note is left as it was, and the copy, if made, is a spare).
    Never returns the text; the caller audits the length and the key."""
    from datetime import datetime, timezone

    from jen.models import user as _user

    try:
        raw = _user.get_global_setting(ATTENTION_KEY, "", strict=True)
    except Exception:
        return "failed", "", 0
    try:
        _incidents_of(raw, strict=True)
        return "not-needed", "", 0
    except MalformedNote:
        pass
    key = f"{ATTENTION_KEY}_set_aside_{datetime.now(timezone.utc):%Y%m%dT%H%M%S%fZ}"
    value = raw if isinstance(raw, str) else str(raw)
    cleared = [False]

    def clear_if_unchanged(current):
        # (second pass, finding 6) the clear happens in the same locked transaction that checks the value is still the one that was copied: a second superadmin's set-aside, or a real
        # incident recorded in between, is never wiped by a request that read the note a moment ago
        if current == value:
            cleared[0] = True
            return ""
        return None

    try:
        if not _user.update_global_setting(key, lambda current: value):
            return "failed", "", 0
        if not _user.update_global_setting(ATTENTION_KEY, clear_if_unchanged):
            return "failed", key, len(value)
    except Exception:
        return "failed", "", 0
    return ("done" if cleared[0] else "changed"), key, len(value)


# ── what a settlement ends (Q286, KU and KA) ────────────────────────────────


#: (Q288, MD 3) said when the settlement finishes a change that the other servers of its change set do not have
PUT_BACK_SENTENCE = "The change set had put {names} back to what was there before, so the change just finished is not there: make it again, or the servers differ."


def settled(server: dict, service: str, cfg: dict | None) -> str:
    """A pending change of `server` was settled: finished (`cfg`, what the daemon runs) or removed (`cfg` None). The notice of the change Kea never proved goes (KU: one incident, and it is over
    when the change is settled), and Jen's own list is written where a settlement owes it (KA). Never raises.

    (Q288) LZ: a rollback whose own record stayed is over when its settlement FINISHES it (removed, the server still holds the change). MD 2: a recovery notice of something that never reached the
    file goes when the settlement finds the daemon without it. MD 3: returns the sentence owed when the finished change was put back elsewhere, or ""."""
    sid = server.get("id")
    owed: list = []

    def clear(incidents):
        left, changed = [], False
        for i in incidents:
            if i.get("kind") == ATTENTION_KIND:
                if (
                    cfg is None
                    and i.get("category") == "config-api-unverified"
                    and i.get("file_untouched")
                    and i.get("service") == service
                    and _same_server(i, sid)
                ):
                    changed = True
                    continue
                left.append(i)
                continue
            forward = list(i.get("unproved_ids") or [])
            back = list(i.get("rolled_unproved_ids") or [])
            if i.get("service") != service or not (sid in forward or (cfg is not None and sid in back)):
                left.append(i)
                continue
            changed = True
            name = dict(zip(forward, i.get("unproved") or [], strict=False)).get(sid)
            ids, names = list(i.get("needs_hands_ids") or []), list(i.get("needs_hands") or [])
            if len(ids) == len(names):
                pairs = [(x, n) for x, n in zip(ids, names, strict=True) if x != sid]
                ids, names = [x for x, _n in pairs], [n for _x, n in pairs]
            else:
                ids, names = [x for x in ids if x != sid], [x for x in names if x != name]
            rest = dict(
                i,
                unproved_ids=[x for x in forward if x != sid],
                unproved=[x for x in i.get("unproved") or [] if x != name],
                needs_hands_ids=ids,
                needs_hands=names,
            )
            if back:
                rest["rolled_unproved_ids"] = [x for x in back if x != sid]
            if cfg is not None and sid in forward and i.get("put_back"):
                owed.append(PUT_BACK_SENTENCE.format(names=", ".join(str(x) for x in i["put_back"])))
            if not rest["unproved_ids"]:
                rest.pop("not_proved", None)
                rest["lines"] = [x for x in rest.get("lines") or [] if not x.startswith("🛑 NOT PROVED")]
            if rest["needs_hands_ids"]:
                left.append(rest)
        return left if changed else None

    try:
        _with_attention(clear)
        if cfg is not None:
            resolve_attention(sid, service, categories=("config-api-unverified",))
        _write_owed_list(server, service, cfg)
    except Exception as e:
        logger.warning("kea_changeset: a settled change could not be noted: %s", type(e).__name__)
    return " ".join(dict.fromkeys(owed))


#: Jen's own list (`[subnets]`, `[subnets6]`) entries a change that was not proved still owes: one JSON list in the settings table
OWED_KEY = "jen_list_owed"
_FAMILY = {"dhcp4": 4, "dhcp6": 6}


def _form_value(name: str) -> str:
    """The posted value of `name` in the request that made this change ("" outside a request): Jen's own name and pairing of a subnet are no part of what Kea is sent."""
    from flask import has_request_context, request

    return str(request.form.get(name, "")).strip() if has_request_context() else ""


def _owed_of(raw) -> list:
    import json

    try:
        data = json.loads(raw) if raw else []
    except ValueError:
        return []
    return [e for e in data if isinstance(e, dict)] if isinstance(data, list) else []


def _change_owed(fn) -> None:
    import json

    from jen.models import user as _user

    def mutate(raw):
        new = fn(_owed_of(raw))
        return None if new is None else (json.dumps(new) if new else "")

    _user.update_global_setting(OWED_KEY, mutate)


def unpair_owed(subnet4_id: int) -> None:
    """(Q288, LL) The IPv4 subnet `subnet4_id` is deleted: an owed IPv6 subnet that was to be paired with it is owed without a pair, so that a later settlement
    (`_write_owed_list`) does not put the id back into `[subnets6]`."""

    def change(entries):
        rest = [dict(e, paired=None) if e.get("family") == 6 and e.get("paired") == subnet4_id else e for e in entries]
        return rest if rest != entries else None

    _change_owed(change)


def owed_here(family: int, subnet_id: int) -> bool:
    """Does Jen's own list still owe this subnet (a change that added it was not proved)? For the add forms: such an id is not "in use" by somebody else."""
    from jen.models import user as _user

    return any(
        e.get("family") == family and e.get("id") == subnet_id for e in _owed_of(_user.get_global_setting(OWED_KEY, ""))
    )


def _note_owed(result: ChangeSetResult, service: str) -> None:
    """After a change set: a subnet added by a change that was not proved is remembered with the name the form gave it; one that stood is forgotten. Best effort."""
    block, family = result.added, _FAMILY.get(service)
    if not isinstance(block, dict) or family is None:
        return

    def change(entries):
        rest = [e for e in entries if not (e.get("family") == family and e.get("id") == block.get("id"))]
        name = _form_value("name")
        if result.status == "rollback_failed" and name:
            paired = _form_value("paired_v4_id")
            rest.append(
                {
                    "family": family,
                    "id": block.get("id"),
                    "cidr": block.get("subnet"),
                    "name": name,
                    "paired": whole(paired),
                }
            )
        elif result.status != "ok":
            return None
        return rest if rest != entries else None

    try:
        _change_owed(change)
    except Exception as e:
        logger.warning("kea_changeset: the owed list entry could not be kept: %s", type(e).__name__)


def _write_owed_list(server: dict, service: str, cfg: dict | None) -> None:
    """(Q286, KA) With ONE write target, a subnet a settled change added is written into Jen's own list: the daemon holds it, so "Subnet not found" was for good. With two or more the other
    servers may lack it, and making the change again writes the list."""
    family = _FAMILY.get(service)
    targets = [s for s in extensions.KEA_SERVERS or [] if _transport(s, service) != "off"]
    if cfg is None or family is None or len(targets) != 1:
        return
    section = cfg.get(f"Dhcp{family}") or {}
    held = {
        s.get("id"): _view.prefix_text(s.get("subnet"))
        for holder in (section, *(section.get("shared-networks") or []))
        for s in holder.get(f"subnet{family}") or []
    }
    done: list = []

    def change(entries):
        rest = []
        for e in entries:
            if e.get("family") == family and held.get(e.get("id")) == _view.prefix_text(e.get("cidr")):
                done.append(e)
            else:
                rest.append(e)
        return rest if done else None

    _change_owed(change)
    if not done:
        return
    import jen.config as _config

    for e in done:
        sid, name, cidr = e.get("id"), e.get("name"), e.get("cidr")
        if family == 4:
            _config.write_subnets_config({**extensions.SUBNET_MAP, sid: {"name": name, "cidr": cidr}})
        else:
            _config.write_subnets6_config(
                _config.subnets6_with(dict(extensions.SUBNET6_MAP), sid, name, cidr, e.get("paired"))
            )


def apply_change(service: str, mutate_fn, summary: str, **kwargs) -> ChangeSetResult:
    """`_run_change` (documented above) plus `record_outcome`, so every caller's
    rolled-back / failed-rollback result reaches the Servers page without each route
    remembering to."""
    result = _run_change(service, mutate_fn, summary, **kwargs)
    record_outcome(result, service, summary)
    _note_owed(result, service)  # (Q286, KA)
    return result


def reconcile_rotation_pending(servers) -> list:
    """Q201 (AQ3): finish the bookkeeping of a CA rotation from Jen's FILES. A `rotation-pending` incident (written for every record the rotation does not rotate - a parked daemon, an orphan group, a
    forgotten record - BEFORE the first remote change) is replaced by what the files say now: `tls-superseded` when the record's certificate was issued by a CA that has since been replaced, `remote-unknown`
    when no certificate can say, nothing when the record is the live CA's or an administrator's (a rotation that never committed leaves the files as they were, so its note is simply dropped). Returns the
    labels whose note could NOT be reconciled (the store failed; the pending incident stays and is retried by the next Rotate or Forget stale records - Q202 AR1: a Rotate that finds one REFUSES before it
    stages anything). The store is read STRICT (AR8): an unreadable note raises ValueError to the caller, which refuses or says so."""
    from jen.services import kea_tls

    still = []
    incidents = recovery_incidents(
        strict=True
    )  # (Q202 AR8: a store that cannot be READ raises ValueError - it is never "nothing is pending"; the callers refuse or say so)
    for incident in incidents:
        if incident.get("category") != "rotation-pending":
            continue
        sid, service = incident.get("server_id"), str(incident.get("service") or "")
        server = next((s for s in servers or [] if str(s.get("id")) == str(sid)), None)
        name = (server or {}).get("name") or incident.get("server_name") or f"Kea Server {sid}"
        label = f"{name} kea-{service}"
        if server is None:
            if not resolve_attention(
                sid, service, categories=("rotation-pending",)
            ):  # the server is gone: nothing depends on it
                still.append(label)
            continue
        then = incident.get("ca_fingerprint") or ""
        now = kea_tls.live_ca_fingerprint()
        if then and now and then == now:
            # the live CA is the one the note was written under: the rotation never committed (it failed, or the process died), so nothing depends on a replaced CA - the note is simply dropped
            if not resolve_attention(sid, service, categories=("rotation-pending",)):
                still.append(label)
            continue
        _cert, files = kea_tls._group_certificate(sid, service)
        forgotten = any(
            i.get("category") == "record-forgotten"
            and str(i.get("server_id")) == str(sid)
            and i.get("service") == service
            for i in incidents
        )
        verdict = "superseded" if (not files and forgotten) else kea_tls.group_verdict(sid, service)
        final = {"superseded": "tls-superseded", "unknown": "remote-unknown"}.get(verdict)
        if final:
            operation = (
                "the CA rotation (this server was not an https endpoint, so it was not rotated)"
                if final == "tls-superseded"
                else f"the CA rotation: Jen cannot tell whether {label}'s daemon depends on the CA just replaced"
            )
            if final == "remote-unknown" and not kea_tls.is_stale(sid, service):
                with contextlib.suppress(OSError):
                    kea_tls.mark_unknown(sid, service)
            if not record_attention(sid, service, operation, final, server_name=name):
                still.append(label)
                continue
        if not resolve_attention(sid, service, categories=("rotation-pending",)):
            still.append(label)
    return still

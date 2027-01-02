"""
jen/services/kea_host.py
────────────────────────
v5.11.0 — the single client for every Kea-host operation.

Prefers `jen-kea-helper` (the fixed-function root helper at
/usr/local/sbin/jen-kea-helper, one sudoers line — see
docs/ARCHITECTURE.md §3.3). Falls back to the pre-5.11.0 `sudo python3`
path for a host that does not have the helper yet, with:
  * a one-per-server warning flash per request, and
  * a persisted per-server status (`kea_helper_status` in the settings
    table) so pages and the admin banner never SSH just to render.

Every high-level call returns a `HostResult` dict:
    {"ok": bool, "code": str, "detail": str, "via": "helper"|"legacy", …}
`code` is drawn from the vocabulary the routes already switch on:
`ok`, `preview-ok`, `nochange`, `exists`, `notfound`, `idexists`,
`testerror`, `missingbinary`, `tlsmissing`, `error`.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import re
import shlex
import threading
import time
from datetime import datetime, timezone

from flask import flash, g, has_request_context

import jen.services.kea6 as __kea6
import jen.services.kea_authoring as __authoring
import jen.services.kea_readiness as __readiness
from jen.services.auth import valid_log_path
from jen.services.reltime import plural as _plural

logger = logging.getLogger(__name__)

# Mirrors jen-update-root.py's own GITHUB_REPO — used only to build the by-hand helper-download
# one-liner below (v5.65.13, Q102), never for anything that reaches over the network itself.
_GITHUB_REPO = "ltkojak/jen-kea"

# v5.66.0-beta.2 (Q104, item g) — byte-identical to the same-named constant in
# jen-update-root.py and jen-kea-helper (tests/test_kea_host.py diffs all three the same way
# tests/test_kea_helper.py already diffs the first two). Jen's own copy exists so
# verify_helper_signature() below can check a helper signature LOCALLY, before ever sending
# it to a Kea host, and so the by-hand download one-liner can embed it directly — a rotation
# adds the new key here too, in the same commit as the other two copies.
RELEASE_SIGNERS = "release@jen ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFXk5NbQwUy85pHCzLfOwPisL0JGLCOrHuRjRZSf25vD"
_RELEASE_SIGNATURE_IDENTITY = "release@jen"
_HELPER_SIGNATURE_NAMESPACE = "jen-kea-helper"

HELPER_PATH = "/usr/local/sbin/jen-kea-helper"
JEN_HELPER_MIN_VERSION = 1
# v5.16.0 — the version Jen wants for atomic-guarded writes + external
# change capture. A host below this still works; the Settings → Kea SSH
# table shows an "upgrade available" hint and nothing else changes.
JEN_HELPER_WANT_VERSION = 2
# v5.23.0 (Q19) — the version D2 support needs. Deliberately NOT folded
# into JEN_HELPER_WANT_VERSION: D2 is an optional subsystem most installs
# never touch, so bumping the general "upgrade available" threshold to 3
# would nag every operator instead of only the ones who open the DDNS
# page's D2 tabs. Checked there specifically (d2_supported below), not by
# the Settings → Kea SSH table.
D2_HELPER_MIN_VERSION = 3
_HELPER_STATUS_KEY = "kea_helper_status"

# stderr fragments that mean "the helper isn't callable here" rather than
# "the helper ran and failed".
# (Q288) Ubuntu 26.04's sudo is sudo-rs, with sentences of its own: "interactive authentication is required" where sudo says "a password is required", and
# "I'm sorry USER. I'm afraid I can't do that" where no rule of the user names the command.
_MISSING_RE = re.compile(
    r"password is required|authentication is required|afraid I can't do that|command not found|no such file",
    re.IGNORECASE,
)


_SHELL_REFUSAL_RE = re.compile(r"^\s*-?(sudo|bash|sh|dash|zsh|ksh)\b[^:\n]*:")


def _looks_missing(err: str) -> bool:
    """Does `err` say the helper is not callable here? Only a line sudo or the shell WROTE counts ("sudo: a password is required", "bash: line 1: ...: No such file or directory",
    "sudo: ...: command not found"). The refusal is not always first: sudo prints "unable to resolve host" before it on a box that cannot resolve its own name, and sudo-rs
    prints three lines for every line of a sudoers file it does not read (Q288). The whole text used to be
    searched, so a helper that RAN and failed with a traceback naming a missing file flipped the host to "legacy" status until the next contact (v5.69.0-beta.5, Q174)."""
    for line in (err or "").strip().splitlines()[:40]:
        if _SHELL_REFUSAL_RE.match(line) and _MISSING_RE.search(line):
            return True
    return False


class HelperMissing(Exception):
    """The helper isn't installed, or the sudoers line is absent, on this host."""


class HelperError(Exception):
    """The helper ran but returned nothing usable."""


class HelperUnreachable(HelperError):
    """No SSH session could be opened to the host at all (v5.67.0-beta.8, Q120, item a) — a
    HelperError, so every caller that already treats "the helper gave nothing usable" as a
    handled failure (read_config_versioned, check_helper, the apply paths) now handles this too;
    a subclass, so the few that can say something better (the setup wizard, Settings) tell
    "we never reached the host" from "the host answered badly". Its text is already a complete
    sentence naming who Jen tried to be and where."""


def _open_ssh(server: dict):
    """The one place a kea_host call opens its SSH session. v5.67.0-beta.8 (Q120, item a) —
    helper_call() used to call `_connect_ssh()` OUTSIDE its try, and read_config_versioned()
    and check_helper() catch only HelperMissing/HelperError, so a paramiko or socket exception
    (the key not yet authorized — the normal first try — or no SSH host at all) propagated
    straight out of /setup's "Capture baseline" and "Install the helper" as a 500. Any failure
    here is now a HelperUnreachable worded like Q102's legacy-grant probe: `user@host`, then the
    transport's own exception. An empty host is refused BEFORE paramiko is asked to connect —
    "" resolves to this very machine on some systems, and Jen would be SSHing to itself."""
    host = (server.get("ssh_host") or "").strip()
    name = server.get("name") or "this server"
    if not host:
        raise HelperUnreachable(
            f"{name} has no SSH host configured — set one (Settings → Kea → SSH, or the setup wizard's helper step)."
        )
    user_at_host = f"{effective_ssh_user(server)}@{host}"
    try:
        return __kea6._connect_ssh(server)
    except Exception as e:
        hint = ""
        # A plain "SSHException" is on the list on purpose: paramiko's key-file loop remembers
        # only the LAST exception it saw, so a refused key reads as whichever of its remaining
        # key-type loads failed ("encountered RSA key, expected OPENSSH key") — in practice the
        # same first-try cause as a refusal, and the wording alone would send the operator
        # hunting a key-format problem that does not exist.
        if type(e).__name__ in (
            "AuthenticationException",
            "BadAuthenticationType",
            "PasswordRequiredException",
            "SSHException",
        ):
            hint = " — is Jen's public key in that user's authorized_keys on the host?"
        logger.warning(f"SSH to {user_at_host} failed: {type(e).__name__}: {e}")
        raise HelperUnreachable(f"SSH to {user_at_host} failed — {type(e).__name__}: {e}{hint}") from e


# ── low-level transport ─────────────────────────────────────────────────────


def helper_call(server: dict, op: str, payload: dict | None = None, timeout: int = 60) -> dict:
    """One SSH round trip: `sudo -n jen-kea-helper <op>` with a JSON
    object on stdin, a JSON object back on stdout. Returns the parsed
    object (whatever its exit code). Raises HelperMissing when the helper
    or its sudoers grant is absent, HelperError on any other garbage —
    and HelperUnreachable (a HelperError) when no SSH session could be
    opened at all (v5.67.0-beta.8, Q120, item a).

    `sudo -n` is load-bearing: without it, a missing sudoers rule blocks
    on the password prompt instead of failing fast."""
    ssh = _open_ssh(server)
    try:
        stdin, stdout, stderr = ssh.exec_command(f"sudo -n {HELPER_PATH} {shlex.quote(op)}", timeout=timeout)
        try:
            stdin.write(json.dumps(payload or {}))
            stdin.channel.shutdown_write()
        except (OSError, AttributeError):
            pass
        out = stdout.read().decode("utf-8", "replace").strip()
        err = stderr.read().decode("utf-8", "replace").strip()
    finally:
        with contextlib.suppress(Exception):
            ssh.close()

    if out:
        try:
            parsed = json.loads(out)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            pass
    if _looks_missing(err):
        raise HelperMissing(err)
    raise HelperError(err or "no JSON from helper")


# ── per-server status ──────────────────────────────────────────────────────


def _user():
    import jen.models.user as __user

    return __user


def helper_status() -> dict:
    """`{"<server id>": {"version": 1|null, "checked": "<iso>"}}` from the
    settings table. Never SSHes."""
    try:
        raw = _user().get_global_setting(_HELPER_STATUS_KEY, "{}")
        data = json.loads(raw) if raw else {}
        return data if isinstance(data, dict) else {}
    except (ValueError, TypeError):
        return {}


_helper_status_lock = threading.Lock()


def record_helper_status(server_id, version, build=None, legacy_grant: bool | None = None) -> None:
    """Called after every helper attempt: `version` is the integer
    reported by a `version` op, an int carried forward for any other
    successful op, or None for HelperMissing. `build` (v5.66.0-beta.2,
    Q104) is `helper_build` from the same response envelope when the
    host is already on v7+ — None (the default, matching `legacy_grant`'s
    own convention) leaves whatever was last recorded rather than
    clobbering it with "unknown", since most callers have no reason to
    SSH just to check. `legacy_grant` (v5.20.0) records whether the old
    NOPASSWD: /usr/bin/python3 sudoers grant is still present on this
    host — True/False updates it, None (the default — every caller
    except check_helper) leaves whatever was last recorded, since most
    callers have no reason to SSH just to check."""
    if server_id is None:
        return
    # one JSON object holds every server: two threads recording two servers read the same object and the later write erased the earlier one's row (v5.69.0-beta.5, Q174)
    with _helper_status_lock:
        data = helper_status()
        prev = data.get(str(server_id), {})
        data[str(server_id)] = {
            "version": version,
            "build": build if build is not None else prev.get("build"),
            "checked": datetime.now(timezone.utc).isoformat(),
            "legacy_grant": legacy_grant if legacy_grant is not None else prev.get("legacy_grant"),
        }
        try:
            _user().set_global_setting(_HELPER_STATUS_KEY, json.dumps(data))
        except Exception as e:
            logger.warning(f"could not persist kea_helper_status: {e}")


def _known_version(server_id):
    return helper_status().get(str(server_id), {}).get("version")


def _known_build(server_id):
    return helper_status().get(str(server_id), {}).get("build")


def d2_supported(server_id) -> bool:
    """True iff the last-recorded helper version for this server is known
    to be >= D2_HELPER_MIN_VERSION. False (not None) when nothing has been
    recorded yet — a page gating the D2 tabs on this should treat "unknown"
    the same as "not yet confirmed," matching JEN_HELPER_MIN_VERSION's own
    fail-closed default elsewhere in this module."""
    v = _known_version(server_id)
    return isinstance(v, int) and v >= D2_HELPER_MIN_VERSION


_D2_NEEDS_HELPER = "D2 needs jen-kea-helper v3+ on this host — install or update it from Settings → Kea → SSH."

# v5.29.0 (Q29) — the version `install-tls` (https control-socket
# material) needs. Same reasoning as D2_HELPER_MIN_VERSION: only the
# https setup path needs it, so it gates that path (tls_supported)
# rather than nagging every host through JEN_HELPER_WANT_VERSION.
TLS_HELPER_MIN_VERSION = 4
# v5.64.0 (Q83) — `tail-log` (Trace) arrived in helper v5 (bounded deque);
# jen.services.capabilities derives the `trace` capability from this.
TRACE_HELPER_MIN_VERSION = 5
# v5.29.1 — the HELPER_VERSION of the jen-kea-helper file this install
# ships (tests/test_kea_host.py pins it to the file). Distinct from
# JEN_HELPER_WANT_VERSION on purpose: WANT drives the amber "upgrade
# available" nag (kept at 2 — D2 and https are optional), SHIPPED drives
# whether the Settings → Kea → SSH table OFFERS the Update helper button
# at all. v5.29.0 gated the https socket option on v4 but the button only
# appeared below WANT, so a v3 host had no way to get there from the UI.
JEN_HELPER_SHIPPED_VERSION = 7  # v7 (v5.66.0-beta.2, Q104): PATH hardening + preflight/rollback
# v5.66.0-beta.2 (Q104) — HELPER_BUILD of the jen-kea-helper file this install ships
# (tests/test_kea_host.py pins it to the file, the same way JEN_HELPER_SHIPPED_VERSION is).
# A helper below v7 never reports a build at all (record_helper_status's "build" stays
# whatever it last was, usually None) — comparisons that matter fall back to version alone
# in that case; see install_helper()'s already-check and helper_version_label() below.
JEN_HELPER_SHIPPED_BUILD = 28  # build 28 (Q291, 7.4.4): `install-package` asks dpkg what the host runs, asks for the package of that family at that version, asks apt what it would do first and installs only when apt would remove nothing and change nothing installed. Build 27 (Q286, 7.4.0-beta.5): the `service` op takes `try-restart` and waits for a slow stop; a daemon run by hand beside a stopped unit is `outside_unit`; a restart that would do nothing is not spent. Build 26 (Q285, 7.4.0-beta.4): try-restart, never restart; a masked or removed unit with no process is not running; `until` asked again under the lock. build 25 (Q284, 7.4.0-beta.4): the tick works each record under its own guard, most overdue first, and leaves a busy lock or the one restart until its other records are done; the restore's `-t` and restart have a timeout; a daemon that is not running is left stopped (evidence `not-running`); the timer unit has `AccuracySec=1s`; no op added and every other op as it was. Build 24 (Q283): the investigation-logging ops and `--self-restore` take `dhcp6` as well as `dhcp4` (kea-dhcp6 has its own state file and logger; one timer restores both); every other op is as it was. Build 23 (Q282, 7.4.0-beta.3): `config-loaded` asks the control socket of the SERVICE's own section (`Dhcp6` for kea-dhcp6) and takes a credential file from that service's unit account, so the proof of kea-dhcp6's file can rest on the daemon's own load time; every other op is as it was. Build 22 (Q219, beta.5): `config-loaded` - the file's size and mtime and the host's `now` from one clock, and the daemon's own `status-get` (pid, uptime, reload) on its control socket: the proof that a file is one the daemon has loaded. Build 21 (Q217, beta.3): the basename and state-file walls are `fullmatch`, so a trailing newline is refused. Build 20 (Q212, beta.2): the tick's re-verify reopens only the session whose marker it finds (a NEW session's marker is not a stray). Build 19 (Q212): `config-write-check`, `allow-config-write` and `deny-config-write` (who may write the daemon's own file), a backup that is never group-writable, and a timer tick that keeps verifying after a restore; build 18: v5.69.0-beta.1 (Q170): the walls (credentials, sockets, symlinks, descriptors, the bounded restore lock, the completion validator) around what the helper does as root; build 17: v5.68.0-beta.31 (Q168): a restore is recorded only on the daemon's own answer (config-get on its control socket), Kea's completion id read across rotation, or a NEW active process - a reload-start line is never evidence, an unreadable state file is never "no session"; build 16: v5.68.0-beta.30 (Q167): a restore is recorded only when Kea's own log shows the reload (build 16 also never overwrites an unresolved host record, reports its timer, exits 1 on a failed restore); build 15 (v5.68.0-beta.29, Q165): the Kea host owns the restore of investigation logging (investigation-arm / -disarm / -status, --self-restore, a systemd timer); build 14 (v5.68.0-beta.16, Q151): one identity resolver, a new config root:daemon-gid 0640 (never 0644), no swallowed chown, install-tls as a set commit; build 13 (Q150): every file the helper writes is private from its first byte, the lock is taken for every op, a daemon-owned binary needs u+x, and remove-config exists; build 12 (Q149): the unit is resolved BEFORE the binary is trusted, so a root-owned binary under User=_kea is validated as _kea (never root); build 11 (Q148): the validation copy is 0600 and the unit's own identity (Group=, SupplementaryGroups=) runs -t
# v5.66.0 (Q103) — the version whose "Update helper" click needs no legacy grant at all: at
# or above this, install_helper() takes the signed path (helper_signature() + the `update`
# op) instead of the pre-5.11.0 sudo-python3 engine. A host below this still gets one last
# legacy-grant hop to reach v6 — after that, never again.
SIGNED_UPDATE_HELPER_MIN_VERSION = 6


# v5.68.0-beta.6 (Q141) - the first helper build that says why it will not run a Kea binary that is present
MISSINGBINARY_REASON_BUILD = 10


def missing_binary_text(res: dict, advice: bool = False) -> str:
    """One sentence for a `missingbinary` result, without a trailing full stop: "is not installed" only when the helper really found
    nothing; when the helper found the binary and refused it, the reason; and, from a helper older than build 10, the honest caveat
    that such a helper also says "not installed" for a Kea from ISC's packages (v5.68.0-beta.6, Q141)."""
    binary = res.get("binary") or "the Kea binary"
    reason = (res.get("reason") or "").strip()
    if reason:
        return (
            f"{binary} is present but the helper will not run it: {reason} — update the helper (build "
            f"{MISSINGBINARY_REASON_BUILD} or later) / fix the ownership"
        )
    text = f"{binary} is not installed on this server"
    old = res.get("old_helper_build")
    if isinstance(old, int):
        text += (
            f" (or, on a Kea installed from ISC's packages, this helper - build {old} - cannot run it: builds before "
            f"{MISSINGBINARY_REASON_BUILD} refuse a daemon binary owned by its service account; update the helper from "
            "Settings → Kea → SSH)"
        )
    return text + (" — install it and try again" if advice else "")


def helper_version_label(
    version, shipped: int | None = None, build: int | None = None, shipped_build: int | None = None
) -> str:
    """One host's version as every page words it: "v4 (v5 available)", or "v5"
    when it is current, "not recorded" when Jen has never seen it answer.
    v5.66.0-beta.2 (Q104) — `build`/`shipped_build` are optional: a v7+ host that
    reports one reads "v7 (build 7)" when current, or "v7 (build 3, build 7
    available)" when it's behind on build only (same protocol version, older
    file) — a case `version` alone can't distinguish from "fully current"."""
    shipped = JEN_HELPER_SHIPPED_VERSION if shipped is None else shipped
    shipped_build = JEN_HELPER_SHIPPED_BUILD if shipped_build is None else shipped_build
    if not isinstance(version, int):
        return "not recorded"
    if version < shipped:
        return f"v{version} (v{shipped} available)"
    if isinstance(build, int):
        if build < shipped_build:
            return f"v{version} (build {build}, build {shipped_build} available)"
        return f"v{version} (build {build})"
    return f"v{version}"


def helper_version_phrase(versions, shipped: int | None = None) -> str:
    """The fleet phrasing shared by the Health "helper installed" row, the Kea
    3.2 readiness row and (per host, via helper_version_label) the Settings →
    Kea → SSH card: "1/1 host(s) on helper v4 (v5 available)". Hosts group by
    version; hosts Jen has never seen answer are counted apart."""
    versions = list(versions)
    total = len(versions)
    if not total:
        return ""
    shipped = JEN_HELPER_SHIPPED_VERSION if shipped is None else shipped
    parts = []
    for v in sorted({v for v in versions if isinstance(v, int)}):
        n = sum(1 for x in versions if x == v)
        parts.append(f"{n}/{_plural(total, 'host')} on helper {helper_version_label(v, shipped)}")
    unknown = sum(1 for x in versions if not isinstance(x, int))
    if unknown:
        parts.append(f"{unknown}/{_plural(total, 'host')} with no helper recorded")
    return "; ".join(parts)


_TLS_NEEDS_HELPER = (
    "https setup needs jen-kea-helper v4+ on this host — update it from Settings → Kea → SSH "
    "(the http option works with any helper version)."
)


def tls_supported(server_id) -> bool:
    """True iff the last-recorded helper version for this server is known
    to be >= TLS_HELPER_MIN_VERSION; False when unknown (fail closed,
    like d2_supported)."""
    v = _known_version(server_id)
    return isinstance(v, int) and v >= TLS_HELPER_MIN_VERSION


def _record_from_resp(server_id, resp: dict) -> None:
    """v5.16.0 — learn the real helper version from any op's response
    envelope (`helper_version`, added to every v2 response), falling back
    to the last-known value or the minimum. Replaces the old
    `record_helper_status(id, _known_version(id) or MIN)` pattern that
    could only ever record the minimum outside a `version` op."""
    v = None
    if isinstance(resp, dict) and resp.get("helper_version") is not None:
        with contextlib.suppress(TypeError, ValueError):
            v = int(resp["helper_version"])
    record_helper_status(server_id, v or _known_version(server_id) or JEN_HELPER_MIN_VERSION)


# ── legacy-path warning ────────────────────────────────────────────────────


def _flag_legacy(server: dict) -> None:
    """Record the server as helper-less and flash ONE warning per server
    per request."""
    record_helper_status(server.get("id"), None)
    name = server.get("name") or server.get("ssh_host") or "?"
    if not has_request_context():
        return
    seen = getattr(g, "_kea_legacy_flashed", None)
    if seen is None:
        seen = g._kea_legacy_flashed = set()
    if name in seen:
        return
    seen.add(name)
    flash(
        f"{name}: the Kea host helper did not answer, so Jen falls back to the legacy root `python3` path, which works only "
        "where that sudoers grant exists. Install the helper from Settings → Kea → SSH.",
        "warning",
    )


def _legacy_suffix(result: dict) -> dict:
    if result.get("via") == "legacy" and result.get("detail"):
        result["detail"] = f"{result['detail']} (legacy path)"
    return result


# ── legacy engine ─────────────────────────────────────────────────────────


def _legacy_python3(server: dict, script: str, timeout: int = 30) -> tuple[str, str, int]:
    """`base64 -d | sudo python3` with the base64 script on STDIN — the pre-5.11.0 path.

    v5.68.0-beta.30 (Q167): the script used to travel as an ARGUMENT (`echo <b64> | base64 -d | ...`), and Linux caps one argument at 128 KiB (MAX_ARG_STRLEN): once the helper
    passed ~96 KB the install script's base64 no longer fit and "Install helper" failed with `/bin/sh: Argument list too long` (found by the system stack at build 16). Stdin has no
    such cap. The command string is the same pipeline, so the legacy grant (`/usr/bin/python3`) and the source guard are unchanged.

    v5.28.0 (Q24, B1) — returns the remote command's real exit status
    too, read AFTER stdout/stderr (paramiko's `recv_exit_status()`
    blocks until the channel actually closes). Every caller used to
    trust the script's own stdout token unconditionally — a remote
    command that died before ever running the script (a dropped
    connection mid-command, `sudo` itself failing) could still leave
    old, stale output sitting in a buffer that read as success."""
    import base64

    ssh = __kea6._connect_ssh(server)
    try:
        enc = base64.b64encode(script.encode()).decode()
        stdin, stdout, stderr = ssh.exec_command("base64 -d | sudo python3", timeout=timeout)
        try:
            stdin.write(enc)
            stdin.channel.shutdown_write()
        except (OSError, AttributeError):
            pass  # the remote command already ended; its own output and exit status are what is read below
        out = stdout.read().decode("utf-8", "replace").strip()
        err = stderr.read().decode("utf-8", "replace").strip()
        return out, err, stdout.channel.recv_exit_status()
    finally:
        with contextlib.suppress(Exception):
            ssh.close()


def _legacy_ssh(server: dict, command: str, timeout: int = 30) -> tuple[str, str, int]:
    """v5.28.0 (Q24, B1) — see _legacy_python3's docstring; same fix."""
    ssh = __kea6._connect_ssh(server)
    try:
        _stdin, stdout, stderr = ssh.exec_command(command, timeout=timeout)
        out = stdout.read().decode("utf-8", "replace").strip()
        err = stderr.read().decode("utf-8", "replace").strip()
        return out, err, stdout.channel.recv_exit_status()
    finally:
        with contextlib.suppress(Exception):
            ssh.close()


def _parse_legacy_script_out(out: str, err: str, via: str, rc: int = 0, cfg: dict | None = None) -> dict:
    """Map the old script's stdout tokens onto a HostResult. `cfg`: what Kea was given, whose values its refusal is not to repeat (Q291).

    v5.28.0 (Q24, B1) — an "ok"/"preview-ok" token is only trusted when
    the remote command's own exit status was actually 0. Before this,
    a real bug: `service_action()`'s legacy path appended an
    unconditional trailing marker token after `cmd1 || cmd2`, which
    printed regardless of whether BOTH systemctl attempts failed, so
    Jen could report "Kea restarted successfully" when it did not.
    Every other token (exists, missingbinary, testerror, tlsmissing,
    the generic fallback) already
    carried enough information in its own text and is unaffected by
    rc — those are the script's own considered refusal, not a
    connection/sudo failure masquerading as one."""
    if out in ("ok", "preview-ok"):
        if rc == 0:
            return {"ok": True, "code": out, "via": via}
        return {"ok": False, "code": "error", "detail": err or f"exited {rc}", "via": via}
    if out == "exists":
        return {"ok": False, "code": "exists", "detail": "config already exists", "via": via}
    if out.startswith("missingbinary:"):
        b = out[len("missingbinary:") :]
        return {"ok": False, "code": "missingbinary", "binary": b, "detail": b, "via": via}
    if out.startswith("testerror:"):
        return {
            "ok": False,
            "code": "testerror",
            "detail": __readiness.with_way_out(out[len("testerror:") :], cfg),
            "via": via,
        }
    if out.startswith("tlsmissing:"):
        p = out[len("tlsmissing:") :]
        return {"ok": False, "code": "tlsmissing", "path": p, "detail": p, "via": via}
    return {"ok": False, "code": "error", "detail": err or out or "unknown error", "via": via}


# ── helper-response → HostResult ──────────────────────────────────────────


def _from_helper_test(resp: dict, ok_code: str, cfg: dict | None = None) -> dict:
    """`cfg`: what Kea was given, whose values its refusal is not to repeat (Q291): a helper before build 28 sends Kea's own line."""
    if resp.get("ok"):
        out = {"ok": True, "code": ok_code, "via": "helper"}
        if "backup" in resp:
            out["backup"] = resp["backup"]
        if "sha256" in resp:
            out["sha256"] = resp["sha256"]
        return out
    err = resp.get("error")
    if err == "testerror":
        # (Q291) a refusal of a credential in clear text says the way out, for every caller: Kea's own sentence names none
        return {
            "ok": False,
            "code": "testerror",
            "detail": __readiness.with_way_out(resp.get("detail", ""), cfg),
            "via": "helper",
        }
    if err == "missingbinary":
        b = resp.get("binary", "kea")
        # v5.68.0-beta.6 (Q141): build 10+ says WHY when the binary is there but the helper will not run it (`detail`); an older
        # build says nothing, and on a Kea from ISC's packages (whose daemon binary is owned by its service account) it answers
        # missingbinary for a binary that is installed - `old_helper_build` lets the message say so.
        reason = (resp.get("detail") or "").strip()
        out = {
            "ok": False,
            "code": "missingbinary",
            "binary": b,
            "detail": reason or b,
            "reason": reason,
            "via": "helper",
        }
        build = resp.get("helper_build")
        if not reason and isinstance(build, int) and build < MISSINGBINARY_REASON_BUILD:
            out["old_helper_build"] = build
        return out
    if err == "tlsmissing":
        p = resp.get("path", "")
        return {"ok": False, "code": "tlsmissing", "path": p, "detail": p, "via": "helper"}
    if err == "exists":
        return {"ok": False, "code": "exists", "detail": "config already exists", "via": "helper"}
    if err == "conflict":
        return {
            "ok": False,
            "code": "conflict",
            "sha256": resp.get("sha256", ""),
            "detail": "the config on the host changed since you started",
            "via": "helper",
        }
    return {"ok": False, "code": "error", "detail": resp.get("detail") or err or "helper refused", "via": "helper"}


# ── high-level API ────────────────────────────────────────────────────────


def _conf_path(server, service):
    return __authoring.conf_path_for(server, service)


_CANONICAL_SENTINEL_PREFIX = "canonical:"


def _canonical_sentinel(cfg: dict) -> str:
    """v5.28.0 (Q24, B2) — a synthetic sha-like string standing in for
    "no raw hash available" (a v1 helper or the legacy path never
    return one), computed from the same canonical-JSON form
    config_revisions.py already uses for diffing. This is deliberately
    NOT sent to a v2 helper's `apply-config` — it isn't a real sha256
    of the raw file and the helper would (correctly) reject it as a
    mismatch — `apply_config()` recognizes the prefix and routes it to
    `_jen_side_conflict()` instead of the payload."""
    from jen.services import config_revisions as _rev

    return _CANONICAL_SENTINEL_PREFIX + hashlib.sha256(_rev.canonical(cfg).encode()).hexdigest()


def _read_refusal(resp: dict, path: str) -> str:
    """The reason a helper's `read-config` answered `ok: false` (anything but `missing`), as one sentence fragment for a person: its `error` code, then its own
    `detail` when it gave one ("invalid-json: Expecting ',' delimiter: line 3 column 5"), else the path it was asked for."""
    code = str(resp.get("error") or "refused")
    detail = str(resp.get("detail") or "").strip()
    return f"{code}: {detail}" if detail else f"{code} - {path}"


def config_presence(server: dict, service: str) -> tuple[str, str]:
    """(Q290, PY) Is `service`'s configuration file on the Kea host? `("there" | "missing" | "unknown", why)`; `why` is empty unless the answer is unknown.

    "Enable IPv6" asked with `test -f` as the SSH user, and ISC's packages keep `/etc/kea` 0750 for Kea's own account: the user cannot look into it, so the
    test failed for a file that was there and Jen offered to author a new one. The helper's `read-config` (every build has it) looks as root. A file that is not
    valid JSON (Kea takes comments) or is a symlink is there; only the helper's `missing` is "not there". Without a helper the SSH user looks, and "not there"
    is believed only where that user may look in the folder; the legacy `sudo python3` grant looks where the user cannot."""
    path = _conf_path(server, service)
    try:
        try:
            resp = helper_call(server, "read-config", {"service": service, "path": path})
        except HelperMissing:
            _flag_legacy(server)
            return _presence_without_helper(server, path)
        _record_from_resp(server.get("id"), resp)
        error = resp.get("error")
        if resp.get("ok") or error in ("invalid-json", "symlink"):
            return "there", ""
        if error == "missing":
            return "missing", ""
        if error == "not-allowed":  # a folder the helper does not read: the SSH user's own look may still answer
            state, _why = _presence_without_helper(server, path)
            if state != "unknown":
                return state, ""
        return "unknown", _read_refusal(resp, path)
    except HelperUnreachable as e:
        return "unknown", str(e)
    except HelperError as e:
        logger.warning(f"read-config helper error on {server.get('name')}: {e}")
        return "unknown", f"the helper on {server.get('name') or 'the host'} answered badly: {e}"
    except Exception as e:
        if not _is_transport_error(e):
            raise  # a bug is not an SSH failure and is not reported as one
        logger.warning(f"looking for {path} on {server.get('name')}: {type(e).__name__}: {e}")
        return "unknown", f"the connection failed ({type(e).__name__})"


def _presence_without_helper(server: dict, path: str) -> tuple[str, str]:
    """`config_presence` on a host with no helper (or a path it does not read)."""
    q = shlex.quote(path)
    # "missing" is said only where the user may search the deepest folder that it can see: otherwise a file it cannot reach reads as absent
    look = (
        f'd=$(dirname {q}); while [ ! -e "$d" ]; do d=$(dirname "$d"); done; '
        f'if test -f {q}; then echo there; elif test -x "$d"; then echo missing; else echo unknown; fi'
    )
    out, _err, _rc = _legacy_ssh(server, look)
    if out in ("there", "missing"):
        return out, ""
    script = (
        f"import os\nos.stat(os.path.dirname({path!r}))\nprint('there' if os.path.isfile({path!r}) else 'missing')\n"
    )
    out, _err, rc = _legacy_python3(server, script)
    if rc == 0 and out in ("there", "missing"):
        return out, ""
    return "unknown", "the helper is not installed there, and Jen's SSH user may not look in that folder"


def read_conf_file(server: dict, path: str) -> tuple[dict | None, str]:
    """(Q290, QJ) A Kea `*.conf` on the host that a form only takes values from (the other daemon's file, the Control Agent's): `(parsed object, "ok")`, else `(None, why)`.

    ISC's packages keep `/etc/kea` 0750 for Kea's own account, so a `cat` as the SSH user finds nothing to open. The helper's `read-config` looks first, as root: builds 26 and 27
    answer for any `*.conf` in the folders they read, the Control Agent's too, under any of their three service names. Where the helper gives no file, the SSH user's own `cat` does,
    as before. `why` is `missing` (said only by a look allowed to see), `unreadable` (there, and not opened or not plain JSON: Kea takes comments, this does not), `no-helper` (no
    helper answered and the SSH user could not read it) or `not-allowed` (a folder the helper does not read, and the SSH user could not either).

    Records no config revision, flashes no legacy warning and never opens the legacy root-python session: the answer only fills in a form."""
    refused = "no-helper"
    try:
        resp = helper_call(server, "read-config", {"service": "dhcp4", "path": path})
    except HelperMissing:
        record_helper_status(server.get("id"), None)
    except Exception as e:
        if not (isinstance(e, HelperError) or _is_transport_error(e)):
            raise  # a bug is not an SSH failure and is not reported as one
        logger.warning(f"reading {path} on {server.get('name')}: {type(e).__name__}: {e}")
    else:
        _record_from_resp(server.get("id"), resp)
        if resp.get("ok") and isinstance(resp.get("config"), dict):
            return resp["config"], "ok"
        if resp.get("error") == "missing":
            return None, "missing"
        refused = "not-allowed" if resp.get("error") == "not-allowed" else "unreadable"

    errors: list = []
    try:
        ssh = _open_ssh(server)
    except HelperUnreachable as e:
        logger.warning(f"reading {path} on {server.get('name')}: {e}")
        return None, refused
    try:
        cfg = __authoring.read_remote_json(ssh, path, errors=errors)
    finally:
        with contextlib.suppress(Exception):
            ssh.close()
    if isinstance(cfg, dict):
        return cfg, "ok"
    # no error means `cat` found no file (or an empty one) - believed, unless the helper had already seen a file there that it could not give
    if cfg is None and not errors and refused != "unreadable":
        return None, "missing"
    if errors and errors[0].startswith("not valid JSON"):
        return None, "unreadable"  # the SSH user opened it: it is the content this cannot take
    return None, refused


def read_config_versioned(
    server: dict,
    service: str,
    *,
    errors: list | None = None,
    timeout: int | None = None,
    helper_only: bool = False,
    capture: bool = True,
) -> tuple[dict | None, str | None]:
    """`_read_config_versioned` (below) with the transport boundary of Q189 (AE4): paramiko's `socket.timeout`, an `EOFError`, an `SSHException` or a reset socket from the channel is a FAILED READ -
    `(None, None)`, with a sentence appended to `errors` - never an exception. The two direct-socket routes read the daemon's config BEFORE they send anything; an exception there was a 500 with
    every flash dropped (Q158 F7c: `install_tls` and `tail_log` were fixed, this one was not). The class is named in the sentence and logged; the exception text is only logged."""
    try:
        return _read_config_versioned(
            server, service, errors=errors, timeout=timeout, helper_only=helper_only, capture=capture
        )
    except Exception as e:
        if not _is_transport_error(e):
            raise  # a bug or a database error is not an SSH failure and is not reported as one (second pass, finding 9)
        logger.warning(f"read-config on {server.get('name') or server.get('ssh_host')}: {type(e).__name__}: {e}")
        if errors is not None:
            errors.append(
                f"the connection to {server.get('name') or server.get('ssh_host') or 'the host'} failed while reading the config ({type(e).__name__})"
            )
        return None, None


def _is_transport_error(e: BaseException) -> bool:
    """The exceptions a channel raises: a timeout, an EOF, a reset or refused socket (`OSError` and its subclasses) and anything paramiko derives from `SSHException`."""
    return isinstance(e, (OSError, EOFError, TimeoutError)) or any(
        c.__name__ == "SSHException" for c in type(e).__mro__
    )


def _read_config_versioned(
    server: dict,
    service: str,
    *,
    errors: list | None = None,
    timeout: int | None = None,
    helper_only: bool = False,
    capture: bool = True,
) -> tuple[dict | None, str | None]:
    """(parsed config, sha256-of-raw-bytes or a canonical sentinel).

    v5.69.0-beta.6 (Q175): `timeout` bounds the SSH round trip (default 60 s); `helper_only` never uses the legacy root-python read (a host with no helper is
    flagged and the answer is (None, None)); `capture=False` records no config revision - for a caller that only wants a value out of the file (where Kea's log is)
    and must not write history, or race a write of Jen's own, every five minutes.

    `errors` (v5.67.0-beta.8, Q120, item a) — pass a list and the reason a read came back
    (None, None) is appended to it as a sentence ("SSH to kea@host failed — ...", "the helper
    answered badly: ..."), for the one caller that shows it (the setup wizard) without every
    other caller learning a new return shape. Since v5.69.0-beta.3 (Q172) that includes a helper
    that answered `ok: false` with anything but `missing` ("invalid-json: ...", "unreadable: ...",
    "not-allowed"): only a file that is not THERE reads as absent (no error appended).

    v5.28.0 (Q24, B2) — a v1 helper or the legacy path returns no raw
    sha; this used to return `None` for it, which meant a caller's
    `expect_sha256=None` disabled the concurrency guard entirely until
    `apply_config()` fell back to a best-effort check — one that, for a
    v1 helper, ran AFTER the write had already happened. It now
    returns `_canonical_sentinel(cfg)` instead: every caller's
    `expect_sha256=` argument always has something to guard a write
    with, and `apply_config()` checks it BEFORE writing regardless of
    helper version. A genuine read failure still returns (None, None).

    v5.16.0 — when the SHA is known and differs from the newest recorded
    revision's, the on-host file was hand-edited since Jen last wrote it:
    record it as an `external` revision so the history stays complete.
    v5.20.0 — the first time Jen ever sees a host's config (no revision
    recorded yet), or the first time it sees one with a RAW hash after
    only ever having a canonical one (a v1→v2 helper upgrade), that read
    is recorded as a `baseline`, never `external` — there is nothing to
    have changed relative to, and doing so also arms the optimistic-
    concurrency guard from the very first write instead of leaving it
    unguarded until Jen happens to write something first."""
    path = _conf_path(server, service)
    cfg: dict | None = None
    sha: str | None = None
    try:
        resp = helper_call(server, "read-config", {"service": service, "path": path}, timeout=timeout or 60)
        _record_from_resp(server.get("id"), resp)
        if resp.get("ok"):
            cfg = resp.get("config")
            sha = resp.get("sha256")
        elif errors is not None and resp.get("error") != "missing":
            # v5.69.0-beta.3 (Q172): "the file is not there" is the one refusal that means absent. A file the helper could not open, a symlink, a path it will
            # not serve or one that is not valid JSON is a file that may well be there - the caller (Author Kea Config) must not read it as absent and offer to create it
            errors.append(_read_refusal(resp, path))
    except HelperMissing:
        _flag_legacy(server)
        if helper_only:
            return None, None
        try:
            ssh = _open_ssh(server)
        except HelperUnreachable as e:
            logger.warning(f"read-config legacy fallback could not connect to {server.get('name')}: {e}")
            if errors is not None:
                errors.append(str(e))
            return None, None
        try:
            cfg = __authoring.read_remote_json(ssh, path, errors=errors)
        finally:
            with contextlib.suppress(Exception):
                ssh.close()
    except HelperUnreachable as e:
        logger.warning(f"read-config could not connect to {server.get('name')}: {e}")
        if errors is not None:
            errors.append(str(e))
        return None, None
    except HelperError as e:
        logger.warning(f"read-config helper error on {server.get('name')}: {e}")
        if errors is not None:
            errors.append(f"the helper on {server.get('name') or 'the host'} answered badly: {e}")
        return None, None

    if cfg is None:
        return None, None

    # _capture_baseline_or_external_change must see the RAW sha (None
    # on v1/legacy) — it branches on that, not on the sentinel below.
    if capture:
        _capture_baseline_or_external_change(server.get("id"), service, cfg, sha)
    if not sha:
        sha = _canonical_sentinel(cfg)
    return cfg, sha


def read_config_proof(
    server: dict, service: str, *, capture: bool = True
) -> tuple[dict | None, str | None, dict | None]:
    """`(cfg, sha256, times)` of the config file in ONE helper call - the read `kea_api_config.file_proof` makes and no other (Q219, BI1 b). `times` is the host's own answer to `config-loaded` (helper build
    22): `{"mtime", "now", "size", "daemon": {"pid", "uptime", "reload"} | None, "socket_note"}`, all read on the HOST, so the file's age and the daemon's last load are one clock. From build 28 (Q291) also
    `ctime`, `file_ns` and `started_ns` (None from an older helper): when the file last changed in any way, that moment exact, and when the daemon wrote its pid file, before it opened its configuration. A host below build 22
    (`unknown-op`) or with no helper at all answers through `read-config` / the legacy read with `times=None`: the legacy path does NOT assemble times from `stat` over SSH and `status-get` over the
    Control Agent - two clocks are not one - and the proof says the daemon's own load time needs build 22. The capture rule is `read_config_versioned`'s own: the content the proof reads is in Config
    history before anything can overwrite it. A transport error is a failed read, `(None, None, None)`, as `read_config_versioned` treats one."""
    try:
        return _read_config_proof(server, service, capture=capture)
    except Exception as e:
        if not _is_transport_error(e):
            raise  # a bug or a database error is not an SSH failure and is not reported as one
        logger.warning(f"config-loaded on {server.get('name') or server.get('ssh_host')}: {type(e).__name__}: {e}")
        return None, None, None


def _read_config_proof(
    server: dict, service: str, *, capture: bool = True
) -> tuple[dict | None, str | None, dict | None]:
    path = _conf_path(server, service)
    try:
        resp = helper_call(server, "config-loaded", {"service": service, "path": path})
    except HelperMissing:
        _flag_legacy(server)
        cfg, sha = _read_config_versioned(server, service, capture=capture)
        return cfg, sha, None
    except HelperUnreachable as e:
        logger.warning(f"config-loaded could not connect to {server.get('name')}: {e}")
        return None, None, None
    except HelperError as e:
        logger.warning(f"config-loaded helper error on {server.get('name')}: {e}")
        return None, None, None
    _record_from_resp(server.get("id"), resp)
    if not resp.get("ok"):
        if resp.get("error") == "unknown-op":
            cfg, sha = _read_config_versioned(server, service, capture=capture)  # a host below build 22
            return cfg, sha, None
        return None, None, None
    cfg, sha = resp.get("config"), resp.get("sha256")
    if cfg is None:
        return None, None, None
    daemon = resp.get("daemon") if isinstance(resp.get("daemon"), dict) else None
    times = {
        # (Q282, T4) the helper's own build, from the reply's envelope: kea-dhcp6's proof is made only from a helper that asks kea-dhcp6's section (`helper_reads_dhcp6_clock`)
        "helper_build": resp["helper_build"]
        if isinstance(resp.get("helper_build"), int) and not isinstance(resp["helper_build"], bool)
        else None,
        "mtime": resp["mtime"] if isinstance(resp.get("mtime"), int) and not isinstance(resp["mtime"], bool) else None,
        "now": resp["now"] if isinstance(resp.get("now"), int) and not isinstance(resp["now"], bool) else None,
        **{
            k: resp[k] if isinstance(resp.get(k), int) and not isinstance(resp[k], bool) else None
            for k in ("ctime", "file_ns", "started_ns")
        },
        "size": resp.get("size"),
        "daemon": daemon,
        "socket_note": str(resp.get("socket_note") or ""),
    }
    if capture:
        _capture_baseline_or_external_change(server.get("id"), service, cfg, sha)
    if not sha:
        sha = _canonical_sentinel(cfg)
    return cfg, sha, times


def read_kind(server: dict, service: str) -> str | None:
    """How a route may READ this server's configuration (Q212, BB7 d): `"api"` (the daemon's own `config-get`), `"file"` (the helper's read of the file) or None. A write target reads through its own
    transport; an `off` server reads through the file when it has SSH (what its previews have always shown) and over the API when it has none - reading was never a write path, and the drift check
    has read every server's `config-get` for years. D2 has no API read in 7.0.0-beta.1: the file where SSH exists, else None."""
    from jen.services import kea_api_config as _api
    from jen.services import kea_changeset as _cs

    kind = _cs._transport(server, service)
    if kind != "off":
        return kind
    if server.get("ssh_host"):
        return "file"
    return "api" if service in _api.SERVICE_KEY else None


def read_via_transport(
    server: dict, service: str, *, errors: list | None = None, **kw
) -> tuple[dict | None, str | None]:
    """`(cfg, sha)` read through the server's own transport (`read_kind`): `kea_api_config.read` for `api` (the sha is the daemon's digest), `read_config_versioned` for `file`. `(None, None)` for a
    server that cannot be read either way. The thirteen route reads change one gate and this call, not their bodies."""
    kind = read_kind(server, service)
    if errors is not None:
        kw["errors"] = (
            errors  # (passed only when given: a caller's own stub of the file read takes the two arguments it always had)
        )
    if kind == "api":
        from jen.services import kea_api_config as _api

        return _api.read(server, service, **kw)
    if kind == "file":
        return read_config_versioned(server, service, **kw)
    if errors is not None:
        errors.append("this server has no way to read its configuration (no SSH host and not served over the API)")
    return None, None


def test_via_transport(server: dict, service: str, cfg: dict, **kw) -> dict:
    """Validate a candidate configuration on the server's OWN write mode (Q217 AB7), beside `read_via_transport`: `api` -> `kea_api_config.test` (the daemon's `config-test`, no SSH needed), `file` ->
    `test_config` (the helper's `kea-dhcpX -t`; `**kw` are its `tls_paths` / `helper_only`), `off` -> `{"ok": True, "code": "skipped", "detail": "read-only"}` (nothing will be written, so there is
    nothing to validate). A route never calls `test_config` or `kea_api_config.test` itself - `tests/test_kea_host.py::TestNoRouteValidatesByItself` walks the tree."""
    from jen.services import kea_changeset as _cs

    kind = _cs._transport(server, service)
    if kind == "api":
        from jen.services import kea_api_config as _api

        return _api.test(server, service, cfg)
    if kind == "file":
        return test_config(server, service, cfg, **kw)
    return {"ok": True, "code": "skipped", "detail": "read-only"}


def read_config(server: dict, service: str, *, errors: list | None = None, **kw) -> dict | None:
    """The parsed Kea config for `service` on `server`, or None if it's
    missing or unreadable. Thin wrapper over read_config_versioned() (`**kw`: its `timeout`, `helper_only` and `capture`)."""
    return read_config_versioned(server, service, errors=errors, **kw)[0]


def _capture_baseline_or_external_change(server_id, service: str, cfg: dict, sha: str | None) -> None:
    """v5.16.0 (external-change capture) + v5.20.0 (baseline + hash_kind).

    `sha` known (helper v2): no revision recorded yet -> `baseline`
    ("raw"); a revision exists but isn't "raw" yet (a v1->v2 helper
    upgrade) -> `baseline` again, NOT `external` — the file didn't
    change, Jen just gained the ability to hash it properly; the sha
    differs from the latest recorded ONE THAT IS ALREADY "raw" -> a
    genuine `external` change. `sha` unknown (v1/legacy): only the very
    first contact records anything (a "canonical" baseline, so
    `_jen_side_conflict`'s best-effort compare has something to compare
    against) — there's no raw hash to detect a later external change
    with, unchanged from before."""
    if server_id is None:
        return
    try:
        from jen.services import config_revisions as _rev

        last = _rev.latest(server_id, service)
        if last is not None and last.get("hash_kind") == "kea":
            # Q212: a `kea` row is a daemon digest, never comparable with a file's hash: compare with the newest row that is not one
            last = _rev.latest(server_id, service, exclude_kind="kea")
        if sha:
            if last is None:
                _rev.record(
                    server_id,
                    service,
                    cfg,
                    sha,
                    "initial baseline — first config Jen saw on this host",
                    source="baseline",
                    hash_kind="raw",
                )
            elif last.get("hash_kind") != "raw":
                _rev.record(
                    server_id,
                    service,
                    cfg,
                    sha,
                    "baseline re-established (helper v2)",
                    source="baseline",
                    hash_kind="raw",
                )
            elif last.get("sha256") and last["sha256"] != sha:
                _rev.record(server_id, service, cfg, sha, "changed outside Jen", source="external", hash_kind="raw")
        elif last is None:
            canon_sha = hashlib.sha256(_rev.canonical(cfg).encode()).hexdigest()
            _rev.record(
                server_id,
                service,
                cfg,
                canon_sha,
                "initial baseline — first config Jen saw on this host (no raw hash: helper v1 / legacy)",
                source="baseline",
                hash_kind="canonical",
            )
    except Exception as e:
        logger.warning(f"config-revision baseline/external-change capture failed for server {server_id}/{service}: {e}")


def _tls_list(tls_paths):
    return [[p, kind] for (p, kind) in (tls_paths or [])]


AUTHORING_MIN_HELPER_BUILD = (
    13  # Author Kea Config's rollback of a file Jen created is the helper's `remove-config` op (build 13)
)
HELPER_REQUIRED = "the Kea host helper is not installed on this host - press Update helper"


def helper_build(server: dict) -> dict:
    """Ask `server`'s helper for its version and BUILD right now (one `version` round trip, recorded like every other helper contact):
    `{"code": "ok" | "missing" | "unreachable" | "error", "version": int | None, "build": int | None, "detail": str}`. Never raises. Author Kea Config
    (v5.68.0-beta.16, Q151) requires `build >= AUTHORING_MIN_HELPER_BUILD` on EVERY target before it preflights anything."""
    try:
        resp = helper_call(server, "version", {})
    except HelperMissing:
        record_helper_status(server.get("id"), None)
        return {"code": "missing", "version": None, "build": None, "detail": HELPER_REQUIRED}
    except HelperUnreachable as e:
        return {"code": "unreachable", "version": None, "build": None, "detail": str(e)}
    except HelperError as e:
        return {"code": "error", "version": None, "build": None, "detail": str(e)}
    version = resp.get("helper_version") if resp.get("ok") else None
    build = resp.get("helper_build") if resp.get("ok") else None
    record_helper_status(server.get("id"), version, build=build)
    return {"code": "ok", "version": version, "build": build if isinstance(build, int) else None, "detail": ""}


def test_config(server: dict, service: str, cfg: dict, tls_paths=(), helper_only: bool = False) -> dict:
    """Validate `cfg` with the daemon's own `-t` on the host. `helper_only=True` (v5.68.0-beta.16, Q151) never falls back to the legacy
    `sudo python3` script: a host without the helper answers `HELPER_REQUIRED` instead. Author Kea Config uses it, because its all-or-nothing
    rollback (`remove-config`) exists only in the helper."""
    refused = _text_an_older_helper_changes(server, service, cfg)
    if refused:
        return refused
    path = _conf_path(server, service)
    try:
        resp = helper_call(
            server,
            "test-config",
            {"service": service, "path": path, "config": cfg, "tls_paths": _tls_list(tls_paths)},
        )
        _record_from_resp(server.get("id"), resp)
        if service == "d2" and not resp.get("ok") and resp.get("error") == "not-allowed":
            return {"ok": False, "code": "error", "detail": _D2_NEEDS_HELPER, "via": "helper"}
        return _from_helper_test(resp, "preview-ok", cfg)
    except HelperMissing:
        _flag_legacy(server)
        if helper_only:
            return {"ok": False, "code": "error", "detail": HELPER_REQUIRED, "via": "helper"}
        # v5.23.0 — D2 has no legacy engine: render_author_config_script's
        # binary/unit logic below only knows dhcp4/dhcp6 (anything not
        # "dhcp4" is treated as dhcp6), so a d2 call falling through here
        # would silently run kea-dhcp6 -t against D2's own config content.
        if service == "d2":
            return {"ok": False, "code": "error", "detail": _D2_NEEDS_HELPER, "via": "legacy"}
        script = __authoring.render_author_config_script(
            service, path, cfg, allow_overwrite=True, dry_run=True, tls_paths=list(tls_paths or [])
        )
        out, err, rc = _legacy_python3(server, script)
        return _legacy_suffix(_parse_legacy_script_out(out, err, "legacy", rc, cfg))
    except HelperError as e:
        return {"ok": False, "code": "error", "detail": str(e), "via": "helper"}


EXACT_READ_MIN_HELPER_BUILD = 28  # (Q291) the helper that reads a byte of 0x80 and above in Kea's file as Kea does


def _text_an_older_helper_changes(server: dict, service: str, cfg: dict) -> dict | None:
    """(Q291) The refusal of a write over a file whose text Jen did not read exactly, or None. A helper before build 28 answers a raw e-acute and `\\u00e9` alike, and Kea holds two bytes for one
    and one byte for the other, so a save would change the first, a database password too. Nothing tells them apart from here: a file that spells every such byte `\\u00XX` is refused as well.
    A candidate without such a character carries none of it. Of one with it the file is asked: what an operator types now Jen knows exactly."""
    if not __readiness.place_of_a_character(cfg, 0x7F):
        return None
    known = _known_build(server.get("id"))
    ending_logging = _investigation_write(service) and not getattr(_investigation_writer, "compare", False)
    if (isinstance(known, int) and known >= EXACT_READ_MIN_HELPER_BUILD) or ending_logging:
        return None  # (turning logging ON is refused, before the file is written or the host armed; taking it off never is)
    try:
        resp = helper_call(server, "read-config", {"service": service, "path": _conf_path(server, service)})
    except HelperMissing:
        return None  # Jen reads such a host's file itself, and exactly
    except HelperError as e:  # what the file holds is not known, and nothing was sent
        return {"ok": False, "code": "error", "detail": str(e), "via": "helper"}
    build, name = resp.get("helper_build"), server.get("name") or server.get("ssh_host")
    exact = isinstance(build, int) and build >= EXACT_READ_MIN_HELPER_BUILD
    place = "" if exact else __readiness.place_of_a_character(resp.get("config"), 0x7F)
    if not place:
        return None
    detail = (
        f"the Kea host helper on {name} is too old to read the text at {place} exactly, and this save could change it. Nothing was written. "
        "Press Update helper under Settings → Kea → SSH, then save again"
    )
    return {"ok": False, "code": "error", "detail": detail, "via": "guard"}


def _jen_side_conflict(server: dict, service: str, expected: str) -> dict | None:
    """Pre-write concurrency check for a v1 / legacy host, which gives
    no raw sha. Re-reads the live config and computes the SAME
    canonical sentinel `_canonical_sentinel()` computes on a read —
    never trusting whatever `read_config_versioned()` itself happens to
    return this time, since the live host could have gained a real raw
    sha between the original read and this call (a mid-flight helper
    upgrade) and a format mismatch there must never look like a
    conflict. A mismatch against `expected` (the sentinel the caller
    read earlier) means someone else changed the config since then —
    "is what I read still what's there", the same semantics a v2
    helper's raw-sha check gives, just computed here instead of
    atomically under the helper's own file lock. Returns a conflict or
    error HostResult (and flashes once), or None to proceed.

    v5.28.0 (Q24, B2) — this is now called BEFORE any write, for every
    helper version and the legacy path alike (previously: a v1 helper
    was checked only AFTER `apply-config` had already overwritten the
    file; the legacy path already checked first). It also no longer
    special-cases "no revision recorded yet" as automatically safe —
    `expected` is always something the caller genuinely read, not a
    possibly-absent history entry, so there's always something real to
    compare against.

    v5.28.1 (Q26, A2) — a failed reread now fails CLOSED. This used to
    return None ("can't verify — let the write proceed, -t will catch
    anything wrong") but `-t` only validates the CANDIDATE's syntax; it
    has no way to know whether the live file changed since Jen's
    original read, which is the one thing this whole guard exists to
    check. An unreachable host here means the guard simply can't run —
    refusing is the only honest answer."""
    _flash_no_atomic_guard(server)
    current, _sha = read_config_versioned(server, service)
    if current is None:
        name = server.get("name") or server.get("ssh_host") or "?"
        return {
            "ok": False,
            "code": "error",
            "detail": f"Could not verify the current configuration on {name} — no changes were written.",
            "via": "jen",
        }
    if _canonical_sentinel(current) != expected:
        name = server.get("name") or server.get("ssh_host") or "?"
        return {
            "ok": False,
            "code": "conflict",
            "detail": f"the config on {name} changed since you started",
            "via": "jen",
        }
    return None


def _flash_no_atomic_guard(server: dict) -> None:
    if not has_request_context():
        return
    seen = getattr(g, "_kea_noguard_flashed", None)
    if seen is None:
        seen = g._kea_noguard_flashed = set()
    name = server.get("name") or server.get("ssh_host") or "?"
    if name in seen:
        return
    seen.add(name)
    flash(f"No atomic guard on {name}: helper v1 / legacy — the write proceeded on a best-effort check.", "warning")


#: v5.68.0-beta.28 (Q164): set, per thread, by `investigation_writer()` - the only code allowed to write a Kea config file that carries (or removes) the
#: investigation-logging marker. Every other writer is checked in `apply_config` (below).
_investigation_writer = threading.local()


@contextlib.contextmanager
def investigation_writer(compare: bool = False, service: str = "dhcp4", proved: dict | None = None):
    """The writes inside this block are investigation logging's own (turn on, turn off, the sweep's restore, the undo of an activation): they add and remove the
    marker on purpose. Nothing else may remove it - `apply_config` refuses a dhcp4 write that would, while an entry says Jen owes that server a restore. The flag is
    per thread (a change set commits sequentially on the calling thread) and restored on exit, so blocks nest.

    `compare` (v7.1.0-beta.4, Q214) is passed by ONE caller, turning logging ON: the write is still the investigation's own (it may add the marker), and on a server
    whose transport is the API it is ALSO asked the question every other file write there is asked - does the file carry what the daemon runs (`api_daemon_differs`).
    (Q291) It is also the one write of logging's that is refused over a text the host's older helper misreads (`_text_an_older_helper_changes`).
    Turning logging on makes the daemon re-read its file; over a file that lacks a change the daemon runs, that reload took the change out of the daemon. Every write
    that takes the marker OUT (turn off, the sweep, a revert) leaves `compare` off: DEBUG 55 must always be able to come off, and the host's deadline waits on nothing.

    `service` (Q283) is the daemon whose file the block writes. The block is the writer of THAT daemon's marker and of no other: inside a kea-dhcp4 block a write of
    kea-dhcp6's file is asked everything any other writer is asked, and conversely (`_investigation_write`). A block nests in a block of the other daemon and each
    is restored on exit.

    `proved` (Q291, E20) is a dict of the caller's: `api_daemon_differs` puts into it what it proved about the file this block replaces, for a turn-on that has to put the file back."""
    previous = (
        getattr(_investigation_writer, "on", False),
        getattr(_investigation_writer, "compare", False),
        getattr(_investigation_writer, "service", "dhcp4"),
        getattr(_investigation_writer, "proved", None),
    )
    (
        _investigation_writer.on,
        _investigation_writer.compare,
        _investigation_writer.service,
        _investigation_writer.proved,
    ) = (True, bool(compare), service, proved)
    try:
        yield
    finally:
        (
            _investigation_writer.on,
            _investigation_writer.compare,
            _investigation_writer.service,
            _investigation_writer.proved,
        ) = previous


def _investigation_write(service: str) -> bool:
    """Is the write being made investigation logging's own write of `service`'s file? True only inside `investigation_writer(service=service)` on this thread."""
    return (
        bool(getattr(_investigation_writer, "on", False))
        and getattr(_investigation_writer, "service", "dhcp4") == service
    )


#: (Q284) what `guard_kea_write` answers when the investigation question for kea-dhcp6 is not there to be asked: fail closed (INV-005)
GUARD_UNASKED = (
    "Jen could not ask whether investigation logging is on for this server's kea-dhcp6 (its own check is missing), so this write of kea-dhcp6's "
    "configuration is refused: it could remove the marker that tells Jen what to put back. Nothing was changed."
)
DHCP6_REFUSAL_NAME = "file_write_refusal_for"  # the function of `investigation_logging` that `guard_kea_write` asks for a kea-dhcp6 write: (server, cfg, service) -> sentence or ""


def guard_kea_write(server: dict, after_cfg: dict, service: str = "dhcp4") -> str:
    """The investigation invariant's question (INV-005), asked of ANY write of a Kea configuration before anything is sent - a refusal sentence, or "" (Q212, BB1 d).

    It moved here from `apply_config` so that the two writers of a configuration share ONE definition: `apply_config` (the file) and `kea_api_config.apply` (the daemon's own
    API) both call it first. The lazy import and the call THROUGH the module's name keep `tests/test_kea_changeset.py`'s monkeypatch of
    `jen.services.investigation_logging.file_write_refusal` working. `investigation_writer()` is honored by both writers: investigation logging's own writes are the only way past it.
    The identity question is not asked here (it lives in `AppConfig._write_parser`), and `_jen_side_conflict` re-reads the FILE and stays in `apply_config`."""
    if service not in ("dhcp4", "dhcp6") or _investigation_write(service):
        return ""
    from jen.services import investigation_logging as _inv  # lazy: that module imports this one

    if service == "dhcp6":
        # (Q283, D13) a kea-dhcp6 file can carry a marker of its own, and kea-dhcp6's sessions have a record of their own (the setting `investigation_logging6`).
        # The question is asked BY NAME so that a stand-in for kea-dhcp4's (`file_write_refusal`) never answers for kea-dhcp6. (Q284) A service without that
        # function cannot be asked, and a question that cannot be asked is a refusal: until Q284 it read as "no session", and the write went out unjudged.
        ask = getattr(_inv, DHCP6_REFUSAL_NAME, None)
        if ask is None:
            return GUARD_UNASKED
        return ask(server, after_cfg, "dhcp6") or ""
    return _inv.file_write_refusal(server, after_cfg) or ""


def apply_config(
    server: dict,
    service: str,
    cfg: dict,
    tls_paths=(),
    allow_overwrite: bool = True,
    expect_sha256: str | None = None,
    summary: str | None = None,
    source: str = "jen",
    helper_only: bool = False,
) -> dict:
    """Write `cfg` to the host. `helper_only=True` (v5.68.0-beta.16, Q151) never uses the legacy script - see `test_config`. `expect_sha256` is a value from an
    earlier `read_config_versioned()` call — a raw sha (v2 helper), a
    canonical sentinel (v1 helper or legacy — see `_canonical_sentinel`),
    or "" for "must not exist" — or None to skip the guard entirely. On
    success (any path) the applied config is recorded as a revision
    with `summary` and `source` (`source="restore"` when re-applying a
    prior revision from the history page).

    v5.28.0 (Q24, B2) — a canonical sentinel is checked HERE, before
    ANY write (helper or legacy), via `_jen_side_conflict()`. This
    replaces two separate checks that both ran only for a subset of
    hosts, one of them dangerously late: a v1 helper's check used to
    run only AFTER `apply-config` had already overwritten the file
    (the helper ignores `expect_sha256` it doesn't understand and just
    reports success — Jen's own conflict check then ran too late to
    prevent the overwrite it was supposed to guard against). The
    legacy path's check already ran first; it's unchanged in spirit,
    just moved up to sit beside the helper case. A raw sha (v2 helper)
    is unaffected — it still goes straight into the payload and the
    helper enforces it atomically under its own file lock.

    v5.68.0-beta.28 (Q164): THE Kea-file choke point of the investigation invariant. A config-history restore, the import push and Author Kea Config each wrote a
    candidate config over a file that carried the investigation-logging marker, erasing the only record of what to put back while the daemon stayed at DEBUG 55.
    Every dhcp4 write passes here, so the question is asked here, before anything is sent: a write that is not investigation logging's own (`investigation_writer()`)
    and would remove the marker of a server Jen owes a restore - or is made while Jen's record of that is unreadable or unavailable - returns
    `{"ok": False, "code": "investigation-on", ...}` and writes nothing; `kea_changeset` reports it like any other failed apply and reverts what it committed."""
    refusal = guard_kea_write(server, cfg, service)
    if refusal:
        return {"ok": False, "code": "investigation-on", "detail": refusal, "via": "guard"}
    from jen.services import kea_api_config as _api  # lazy: that module imports this one

    if (
        _api.declared_transport(server, **_api._for(service))
        == "api"  # (Q282) the daemon being written: a kea-dhcp6 file write onto a server whose kea-dhcp4 is on Live API is not a write onto an API daemon
        and source != "rollback"
        and (not _investigation_write(service) or getattr(_investigation_writer, "compare", False))
    ):
        # (fix row 1) asked of a NEW write only: a rollback, and investigation logging's own revert, must always be able to put the file back
        # Q212 (BB2 e): the file path writing onto a server whose transport is the API. The file this write replaces must carry what the daemon runs, or an `unverified` apply (or a hand
        # `config-set`) would be erased by the next write of the file; both digests are named. Asked only when BOTH answer and differ. NOT asked of investigation logging's own writes (the condition
        # above): the toggle must always be able to take the marker out and the host's deadline must never wait on a compare - and `investigation_logging._change` says so in the operator's line
        # (Q216 AA25), because a toggle can still erase what a hand `config-set` left the file without. (Q214) Turning logging ON is asked: `investigation_writer(compare=True)`.
        # (Q236, AU3) ... and a turn-on is refused when the daemon cannot be asked: the question unanswered is not the answer "no difference"
        differs = _api.api_daemon_differs(
            server,
            service,
            restore=source == "restore",
            must_answer=_investigation_write(service) and getattr(_investigation_writer, "compare", False),
            proved=getattr(_investigation_writer, "proved", None) if _investigation_write(service) else None,
        )
        if differs:
            return {"ok": False, "code": "error", "detail": differs, "via": "guard"}
    refused = None if source == "rollback" else _text_an_older_helper_changes(server, service, cfg)
    if refused:
        return refused
    if expect_sha256 is not None and expect_sha256.startswith(_CANONICAL_SENTINEL_PREFIX):
        conflict = _jen_side_conflict(server, service, expect_sha256)
        if conflict is not None:
            return conflict
        expect_sha256 = None  # a sentinel is never real — never sent to the helper

    path = _conf_path(server, service)
    payload = {
        "service": service,
        "path": path,
        "config": cfg,
        "tls_paths": _tls_list(tls_paths),
        "allow_overwrite": allow_overwrite,
    }
    if expect_sha256 is not None:
        payload["expect_sha256"] = expect_sha256

    result = None
    try:
        resp = helper_call(server, "apply-config", payload)
        _record_from_resp(server.get("id"), resp)
        if service == "d2" and not resp.get("ok") and resp.get("error") == "not-allowed":
            return {"ok": False, "code": "error", "detail": _D2_NEEDS_HELPER, "via": "helper"}
        result = _from_helper_test(resp, "ok", cfg)
    except HelperMissing:
        _flag_legacy(server)
        if helper_only:
            return {"ok": False, "code": "error", "detail": HELPER_REQUIRED, "via": "helper"}
        # v5.23.0 — see the identical guard in test_config(): D2 has no
        # legacy engine, and render_author_config_script's dhcp4/dhcp6-only
        # binary logic would otherwise silently run kea-dhcp6 against D2's
        # config.
        if service == "d2":
            return {"ok": False, "code": "error", "detail": _D2_NEEDS_HELPER, "via": "legacy"}
        script = __authoring.render_author_config_script(
            service, path, cfg, allow_overwrite=allow_overwrite, dry_run=False, tls_paths=list(tls_paths or [])
        )
        out, err, rc = _legacy_python3(server, script)
        result = _legacy_suffix(_parse_legacy_script_out(out, err, "legacy", rc, cfg))
    except HelperUnreachable as e:
        # no SSH session was opened: nothing was sent, and the file is what it was
        return {"ok": False, "code": "error", "detail": str(e), "via": "helper"}
    except HelperError as e:
        # (Q213, AS7) the helper RAN and its answer could not be used: which config the file holds is not known. `raised` is the one word the change set reads for
        # that (`kea_changeset._safe`), so a rollback that ends here is STATE NOT KNOWN and never "the new entry is still in the config"
        return {"ok": False, "code": "error", "detail": str(e), "via": "helper", "raised": True}

    if result.get("ok"):
        _record_revision_after_apply(server, service, cfg, result.get("sha256"), summary, source)
        # v5.28.1 (Q26, A3) — a v1/legacy write reports no raw sha, so a
        # caller (kea_changeset's rollback) that stores this "applied
        # sha" to guard a LATER write against would otherwise guard it
        # with None — no guard at all. Give it the same canonical
        # sentinel a read would produce, computed AFTER this write (the
        # revision recorded just above still gets the real None, since
        # `_record_revision_after_apply` branches on `if sha:` to pick
        # hash_kind — this only touches the RETURNED result).
        if not result.get("sha256"):
            result["sha256"] = _canonical_sentinel(cfg)
    return result


def remove_config(server: dict, service: str, expect_sha256: str | None) -> dict:
    """Remove the config file Jen ITSELF just wrote (v5.68.0-beta.15, Q150) - the rollback of an Author Kea Config target that had no
    file before: "put it back as it was" is "no file". `expect_sha256` is the raw sha that write reported; the helper removes the file
    only if it still hashes to exactly that, under the same `.jen_lock` an apply takes, so a file somebody else has since replaced is
    never deleted. Only the helper can do it (helper build 13+): a host on the legacy path, an older helper, or a write that reported
    only a canonical sentinel cannot be rolled back this way and the result says so - the caller turns that into a rollback_failed
    incident with the by-hand step. Never raises."""
    path = _conf_path(server, service)
    if not expect_sha256 or expect_sha256.startswith(_CANONICAL_SENTINEL_PREFIX):
        return {
            "ok": False,
            "code": "error",
            "detail": f"the helper did not report a sha for the file it wrote, so removing {path} cannot be checked",
        }
    try:
        resp = helper_call(server, "remove-config", {"service": service, "path": path, "expect_sha256": expect_sha256})
        _record_from_resp(server.get("id"), resp)
    except HelperMissing:
        _flag_legacy(server)
        return {
            "ok": False,
            "code": "error",
            "detail": f"this host has no helper to remove {path} with - delete that file by hand",
        }
    except HelperUnreachable as e:
        # no SSH session was opened: nothing was sent, and the file is where it was
        return {"ok": False, "code": "error", "detail": str(e), "via": "helper"}
    except HelperError as e:
        # (Q235, AT3) the helper RAN and its answer could not be used: whether the file is still there is not known. `raised`, as in `apply_config` (Q213, AS7):
        # this is the other branch of the same rollback, and it said "the new entry is still in the config" about a file the helper may have removed
        return {"ok": False, "code": "error", "detail": str(e), "via": "helper", "raised": True}
    if resp.get("ok"):
        return {"ok": True, "code": "ok", "via": "helper"}
    err = resp.get("error")
    if err == "unknown-op":
        return {
            "ok": False,
            "code": "error",
            "detail": f"the helper on this host is too old to remove {path} (press Update helper), delete that file by hand",
            "via": "helper",
        }
    if err == "conflict":
        return {
            "ok": False,
            "code": "conflict",
            "detail": f"{path} no longer is the file Jen wrote, so it was left alone",
            "via": "helper",
        }
    return {"ok": False, "code": "error", "detail": resp.get("detail") or str(err), "via": "helper"}


CONFIG_LOADED_MIN_HELPER_BUILD = 22  # Q219: `config-loaded`; a host below it proves a file only when it is Jen's own rendering or the one the Plan proved, and the card says "press Update helper"
CONFIG_LOADED6_MIN_HELPER_BUILD = 23  # (Q282, T4) `config-loaded` for kea-dhcp6: build 22 reads kea-dhcp4's `Dhcp4` section for the control socket and kea-dhcp4's account for a credential file, so it knows no load time of kea-dhcp6


RELOAD_COMMIT_MIN_HELPER_BUILD = 28  # (Q291, RE) `investigation-disarm` and `-status` say WHICH commit of Kea the host's own reload was; after a session on an older helper Jen records no reload


def helper_names_its_reload(build) -> bool:
    """Does a helper at this build say which commit its own reload was? (An unreported build is no.)"""
    return isinstance(build, int) and not isinstance(build, bool) and build >= RELOAD_COMMIT_MIN_HELPER_BUILD


def helper_reads_dhcp6_clock(build) -> bool:
    """Does a helper at this build ask kea-dhcp6's OWN control socket in `config-loaded`? (An unreported build is no.)"""
    return isinstance(build, int) and not isinstance(build, bool) and build >= CONFIG_LOADED6_MIN_HELPER_BUILD


CONFIG_WRITE_MIN_HELPER_BUILD = 19  # Q212: the three `*-config-write*` ops; a build-18 host reads as not having them and the card says "build 19 available"
INVESTIGATION6_MIN_HELPER_BUILD = 24  # (Q283, D12) investigation logging for kea-dhcp6: builds 18 to 23 refuse `service: dhcp6` in the three investigation ops; kea-dhcp4 keeps the floor below
INVESTIGATION_MIN_HELPER_BUILD = 18  # v5.69.0-beta.1 (Q170): the walls around what the helper reads and connects to as root, the completion validator and the bounded restore are build 18; v5.68.0-beta.31 (Q168): the restore verified from the daemon's own answer and the one state loader are build 17 (build 16: the authoritative host record and the timer ops; build 15: the self-restore itself)


#: (Q284) what a helper that knows the daemon says about a path it will not touch (`_allowed_conf_path`, `_conf_names_another_service` in `jen-kea-helper`)
HELPER_REFUSES_PATH = (
    "the Kea host helper refuses {path} for {daemon}: it works only on a .conf file directly under /etc/kea or /usr/local/etc/kea "
    "that does not carry the name of another daemon's own file. Updating the helper does not change that; nothing was changed."
)


def _answers_for_dhcp6(build) -> bool:
    """Is this the build number of a helper whose investigation ops take `service: dhcp6`? (An unreported build is no: builds 18 to 23 report theirs.)"""
    return isinstance(build, int) and not isinstance(build, bool) and build >= INVESTIGATION6_MIN_HELPER_BUILD


def investigation_min_build(service: str = "dhcp4") -> int:
    """The helper build an investigation op needs for `service`: 18 for kea-dhcp4, 24 for kea-dhcp6."""
    return INVESTIGATION6_MIN_HELPER_BUILD if service == "dhcp6" else INVESTIGATION_MIN_HELPER_BUILD


def _investigation_op(server: dict, op: str, payload: dict) -> dict:
    """One investigation-* helper op, normalized: `{"ok": bool, "code": "ok" | "missing" | "old" | "error", "detail": str, ...the helper's own fields}`. Never raises.
    There is no legacy engine for these: the whole point is a root-owned routine on the Kea host (v5.68.0-beta.29, Q165), so a host without the helper - or with one
    older than build 15 - answers `missing` / `old` and the caller says to press Update helper."""
    try:
        resp = helper_call(server, op, payload)
    except HelperMissing:
        _flag_legacy(server)
        return {"ok": False, "code": "missing", "detail": HELPER_REQUIRED}
    except HelperError as e:
        return {"ok": False, "code": "error", "detail": str(e)}
    _record_from_resp(server.get("id"), resp)
    if resp.get("ok"):
        return {**resp, "ok": True, "code": "ok", "detail": resp.get("detail") or ""}
    err = resp.get("error")
    if err == "armed":
        # build 16 (Q167): the host holds an UNRESOLVED session this arm did not match - it is authoritative and was not touched
        return {
            "ok": False,
            "code": "armed",
            "detail": resp.get("detail") or "the Kea host reports an unresolved investigation session",
            "existing": resp.get("existing") if isinstance(resp.get("existing"), dict) else {},
        }
    if err == "bad-state":
        # build 17 (Q168): the host's state file EXISTS and cannot be trusted - never "no session" (INV-009); the sentence names the file and the by-hand steps
        return {
            "ok": False,
            "code": "bad-state",
            "detail": resp.get("detail") or "the Kea host's investigation state file cannot be trusted",
            "state_file": resp.get("state_file") or "",
        }
    service = payload.get("service") if isinstance(payload.get("service"), str) else "dhcp4"
    if service == "dhcp6" and err == "not-allowed" and _answers_for_dhcp6(resp.get("helper_build")):
        # (Q284) a helper that knows kea-dhcp6 (build 24 or newer) and still answers "not-allowed" refused the PATH: its walls are for every op, and no update changes them
        return {
            "ok": False,
            "code": "error",
            "detail": HELPER_REFUSES_PATH.format(
                path=payload.get("path") or "the configuration file", daemon="kea-dhcp6"
            ),
            "reason": "not-allowed",
        }
    if err == "unknown-op" or (service == "dhcp6" and err == "not-allowed"):
        # (Q283) a build-18 to -23 helper refuses `service: dhcp6` as "not-allowed" in these three ops: that is a helper too old for kea-dhcp6, not a refusal of the path
        return {
            "ok": False,
            "code": "old",
            "detail": f"the Kea host helper on this host is older than build {investigation_min_build(service)} - press Update helper",
        }
    # (Q283) `reason` is the helper's own error word (`no-evidence`, `not-allowed`, ...), for a caller that has a sentence of its own for one of them
    return {
        "ok": False,
        "code": "error",
        "detail": resp.get("detail") or str(err or "the helper refused"),
        "reason": str(err or ""),
    }


def _config_write_op(server: dict, op: str, payload: dict) -> dict:
    """One build-19 helper op, normalized like `_investigation_op`: `{"ok", "code": "ok" | "missing" | "old" | "error", "detail", ...the helper's own fields}`. Never raises. There is NO legacy
    engine: the grant is a root action on the Kea host, so a host without the helper - or with one older than build 19 - answers `missing` / `old` and the caller says to press Update helper."""
    try:
        resp = helper_call(server, op, payload)
    except HelperMissing:
        _flag_legacy(server)
        return {"ok": False, "code": "missing", "detail": HELPER_REQUIRED}
    except HelperError as e:
        return {"ok": False, "code": "error", "detail": str(e)}
    _record_from_resp(server.get("id"), resp)
    if resp.get("ok"):
        return {**resp, "ok": True, "code": "ok", "detail": resp.get("detail") or ""}
    err = resp.get("error")
    if err == "unknown-op":
        return {
            "ok": False,
            "code": "old",
            "detail": f"the Kea host helper on this host is older than build {CONFIG_WRITE_MIN_HELPER_BUILD} - press Update helper",
        }
    return {"ok": False, "code": "error", "detail": resp.get("detail") or str(err or "the helper refused")}


def config_write_check(server: dict, service: str = "dhcp4") -> dict:
    """Facts about whether the daemon's account may write its `-c` file: owner, group and mode, the account the unit runs as, `may_write` and any `<?include?>` the file carries. Changes nothing."""
    return _config_write_op(server, "config-write-check", {"service": service, "path": _conf_path(server, service)})


def allow_config_write(server: dict, service: str = "dhcp4") -> dict:
    """Make the FILE writable by the daemon's account (its group and 0660; never the directory, never an `o` bit)."""
    return _config_write_op(server, "allow-config-write", {"service": service, "path": _conf_path(server, service)})


def deny_config_write(server: dict, service: str = "dhcp4") -> dict:
    """The inverse of `allow_config_write`: 0640, the group kept."""
    return _config_write_op(server, "deny-config-write", {"service": service, "path": _conf_path(server, service)})


def investigation_arm(
    server: dict, until: str, restore: dict, jen: dict | None = None, log_path: str = "", service: str = "dhcp4"
) -> dict:
    """Ask the host to put the kea-dhcp4 (`service="dhcp6"`: kea-dhcp6, build 24) logger back BY ITSELF at `until` (`restore` is the marker's own object): the helper writes its state file and makes sure its
    systemd timer is running. `{"ok", "code", "detail", "timer": "systemd" | "none"}` - a "none" timer is a host that will not do it, and the caller must not turn
    logging on."""
    reply = _investigation_op(
        server,
        "investigation-arm",
        {
            "service": service,
            "path": _conf_path(server, service),
            "until": until,
            "restore": restore,
            "jen": jen or {},
            "log_path": log_path,
        },
    )
    reply.setdefault("timer", "none")
    return reply


def investigation_timer(server: dict) -> dict:
    """Re-assert the host's investigation timer (build 16): install if different, enable and start it. `{"ok", "code", "detail", "timer"}`."""
    reply = _investigation_op(server, "investigation-timer", {"action": "ensure"})
    reply.setdefault("timer", "none")
    return reply


def investigation_disarm(server: dict, service: str = "dhcp4") -> dict:
    """Run the host's restore NOW (the same routine its timer runs): file, `-t`, and a SIGHUP to the daemon. `{"ok", "code", "detail", "restored", "how"}`.
    From helper build 25 a daemon that is not running is left stopped: `how` is "nothing" beside `restored: True` and `evidence: "not-running"`. From build 28 a restore by a reload
    the daemon itself confirmed carries `commit` (`{"pid", "uptime", "reload", "now", "stat": {"name", "time"}}`, read right after it): which commit of Kea that reload was. `"author": false` in the
    place of `stat` is "the daemon read this file, and whose its last configuration is I cannot say"; no key is "the host does not say"."""
    return _investigation_op(server, "investigation-disarm", {"service": service, "path": _conf_path(server, service)})


def investigation_status(server: dict, service: str = "dhcp4") -> dict:
    """What the host knows of its self-restore: `{"ok", "code", "detail", "armed", "until", "restored_at", "how", "last_error", ...}`; from helper build 28
    `commit` beside `restored_at`, as in `investigation_disarm`."""
    return _investigation_op(server, "investigation-status", {"service": service})


def _record_revision_after_apply(server, service, cfg, sha, summary, source):
    from jen.services import kea_credentials as _creds

    _creds.forget(server, service)  # (Q291) the file is another one now
    try:
        from jen.services import config_revisions as _rev

        # No SHA from the helper (v1 / legacy) → compute the canonical one
        # so the row still has something stable to compare and diff, and
        # record what kind of hash it is (v5.20.0) so a later reader never
        # compares a "raw" sha against a "canonical" one.
        if sha:
            hash_kind = "raw"
        else:
            sha = hashlib.sha256(_rev.canonical(cfg).encode()).hexdigest()
            hash_kind = "canonical"
        _rev.record(
            server.get("id"), service, cfg, sha, summary or f"{source} {service}", source=source, hash_kind=hash_kind
        )
    except Exception as e:
        logger.warning(f"config revision not recorded for server {server.get('id')}/{service}: {e}")


_SERVICE_UNIT_FAM = {"dhcp4": "dhcp4", "dhcp6": "dhcp6", "d2": "dhcp-ddns"}


# (Q269, BR1) systemd refuses to start a unit more than `StartLimitBurst` times inside `StartLimitIntervalSec` (5 times in 10 s: systemd's own default, and what ISC's kea-dhcp4 unit runs
# with), and a unit refused that way stays `failed` - no DHCP - until a person starts it. In File mode every change Jen applies is a restart, and from 7.3.0-beta.4 a reservation kept in
# Kea's configuration file is such a change: six saves in ten seconds stopped Kea, and the restart of Jen's own rollback was refused the same way (the pass on v7.3.0-beta.4, reader K, on
# kea-dhcp4 3.3.4). So THE one place a restart is sent keeps the times of the restarts it sent to each daemon of each server and never sends a fifth inside the window: it waits first, for
# the seconds the oldest of them needs to leave it. One start of the five is left to systemd's own `Restart=on-failure` or to a person at the host. A wait is the answer and never a
# refusal: the caller may be a rollback, which must restart. What this does not see: starts Jen did not send (a person's, a second Jen's), and a unit whose own limit is tighter.
RESTART_BURST = 4
RESTART_WINDOW = (
    11.0  # the unit's ten seconds and one more: systemd counts a start when it happens, a moment after Jen asked
)
_restart_times: dict = {}
_restart_lock = threading.Lock()
_clock = time.monotonic
_sleep = time.sleep
# (Q270, BS17) Jen keeps no count across its own restarts, and the unit's limit is the host's: a record that is EMPTY is read as holding RESTART_BURST starts made the moment this process began, so a
# restart in the first RESTART_WINDOW seconds of a process waits for that window to pass, and one after it does not wait.
_process_started = _clock()
# (Q270, BS1) `systemctl restart` exits 0 when the unit was STARTED, and a configuration `kea-dhcp4 -t` accepts can still be refused by the daemon a moment later; systemd then restarts the unit until
# its start limit and leaves it `failed`. So a restart is `ok` only when the unit is still active this many seconds after the restart returned (the seconds counted from the return of the restart).
RESTART_HOLD_CHECKS = (1.0, 2.0, 3.0)


def _wait_for_a_start(server: dict, service: str) -> float:
    """Wait until a restart of `service` on `server` is one systemd will accept, record it as sent now, and return the seconds waited (0.0 for none)."""
    key = (server.get("id") if server.get("id") is not None else server.get("ssh_host"), service)
    waited = 0.0
    while True:
        with _restart_lock:
            now = _clock()
            recorded = _restart_times.get(key) or [_process_started] * RESTART_BURST
            times = [at for at in recorded if now - at < RESTART_WINDOW]
            if len(times) < RESTART_BURST:
                _restart_times[key] = times + [now]
                return round(waited, 1)
            pause = times[0] + RESTART_WINDOW - now
        logger.info(
            f"restart of {service} on {server.get('name') or server.get('ssh_host')} waits {pause:.1f} s: {RESTART_BURST} restarts were sent in the last {RESTART_WINDOW:.0f} s"
        )
        _sleep(pause)
        waited += pause


def waited_sentence(name: str, daemon_label: str, waited) -> str:
    """(Q270, BS18) The line that says a restart waited, shown by the change set and by every route that restarts a daemon by itself."""
    return f"⏳ {name}: waited {waited:g} s before restarting {daemon_label}. Restarting it more than a few times in ten seconds makes systemd refuse to start it."


def _hold_the_restart(server: dict, service: str, result: dict) -> dict:
    """(Q270, BS1) Ask the same server's `status` after a restart that answered ok, at each of `RESTART_HOLD_CHECKS` seconds after it returned. A unit that is not active at a check did not stay
    running: the answer is a failure, and the unit has used its start limit by itself, so the next restart of it waits a whole `RESTART_WINDOW`. A check that could not be asked leaves the restart
    ok and says `hold_unknown`.

    A restart sent on the LEGACY path (no helper on that host) is not checked at all: the legacy sudoers line Jen documents grants `systemctl restart` and no
    `status`, so the question would be refused there, and a refusal read as "not active" would roll back every good change on such a host."""
    if result.get("via") == "legacy":
        return result
    label = result.get("unit") or service
    gone = 0.0
    for at in RESTART_HOLD_CHECKS:
        _sleep(at - gone)
        gone = at
        try:
            seen = _service_action(server, service, "status")
        except Exception as e:
            logger.warning(
                f"restart hold check on {server.get('name') or server.get('ssh_host')}: {type(e).__name__}: {e}"
            )
            seen = None
        state = seen.get("state", "") if seen is not None and seen.get("ok") and seen.get("via") != "legacy" else ""
        if not state:
            # not asked, refused, answered by the legacy path (the helper went away between the two calls) or answered with no state: not known
            logger.warning(
                f"could not ask whether {label} stayed running after the restart on {server.get('name') or server.get('ssh_host')}"
            )
            result["hold_unknown"] = True
            return result
        if state == "active":
            continue
        key = (server.get("id") if server.get("id") is not None else server.get("ssh_host"), service)
        with _restart_lock:
            _restart_times[key] = [_clock()] * RESTART_BURST
        return {
            "ok": False,
            "code": "error",
            "detail": f"{label} did not stay running after the restart (systemd says: {state or 'unknown'})",
            "via": result.get("via", "helper"),
            "not_held": True,
            # (Q288, LW) what systemd said: `inactive` after an accepted restart is a person's stop, and `outside_unit` says a process of the daemon runs all the same
            "state": state,
            "outside_unit": bool(seen.get("outside_unit")),
        }
    return result


#: the two actions that stop and start a daemon: paced (`_wait_for_a_start`) and held (`_hold_the_restart`)
RESTART_ACTIONS = ("restart", "try-restart")
#: (Q286) the states of a unit that a restart may act on: it runs. Every other word, and no answer, is "do not restart"
UNIT_RUNS_STATES = ("active", "reloading")
#: (Q286) what a `try-restart` that did nothing leaves: a unit nobody runs, or one a person is stopping
UNIT_NOT_STARTED_STATES = ("inactive", "deactivating")


def service_action(server: dict, service: str, action: str) -> dict:
    """action ∈ restart | try-restart | enable | disable | status.

    (Q286) `try-restart` restarts a daemon that runs and starts nothing: it is the restart of investigation logging's restore. A unit found not running by it answers
    `not_started` with the unit's `state`; a `status` or `try-restart` answer carries `outside_unit` when the unit does not run and a process of the daemon does (helper
    build 27). A restart is paced (`_wait_for_a_start`); `waited` in the answer is the seconds it waited, when it did.

    v5.69.0-beta.19 (Q188, AD6): a transport exception (paramiko's `socket.timeout`, `EOFError`, `SSHException`, a reset socket) is a FAILED ANSWER, not an exception - the routes call this unwrapped, and
    the first step of a compensation is one: an escape abandoned the compensation, dropped every flash and left the working socket gone. The class stays in the detail, is logged, and `transport` is
    set so a caller that must tell a refusal from a lost channel can."""
    if action in RESTART_ACTIONS:
        from jen.services import kea_credentials as _creds

        _creds.forget(server, service)  # (Q291) what the daemon ran before is not what it runs
    waited = _wait_for_a_start(server, service) if action in RESTART_ACTIONS else 0.0
    try:
        result = _service_action(server, service, action)
        if action in RESTART_ACTIONS and result.get("ok") and not result.get("not_started"):
            result = _hold_the_restart(server, service, result)
        if waited:
            result["waited"] = waited
        return result
    except Exception as e:
        logger.warning(
            f"service_action {action} on {server.get('name') or server.get('ssh_host')}: {type(e).__name__}: {e}"
        )
        return {"ok": False, "code": "error", "detail": type(e).__name__, "via": "helper", "transport": True}


#: (Q288, MF) the helper waits up to 60 s for a stop-and-start (`_RESTART_TIMEOUT_S`, jen-kea-helper) and then says systemd goes on with the job; Jen's read must
#: still be open for that sentence to arrive. A question is answered in seconds and keeps the ordinary 60 s.
SERVICE_WAIT_S = 75


def _service_timeout(action: str) -> int:
    return 60 if action == "status" else SERVICE_WAIT_S


def _service_action(server: dict, service: str, action: str) -> dict:
    try:
        resp = helper_call(server, "service", {"service": service, "action": action}, timeout=_service_timeout(action))
        _record_from_resp(server.get("id"), resp)
        if action == "try-restart" and resp.get("error") == "not-allowed" and service != "d2":
            resp, refused = _restart_on_an_older_helper(server, service)
            if refused is not None:
                return refused
        if resp.get("ok"):
            answer = {
                "ok": True,
                "code": "ok",
                "unit": resp.get("unit", ""),
                "state": resp.get("state", ""),
                "via": "helper",
            }
            if resp.get("outside_unit"):
                answer["outside_unit"] = True
            if action == "try-restart" and answer["state"] in UNIT_NOT_STARTED_STATES:
                answer["not_started"] = True
            return answer
        err = resp.get("error")
        if service == "d2" and err == "not-allowed":
            return {"ok": False, "code": "error", "detail": _D2_NEEDS_HELPER, "via": "helper"}
        if err == "no-unit":
            fam = _SERVICE_UNIT_FAM.get(service, service)
            return {
                "ok": False,
                "code": "error",
                "detail": f"no kea-{fam}-server unit on this host",
                "via": "helper",
            }
        return {
            "ok": False,
            "code": "error",
            "detail": resp.get("detail") or err or "systemctl failed",
            "via": "helper",
        }
    except HelperMissing:
        _flag_legacy(server)
        # v5.23.0 — D2 has no legacy engine (see the identical guard in
        # test_config()/apply_config()); falling through below would
        # restart kea-dhcp6-server instead of D2's own unit.
        if service == "d2":
            return {"ok": False, "code": "error", "detail": _D2_NEEDS_HELPER, "via": "legacy"}
        # v5.28.0 (Q24, B1) — the real bug this fixes: the trailing
        # marker token this used to append ran UNCONDITIONALLY, even
        # when both systemctl attempts failed, so this used to report
        # "restarted successfully" on a host where Kea never actually
        # restarted. Success is now the compound command's own exit
        # status — `cmd1 || cmd2` exits 0 iff at least one of the two
        # systemctl attempts succeeded.
        fam = _SERVICE_UNIT_FAM.get(service, service)
        if action == "try-restart":
            return _legacy_try_restart(server, fam)
        # (Q270) a status stays `systemctl status`, whose exit is 0 only for an active unit: the legacy grant an operator wrote may
        # name that command and no other, and a refused `is-active` would read as "Kea did not stay running" after every restart
        act = "enable --now" if action == "enable" else "disable --now" if action == "disable" else action
        out, err, rc = _legacy_ssh(
            server,
            f"sudo systemctl {act} kea-{fam}-server 2>/dev/null || "
            f"sudo systemctl {act} isc-kea-{fam}-server 2>/dev/null",
            timeout=_service_timeout(action),
        )
        if rc == 0:
            return {"ok": True, "code": "ok", "unit": "", "state": "", "via": "legacy"}
        return _legacy_suffix(
            {"ok": False, "code": "error", "detail": err or out or f"systemctl exited {rc}", "via": "legacy"}
        )
    except HelperError as e:
        return {"ok": False, "code": "error", "detail": str(e), "via": "helper"}


def _restart_on_an_older_helper(server: dict, service: str) -> tuple[dict, dict | None]:
    """(Q286) A helper before build 27 has no `try-restart`. The unit's state is asked here, after any pacing wait and immediately before the restart, and only a unit that
    runs is restarted. Returns (the restart's reply, None), or ({}, the answer of `_service_action`) when nothing was restarted. A person's stop between the two calls is
    the race this leaves open; only `try-restart` closes it."""
    seen = helper_call(server, "service", {"service": service, "action": "status"})
    state = str(seen.get("state") or "") if seen.get("ok") else ""
    if state in UNIT_RUNS_STATES:
        return helper_call(server, "service", {"service": service, "action": "restart"}, timeout=SERVICE_WAIT_S), None
    if seen.get("ok") and state in ("inactive", "failed"):
        return {}, {
            "ok": True,
            "code": "ok",
            "unit": seen.get("unit", ""),
            "state": state,
            "via": "helper",
            "not_started": True,
        }
    said = state or seen.get("error") or "no answer"
    return {}, {
        "ok": False,
        "code": "error",
        "detail": f"the unit is not known to be running ({said}), so it was not restarted",
        "via": "helper",
    }


def _legacy_try_restart(server: dict, fam: str) -> dict:
    """(Q286) `systemctl try-restart` on a host with no helper. The legacy sudoers line Jen documents grants it for kea-dhcp6 (`systemctl *`) and not for kea-dhcp4
    (`systemctl restart` alone): there sudo refuses it and nothing is restarted. Both unit names are asked (try-restart does nothing to the one that does not run)."""
    out, err, rc = _legacy_ssh(
        server,
        f"sudo systemctl try-restart kea-{fam}-server 2>/dev/null; a=$?; "
        f"sudo systemctl try-restart isc-kea-{fam}-server 2>/dev/null; b=$?; [ $a -eq 0 ] || [ $b -eq 0 ]",
        timeout=SERVICE_WAIT_S,
    )
    if rc == 0:
        return {"ok": True, "code": "ok", "unit": "", "state": "", "via": "legacy"}
    detail = err or out or "the legacy sudoers line does not allow systemctl try-restart of this unit"
    return _legacy_suffix({"ok": False, "code": "error", "detail": detail, "via": "legacy"})


def install_tls(server: dict, service: str, files: dict) -> dict:
    """`_install_tls` (below) with the transport boundary of Q188 (AD6): a `socket.timeout`, `EOFError` or `SSHException` from the channel is `{"ok": False, "transport": True, "detail": <class>}` - and
    the caller treats it as 'the host may have applied it' (a lost reply), not as a refusal. The exception text is logged, never returned: it can carry paths."""
    try:
        return _install_tls(server, service, files)
    except Exception as e:
        logger.warning(f"install_tls on {server.get('name') or server.get('ssh_host')}: {type(e).__name__}: {e}")
        return {"ok": False, "code": "error", "detail": type(e).__name__, "via": "helper", "transport": True}


def _install_tls(server: dict, service: str, files: dict) -> dict:
    """v5.29.0 (Q29, C2) — push one daemon's https material to the Kea
    host: `files` is exactly {"ca.crt", "server.crt", "server.key"} →
    PEM str (what kea_tls.issue_server_cert() returns); the helper
    writes them under /etc/kea/tls/<service>/ and nowhere else. Helper
    only — there is deliberately NO legacy fallback: this op exists so
    key material never rides a generated root script, and a host
    without a v4 helper gets {"code": "helper-required"} with the
    message the https option shows. Returns a HostResult with
    `paths` (the three remote paths) on success."""
    try:
        resp = helper_call(server, "install-tls", {"service": service, "files": files})
        _record_from_resp(server.get("id"), resp)
        if resp.get("ok"):
            return {
                "ok": True,
                "code": "ok",
                "paths": resp.get("paths", {}),
                "owner": resp.get("owner", ""),
                "via": "helper",
            }
        err = resp.get("error")
        if err == "unknown-op":  # a v1–v3 helper: the op doesn't exist there
            return {"ok": False, "code": "helper-required", "detail": _TLS_NEEDS_HELPER, "via": "helper"}
        if err == "symlink":
            return {
                "ok": False,
                "code": "error",
                "detail": f"{resp.get('path')} on the Kea host is a symlink — the helper refuses to write through it",
                "via": "helper",
            }
        if err == "bad-pem":
            return {
                "ok": False,
                "code": "error",
                "detail": f"the helper rejected {resp.get('file')} as not PEM",
                "via": "helper",
            }
        return {"ok": False, "code": "error", "detail": resp.get("detail") or err or "helper refused", "via": "helper"}
    except HelperMissing:
        _flag_legacy(server)
        return {"ok": False, "code": "helper-required", "detail": _TLS_NEEDS_HELPER, "via": "legacy"}
    except HelperError as e:
        return {"ok": False, "code": "error", "detail": str(e), "via": "helper"}


def tail_log(server: dict, path: str, lines: int = 200, timeout: int | None = None, helper_only: bool = False) -> dict:
    """Last `lines` of a log on the Kea host, as `_tail_log` reads it - and an SSH read that fails any other way is a FAILED READ, not an exception.

    v5.68.0-beta.23 (Q158 fixup 4, F7c): paramiko raises socket.timeout from the channel read and a reset socket is an OSError; neither is a
    HelperError, so they escaped to the caller, and `log_tail` - which keeps a failed read for its window - cached nothing: every page re-ran the whole
    hang. The exception type stays in the detail; it is logged, so a programming error is not hidden."""
    try:
        return _tail_log(server, path, lines, timeout, helper_only)
    except Exception as e:
        logger.warning(f"tail_log on {server.get('name') or server.get('ssh_host')}: {type(e).__name__}: {e}")
        return {"ok": False, "code": "error", "detail": f"{type(e).__name__}: {e}", "via": "helper", "transport": True}


def _tail_log(server: dict, path: str, lines: int, timeout: int | None, helper_only: bool) -> dict:
    """Last `lines` of a log on the Kea host. `timeout` bounds the SSH round trip (default: the
    helper's 60 s / the legacy path's 30 s) — Trace passes a short one so a hung host
    cannot hold a request worker."""
    try:
        resp = helper_call(server, "tail-log", {"path": path, "lines": lines}, timeout=timeout or 60)
        _record_from_resp(server.get("id"), resp)
        if resp.get("ok"):
            return {"ok": True, "code": "ok", "lines": resp.get("lines", []), "via": "helper"}
        if resp.get("error") == "missing":
            return {"ok": False, "code": "missing", "detail": "log file not found", "via": "helper"}
        return {"ok": False, "code": "error", "detail": resp.get("detail") or resp.get("error") or "", "via": "helper"}
    except HelperMissing:
        _flag_legacy(server)
        if helper_only:
            # Trace: the legacy `sudo tail -200` grant cannot serve 1000 lines
            # anyway, and a partial log would read as a complete one.
            return {
                "ok": False,
                "code": "no-helper",
                "detail": "the Kea host helper is not installed on this host",
                "via": "helper",
            }
        # v5.69.0-beta.2 (Q171): the legacy grant is `sudo tail` with whatever path it is given, so the wall the helper has is applied here before the command is built -
        # a [ddns] log_path edited by hand into /etc/shadow is a refusal, never a read.
        if not valid_log_path(path):
            raise HelperError(f"legacy tail refused: {path} is outside /var/log") from None
        # v5.28.0 (Q24, B1) — rc replaces the old "err and not out"
        # stdout/stderr-shape guess.
        out, err, rc = _legacy_ssh(server, f"sudo tail -{int(lines)} {shlex.quote(path)}", timeout=timeout or 30)
        if rc != 0:
            if "No such file" in err or "No such file" in out:
                return {"ok": False, "code": "missing", "detail": "log file not found", "via": "legacy"}
            return _legacy_suffix(
                {"ok": False, "code": "error", "detail": err or out or f"tail exited {rc}", "via": "legacy"}
            )
        return {"ok": True, "code": "ok", "lines": out.splitlines(), "via": "legacy"}
    except HelperError as e:
        # `transport`: no SSH session could be opened at all (HelperUnreachable) - Explain says "SSH failed" for it (v5.68.0-beta.24, Q159, item 2)
        return {
            "ok": False,
            "code": "error",
            "detail": str(e),
            "via": "helper",
            "transport": isinstance(e, HelperUnreachable),
        }


#: (Q291, RK) `install-package` is sent only to a helper at this build or later. Up to build 27 the op asked apt for the DISTRIBUTION's package name whatever the
#: host runs, and on Ubuntu 26.04 apt answered by removing ISC's Kea. An older helper is told nothing and the page says to update it.
INSTALL_PACKAGE_MIN_HELPER_BUILD = 28
_INSTALL_TIMEOUT_S = 900  # one answer at the end of `apt-get update`, apt's dry run and the install
_KEA_DAEMON_SAYS = {"dhcp4": "kea-dhcp4", "dhcp6": "kea-dhcp6", "d2": "kea-dhcp-ddns"}
#: where the page keeps the button the refusal of an old helper names (`templates/settings_kea.html`)
#: where a person reads what IS on a host after an answer Jen could not read; the card and the button as the page names them (tests hold both)
INSTALL_CHECK_PLACE = 'Settings → Kea, card "Kea Package Status", "Check Installation" shows what is on it now'
HELPER_UPDATE_PLACE = 'Settings → Kea, card "SSH to the Kea server", table "Kea host helper"'


def kea_daemon_presence(server: dict, service: str) -> dict:
    """(Q291, RK) Is `service`'s daemon on the Kea host? `{"state": "there" | "missing" | "unknown", "package", "version", "note", "why"}`, asked as Jen's SSH
    user with no root and no helper (`kea_authoring.detect_installed_kea_services`), so a host on any helper build answers. A connection that fails is
    "unknown", never "missing": Install acts only where the host itself said the daemon is not there."""
    try:
        ssh = __kea6._connect_ssh(server)
        try:
            found = __authoring.detect_installed_kea_services(ssh)
        finally:
            with contextlib.suppress(Exception):
                ssh.close()
    except Exception as e:
        if not _is_transport_error(e):
            raise  # a bug is not an SSH failure and is not reported as one
        logger.warning(f"looking for the Kea daemons on {server.get('name')}: {type(e).__name__}: {e}")
        return {
            "state": "unknown",
            "package": "",
            "version": "",
            "note": "",
            "why": f"the connection failed ({type(e).__name__})",
        }
    return found[service]


def _install_result(ok: bool, state: str, detail: str, via: str) -> dict:
    return {"ok": ok, "state": state, "code": "ok" if ok else state, "detail": detail, "output": detail, "via": via}


def _install_answer(resp: dict, via: str) -> dict:
    """The helper's answer to `install-package` (build 28) as one of Jen's states: `installed`, `already-there`, `refused` (apt would remove or change
    something, dpkg has unfinished work, or ISC's removed daemon left its file beside the distribution's Kea), `unknown` (nothing could be read, so nothing was installed) or `failed`. Only the helper's own `result` word makes an install: `ok` alone,
    which is all an older build sent, never reads as installed."""
    result = resp.get("result")
    detail = str(resp.get("detail") or resp.get("output") or resp.get("error") or "the helper gave no reason")
    if resp.get("ok") and result == "installed":
        unit, unit_state = resp.get("unit"), resp.get("unit_state")
        if resp.get("config_there") is False:
            pass  # the helper's own sentence says what is missing; what systemd says of the unit in that moment is no news
        elif unit and unit_state == "active":
            detail += f". The package started the unit {unit}; it runs on the configuration file that is on the host"
        elif unit and unit_state == "inactive":
            detail += f". The unit {unit} is not running: the package does not start it"
        elif unit:
            detail += f". The unit {unit} is {unit_state}"
        changed = resp.get("processes_changed")
        if changed:
            detail += ". A Kea process of this host changed while apt ran: " + "; ".join(str(c) for c in changed)
        return _install_result(True, "installed", detail, via)
    if resp.get("ok") and result == "already-installed":
        return _install_result(True, "already-there", detail, via)
    if resp.get("ok"):
        return _install_result(
            False,
            "unknown",
            "the helper answered without saying what it did, so Jen does not say anything was installed",
            via,
        )
    if result == "refused":
        return _install_result(False, "refused", detail, via)
    if result == "unreadable":
        return _install_result(False, "unknown", detail, via)
    return _install_result(False, "failed", detail, via)


def _legacy_install_script(service: str) -> str:
    """The legacy grant's `install-package`: the shipped helper's own text, loaded as a module and asked the same op, so a host with no helper gets the same
    questions to dpkg and apt and the same verdict as a host with one. The text travels base64 inside the script (`_legacy_python3` sends the script on
    stdin), is never written to the host and installs no helper."""
    import base64

    source = base64.b64encode(_helper_source_bytes()).decode("ascii")
    request = json.dumps({"service": service})
    return (
        "import base64, io, sys\n"
        "_ns = {'__name__': 'jen_kea_helper_inline'}\n"
        f"exec(compile(base64.b64decode({source!r}).decode('utf-8'), 'jen-kea-helper', 'exec'), _ns)\n"
        f"sys.exit(_ns['main'](['jen-kea-helper', 'install-package'], io.StringIO({request!r})))\n"
    )


def _install_via_legacy(server: dict, service: str) -> dict:
    try:
        out, err, rc = _legacy_python3(server, _legacy_install_script(service), timeout=_INSTALL_TIMEOUT_S)
    except Exception as e:
        if not _is_transport_error(e):
            raise
        logger.warning(f"install-package through the legacy grant on {server.get('name')}: {type(e).__name__}: {e}")
        why = f"the connection ended before the host answered ({type(e).__name__}), so what apt did there is not known. {INSTALL_CHECK_PLACE}"
        return _install_result(False, "unknown", why, "legacy")
    resp = None
    lines = out.splitlines()
    if lines:
        try:
            resp = json.loads(lines[-1])
        except ValueError:
            resp = None
    if not isinstance(resp, dict):
        said = " ".join((err or out or f"the command exited {rc}").split())[:300]
        why = f"the Kea host helper is not installed on this host and its legacy root grant did not run ({said}); nothing was installed"
        return _install_result(False, "unknown", why, "legacy")
    return _install_answer(resp, "legacy")


def install_package(server: dict, service: str) -> dict:
    """(Q291, RK) Install the package of one Kea daemon on one host, beside the Kea that is there:
    `{"ok", "state", "code", "detail", "output", "via"}` with `state` one of `installed`, `already-there`, `refused`, `helper-old`, `unknown`, `failed`.

    Three questions, in this order, and the host is changed only after the third: (1) is the daemon there (`kea_daemon_presence`; a host that has it is
    never sent anything, whatever its helper); (2) which helper build answers (`helper_build`; one older than `INSTALL_PACKAGE_MIN_HELPER_BUILD` is sent
    nothing, because its `install-package` asks apt for a name that removes ISC's Kea on Ubuntu 26.04); (3) the helper's own `install-package`, which asks
    dpkg and apt before it installs. A host with no helper runs the same helper text through the legacy root grant. "Could not look" is `unknown`, and
    never reads as there or as installed."""
    daemon = _KEA_DAEMON_SAYS.get(service, str(service))
    name = server.get("name") or server.get("ssh_host") or "this host"
    there = kea_daemon_presence(server, service)
    if there["state"] == "there":
        what = f" ({there['package']} {there['version']})" if there.get("package") else ""
        note = f". {there['note']}" if there.get("note") else ""
        return _install_result(
            True, "already-there", f"{daemon} is already on this host{what}; nothing was run{note}", "none"
        )
    if there["state"] != "missing":
        return _install_result(
            False, "unknown", f"Jen could not look for {daemon} on this host ({there['why']}); nothing was run", "none"
        )
    asked = helper_build(server)
    if asked["code"] == "missing":
        _flag_legacy(server)
        return _install_via_legacy(server, service)
    if asked["code"] != "ok":
        why = f"Jen could not ask the Kea host helper on this host ({asked['detail']}); nothing was run"
        return _install_result(False, "unknown", why, "helper")
    build = asked["build"]
    if not isinstance(build, int) or isinstance(build, bool) or build < INSTALL_PACKAGE_MIN_HELPER_BUILD:
        has = (
            f"build {build}"
            if isinstance(build, int) and not isinstance(build, bool)
            else "a build that reports no number"
        )
        why = (
            f"the Kea host helper on {name} is {has}, and installing a Kea package needs build {INSTALL_PACKAGE_MIN_HELPER_BUILD} or later, so Jen sent it "
            f'nothing and nothing was run on the host. Update the helper first: {HELPER_UPDATE_PLACE}, "Update helper" on the row of {name}. '
            "Then press Install again"
        )
        return _install_result(False, "helper-old", why, "helper")
    try:
        resp = helper_call(server, "install-package", {"service": service}, timeout=_INSTALL_TIMEOUT_S)
    except HelperMissing as e:
        # the helper answered `version` a moment ago and sudo refuses it now: nothing ran
        return _install_result(
            False, "unknown", f"the Kea host helper could not be run on this host ({e}); nothing was run", "helper"
        )
    except HelperUnreachable as e:
        return _install_result(
            False, "unknown", f"Jen could not reach this host to install ({e}); nothing was sent", "helper"
        )
    except HelperError as e:
        why = f"the helper's answer could not be read ({e}), so what apt did on this host is not known. {INSTALL_CHECK_PLACE}"
        return _install_result(False, "unknown", why, "helper")
    except Exception as e:
        if not _is_transport_error(e):
            raise
        logger.warning(f"install-package on {name}: {type(e).__name__}: {e}")
        why = f"the connection ended before the host answered ({type(e).__name__}), so what apt did there is not known. {INSTALL_CHECK_PLACE}"
        return _install_result(False, "unknown", why, "helper")
    _record_from_resp(server.get("id"), resp)
    return _install_answer(resp, "helper")


# ── helper deployment (used by the settings route) ────────────────────────


def check_helper(server: dict) -> dict:
    """Run `version`, record the status — including whether the legacy
    python3 grant is still present (v5.20.0), so Health Center can warn
    about it without SSHing at render time — return the parsed result.
    `install_helper()`'s own `check_helper()` calls get this for free.
    v5.66.0-beta.2 (Q104) — also records `helper_build` from the same
    response envelope, when the host is on v7+ and answers one."""
    grant = legacy_grant_present(server)
    try:
        resp = helper_call(server, "version", {})
        version = resp.get("helper_version") if resp.get("ok") else None
        build = resp.get("helper_build") if resp.get("ok") else None
        record_helper_status(server.get("id"), version, build=build, legacy_grant=grant)
        return {"ok": bool(version), "version": version, "build": build, "via": "helper"}
    except HelperMissing:
        record_helper_status(server.get("id"), None, legacy_grant=grant)
        return {"ok": False, "version": None, "code": "missing"}
    except HelperUnreachable as e:
        # v5.67.0-beta.8 (Q120, item a) — "we never reached the host" is NOT "the helper is
        # not installed": the status is left as it was (recording None here would claim the
        # host has no helper when Jen simply could not ask), and the code says why.
        return {"ok": False, "version": None, "code": "unreachable", "detail": str(e)}
    except HelperError as e:
        record_helper_status(server.get("id"), None, legacy_grant=grant)
        return {"ok": False, "version": None, "code": "error", "detail": str(e)}


def effective_ssh_user(server: dict) -> str:
    """The SSH user Jen actually connects to `server` as. v5.65.13 (Q102) — a maintainer report
    traced to two derivations of this disagreeing: `kea6.py::_connect_ssh` used to read
    `server.get("ssh_user", extensions.KEA_SSH_USER)`, a dict DEFAULT that never fires because
    `config.py` always sets the key (to `""` when unset), while `install_helper`/
    `remove_legacy_grant` here already used the correct `server.get("ssh_user") or
    extensions.KEA_SSH_USER`. Server 1 is unaffected (both read `[kea_ssh] user`); an EXTRA server
    with no explicit SSH user connected as the empty string while its sudoers script and status
    line named the intended global default — one function now, used everywhere the SSH user is
    needed."""
    from jen import extensions

    return server.get("ssh_user") or extensions.KEA_SSH_USER


def _sudo_l_summary(listing: str) -> str:
    """Pure: given the raw text of a full `sudo -n -l` (never `-l <cmd>` — see legacy_grant_status's
    docstring for why that specific form is uninformative here), pull out the python3 rule(s) with
    their tags and the first LATER line granting ALL without NOPASSWD - the pair that distinguishes
    "a rule after jen-kea overrides it" from "the line is genuinely missing". Returns "" when no
    python3 rule is findable at all (an unrecognized sudo -l format, or the probe produced
    nothing) - the caller falls back to sudo's own refusal reason alone."""
    lines = [line.strip() for line in (listing or "").splitlines() if line.strip()]
    python3_indices = [i for i, line in enumerate(lines) if "python3" in line]
    if not python3_indices:
        return ""
    python3_lines = [lines[i] for i in python3_indices]
    later_blanket = next(
        (line for line in lines[max(python3_indices) + 1 :] if "ALL" in line and "NOPASSWD" not in line),
        None,
    )
    summary = f"python3 {'rule' if len(python3_lines) == 1 else 'rules'} on this host: " + "; ".join(python3_lines)
    if later_blanket:
        summary += f" — a LATER rule may override it: {later_blanket}"
    return summary


def legacy_grant_status(server: dict, explain: bool = True) -> dict:
    """Is the old `NOPASSWD: /usr/bin/python3` grant usable right now, and if not, WHY — sudo's
    own first stderr line, not just a boolean. v5.65.13 (Q102, a maintainer report): a bare `rc !=
    0` used to mean only "no", with no way to tell a genuinely missing grant from sudo refusing a
    CORRECT one for an unrelated reason — a later rule in /etc/sudoers.d overriding it (matched in
    file-read order, last match wins), `Defaults requiretty`/`use_pty` on a hardened box (Jen's SSH
    session has no PTY), or a plain transport failure (wrong host, key rejected). The operator was
    told to add a line they already had.

    Returns `{"ok": bool, "rc": int, "reason": str, "user_at_host": str, "summary": str}`:
    `reason` is sudo's own first stderr line (or the transport exception's own message);
    `user_at_host` names exactly who Jen probed as, so a wrong-box paste is visible at once;
    `summary` (only populated when the probe failed) is `_sudo_l_summary()` of a FULL `sudo -n -l`
    — correction from this Q's own first draft: `sudo -n -l /usr/bin/python3` is NOT the right
    probe, because `-l <cmd>`'s `listpw` default is `any` — it asks for no password, and so prints
    the command as runnable, as long as ANY of the user's rules carries NOPASSWD (the helper's own
    rule always does), even when THIS command specifically would need one."""
    user = effective_ssh_user(server)
    user_at_host = f"{user}@{server.get('ssh_host', '')}"
    try:
        out, err, rc = _legacy_ssh(server, "sudo -n /usr/bin/python3 -c 'print(1)'", timeout=15)
    except Exception as e:
        reason = f"{type(e).__name__}: {e}"
        logger.warning(f"legacy_grant_status: {user_at_host}: {reason}")
        return {"ok": False, "rc": -1, "reason": reason, "user_at_host": user_at_host, "summary": ""}
    if rc == 0:
        return {"ok": True, "rc": 0, "reason": "", "user_at_host": user_at_host, "summary": ""}
    reason_source = err or out
    reason = reason_source.splitlines()[0] if reason_source else f"sudo exited {rc}"
    summary = ""
    try:
        if explain:  # a caller that only wants the yes/no (check_helper) does not open a second session for a listing nobody reads (Q174)
            list_out, list_err, _list_rc = _legacy_ssh(server, "sudo -n -l", timeout=15)
            summary = _sudo_l_summary(list_out or list_err or "")
    except Exception:
        pass  # the reason above already carries the useful part; the listing is a bonus
    logger.warning(f"legacy_grant_status: {user_at_host}: sudo refused ({reason!r}); rc={rc}")
    return {"ok": False, "rc": rc, "reason": reason, "user_at_host": user_at_host, "summary": summary}


def legacy_grant_present(server: dict) -> bool:
    """Is the old `NOPASSWD: /usr/bin/python3` grant still there? Used to
    decide whether the in-app 'Install helper' button can work.

    v5.65.13 (Q102) — thin boolean wrapper over legacy_grant_status(), kept for callers (helper
    status recording, the Health row) that only ever needed the yes/no."""
    return legacy_grant_status(server, explain=False)["ok"]


def remove_legacy_grant(server: dict) -> dict:
    """v5.49.0 (Q51) — remove /etc/sudoers.d/jen-kea on `server`, using
    the grant itself (it removes itself). Returns {"ok", "code":
    removed|absent|refused|no-helper|error, "detail"}.

    Jen-side gate first: the helper must already answer with a version
    >= JEN_HELPER_MIN_VERSION, so a host is never left with no working
    path. There is deliberately NO opposite operation: writing the grant
    back would be Jen handing itself root (docs/ARCHITECTURE.md §3.3) —
    granting stays by hand.

    Like every legacy-engine caller (v5.28.0), an `ok:` token only counts
    when the remote exit status was 0."""
    chk = check_helper(server)
    v = chk.get("version")
    if not isinstance(v, int) or v < JEN_HELPER_MIN_VERSION:
        return {
            "ok": False,
            "code": "no-helper",
            "detail": "the helper is not answering on this host — install it first; "
            "removing the legacy grant now would leave Jen with no root path",
        }
    script = __authoring.render_remove_legacy_grant_script(effective_ssh_user(server))
    try:
        out, err, rc = _legacy_python3(server, script, timeout=30)
    except Exception as e:
        return {"ok": False, "code": "error", "detail": str(e)}
    if rc == 0 and out in ("ok:removed", "ok:absent"):
        check_helper(server)  # the recorded legacy_grant flag flips to False
        return {"ok": True, "code": out[3:], "detail": ""}
    if out.startswith("refused:"):
        return {"ok": False, "code": "refused", "detail": out[len("refused:") :]}
    return {"ok": False, "code": "error", "detail": err or out or f"remote command exited {rc}"}


def _helper_source():
    """The jen-kea-helper text shipped with this install."""
    import os

    from jen import extensions

    path = os.path.join(extensions.JEN_ROOT, "jen-kea-helper")
    with open(path) as f:
        return f.read()


def _helper_source_bytes() -> bytes:
    """The jen-kea-helper file shipped with this install, as RAW BYTES — never text-decoded
    (v5.66.0, Q103). The signed `update` op sends these bytes to the Kea host, and they must
    be byte-identical to what release.yml actually signed; `_helper_source()` (text mode)
    stays as it was for the legacy engine, which embeds the source as a Python string literal
    inside a generated script rather than sending it verbatim."""
    import os

    from jen import extensions

    path = os.path.join(extensions.JEN_ROOT, "jen-kea-helper")
    with open(path, "rb") as f:
        return f.read()


_HELPER_SIG_MAX = 8 * 1024
_HELPER_SIG_FETCH_TIMEOUT = 10
_HELPER_SIG_VERIFY_TIMEOUT = 10


def verify_helper_signature(candidate: bytes, sig: bytes) -> bool:
    """v5.66.0-beta.2 (Q104, item g) — confirm `sig` is a genuine `jen-kea-helper`-namespace
    signature over these EXACT `candidate` bytes, issued by RELEASE_SIGNERS. The same check
    jen-kea-helper's own `update` op performs on the Kea host, run here FIRST so a stale,
    corrupted, or mismatched local signature is caught before Jen ever spends a round trip
    sending it — mirrors jen-update-root.py's verify_release_signature() (a byte-identical
    RELEASE_SIGNERS, a throwaway temp dir for both files, the same subprocess shape). Never
    raises: a missing ssh-keygen, a timeout, or any other transport hiccup is just "not
    verified", never an exception the caller has to handle specially."""
    import subprocess
    import tempfile
    from pathlib import Path

    try:
        with tempfile.TemporaryDirectory() as tmp:
            signers_path = Path(tmp) / "allowed_signers"
            sig_path = Path(tmp) / "jen-kea-helper.sig"
            signers_path.write_text(RELEASE_SIGNERS)
            sig_path.write_bytes(sig)
            result = subprocess.run(  # nosec B603 B607 — fixed argv, no shell, a throwaway temp dir
                [
                    "ssh-keygen",
                    "-Y",
                    "verify",
                    "-f",
                    str(signers_path),
                    "-I",
                    _RELEASE_SIGNATURE_IDENTITY,
                    "-n",
                    _HELPER_SIGNATURE_NAMESPACE,
                    "-s",
                    str(sig_path),
                ],
                input=candidate,
                capture_output=True,
                timeout=_HELPER_SIG_VERIFY_TIMEOUT,
            )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def _local_helper_signature(candidate: bytes) -> bytes | None:
    """The sibling file `JEN_ROOT/jen-kea-helper.sig`, written by jen-update-root.py on every
    self-update from v5.66.0 on — read bounded (v5.66.0-beta.2, Q104: the old read here had no
    cap at all) and verified against `candidate` before being trusted. Returns None (never
    raises) for "absent", "oversize", or "doesn't verify against these bytes" alike — the
    caller can't tell those apart and doesn't need to; it just falls through to a fetch."""
    import os

    from jen import extensions

    sig_path = os.path.join(extensions.JEN_ROOT, "jen-kea-helper.sig")
    try:
        with open(sig_path, "rb") as f:
            data = f.read(_HELPER_SIG_MAX + 1)
    except OSError:
        return None
    if not data or len(data) > _HELPER_SIG_MAX:
        return None
    if not verify_helper_signature(candidate, data):
        return None
    return data


def _fetch_helper_signature(candidate: bytes) -> bytes | None:
    """This release's own GitHub asset — a hand-installed tarball, a Docker image built from
    source, and a dev checkout all lack the sibling file, and (v5.66.0-beta.2, Q104) so does a
    box whose local copy no longer verifies (a corrupted sibling file, or a signature left over
    from before a key rotation). Over https, the fixed GitHub releases/download prefix only,
    read bounded to _HELPER_SIG_MAX, and verified the same way the local copy is before being
    trusted. Returns None for a routine "not available" case (network error, oversize response,
    doesn't verify); never raises, so the caller words one clean refusal either way."""
    import urllib.request

    from jen import JEN_VERSION

    url = f"https://github.com/{_GITHUB_REPO}/releases/download/v{JEN_VERSION}/jen-kea-helper.sig"
    try:
        req = urllib.request.Request(url)  # nosec B310 — https, a fixed github.com download prefix only
        with urllib.request.urlopen(req, timeout=_HELPER_SIG_FETCH_TIMEOUT) as resp:  # nosec B310
            data = resp.read(_HELPER_SIG_MAX + 1)
    except Exception:
        return None
    if not data or len(data) > _HELPER_SIG_MAX:
        return None
    if not verify_helper_signature(candidate, data):
        return None
    return data


def helper_signature(candidate: bytes) -> bytes | None:
    """The release signature for the jen-kea-helper file this install would send in a signed
    update (v5.66.0, Q103). v5.66.0-beta.2 (Q104, item g) — now PRE-VERIFIED against
    `candidate` (the exact bytes about to be sent) before either copy is trusted, not just
    fetched and handed over blindly: prefers the local sibling file if it verifies, falls back
    to a fresh fetch from this release's own GitHub asset if it doesn't (or is absent). Returns
    None only when neither source produces a signature that verifies against these exact
    bytes; never raises, so the caller words one clean refusal either way."""
    local = _local_helper_signature(candidate)
    if local is not None:
        return local
    return _fetch_helper_signature(candidate)


def _source_version(source: str) -> int:
    """HELPER_VERSION as declared by the helper text about to be copied —
    the only honest "what will the host report afterward" number."""
    m = re.search(r"^HELPER_VERSION = (\d+)$", source, re.M)
    return int(m.group(1)) if m else JEN_HELPER_SHIPPED_VERSION


def _source_build(source: str) -> int:
    """HELPER_BUILD as declared by the helper text about to be copied — v5.66.0-beta.2
    (Q104), beside _source_version() for the same reason: the only honest "what will the
    host report afterward" number, this time for the build ordering that survives a
    helper-only fix which doesn't bump HELPER_VERSION."""
    m = re.search(r"^HELPER_BUILD = (\d+)$", source, re.M)
    return int(m.group(1)) if m else JEN_HELPER_SHIPPED_BUILD


def _helper_self_test_command() -> str:
    """v5.66.0-beta.7 (Q109, item b) — the piece the by-hand line used to skip: the automatic
    signed-update path already preflights a candidate by running its OWN `version` op and
    checking the reply before installing it (Q104, item preflight/rollback); the by-hand line
    went straight from `ssh-keygen -Y verify` to `sudo install` with no equivalent. This runs
    the just-downloaded candidate's `version` op and exits non-zero unless the JSON reply says
    `ok: true` with EXACTLY the version/build this release's own source declares (baked in as
    literals here — V and B are read from _source_version()/_source_build() of the file this
    install ships, the same "what will the host report afterward" numbers install_helper()
    itself targets)."""
    source = _helper_source()
    target_version = _source_version(source)
    target_build = _source_build(source)
    check = (
        "import json,sys;d=json.load(sys.stdin);"
        f'sys.exit(0 if d.get("ok") is True and d.get("helper_version")=={target_version} '
        f'and d.get("helper_build")=={target_build} else 1)'
    )
    return f"/usr/bin/python3 -I jen-kea-helper version </dev/null | /usr/bin/python3 -c '{check}'"


def _helper_verify_and_install_command() -> str:
    """The verify-then-selftest-then-install tail shared by `_helper_download_command()` (the
    online one-liner, below) and the offline/local case (a tarball install already has both
    `jen-kea-helper` and `jen-kea-helper.sig` sitting side by side — see docs/admin-guide.md
    and docs/runbooks.md § 3): both are this exact same suffix, run in the directory holding
    both files. `_helper_self_test_command()` (v5.66.0-beta.7, Q109, item b) now runs BETWEEN
    the signature verify and the install — the by-hand path used to skip the self-test the
    automatic signed-update path already performs."""
    return (
        f"printf '%s\\n' '{RELEASE_SIGNERS}' > allowed_signers && "
        f"ssh-keygen -Y verify -f allowed_signers -I {_RELEASE_SIGNATURE_IDENTITY} "
        f"-n {_HELPER_SIGNATURE_NAMESPACE} -s jen-kea-helper.sig < jen-kea-helper && "
        f"{_helper_self_test_command()} && "
        "sudo install -o root -g root -m 0755 jen-kea-helper /usr/local/sbin/jen-kea-helper"
    )


def _helper_download_command() -> str:
    """The ONE by-hand fallback anywhere in this app for installing jen-kea-helper — and
    (v5.66.0-beta.2, Q104, item b) now a VERIFIED one-liner, never an unverified copy. The old
    wording (v5.65.13, Q102: `curl ... -o /tmp/jen-kea-helper && sudo install ...`) fetched a
    release asset over plain https and installed it with no check at all — anyone who could
    intercept or spoof that one connection controlled what ran as root on the Kea host. This
    fetches BOTH the helper and its signature from this release's own GitHub asset, verifies
    the signature against the same embedded RELEASE_SIGNERS jen_update_root.py and
    jen-kea-helper itself carry — by hand, but the EXACT same `ssh-keygen -Y verify` check
    verify_helper_signature() runs in Python — self-tests the downloaded candidate (v5.66.0-
    beta.7, Q109, item b) — and only then installs it. A bad signature (a corrupted download, a
    stripped mirror, tampering in transit) makes ssh-keygen exit non-zero, and a candidate that
    doesn't self-report what it just verified as makes the self-test exit non-zero — either way
    the `&&` chain means "nothing gets installed", never "install anyway"."""
    from jen import JEN_VERSION

    base = f"https://github.com/{_GITHUB_REPO}/releases/download/v{JEN_VERSION}"
    return (
        'd="$(mktemp -d)" && cd "$d" && '
        f"curl -fsSLO {base}/jen-kea-helper && "
        f"curl -fsSLO {base}/jen-kea-helper.sig && "
        f"{_helper_verify_and_install_command()}"
    )


def _send_helper_update(server: dict, candidate: bytes, sig: bytes) -> dict:
    """Build the `update` op payload and send it — split out of _install_helper_signed
    (v5.66.0-beta.2, Q104) so a bad-signature retry with a freshly fetched signature can call
    it a second time without duplicating the base64/payload plumbing. May raise HelperMissing
    or HelperError, exactly as helper_call() itself does; the caller handles both."""
    import base64

    payload = {
        "helper_b64": base64.b64encode(candidate).decode(),
        "signature_b64": base64.b64encode(sig).decode(),
    }
    return helper_call(server, "update", payload, timeout=60)


def _install_helper_signed(server: dict, target: int, target_build: int, current: int) -> dict:
    """v5.66.0 (Q103) — helper >= SIGNED_UPDATE_HELPER_MIN_VERSION: update through the signed
    `update` op instead of the legacy engine. No sudoers grant is asked for or needed — the op
    itself verifies a release-key signature and a strictly higher HELPER_VERSION before it ever
    replaces itself; this function's only job is to supply the candidate bytes and the matching
    signature, and to word whatever the op refuses.

    v5.66.0-beta.2 (Q104, item g) — the signature is now pre-verified locally (helper_signature())
    before it's ever sent, so a `bad-signature` reply from the HOST right after a LOCALLY-sourced
    signature is unexpected enough to be worth one retry with a freshly fetched signature before
    reporting failure — it can only mean the sibling file, though cryptographically valid a
    moment ago, is somehow not what this exact release ships (e.g. a stale file left over from a
    key rotation the host's own trust hasn't caught up to yet)."""
    name = server.get("name", "this host")
    try:
        candidate = _helper_source_bytes()
    except OSError as e:
        return {"ok": False, "version": current, "code": "no-source", "detail": str(e)}

    local_sig = _local_helper_signature(candidate)
    used_local = local_sig is not None
    sig = local_sig if used_local else _fetch_helper_signature(candidate)
    if sig is None:
        # v5.66.0-beta.7 (Q109, item b) — this is one of the four cases that DOES offer the
        # by-hand line: nothing on the WIRE was ever refused here, Jen simply couldn't put
        # together a signature to send (offline, or a corrupted/rotated-away sibling file) —
        # the exact "copy both files, verify, self-test, install" the by-hand command does,
        # which a tarball install can already do straight from its own tree with no network.
        return {
            "ok": False,
            "version": current,
            "code": "no-signature",
            "detail": (
                "the signature shipped with this install does not match its helper — "
                "reinstall Jen from the release tarball, or copy the helper by hand (a tarball "
                "install already has both jen-kea-helper and jen-kea-helper.sig side by side, "
                f"so this works fully offline too): {_helper_download_command()}"
            ),
        }

    try:
        resp = _send_helper_update(server, candidate, sig)
    except (HelperMissing, HelperError) as e:
        return {"ok": False, "version": current, "code": "error", "detail": str(e)}

    if used_local and not resp.get("ok") and resp.get("error") == "bad-signature":
        fetched = _fetch_helper_signature(candidate)
        if fetched is not None:
            try:
                resp = _send_helper_update(server, candidate, fetched)
            except (HelperMissing, HelperError) as e:
                return {"ok": False, "version": current, "code": "error", "detail": str(e)}

    if resp.get("ok"):
        recheck = check_helper(server)
        real = recheck.get("version")
        real_build = recheck.get("build")
        # op_update's own preflight/postflight already guaranteed the installed file's
        # version/build equal exactly what it verified — this re-check exists to catch a
        # discrepancy in Jen's OWN view (a stale SSH round trip), not to re-derive "newer".
        build_ok = real_build is None or real_build == target_build
        if real == target and build_ok:
            return {"ok": True, "version": real, "code": "upgraded", "detail": ""}
        return {
            "ok": False,
            "version": real,
            "code": "stale",
            "detail": (
                f"the copy did not take — the host still reports helper v{real if real is not None else '?'}, "
                f"expected v{target}"
            ),
        }

    by_hand = _helper_download_command()
    reason = resp.get("error") or "error"
    wording = {
        # v5.66.0-beta.2 (Q104, item b) — the ONE bad-signature retry above already tried a
        # freshly fetched signature; a second refusal means the release itself is the problem,
        # not this host's copy of anything — and a by-hand install would fail the exact same
        # verification, so it's never offered as a way around it.
        "bad-signature": (
            f"{name} refused the signature on this release's helper — that points at a problem with the "
            f"release itself, not this host. Do not install it by hand: the same signature would fail "
            f"there too. Reinstall Jen from the release tarball and retry; if it persists, please report it."
        ),
        "no-ssh-keygen": f"{name} has no ssh-keygen (openssh-client) — install it there and retry.",
        "not-newer": f"{name} already reports v{current}, which is not older than this release's helper — nothing to do.",
        # v5.66.0-beta.7 (Q109, item b) — symlink and unparseable used to offer a by-hand
        # install as a way around the refusal; neither is a case where installing around it is
        # safe. A pre-planted symlink at the installed path may mean something else on the
        # host is already interfering with it, and an unparseable readback means the host's own
        # copy of a release Jen already trusts didn't behave as declared — both need a human to
        # look at the host, not another unattended write to it.
        "symlink": (
            f"the installed path on {name} is a symlink, not a plain file — nothing was changed. "
            f"Investigate it by hand before retrying; do not install over it."
        ),
        "unparseable": (
            f"{name}'s own copy of this release's helper could not be read back — nothing was changed. "
            f"This should not happen; please report it rather than installing over it."
        ),
        "preflight-failed": (
            f"{name} refused to install this release's helper: it does not run cleanly there ({resp.get('detail', '')}) "
            f"— the currently-installed helper was left untouched. Please report this."
        ),
        "postflight-failed": (
            f"{name} rolled the update back on its own: the newly-installed helper did not answer correctly "
            f"({resp.get('detail', '')}) — the previous helper is restored and working. Please report this."
        ),
        # v5.66.0-beta.4 (Q106) — HELPER_BUILD 8: update() refuses BEFORE writing anything when
        # there is nothing installed to update, instead of installing with no way back.
        "not-installed": (
            f"{name} has no helper at /usr/local/sbin/jen-kea-helper to update — install it by hand instead: {by_hand}"
        ),
        # v5.66.0-beta.4 (Q106) — the rollback after a postflight failure is now unconditional;
        # THIS is what fires when that rollback itself fails (disk full, permissions changed
        # mid-flight) — the host may be left with the broken candidate live and the old bytes
        # stranded at .prev, so both paths are named and this needs hands immediately.
        "rollback-failed": (
            f"{name} failed to update AND failed to roll back ({resp.get('detail', '')}) — this needs hands "
            f"on the host right now: check {resp.get('path', '/usr/local/sbin/jen-kea-helper')} and its saved "
            f"copy at {resp.get('prev_path', '/usr/local/sbin/jen-kea-helper.prev')} by hand before retrying."
        ),
    }
    code = reason if reason in wording else "error"
    # v5.66.0-beta.7 (Q109, item b) — an unrecognized refusal is exactly the "investigate,
    # don't install around it" case: this app has never seen the host say this before, so
    # installing over it by hand would be a guess, not a fix.
    detail = wording.get(
        reason, f'the signed update was refused on {name}: "{reason}" — nothing was changed; please report it.'
    )
    return {"ok": False, "version": current, "code": code, "detail": detail}


def install_helper(server: dict) -> dict:
    """Deploy (or upgrade) jen-kea-helper onto `server`. Returns
    {"ok": bool, "version": int|None, "code": str, "detail": str}.

    v5.19.1 — this used to short-circuit "already" at
    JEN_HELPER_MIN_VERSION, so a v1 host answered "already installed"
    forever and the "Update helper" button was a no-op. It now targets
    JEN_HELPER_WANT_VERSION, and never trusts the remote script's own
    echoed version number for the final answer — it re-runs
    check_helper() after the copy and reports what the host actually
    says, because a copy that silently didn't take (wrong path, stale
    cache, a second file shadowing it) should never be recorded as a
    successful upgrade.

    v5.66.0 (Q103) — a host already at SIGNED_UPDATE_HELPER_MIN_VERSION takes the signed
    `update` path (`_install_helper_signed`) and never touches the legacy engine at all; the
    legacy `sudo python3` path below is now reached only to get a host TO v6 in the first
    place (a fresh install, or the v5→v6 hop) — the one place it is still used deliberately."""
    try:
        source = _helper_source()
    except OSError as e:
        return {"ok": False, "version": None, "code": "no-source", "detail": str(e)}
    # v5.29.2 — the target is the version of the file being copied, not
    # WANT: WANT (2) is the "upgrade available" nag threshold, and gating
    # the copy on it meant a v3 host got "already installed" back from the
    # Update helper button that v5.29.1 had just put in front of it.
    target = _source_version(source)
    target_build = _source_build(source)

    chk = check_helper(server)
    if chk.get("code") == "unreachable":
        # v5.67.0-beta.8 (Q120, item a) — nothing below can work without an SSH session, and
        # its own wording ("no legacy python3 grant to install through") would blame sudo for
        # what is a refused or unauthorized connection. Say the connection failure itself.
        return {"ok": False, "version": None, "code": "unreachable", "detail": chk["detail"]}
    current = chk.get("version")
    current_build = chk.get("build")
    # v5.66.0-beta.2 (Q104) — compare builds too when the host actually reports one (v7+):
    # same VERSION, lower BUILD is a real update to offer (a helper-only fix, no protocol
    # change), not "already". A host below v7 never reports a build, so this falls back to
    # version alone exactly as it always did.
    # v5.66.0-beta.7 (Q109) — the two checks are now INDEPENDENT, mirroring op_update's own
    # fix: a lexicographic (current, current_build) >= (target, target_build) tuple compare
    # had the identical gap the helper's own not-newer check had — a HIGHER target version
    # with a not-newer build read as "not already" (current tuple < target tuple, since
    # version dominates lexicographic order) and would have been offered as an update the
    # helper's own op_update would then have refused as build-not-newer. "Already" now means
    # either side alone already disqualifies the target from being a real update.
    if isinstance(current, int):
        if isinstance(current_build, int):
            already = target < current or target_build <= current_build
        else:
            already = current >= target
        if already:
            return {"ok": True, "version": current, "code": "already", "detail": ""}

    if isinstance(current, int) and current >= SIGNED_UPDATE_HELPER_MIN_VERSION:
        return _install_helper_signed(server, target, target_build, current)

    status = legacy_grant_status(server)
    if not status["ok"]:
        # v5.65.13 (Q102) — a maintainer report traced to this exact spot: a plain "no legacy
        # grant" was the ONLY answer this route ever gave, even when the grant genuinely existed
        # and sudo refused it for an unrelated reason. The wording now says what sudo actually
        # said, and steers by which reason it was.
        # v5.66.0 (Q103) — this branch is now reached only below SIGNED_UPDATE_HELPER_MIN_VERSION,
        # so the wording says so: this is the LAST time this host will ever need the grant.
        name = server.get("name", "this host")
        by_hand = _helper_download_command()
        reason_lower = status["reason"].lower()
        if current is None:
            detail = (
                f"no legacy python3 grant to install through (probed as {status['user_at_host']}: sudo said "
                f'"{status["reason"]}") — needed once, to reach helper v{SIGNED_UPDATE_HELPER_MIN_VERSION}; '
                "every update after that is signed and needs no grant; without it, give the SSH user the helper's sudoers line "
                f"(admin guide, Kea host helper) and copy the helper by hand: {by_hand}"
            )
        elif "tty" in reason_lower or "terminal" in reason_lower:
            detail = (
                f"helper v{current} is installed but v{target} needs the legacy python3 grant for this one "
                f"last hop (from v{SIGNED_UPDATE_HELPER_MIN_VERSION}, updates are signed and need no grant), "
                f'and Jen runs sudo without a terminal on {name}: sudo said "{status["reason"]}" — remove '
                f"requiretty/use_pty for this SSH user, or copy the helper by hand: {by_hand}"
            )
        else:
            override_note = f" ({status['summary']})" if status["summary"] else ""
            detail = (
                f"helper v{current} is installed but v{target} needs the legacy python3 grant for this one "
                f"last hop (from v{SIGNED_UPDATE_HELPER_MIN_VERSION}, updates are signed and need no grant), "
                f'and sudo refused it on {name}: "{status["reason"]}" — a rule later in /etc/sudoers.d may be '
                f"overriding the jen-kea line; check with `sudo -l`{override_note}, or copy the helper by "
                f"hand: {by_hand}"
            )
        return {"ok": False, "version": current, "code": "no-path", "detail": detail}

    script = __authoring.render_install_helper_script(source, effective_ssh_user(server), target)
    # v5.28.0 (Q24, B1) — _legacy_python3 now returns a 3-tuple; this
    # function's own success signal is unaffected (it already
    # independently re-verifies via a fresh check_helper() call below
    # rather than trusting this script's stdout alone).
    out, err, _rc = _legacy_python3(server, script, timeout=60)
    if out.startswith("ok:"):
        recheck = check_helper(server)
        real = recheck.get("version")
        if isinstance(real, int) and real >= target:
            code = "upgraded" if current is not None else "installed"
            return {"ok": True, "version": real, "code": code, "detail": ""}
        return {
            "ok": False,
            "version": real,
            "code": "stale",
            "detail": (
                f"the copy did not take — the host still reports helper v{real if real is not None else '?'}, "
                f"expected v{target}"
            ),
        }
    if out.startswith("sudoerror:"):
        return {"ok": False, "version": current, "code": "sudoerror", "detail": out[len("sudoerror:") :]}
    if out.startswith("writeerror:"):
        return {"ok": False, "version": current, "code": "writeerror", "detail": out[len("writeerror:") :]}
    return {"ok": False, "version": current, "code": "error", "detail": err or out or "helper install failed"}

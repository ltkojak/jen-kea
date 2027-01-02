"""
jen/services/investigation_logging.py
──────────────────────────────────────
v5.68.0-beta.3 (Q138) — investigation logging on demand: the DEBUG loggers Trace and Explain need, on ONE Kea server, for a
bounded time, put back by Jen itself.

What Kea's log shows about a client depends on its level (tests/kea_compat/test_log_levels.py, Kea 3.0.3 / 3.2.0 / 3.3.1):
the client id at any level, the assigned classes at debuglevel 45, the whole packet at 55. Until now Jen told an operator that
and left them to edit Kea's config by hand on a production DHCP server and then remember to undo it. `turn_on` does it - the pure
mutation is jen.services.kea_config_edit.set_investigation_logging - through the one sanctioned write path,
`kea_changeset.apply_change` (one target, the sha guard, preflight with `kea-dhcp4 -t`, the revert on failure, an audit row and a
config revision), and `turn_off` / `sweep` put it back.

HOW THE DAEMON LEARNS OF IT. `config-reload` re-reads the file the daemon was started with through the control channel Jen already
uses, so a log-level change needs no restart (no dropped packets, nothing for HA to notice). Jen asks the daemon whether it has the
command (`list-commands`) and uses it with `restart=False`; if the daemon does not list it, or refuses it, the restart path is used
and the result says so. The kea-compat probe records what `config-reload` actually did on each supported Kea version.

THE RECORD. The marker that says what is on and what undoes it lives IN THE KEA CONFIG (a `user-context` on the logger entry), so it
survives a Jen restart, a restored database and a second Jen. The settings record kept here (`investigation_logging`) is only an
index of what THIS Jen knows is on, so the every-minute sweep can be cheap: it looks at that index, and only every
`FULL_SCAN_EVERY`-th run (ten minutes) reads every server's config to find and restore an expired marker nobody indexed - "whether or
not this Jen set it" - and to adopt a live one so the banners show it. One server at a time per Jen; there is no API for any of it.

v5.68.0-beta.9 (Q144): each index entry carries the FILE state, the DAEMON state and what is still owed (see "the state machine" below),
a server removed from Jen while an entry exists keeps it (the Health row says how to restore it by hand) and the settings routes refuse
to remove a server that has one, and every adoption or refused removal writes an audit row.

v5.68.0-beta.23 (Q158): the daemon is OBSERVED, never inferred. Six betas corrected this state machine at the level of acknowledgments (what a call
returned), and each left a case where the acknowledgment and the truth differ - the sharpest: a `config-reload` Kea APPLIED whose HTTP reply was
lost came back as a failure, the file was put back, the entry dropped, and the daemon stayed at DEBUG 55 with nothing left that knew. Kea answers
the question directly - `config-get` returns the RUNNING daemon's loggers, severity, debuglevel and user-context included - so `daemon_logger` reads
it, `observe` turns it into the entry's `daemon` field (debug / restored / other / unknown) after every reload and every restart, and ONE rule
follows: an entry is dropped when the file is restored AND the daemon was SEEN restored. Anything else keeps the entry, pending, and the Health row
says "unconfirmed". Every write of the index is checked too (`_save`/`_put`/`_drop` return whether it was stored).

v5.68.0-beta.29 (Q165): the Kea HOST owns the restore. Every one of the nine betas before this put the logger back FROM JEN, so every guarantee was a statement
about Jen being alive, its database readable, its config pointing at the right Kea and its record intact - and the reviews kept finding the case where one
of those was not. Now, when logging goes on, Jen asks the host's helper (`jen-kea-helper investigation-arm`, build 15) to arm a root-owned timer that, at
`until`, puts the kea-dhcp4 logger back from a state file of its own and sends the daemon SIGHUP - with Jen stopped, Jen's database down or Jen pointed at
another Kea. A host that cannot arm (no systemd, a helper older than build 15) is refused: nothing is turned on. What Jen keeps (the index, the marker,
the sweep, the observation of the daemon) is bookkeeping and display; `turn_off` and `_restore` ask the host to restore NOW (`investigation-disarm`) and the
older file-writing path is the fallback when the host cannot.
"""

from __future__ import annotations

import functools
import json
import logging
import threading
import time
from datetime import datetime, timedelta, timezone

from jen import config as _config
from jen import extensions
from jen.services import kea as _kea
from jen.services import kea_changeset as _changeset
from jen.services import kea_config_edit as _edit
from jen.services import kea_host as _host
from jen.services import kea_log_trace as _klt
from jen.services import text as _text

logger = logging.getLogger(__name__)

RECORD_KEY = "investigation_logging"
#: Q284 (M2): kea-dhcp6's sessions have a setting of their OWN, keyed by the server's id as `investigation_logging` is. A release that knows nothing of kea-dhcp6
#: sessions (7.3.2, 7.4.0-beta.3) reads `investigation_logging` only: it must never meet an entry there that it can neither turn off nor forget and that it
#: takes for a kea-dhcp4 session of the server (it refused every write of kea-dhcp4's configuration on its strength).
RECORD6_KEY = "investigation_logging6"
#: v5.68.0-beta.30 (Q167): investigation logging on demand is opt-in, off by default (a superadmin turns it on under Settings -> Kea). It gates ONLY turning logging on
#: (`turn_on` and the buttons that call it); turning off, the sweep, forget, acknowledge, Health and the host's own timer are never gated - a session that exists is
#: always restored and shown.
ENABLED_KEY = "investigation_logging_enabled"
DURATIONS = (5, 15, 60)  # minutes; 60 is offered with a confirm that names the disk
FULL_SCAN_EVERY = 10  # sweep runs between reads of every server's config
OVERDUE_GRACE_S = 120  # how long past `until` before the Health row calls it left on
RELOAD_TRIES = (
    3  # fixup 4 (F1): reloads asked of a daemon seen at DEBUG with the file restored, before the ONE restart per entry
)
OBSERVE_AFTER_RESTART_S = 8  # a restarted daemon takes a few seconds to answer on its control socket: look for this long before saying "unknown"
_lock = threading.Lock()
_runs = {"n": 0}


def enabled() -> bool:
    """Is investigation logging on demand switched on? Off unless a superadmin said so; an unreadable settings table answers its default, which is off."""
    from jen.models import user as _user

    return str(_user.get_global_setting(ENABLED_KEY, "false") or "false").strip().lower() == "true"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _sleep(seconds: float) -> None:  # a name the tests replace
    time.sleep(seconds)


def _iso(when: datetime) -> str:
    return when.astimezone(timezone.utc).isoformat(timespec="seconds")


# ── which daemon (Q283, D9) ──────────────────────────────────────────────────
#
# A session is a DAEMON's: kea-dhcp4 and kea-dhcp6 of one server have each their own file, logger, marker, deadline, host record and restore. STORED, the two
# live apart (Q284, M2): kea-dhcp4's sessions in the setting `investigation_logging` under the server id ("2"), exactly as every earlier release wrote and reads
# it, and kea-dhcp6's in the setting `investigation_logging6` under the server id too. IN MEMORY `_record` hands out ONE map, in which a kea-dhcp6 session sits
# under "2:dhcp6": that key is a handle of this module and is never stored (`_split` takes it off before a write; a stored key that carries it is a damaged
# record). `_key` and `_parse_key` are THE pair: no reader takes a key for a server id or builds one by hand
# (tests/test_investigation_logging_dhcp6.py::TestTheRecordKeyIsOne walks the whole tree).

SERVICES = ("dhcp4", "dhcp6")
_KEY6 = ":dhcp6"
_SECTION = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6"}


def _key(server_id, service: str = "dhcp4") -> str:
    """The record key of the session of `service` on server `server_id`."""
    if service not in SERVICES:
        raise ValueError(f"not a DHCP daemon: {service!r}")
    return f"{server_id}{_KEY6}" if service == "dhcp6" else str(server_id)


def _parse_key(key) -> tuple[str, str]:
    """(server id as text, service) of a record key."""
    key = str(key)
    return (key[: -len(_KEY6)], "dhcp6") if key.endswith(_KEY6) else (key, "dhcp4")


class _Daemon(dict):
    """kea-dhcp6 of a server: the server's own dict (every key reads as it does there), carrying which daemon the call is about. kea-dhcp4 is the plain server dict, so
    every call made for kea-dhcp4 is the call it was before Q283. Only this module makes one (`_for_daemon`), and what it hands to another module is `_srv(...)`,
    the server dict itself."""

    service = "dhcp6"

    def __init__(self, server: dict):
        super().__init__(server)
        self.server = server


def _svc(server) -> str:
    """The daemon a call is about: `dhcp6` for a `_Daemon`, else `dhcp4`."""
    return getattr(server, "service", "dhcp4")


def _srv(server) -> dict:
    """The server dict itself (the object the caller passed), whatever daemon the call is about."""
    return getattr(server, "server", server)


def _for_daemon(server: dict, service: str) -> dict:
    """`server` as the daemon `service` of it."""
    if service not in SERVICES:
        raise ValueError(f"not a DHCP daemon: {service!r}")
    return _Daemon(_srv(server)) if service == "dhcp6" else _srv(server)


def _key_of(server) -> str:
    return _key(server.get("id"), _svc(server))


def _kw(server) -> dict:
    """The keyword a call into another module carries for kea-dhcp6 - nothing for kea-dhcp4, so a stand-in written for the kea-dhcp4 call is still called exactly so."""
    return {} if _svc(server) == "dhcp4" else {"service": _svc(server)}


def _esvc(entry) -> str:
    """The daemon of an index entry or of an `active()` row (an entry of kea-dhcp4 carries no `service`, as it never did)."""
    return "dhcp6" if isinstance(entry, dict) and entry.get("service") == "dhcp6" else "dhcp4"


def _unit(service: str) -> str:
    """`kea-dhcp4` / `kea-dhcp6`: the daemon's name, which is also its logger's."""
    return _edit.investigation_logger(service)


def _ipv6_on() -> bool:
    """Jen's IPv6 switch (the `ipv6_enabled` setting). It gates turning kea-dhcp6's logging ON and reading a kea-dhcp6 nobody has a session on; a session that EXISTS is
    restored and shown whatever it says."""
    from jen.services import kea6 as _kea6

    return bool(_kea6.is_ipv6_enabled())


# ── the index of what this Jen knows is on ───────────────────────────────────


DAMAGED_KEY = (
    RECORD_KEY + ".damaged"
)  # the unreadable value, kept once before anything overwrites it (v5.68.0-beta.24, Q159)
DAMAGED6_KEY = RECORD6_KEY + ".damaged"  # the same for kea-dhcp6's setting (Q284)
#: (setting, where its unreadable value is kept, the record's field that carries that value, the daemon) - the two halves of the stored record, kea-dhcp4's first
_STORES = ((RECORD_KEY, DAMAGED_KEY, "raw", "dhcp4"), (RECORD6_KEY, DAMAGED6_KEY, "raw6", "dhcp6"))


_ENTRY_STR_FIELDS = (
    "ssh_host",
    "kea_conf",
    "by",
    "mode",
    "error",
    "seen",
    "observed_at",
    "server_id",
    "host_timer",
    "host_error",
    "host_restored_at",
    "log_path",
    "damaged_marker",
    "conf",
    "not_restarted",
)
_ENTRY_BOOL_FIELDS = (
    "armed",
    "host_needs_hand",
    "removed",
    "marker_invalid",
    "contradiction",
    "restarted",
    "restore_restarted",
    "deadline_malformed",
    "outside_unit",
)


_LEGACY_ABSENT_KEYS = ("observed_at", "seen", "reload_tries", "restarted", "contradiction")
_legacy_logged: set = set()


def _is_legacy_entry(e) -> bool:
    """An entry written before beta.9 (no file / daemon) or beta.23 (no observations): it carries none of the keys those releases added. `_record`
    normalizes it; anything else that lacks `file` or `daemon` is damaged (v5.68.0-beta.26, Q161, item 3)."""
    return isinstance(e, dict) and not any(k in e for k in _LEGACY_ABSENT_KEYS)


def _valid_entry(e) -> bool:
    """Is `e` an index entry this module could have written? (v5.68.0-beta.25, Q160, item 4.) `_record` used to validate the outer shape only, so
    `{"servers": {"2": {}}}` or `{"servers": {"2": null}}` read as healthy and `turn_on`'s `others = [e["name"] ...]` raised, as did every reader of
    `entry.get(...)` on a non-dict. Every field is either absent or of the type `_entry_for` / `observe` write."""
    if not isinstance(e, dict) or not isinstance(e.get("name"), str) or not isinstance(e.get("until"), str):
        return False
    # v5.68.0-beta.26 (Q161, item 3): the fields that DECIDE what Jen does are checked for meaning, not just type. `until` any string passed (and an
    # unreadable one reads as "due now", so the sweep would restore a live session), `restore` any dict passed (`{}` is not a way back), `file` and `daemon`
    # could be absent (and default to "debug"), and `reload_tries` any int (a negative one is more reloads than the bound allows).
    if _edit._parse_until(e["until"]) is None:
        return False
    if "restore" in e and _edit.restore_problem(e["restore"]):
        return False
    if ("file" not in e or "daemon" not in e) and not _is_legacy_entry(e):
        return False
    if e.get("file", "debug") not in ("debug", "restored"):
        return False
    if e.get("daemon", "debug") not in ("debug", "restored", "other", "unknown"):
        return False
    if e.get("pending") not in (None, "reload", "restart"):
        return False
    if "service" in e and e["service"] != "dhcp6":
        return False  # (Q283) only a kea-dhcp6 entry names its daemon; a kea-dhcp4 entry is what it always was
    if any(k in e and not isinstance(e[k], str) for k in _ENTRY_STR_FIELDS):
        return False
    if any(k in e and not isinstance(e[k], bool) for k in _ENTRY_BOOL_FIELDS):
        return False
    if "reload_tries" in e and (
        isinstance(e["reload_tries"], bool)
        or not isinstance(e["reload_tries"], int)
        or not 0 <= e["reload_tries"] <= RELOAD_TRIES + 1
    ):
        return False
    if "restore" in e and not isinstance(e["restore"], dict):
        return False
    if "host_conflict" in e and not isinstance(e["host_conflict"], dict):
        return False
    if "timer_down" in e and (
        isinstance(e["timer_down"], bool) or not isinstance(e["timer_down"], int) or e["timer_down"] < 0
    ):
        return False
    revision = e.get("history_revision")
    return revision is None or (isinstance(revision, int) and not isinstance(revision, bool))


def _read_store(raw: str, service: str) -> tuple[dict, bool, list]:
    """One stored half of the record - the text of `investigation_logging` (`service` dhcp4) or of `investigation_logging6` (dhcp6) - as ({stored key: entry},
    damaged, [the stored keys whose entry is not one]). An entry is the half's own daemon's or it is no entry: a kea-dhcp6 entry in kea-dhcp4's setting is the
    shape Q283 wrote for a day and no release carried, and it is not converted (Q284, M2). A stored key never carries the in-memory handle `:dhcp6`, and
    kea-dhcp6's setting is keyed by the server's integer id."""
    if raw == "":
        return {}, False, []
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if not (isinstance(data, dict) and isinstance(data.get("servers"), dict)):
        return {}, True, []
    bad = [
        str(key)
        for key, e in data["servers"].items()
        if not _valid_entry(e)
        or _esvc(e) != service
        or str(key).endswith(_KEY6)
        or (service == "dhcp6" and not _text.is_whole(str(key)))
    ]  # Q160 item 4: every entry, not just the outer shape
    return ({} if bad else data["servers"]), bool(bad), bad


def _record() -> dict:
    """The index: {"servers": {...}, "damaged": bool, "raw": the unreadable value of `investigation_logging` or "", "raw6": the same of `investigation_logging6`,
    "bad": [the entries that failed validation], "has6": whether kea-dhcp6's setting holds anything at all}.

    (Q284, M2) It is read from TWO settings, kea-dhcp4's and kea-dhcp6's, and is ONE record to every reader: `servers` holds both (a kea-dhcp6 session under
    `_key(id, "dhcp6")`), and a half that cannot be read makes the WHOLE record damaged - the rule of Q161 does not ask which daemon's half it was.

    v5.68.0-beta.24 (Q159, item 3): a stored value that is not a JSON object with a `servers` object - malformed JSON, a list, a string, an object
    without `servers` - used to read as an EMPTY index. The one-server rule then allowed a second session, the next write overwrote the damaged value,
    and the only thing that might rediscover a running DEBUG was the ten-minute scan. It is `damaged` now: turn-on refuses, Health fails naming the
    setting, `_save` keeps the old value in `investigation_logging.damaged` before it writes anything, and the full scan rebuilds the record."""
    from jen.models import user as _user

    raws = {service: _user.get_global_setting(setting, "") or "" for setting, _kept, _field, service in _STORES}
    if not _user.settings_ever_loaded():
        # v5.68.0-beta.28 (Q164, item 4): `get_global_setting` answers its DEFAULT until the settings table has been read once - on a cold start with the Jen
        # database down that read as "no record, nothing on". Unreadable settings are the unreadable record, not an empty one: every `damaged` check refuses,
        # `_save` writes nothing (there is no value to keep), and the recovery says why it cannot run. Asked AFTER the read: a cold start with the database up
        # loads the table inside that very call.
        return {"servers": {}, "damaged": True, "raw": "", "raw6": "", "bad": [], "has6": False, "unavailable": True}
    servers: dict = {}
    bad: list = []
    record = {"raw": "", "raw6": "", "has6": raws["dhcp6"] != ""}
    for _setting, _kept, field, service in _STORES:
        stored, damaged, wrong = _read_store(raws[service], service)
        if damaged:
            record[field] = raws[service]
        bad += wrong if service == "dhcp4" else [f"{key} ({_unit(service)}, in `{RECORD6_KEY}`)" for key in wrong]
        for key, e in stored.items():
            servers[_key(key, service)] = e
    damaged = bool(record["raw"] or record["raw6"])
    if not damaged:
        for key, e in servers.items():
            if (
                "file" not in e or "daemon" not in e
            ):  # the defined legacy shape (Q161): normalized, and said once per server
                e.setdefault("file", "debug")
                e.setdefault("daemon", "debug")
                e.setdefault("pending", None)
                if key not in _legacy_logged:
                    _legacy_logged.add(key)
                    logger.info(
                        "investigation_logging: the entry for server %s predates the file/daemon fields; read as file=debug daemon=debug",
                        key,
                    )
    return {"servers": {} if damaged else servers, "damaged": damaged, "bad": bad, **record}


def _split(servers: dict) -> dict:
    """{daemon: the text its setting holds} for the in-memory map `servers` - "" for a daemon with no session, as an empty record always was. The handle
    `:dhcp6` is taken off here and nowhere else: what is stored under either setting is keyed by the server's id."""
    halves: dict = {service: {} for service in SERVICES}
    for key, entry in servers.items():
        sid, service = _parse_key(key)
        halves[service][sid] = entry
    return {service: (json.dumps({"servers": half}) if half else "") for service, half in halves.items()}


def _keep_damaged(record: dict) -> bool:
    """Copy each unreadable half of the record to its `.damaged` setting, once (when that setting is empty). False when a copy could not be stored: nothing may
    be overwritten then."""
    from jen.models import user as _user

    for _setting, kept, field, _service in _STORES:
        owed = record.get("damaged") and record.get(field) and not _user.get_global_setting(kept, "")
        if owed and _user.set_global_setting(kept, record[field]) is False:
            return False
    return True


def _save(record: dict) -> bool:
    """Store the index. True when it was stored: `set_global_setting` answers False when the Jen database did not take the write (v5.68.0-beta.22), and
    a caller that says "recorded" or "dropped" must say it on the strength of that answer (v5.68.0-beta.23, Q158).

    A DAMAGED value (Q159) is copied to `investigation_logging.damaged` first, once (when that key is empty), and if the copy cannot be stored nothing
    is overwritten: a person may need the old value to see which server was meant.

    (Q284, M2) Two settings. kea-dhcp6's is written only when what it holds would change, so an install with no kea-dhcp6 session never writes it and a change
    of a kea-dhcp6 session alone is ONE write (of `investigation_logging6`; kea-dhcp4's setting is not touched by it). kea-dhcp4's is written as it always was:
    on every save but that one."""
    from jen.models import user as _user

    if record.get(
        "unavailable"
    ):  # Q164: the settings could not be read; there is nothing to keep and nothing that may be overwritten
        return False
    if not _keep_damaged(record):
        return False
    text = _split(record["servers"])
    changed6 = text["dhcp6"] != (_user.get_global_setting(RECORD6_KEY, "") or "")
    if changed6 and _user.set_global_setting(RECORD6_KEY, text["dhcp6"]) is False:
        return False
    if changed6 and text["dhcp4"] == (_user.get_global_setting(RECORD_KEY, "") or "") and not record.get("raw"):
        stored = True  # a kea-dhcp6 session changed and nothing of kea-dhcp4's did
    else:
        stored = _user.set_global_setting(RECORD_KEY, text["dhcp4"]) is not False
    if stored:
        record["damaged"], record["raw"], record["raw6"] = (
            False,
            "",
            "",
        )  # what is stored now is a record this code wrote
        record["has6"] = text["dhcp6"] != ""
    return stored


def _row(key, entry: dict, now: datetime) -> dict:
    """One index entry as the banners, the Servers page and the Health row read it. `server_id` is the SERVER's id, `service` the daemon and `key` the record key
    (Q283): a kea-dhcp6 row's `name` already says kea-dhcp6, so every sentence built from it names the daemon."""
    sid, service = _parse_key(key)
    due = _edit._parse_until(entry.get("until"))
    remaining = int((due - now).total_seconds()) if due else -1
    file_state, daemon = entry.get("file", "debug"), entry.get("daemon", "debug")
    tries, restarted = int(entry.get("reload_tries") or 0), bool(entry.get("restarted"))
    # a restore that cleaned the file but left the daemon at DEBUG 55 is the failure this module exists to prevent
    stuck = file_state == "restored" and daemon != "restored"
    contradiction = bool(entry.get("contradiction"))
    # (v5.68.0-beta.28, Q163) a daemon that cannot be asked to reload - no `config-reload`, or an API that did not answer - is out of attempts once the restore's
    # one restart was spent, not after reload tries it never had
    exhausted = (
        stuck and daemon == "debug" and restarted and (tries >= RELOAD_TRIES or bool(entry.get("restore_restarted")))
    )
    return {
        "server_id": sid,
        "key": str(key),
        "service": service,
        "conf": entry.get("conf", ""),
        "name": entry.get("name") or (f"Server {sid}" + ("" if service == "dhcp4" else f" ({_unit(service)})")),
        "until": entry.get("until", ""),
        "remaining_s": max(0, remaining),
        "overdue": remaining < -OVERDUE_GRACE_S,
        "by": entry.get("by", ""),
        "mode": entry.get("mode", ""),
        "error": entry.get("error", ""),
        # v5.68.0-beta.13 (Q148): the marker lost its restore object, so Jen refused to guess - a person restores it
        "marker_invalid": bool(entry.get("marker_invalid")),
        "history_revision": entry.get("history_revision"),
        # v5.68.0-beta.9 (Q144): the state machine's three fields, and what a person needs for a server Jen can no longer reach
        "file": file_state,
        "daemon": daemon,
        "pending": entry.get("pending"),
        # v5.68.0-beta.23 (Q158): what the running daemon was last SEEN doing, and when / what it showed
        "observed_at": entry.get("observed_at", ""),
        "seen": entry.get("seen", ""),
        "removed": bool(entry.get("removed")),
        "ssh_host": entry.get("ssh_host", ""),
        "kea_conf": entry.get("kea_conf", ""),
        "stuck": stuck,
        # (Q286, JN, KD) the sentence of a restore step that restarted nothing, and whether it found the daemon running beside its unit
        "not_restarted": entry.get("not_restarted", ""),
        "outside_unit": bool(entry.get("outside_unit")),
        # fixup 4: the bound on the daemon step, the API-vs-SSH contradiction, and whether a PERSON has to act
        "reload_tries": tries,
        "restarted": restarted,
        "contradiction": contradiction,
        # v5.68.0-beta.27 (Q162, item 2): the marker's deadline could not be read when the record was rebuilt, so the entry was made due NOW
        "deadline_malformed": bool(entry.get("deadline_malformed")),
        "exhausted": exhausted,
        # v5.68.0-beta.29 (Q165): the Kea host holds its own timer for this entry; `host_error` is what the host last said went wrong
        "armed": bool(entry.get("armed")),
        "host_timer": entry.get("host_timer", ""),
        "host_error": entry.get("host_error", ""),
        "host_restored_at": entry.get("host_restored_at", ""),
        # v5.68.0-beta.30 (Q167): the host holds an unresolved session this entry is not (host_conflict), says a person has to act (host_needs_hand), and how many sweeps in a row
        # found its timer not running (timer_down)
        "host_conflict": entry.get("host_conflict") if isinstance(entry.get("host_conflict"), dict) else None,
        "host_needs_hand": bool(entry.get("host_needs_hand")),
        "timer_down": int(entry.get("timer_down") or 0),
        "needs_hand": stuck and (daemon == "other" or contradiction or exhausted),
        # (F6) the FILE carries investigation DEBUG and the daemon was seen NOT running it: "on" would be a false report
        "not_loaded": file_state == "debug"
        and daemon == "restored"
        and not entry.get("marker_invalid")
        and not entry.get("removed"),
    }


def banner_text(e: dict) -> str:
    """(Q288, MF) What the banner of every page says of a row whose session is not simply "on": "" for a session whose daemon was last seen at DEBUG with its file at
    DEBUG (the sentence the template has always had), else what Jen actually knows. Only the config file, or a daemon it cannot see, is never reported as writing."""
    name = e["name"]
    if e["file"] == "restored":
        if e["daemon"] == "restored":
            return f"{name}: the log level is back; Jen is clearing its record of it"
        return hand_text(e)
    if e["marker_invalid"] or e["removed"]:
        return ""
    if e["not_loaded"]:
        return f"{name}: the config file carries investigation DEBUG, but Kea was last seen not running it"
    if e["daemon"] in ("unknown", "other"):
        return (
            f"{name}: investigation logging is on until {e['until']}, but Jen could not see that Kea is at DEBUG at its last look"
            + (" (its API did not answer; the daemon may be stopped)" if e["daemon"] == "unknown" else "")
        )
    return ""


def active(now: datetime | None = None) -> list[dict]:
    """What is on, for the banners and the Health row: [{server_id, name, until, remaining_s, overdue, error, ...}], soonest first."""
    now = now or _now()
    rows = [_row(key, entry, now) for key, entry in _record()["servers"].items()]
    for row in rows:
        row["banner"] = banner_text(row)
    return sorted(rows, key=lambda e: e["until"])


def by_server(rows=None) -> dict:
    """`active()` as the pages look a session up: {server id as text: {"dhcp4": row, "dhcp6": row}}, a daemon with no session absent. A row made by an earlier
    reader (no `service`) is kea-dhcp4's."""
    out: dict = {}
    for row in active() if rows is None else rows:
        out.setdefault(str(row["server_id"]), {})[_esvc(row)] = row
    return out


def _api6_where(e: dict) -> str:
    """(Q284) Where the kea-dhcp6 address of the entry's server is set, in the page's own names: the first server's is `[kea6] api_url` (Kea6 Control Plane), any
    other server's its own IPv6 API URL (`kea_settings_names.no_dhcp6_address_where`, the one place that says so). An entry of a server no longer in Jen reads as
    the first server's."""
    from jen.services import kea_settings_names as _names

    sid = _parse_key(e.get("server_id"))[0]
    server = next((s for s in (extensions.KEA_SERVERS or []) if str(s.get("id")) == sid), None)
    return "the kea-dhcp6 address, " + _names.no_dhcp6_address_where(_kea.is_first_server(server))


def _forget_hint(e: dict) -> str:
    """(Q288, LV, LW) The way out of a session nothing will ever prove: `forget` lets an entry go whose daemon could not be seen for an hour past its deadline
    (`_unconfirmed_for_an_hour`), and a stopped daemon is one that cannot be seen. Said with its condition, so it is true whatever Jen saw last."""
    due = _edit._parse_until(e.get("until"))
    if e.get("file") != "restored" or due is None:
        return ""
    return f" If the daemon stays stopped, Forget on the Servers page lets this session go from {_iso(due + timedelta(hours=1))}, an hour after its deadline."


def hand_text(e: dict) -> str:
    """What the Health row and the Servers page say about an entry whose config file is restored and whose daemon was not SEEN restored (an `active()`
    row). It depends on what was OBSERVED, never on what is assumed."""
    name = e["name"]
    if e.get("deadline_malformed"):
        note = " (its marker's deadline was unreadable, so it was treated as due)"
        return hand_text({**e, "deadline_malformed": False}).replace(name + ":", name + ":" + note, 1)
    if e.get("contradiction"):
        return (
            f"{name}: the Kea that Jen's API settings ({'[kea] api_url' if _esvc(e) == 'dhcp4' else _api6_where(e)}) answer for is not running the file Jen wrote on {e.get('ssh_host') or 'the Kea host'} "
            "over SSH (ssh_host) - api_url and ssh_host may not be the same Kea. The config file there is back as it was, but the Kea on that host was "
            f"asked to read the DEBUG file and may still be running DEBUG 55: {by_hand_daemon(e)}"
        )
    if e.get("not_restarted"):
        return e["not_restarted"]
    if e.get("exhausted"):
        tried = (
            f"reloaded {RELOAD_TRIES} times and restarted once"
            if e.get("reload_tries", 0) >= RELOAD_TRIES
            else "restarted Kea once (it had no config-reload to try) and will not again"
        )
        return f"{name}: Jen {tried}; Kea is still at DEBUG 55 - restore it by hand: {by_hand_daemon(e)}"
    if e["daemon"] == "debug":
        return f"{name}: the config file is restored but Kea is still at DEBUG 55 - Jen keeps trying a reload or restart every minute (up to {RELOAD_TRIES} reloads and one restart)"
    if e["daemon"] == "other":
        return (
            f"{name}: the config file is restored, but Kea's running logger ({e.get('seen') or 'unreadable'}) is neither at investigation DEBUG nor at "
            f"what it was before - Jen has left it alone and looks again every minute. {by_hand_running(e)}"
        )
    return (
        f"{name}: the config file is restored but Kea's running log level is unconfirmed since {e.get('observed_at') or 'the restore'} "
        "(its API did not answer) - Jen looks again every minute and changes nothing it cannot see"
    )


# ── applying a change to ONE server ──────────────────────────────────────────
#
# THE STATE MACHINE (v5.68.0-beta.9, Q144). Turning investigation logging on or off is two steps that can each fail on their own:
# the FILE (the `loggers` entry and its marker, written through apply_change) and the DAEMON (which has to re-read the file:
# `config-reload`, else a restart). An index entry therefore records both, and a third field says what is still owed:
#
#   file    "debug" | "restored"            what Jen last wrote successfully into the config file
#   daemon  "debug" | "restored" | "unknown" what the running daemon is believed to be doing
#   pending "reload" | "restart" | None      the daemon step still owed to make the daemon match the file
#
# An entry is dropped ONLY when file and daemon are both "restored". Nothing is inferred from "the file has no marker": a restore
# whose daemon step failed leaves the file clean and the daemon at DEBUG 55, and the next minute's change set then finds no marker
# and reports "nothing" - which used to read as "done" and forgot the daemon. Now a "nothing" with a daemon step still owed runs
# that step. The enable side is the mirror: the entry is saved as soon as the file is written (writing it took responsibility for
# it), before the daemon is asked, so a restart between the two activates DEBUG with an entry already indexed.


def _reload_support(server: dict) -> str:
    """Does the daemon have `config-reload`? "yes", "no" (Kea answered and does not list it) or "unknown" (Kea's API did not answer).

    v5.68.0-beta.21 (Q156): this used to be a bool, and "unknown" read as "no": `list-commands` failing - a Control Agent that is down, a timeout -
    returns result 1 from `kea_command`, `config-reload` is not in the missing answer, and turning logging ON wrote the file AND restarted
    kea-dhcp4 over SSH. On Kea 3.0+ `config-reload` is always listed, so "not listed" can only mean "could not ask". A restart of a production
    daemon must not follow from an API that did not answer."""
    reply = _kea.kea_command("list-commands", server=_srv(server), **_kw(server))
    if reply.get("result") != 0:
        return "unknown"
    return "yes" if "config-reload" in (reply.get("arguments") or []) else "no"


def _unreachable_note(server: dict) -> str:
    return f"Kea's API on {_name(server)} did not answer, so Jen could not ask whether it can re-read its config without a restart"


# ── observing the running daemon (v5.68.0-beta.23, Q158) ────────────────────────────────────────────────────────────────────────────


def daemon_logger(server: dict, service: str | None = None) -> dict | None:
    """What the RUNNING kea-dhcp4 (kea-dhcp6: `service="dhcp6"`) says its logger is, read with `config-get` (tests/kea_compat/test_log_levels.py records it on Kea 3.0.3 / 3.2.0 / 3.3.1):
    {"present": bool, "severity", "debuglevel", "marker": the `jen-investigation` user-context or None}. None when Kea's API did not answer, or
    answered with something that is not a Dhcp4 (Dhcp6) configuration - the caller must treat that as "could not see", never as "restored"."""
    if service is not None:
        server = _for_daemon(server, service)
    reply = _kea.kea_command("config-get", server=_srv(server), **_kw(server))
    if reply.get("result") != 0:
        return None
    arguments = reply.get("arguments")
    section = arguments.get(_SECTION[_svc(server)]) if isinstance(arguments, dict) else None
    if not isinstance(section, dict):
        return None
    loggers = section.get("loggers")
    if loggers is None:
        loggers = []
    if not isinstance(loggers, list):
        return None
    entry = next((x for x in loggers if isinstance(x, dict) and x.get("name") == _unit(_svc(server))), None)
    if entry is None:
        return {"present": False, "severity": None, "debuglevel": None, "marker": None}
    context = entry.get("user-context")
    marker = context.get(_edit.INVESTIGATION_KEY) if isinstance(context, dict) else None
    return {
        "present": True,
        "severity": entry.get("severity"),
        "debuglevel": entry.get("debuglevel"),
        "marker": marker if isinstance(marker, dict) else None,
    }


def _at_investigation_level(seen: dict) -> bool:
    return str(seen.get("severity") or "").upper() == _edit.INVESTIGATION_SEVERITY and seen.get("debuglevel") == (
        _edit.INVESTIGATION_DEBUGLEVEL
    )


def _is_original(seen: dict, restore) -> bool:
    """Is the running logger what the marker's restore object says it was before Jen touched it? `restore` is None for an entry written before
    beta.23 (it did not carry the object): then "restored" is "carries no marker and is not at the investigation level"."""
    if seen.get("marker") is not None:
        return False
    if isinstance(restore, dict) and restore.get("created") is True:
        return not seen["present"]
    if not seen["present"]:
        return not isinstance(restore, dict)  # a logger that existed and is gone is not what the object describes
    if not isinstance(restore, dict) or _edit.restore_problem(restore):
        return not _at_investigation_level(seen)
    severity, level = restore.get("severity", "absent"), restore.get("debuglevel", "absent")
    shown_severity = str(seen.get("severity") or "").upper()
    # a key the original did not have is Kea's own default (INFO / 0): all that can be said is that it is not the investigation value
    severity_ok = (
        shown_severity != _edit.INVESTIGATION_SEVERITY
        if severity == "absent"
        else shown_severity == str(severity).upper()
    )
    level_ok = (
        seen.get("debuglevel") != _edit.INVESTIGATION_DEBUGLEVEL
        if level == "absent"
        else seen.get("debuglevel") == level
    )
    return severity_ok and level_ok


def _describe(seen: dict, service: str = "dhcp4") -> str:
    if not seen["present"]:
        return f"no {_unit(service)} logger"
    if (
        seen.get("marker") is not None
        and str(seen.get("severity") or "").upper() == _edit.INVESTIGATION_SEVERITY
        and not _at_investigation_level(seen)
    ):
        # v5.68.0-beta.24 (Q159, item 1): the marker is ours, the level is not the one it names - said, and classified "other" (never "debug")
        return f"DEBUG at debuglevel {seen.get('debuglevel')}, not 55"
    return f"{seen.get('severity') or 'default severity'} / debuglevel {seen.get('debuglevel') if seen.get('debuglevel') is not None else 'default'}"


def observe(server: dict, entry: dict, *, wait_s: float = 0.0) -> str:
    """Read the running daemon and set `entry["daemon"]` (and `observed_at`, `seen`) from what it SHOWS - never from what a call returned:
    "debug" (DEBUG with the jen-investigation marker), "restored" (what the marker's restore object says it was, or the logger absent when Jen
    created it), "other" (something else - said so), "unknown" (Kea's API did not answer: nothing is inferred). `wait_s` keeps looking that long
    for an answer, one try a second - a daemon that has just been restarted takes a moment to open its control socket."""
    deadline = time.monotonic() + max(0.0, wait_s)
    seen = daemon_logger(server)
    while seen is None and time.monotonic() < deadline:
        _sleep(1.0)
        seen = daemon_logger(server)
    return observe_from(entry, seen)


def observe_from(entry: dict, seen: dict | None) -> str:
    """`observe`'s classification applied to a logger that was ALREADY read (v5.68.0-beta.25, Q160): the damaged-index recovery reads the file and the daemon
    of every server into a candidate before it writes anything, and classifies with the same body `observe` uses."""
    entry["observed_at"] = _iso(_now())
    if seen is None:
        state, entry["seen"] = "unknown", ""
    else:
        entry["seen"] = _describe(seen, _esvc(entry))
        if seen["marker"] is not None and _at_investigation_level(seen):
            state = "debug"
        elif _is_original(seen, entry.get("restore")):
            state = "restored"
        else:
            state = "other"
    entry["daemon"] = state
    return state


def _seen_line(entry: dict) -> str:
    state = entry.get("daemon")
    if state == "debug":
        return "Kea is still running at DEBUG 55."
    if state == "other":
        return (
            f"Kea's running logger is {entry.get('seen') or 'neither at investigation DEBUG nor at its original setting'}: neither investigation DEBUG "
            "nor what it was before - Jen has left it and keeps checking."
        )
    return "Jen could not read Kea's running log level, so it does not know - it looks again every minute."


def _change(
    server: dict,
    mutate_fn,
    summary: str,
    unsupported: str,
    *,
    refuse_unknown: bool = False,
    allow_restart: bool = True,
    compare: bool = False,
    proved: dict | None = None,
):
    """Step 1: write one mutation to ONE server through apply_change - with a restart folded in when the daemon has no
    `config-reload`. Returns (ChangeSetResult, use_reload, support); with `refuse_unknown` and Kea's API silent nothing is written and the
    result is None. (Turning logging OFF never refuses: DEBUG 55 must come off, so there the restart is the fallback.)

    Passing False for `allow_restart` (v5.68.0-beta.28, Q163): the file is written WITHOUT the restart a daemon that lacks `config-reload` (or whose API is
    silent) would otherwise get folded into the change set. The sweep does it once an entry has had its restore's one restart.

    `compare` (v7.1.0-beta.4, Q214) is turn-on's: on a server whose transport is the API the write is refused, before anything is sent, when the daemon runs a
    configuration its file does not carry (`kea_host.investigation_writer`). THE WRITE STAYS ON THE FILE PATH, by decision: the Kea host restores the FILE and tells
    the daemon to re-read it (INV-001), so the marker and the host's record of what to put back must be in the file before the daemon runs DEBUG 55. A `config-set`
    would have the daemon at DEBUG 55 before the host is armed and before this module's entry is stored - the order I1 and I10 rest on, reversed.

    `proved` (Q291, E20) receives what that comparison proved about the file before it was replaced (`_file_is_back`)."""
    support = _reload_support(server)
    if support == "unknown" and refuse_unknown:
        return None, False, support
    use_reload = support == "yes"
    with _host.investigation_writer(
        compare=compare, proved=proved, **_kw(server)
    ):  # Q164: the one writer that may add and remove the marker; apply_config refuses every other that would remove it. (Q283) It is the writer of ONE daemon's file
        result = _changeset.apply_change(
            _svc(server),
            mutate_fn,
            summary,
            servers=[_srv(server)],
            restart=(not use_reload) and allow_restart,
            code_messages={
                "unsupported": unsupported,
                "marker-invalid": "the investigation-logging marker is unreadable, so nothing was changed",
            },
            transport="file",  # the host's timer restores the FILE (INV-001): the marker's writes stay on the file path, by decision (Q214; docs/ARCHITECTURE.md 3.3)
        )
    if result is not None and result.status == "ok" and _declared_api(server) and not compare:
        result.lines.append(
            (
                "warning",
                f"ℹ️ {_name(server)}: this server's changes go over the API, and logging's own write to its file is not compared with what the daemon runs first "
                "(the deadline must never wait on it) - a change made on the daemon by hand that its file lacked is not carried by the file.",
            )
        )
    return result, use_reload, support


def _declared_api(server: dict) -> bool:
    from jen.services import kea_api_config as _api  # lazy: that module imports this one's neighbors (`kea_host`)

    return (
        _api.declared_transport(_srv(server), **_api._for(_svc(server))) == "api"
    )  # (pure: a setting read, no I/O) (Q283) the write mode of the daemon the session is on


def _reload_to_note(server: dict) -> bool:
    """(Q291, RE) Is a reload of this server's Kea one Jen records: do its changes go over the API? Asked BEFORE the `config-reload` goes out, so that nothing stands between Kea's answer and
    the question. Never raises: the reload itself never waits on the record or fails for it."""
    try:
        return _declared_api(server)
    except Exception as e:
        logger.warning(
            f"investigation_logging: the write mode was not read before a reload, so it is not recorded: {e}"
        )
        return False


def _reload_made(server: dict) -> dict | None:
    """(Q291, RE; E15) The daemon's last commit right after the `config-reload` Kea has just answered 0 (`kea_api_config.reload_made_now`), of which nobody can say that it is that reload; or
    None. Never raises, as `_reload_to_note`."""
    try:
        from jen.services import kea_api_config as _api  # lazy, as in `_declared_api`

        return _api.reload_made_now(_srv(server), _svc(server))
    except Exception as e:
        logger.warning(f"investigation_logging: Kea was not asked which commit the reload was: {e}")
        return None


def _moved_since(server: dict, proved: dict) -> str:
    """(Q291, B1-7) `kea_api_config.moved_since`, the last question before the turn-on's reload; "" for a server whose changes go over SSH (`proved` is then empty)."""
    if not proved:
        return ""
    from jen.services import kea_api_config as _api  # lazy, as in `_declared_api`

    return _api.moved_since(_srv(server), _svc(server), proved)


def _file_is_back(server: dict, proved: dict, outcome: dict) -> dict:
    """(Q291, E20) `outcome`, the answer of a turn-on that did not take, after Jen has recorded that the file it put back is the one the daemon runs, where it is (`kea_api_config.note_the_put_back`).
    Without that record every later change on a Live API server was refused with "the daemon has not loaded that edit" until Kea restarted. Never raises and changes no answer."""
    if proved:
        try:
            from jen.services import kea_api_config as _api  # lazy, as in `_declared_api`

            _api.note_the_put_back(_srv(server), _svc(server), proved)
        except Exception as e:
            logger.warning(f"investigation_logging: the file put back after a failed turn-on was not recorded: {e}")
    return outcome


def _host_reload(reply: dict) -> dict | None:
    """(Q291, RE) Which commit of the daemon the Kea host's own reload was, as its helper (build 28) says it in the answer of `investigation-disarm` or `-status`; None after anything that was
    not a reload, and from a helper that does not say."""
    from jen.services import kea_api_config as _api  # lazy, as in `_declared_api`

    return _api.reload_made(reply.get("commit")) if reply.get("how") == "reload" else None


def _record_daemon_after_reload(server: dict, made: dict | None = None) -> None:
    """(Q216 BF2) A server whose configuration transport is `api` had its FILE written by this module and its daemon told to re-read it: what the daemon runs NOW is recorded as a `kea` row, as the
    change set does after a restart, so the next API read does not capture Jen's own toggle as "changed outside Jen". Best effort, never raises: a daemon that does not answer records nothing.

    (Q291, RE) `made` names the commit of a reload investigation logging caused, as the one who made it read it right after it: Jen for its own `config-reload` (`_reload_made`), the Kea
    host for its own (`_host_reload`, whether Jen asked for it or the host's timer was first). `kea_api_config.note_the_reload` then records that the daemon has read its file, so that the next
    change over the API is not refused for an "edit the daemon has not loaded"; and, only for a reload the Kea host signed, that the commit is the file's, so that a server that shows an
    option with no value takes changes too. Without `made` nothing of the kind is recorded."""
    try:
        from jen.services import kea_api_config as _api

        if _declared_api(server):
            _api.record_daemon_after_file_change(_srv(server), _svc(server), "investigation logging", source="jen")
            if made is not None:
                _api.note_the_reload(_srv(server), _svc(server), made)
    except Exception as e:
        logger.warning(
            f"investigation_logging: the daemon's configuration after the reload was not recorded: {e}"
        )  # (Q217 AB1) a swallowed failure is read at warning, not debug


#: (Q285; the pass on Q284, HS) what `systemctl is-active` says of a unit nobody runs: stopped by a person, or ended by itself
UNIT_STOPPED_STATES = ("inactive", "failed")
#: (Q286, JN) the verb of a restore's restart. `systemctl try-restart` restarts a daemon that runs and starts nothing, however late its operator stops it
RESTORE_RESTART = "try-restart"

#: (Q286, JN) said when the Kea host did not say that the unit runs: nothing is restarted, the restore is not proved, and this is what a person does
NOT_PROVED = (
    "{name}: the logger is back in the file and nothing was restarted: the Kea host did not say that the unit of {daemon} is running ({said}), and a restart "
    "would start a stopped daemon. The restore is not proved. On the Kea host run `systemctl status isc-{daemon}-server` (`{daemon}-server` on the "
    "distribution's own package): if it runs, `sudo systemctl try-restart` it and then press Turn it off; if it is stopped, leave it stopped or start it when "
    "you want it: it reads the restored file.{legacy}"
)
NOT_PROVED_LEGACY = (
    " This host has no helper: under the legacy sudoers line Jen cannot ask about a stopped daemon, and has no try-restart for kea-dhcp4. Install the helper "
    "(Settings → Kea → SSH → Update helper)."
)
#: (Q286, KD) said when the unit is stopped and a process of the daemon runs all the same (helper build 27's `outside_unit`)
#: (Q288, LV) "outside_unit" is any process of the daemon's binary on the host: the helper does not ask which unit it belongs to, so this sentence does not either,
#: and never asks a person to stop a process
RUNS_OUTSIDE_UNIT = (
    "{name}: systemd says the unit of {daemon} is {word}, and a process of {daemon} runs on the Kea host all the same. The logger is back in the file; nothing was "
    "restarted or started, and the session stays open. Jen cannot tell which process it is: this server's daemon started by hand, or a second {daemon} under a unit "
    "or a container of its own. On the Kea host, `ps -o pid,unit,args -C {daemon}` shows which. If it is this server's daemon, restart it the way it was started, "
    "and it reads the restored file; if it is a second one, leave it."
)


def _unit_question(server: dict) -> tuple[str, str, str]:
    """(Q285; the pass on Q284, HS, HQ; Q286, JN, KD) What the Kea host says of the daemon's unit NOW, as (verdict, the unit's word, how it was asked). "running": the unit
    runs (`active`, `reloading`), and a restart may act on it. "stopped": it is `inactive` or `failed` - nothing is started by a log level being put back (INV-028).
    "outside": stopped, and a process of the daemon runs all the same. "unproved": every other word, and no answer: nothing is restarted (until Q286 this went ahead with
    the restart, which starts a stopped unit). The legacy path's `systemctl status` answers ok only for a unit that runs."""
    reply = _host.service_action(_srv(server), _svc(server), "status")
    reply = reply if isinstance(reply, dict) else {}
    via = str(reply.get("via") or "")
    if not reply.get("ok"):
        return "unproved", "", via
    state = str(reply.get("state") or "")
    if via == "legacy" or state in _host.UNIT_RUNS_STATES:
        return "running", state, via
    if state in UNIT_STOPPED_STATES:
        return ("outside" if reply.get("outside_unit") else "stopped"), state, via
    return "unproved", state, via


def _not_restarted(server: dict, verdict: str, word: str, via: str) -> dict:
    """The answer of a daemon step that restarted nothing and proved nothing: `not_restarted` is the sentence, `outside_unit` says the daemon runs beside its unit."""
    name, daemon = _name(server), _unit(_svc(server))
    if verdict == "outside":
        text = RUNS_OUTSIDE_UNIT.format(name=name, word=word, daemon=daemon)
    else:
        said = f'it said "{word}"' if word else "it gave no answer"
        text = NOT_PROVED.format(
            name=name, daemon=daemon, said=said, legacy=NOT_PROVED_LEGACY if via == "legacy" else ""
        )
    return {"ok": False, "mode": "", "lines": [text], "not_restarted": text, "outside_unit": verdict == "outside"}


def _step_left_stopped(unit_state: str, after_restart: bool = False) -> dict:
    """The answer of a daemon step that found the unit stopped: `left_stopped` carries the unit's state for the caller, which ends the session. `after_restart`
    (Q288, LW) is a restart that systemd accepted and the operator stopped before the hold check: the verb was issued, so the words do not say nothing was restarted."""
    said = {"ok": True, "mode": "", "lines": [], "left_stopped": unit_state}
    return {**said, "after_restart": True} if after_restart else said


def _restore_restart(server: dict) -> tuple[dict | None, dict]:
    """THE restart of a restore (Q286, JN): every one this module issues to put a logger back goes through here. The unit is asked first, only a unit that runs is sent
    anything, and what is sent is `try-restart`. Returns (the step's answer, {}) when nothing was restarted, else (None, the host's reply to the restart)."""
    verdict, word, via = _unit_question(server)
    if verdict == "stopped":
        return _step_left_stopped(word), {}
    if verdict != "running":
        return _not_restarted(server, verdict, word, via), {}
    reply = _host.service_action(_srv(server), _svc(server), RESTORE_RESTART)
    if reply.get("not_started"):  # stopped between the question and the verb: the verb did nothing
        word = str(reply.get("state") or "inactive")
        if reply.get("outside_unit"):
            return _not_restarted(server, "outside", word, via), {}
        return _step_left_stopped(word), {}
    # (Q288, LW) systemd took the restart and the unit is `inactive` when `kea_host` asks again: a person's stop (a start Kea refuses ends `failed` or `activating`).
    # The file is restored, so the session is over, as it is for a daemon stopped before the question
    if reply.get("not_held") and reply.get("state") == "inactive" and not reply.get("outside_unit"):
        return _step_left_stopped("inactive", after_restart=True), {}
    return None, reply


def _daemon_step(
    server: dict,
    use_reload: bool,
    *,
    allow_restart: bool,
    verify=None,
    refused_note: str | None = None,
    record: bool = False,
) -> dict:
    """Step 2: make the daemon re-read its file - `config-reload` when the daemon has it, a restart otherwise or when the reload is
    refused. Returns {"ok", "mode": "reload"|"restart"|"", "lines": [...]}.

    `verify` (v5.68.0-beta.23, Q158) is asked before a refused reload becomes a restart: a reply that is not 0 is a refusal, a connection failure
    or a timeout - the last of which Kea may well have APPLIED - so a caller that can LOOK at the daemon says whether it is already where it should
    be (True), and then nothing is restarted.

    `record` (Q291) is a caller's that has just written the file the daemon is about to read (the turn-on): Jen then records that the daemon has read it (`_reload_to_note`)."""
    if use_reload:
        noted = record and _reload_to_note(server)
        reply = _kea.kea_command("config-reload", server=_srv(server), **_kw(server))
        if reply.get("result") == 0:
            _record_daemon_after_reload(server, _reload_made(server) if noted else None)
            return {"ok": True, "mode": "reload", "lines": ["Kea re-read its config without a restart."]}
        refused = reply.get("text") or "refused"
        if verify is not None and verify():
            _record_daemon_after_reload(
                server
            )  # (Q218 D7) the daemon took the file though its reply did not say so: what it runs is recorded as in the other three branches
            return {
                "ok": True,
                "mode": "reload",
                "lines": [
                    f"Kea's API did not confirm the reload ({refused}), but Kea was seen at the right level, so nothing was restarted."
                ],
            }
        if not allow_restart:
            # v5.68.0-beta.22 (Q157): turning logging ON never restarts Kea. A `config-reload` that does not return 0 is a refusal, a connection failure
            # or a timeout - `kea_command` gives all three the same shape - and at this point they cannot be told apart. beta.21 refused when
            # `list-commands` was silent and then restarted over SSH when the NEXT call to the same API failed; the caller puts the file back.
            return {
                "ok": False,
                "mode": "",
                "lines": [
                    refused_note
                    or (
                        f"Kea's API did not confirm the reload ({refused}), so the log level was put back; nothing was restarted - "
                        "check Settings → Kea → Probe."
                    )
                ],
            }
        step, restarted = _restore_restart(server)
        if step is not None:
            return step
        if restarted.get("ok"):
            _record_daemon_after_reload(
                server
            )  # (Q218 BH6 b, AC11) a restart is the daemon taking its file, as a reload is
            return {
                "ok": True,
                "mode": "restart",
                "lines": [f"config-reload was refused ({refused}), so Kea was restarted instead."],
            }
        return {
            "ok": False,
            "mode": "",
            "lines": [
                f"❌ The config was written but Kea did not take it: config-reload was refused ({refused}) and the restart failed "
                f"({restarted.get('detail', 'no detail')}). Check on the Kea host that the daemon runs."
            ],
        }
    step, restarted = _restore_restart(server)
    if step is not None:
        return step
    if restarted.get("ok"):
        _record_daemon_after_reload(server)  # (Q218 BH6 b, AC11)
        return {"ok": True, "mode": "restart", "lines": ["Kea was restarted."]}
    return {
        "ok": False,
        "mode": "",
        "lines": [
            f"❌ Kea did not restart ({restarted.get('detail', 'no detail')}). Check on the Kea host that the daemon runs."
        ],
    }


def _audit(action: str, server_name: str, detail: str) -> None:
    try:
        from jen.models import user as _user

        _user.audit(action, server_name, detail)
    except Exception as e:  # an audit failure must not undo a log level
        logger.debug(f"investigation_logging: audit failed: {e}")


def _name(server: dict) -> str:
    """The server's name; for kea-dhcp6 of it, the name and the daemon (`kea-a (kea-dhcp6)`), so that every line, audit row and index entry of a kea-dhcp6 session says
    which daemon it is about. kea-dhcp4's is the name alone, as it always was."""
    base = server.get("name") or server.get("ssh_host") or f"Server {server.get('id')}"
    return base if _svc(server) == "dhcp4" else f"{base} ({_unit(_svc(server))})"


def _entry_for(server: dict, until: str, by: str = "") -> dict:
    """A fresh index entry. It carries what Jen would need to tell a person how to restore the server by hand if the server is
    ever removed from Jen: its name, its SSH host and its config path."""
    entry = {
        "name": _name(server),
        "until": until,
        "by": by,
        "mode": "",
        "ssh_host": server.get("ssh_host") or "",
        "kea_conf": server.get("kea_conf") or "",
        "file": "debug",
        "daemon": "unknown",
        "pending": None,
    }
    if _svc(server) == "dhcp6":
        # (Q283) `kea_conf` stays the server's own setting (it is what says WHICH Kea host the entry is about, `_entry_matches`); `conf` is the file a person edits
        entry.update(service="dhcp6", conf=_host._conf_path(_srv(server), "dhcp6"))
    return entry


def _put(record: dict, key, entry: dict) -> bool:
    """Index `entry` under the record key `key` (`_key`). True when it was STORED (v5.68.0-beta.23, Q158): turn_on does not ask the daemon on an unstored entry."""
    if record.get("damaged"):
        # v5.68.0-beta.25 (Q160): a damaged record is never written piecemeal - the one write that replaces it is the recovery's, after every server was examined
        logger.error("investigation_logging: refused to write an entry into a damaged record (a programming error)")
        return False
    record["servers"][str(key)] = entry
    return _save(record)


def _drop(record: dict, key) -> bool:
    """Forget the entry under the record key `key`. True when it is gone from the store; False when the write failed - then the entry is still stored, and the next sweep
    observes it again and drops it (the in-memory copy is put back so the rest of this call sees what is stored)."""
    gone = record["servers"].pop(str(key), None)
    if gone is None:
        return True
    if record.get("damaged"):  # never overwrite a damaged value from here (Q160)
        record["servers"][str(key)] = gone
        return False
    if _save(record):
        return True
    record["servers"][str(key)] = gone
    return False


def _revert_file(server: dict, summary: str) -> tuple[bool, list[str]]:
    """Put the file back WITHOUT touching the daemon (it never took the change). (restored, lines)."""
    with _host.investigation_writer(**_kw(server)):  # Q164 (see `_change`)
        result = _changeset.apply_change(
            _svc(server),
            lambda cfg: _edit.clear_investigation_logging(cfg, **_kw(server)),
            summary,
            servers=[_srv(server)],
            restart=False,
            code_messages={},
            transport="file",  # the host's timer restores the FILE (INV-001): the marker's writes stay on the file path, by decision (Q214; docs/ARCHITECTURE.md 3.3)
        )
    _record_daemon_after_reload(
        server
    )  # (Q218 BH6 b, AC11) every branch that writes the file records what the daemon runs afterward, as its three siblings do: the next API read must not capture this write as "changed outside Jen"
    return result.status in ("ok", "nothing"), [text for _kind, text in result.lines]


# ── turn on / off ────────────────────────────────────────────────────────────


def conflict_sentence(existing: dict) -> str:
    """What Jen says about an unresolved investigation session on the Kea host that it did not start (v5.68.0-beta.30, Q167, INV-008)."""
    existing = existing if isinstance(existing, dict) else {}
    if existing.get("unreadable"):
        return (
            "the Kea host has an investigation-session state file it cannot read; Jen will not overwrite it - look at the investigation state file in the helper's directory under /var/lib on that host "
            "(or remove it once you know it is stale)"
        )
    return (
        f"the Kea host reports an unresolved investigation session Jen does not recognize (armed {existing.get('armed_at') or 'at an unknown time'}, until "
        f"{existing.get('until') or 'an unknown time'}); Jen will not overwrite it - it restores itself at its deadline, or run `{HOST_COMMAND}` on that host"
    )


def helper_gate(server: dict, held: dict | None = None) -> str:
    """ "" when the host's helper can arm a self-restore (build `INVESTIGATION_MIN_HELPER_BUILD` or later) and holds no unresolved session that is not `held`'s own, else the sentence that
    refuses turning logging on (v5.68.0-beta.29, Q165; the session check is v5.68.0-beta.30, Q167). Asked BEFORE anything is written: Jen no longer turns on a DEBUG logger that only Jen
    can put back, and it never arms over a record the host holds for something else."""
    # (Q283, D12) kea-dhcp6 needs the build whose investigation ops take `dhcp6` (24); kea-dhcp4 keeps the floor it had
    need = (
        _host.INVESTIGATION_MIN_HELPER_BUILD if _svc(server) == "dhcp4" else _host.investigation_min_build(_svc(server))
    )
    info = _host.helper_build(_srv(server))
    name = _name(server)
    if info.get("code") == "missing":
        return (
            f"The Kea host helper is not installed on {name}: it is what puts the logger back by itself when the time is up. Settings → Kea → SSH → Update helper, "
            "then try again. Nothing was changed."
        )
    if info.get("code") != "ok":
        return (
            f"Jen could not ask the Kea host helper on {name} what build it is ({info.get('detail') or info.get('code')}), and will not turn logging on without it. "
            "Check Settings → Kea → SSH, then try again. Nothing was changed."
        )
    build = info.get("build")
    if (not isinstance(build, int) or build < need) and _svc(server) == "dhcp6":
        return (
            f"The Kea host helper on {_name(_srv(server))} must be build {need} or later to turn investigation logging on for kea-dhcp6 "
            f"(it is build {build if build is not None else 'unknown'}): Settings → Kea → SSH → Update helper, then try again. Nothing was changed."
        )
    if not isinstance(build, int) or build < need:
        return (
            f"The Kea host helper on {name} must be build {need} or later so the host can put the logger back by itself (it is build {build if build is not None else 'unknown'}): "
            "Settings → Kea → SSH → Update helper, then try again. Nothing was changed."
        )
    return host_session_refusal(server, held)


def host_session_refusal(server: dict, held: dict | None = None) -> str:
    """ "" when the Kea host holds no unresolved investigation session that is not `held`'s own, else the sentence that refuses (INV-008: the host's record is authoritative).
    The ONE predicate for "the host has a session": `helper_gate` asks it before a turn-on arms, and the Kea logging card asks it (with no `held`) before it changes the
    logger's output (Q249) - a restore of that session could remove the logger entry, and the new output with it."""
    name = _name(server)
    status = _host.investigation_status(_srv(server), **_kw(server))
    if status.get("code") == "bad-state":
        return f"{name}: {conflict_sentence({'unreadable': True})}. Nothing was changed."
    if status.get("ok") and status.get("armed"):
        own = held is not None and held.get("restore") is not None and status.get("restore") == held.get("restore")
        if not own:
            return f"{name}: {conflict_sentence(status)}. Nothing was changed."
    return ""


def host_log_path(path) -> str:
    """`path` when the Kea host's helper would read it as a log (v5.69.0-beta.1, Q170) - the rule lives in `kea_log_trace.host_log_path` since Q175, beside the one definition of where the log is."""
    return _klt.host_log_path(path)


def kea_log_path(cfg, service: str = "dhcp4") -> str:
    """Where the `kea-dhcp4` (`kea-dhcp6`) logger of `cfg` writes - `kea_log_trace.log_path_for`, the one definition every reader of the daemon's log shares (v5.69.0-beta.6, Q175; the arm's
    own rule since v5.68.0-beta.30, Q167): the file the host reads Kea's own reload lines from."""
    return _klt.log_path_for(cfg) if service == "dhcp4" else _klt.log_path_for(cfg, service)


#: (Q283) what a kea-dhcp6 as the package configures it (its log on stdout, a control socket named without a directory) is told when the Kea host answers that it could
#: not see a restore there (the helper's `no-evidence`): the two settings that give the host its evidence, either of which is enough.
NO_EVIDENCE6 = (
    "the Kea host would have no way to see whether kea-dhcp6 re-read its file, so it will not arm its self-restore and nothing was turned on. Give kea-dhcp6 one of the "
    "two on that host, then try again: a log FILE (an `output-options` entry of its `kea-dhcp6` logger whose `output` is a file under /var/log/kea), or a control "
    "socket with a full path (`control-socket`: `socket-type` unix and a `socket-name` under /run/kea or /var/run/kea)"
)


def _arm_host(server: dict, entry: dict, until: str) -> tuple[bool, list[str], bool, dict | None]:
    """Ask the host to put the logger back at `until` by itself. (armed, lines, state_written, conflict): on success the entry gets `armed` and `host_timer`; a timer that
    is "none" is a refusal (the helper wrote its state but no timer will fire - `state_written` says the caller should disarm it again); `conflict` is the host's own record when it
    refused because it holds an unresolved session this arm does not match (v5.68.0-beta.30, Q167: the host's record is authoritative and was not touched)."""
    restore = entry.get("restore")
    if not isinstance(restore, dict) or _edit.restore_problem(restore):
        return False, ["the marker Jen just wrote carries no restore object to arm the host with"], False, None
    reply = _host.investigation_arm(
        _srv(server),
        until,
        restore,
        {"server_id": str(server.get("id")), "name": _name(server)},
        host_log_path(
            entry.get("log_path")
        ),  # "" when it is not one the helper would read: the helper then finds the file's own logger output, or relies on the socket
        **_kw(server),
    )
    if not reply.get("ok"):
        if reply.get("code") == "armed":
            existing = reply.get("existing") if isinstance(reply.get("existing"), dict) else {}
            return False, [conflict_sentence(existing)], False, existing
        if _svc(server) == "dhcp6" and reply.get("reason") == "no-evidence":
            return False, [NO_EVIDENCE6], False, None
        return (
            False,
            [f"the Kea host could not arm its self-restore: {reply.get('detail') or reply.get('code')}"],
            False,
            None,
        )
    if reply.get("timer") != "systemd":
        why = reply.get("detail") or "no systemd timer could be started"
        return (
            False,
            [
                f"the Kea host cannot restore the log level by itself ({why}), and Jen will not turn on a level only it can put back"
            ],
            True,
            None,
        )
    entry.update(armed=True, host_timer="systemd")
    entry.pop("host_error", None)
    entry.pop("host_conflict", None)
    return True, [], True, None


def _abandon_host_arm(server: dict) -> None:
    """Best effort: the arm wrote the host's state (and perhaps no timer): run its restore now, which finds the file already clean and settles the state."""
    try:
        _host.investigation_disarm(_srv(server), **_kw(server))
    except Exception as e:  # the file was put back already; this only settles the host's own record
        logger.debug(f"investigation_logging: disarm after a refused arm failed: {e}")


def _undo_activation(server: dict, record: dict, why: str) -> dict:
    """Logging was switched on and Jen could not STORE that it had been: take it off again at once through the restore path (which keeps trying
    while the entry cannot be written). {"ok": False, "mode", "lines"}; the caller holds the lock."""
    outcome = _restore(server, record, None, "investigation logging on failed: log level put back")
    return {
        "ok": False,
        "mode": "",
        "lines": [f"❌ {why}, so logging was turned off again."] + outcome["lines"],
        "until": "",
    }


#: v5.68.0-beta.23 (Q158 fixup 4, F3): what a "restored" daemon right after a reload or restart that was ASKED OF A DEBUG FILE means. The daemon that read
#: the file cannot show the original level, so the daemon Kea's API answers for is not the daemon whose file Jen edits over SSH.
CONTRADICTION = (
    "the daemon Kea's API answers for is not running the file Jen wrote (api_url and ssh_host may not be the same Kea)"
)
UNSTORED = "Jen could not record this (its database did not take the write); the ten-minute scan reads Kea's running logger and finishes it."
#: v5.68.0-beta.28 (Q164): what is said when the settings table itself cannot be read (the record's `unavailable` flavor of damaged).
SETTINGS_UNAVAILABLE = "Jen's settings could not be read (its database is unavailable)"


def _still_running(held: dict | None) -> bool:
    """(Q216 AA22) Is `held` - the entry that was stored for this server BEFORE a turn-on began - a session the daemon still runs? Its last observation was `debug`, or `other` with the marker still in the
    file: that observation is the one thing the entry knows, and a failed turn-on's look at the daemon (through an API that may answer for another Kea) does not outrank it."""
    if not held or held.get("removed"):
        return False
    return held.get("daemon") == "debug" or (held.get("daemon") == "other" and held.get("file", "debug") == "debug")


def _did_not_take(
    server, record, key, entry, lines, step_lines, *, contradiction=False, held=None, armed=False
) -> dict:
    """The daemon did not (visibly) take the DEBUG file: put it straight back, WITHOUT a restart - and then LOOK, because a reload whose reply was
    lost may have been applied. Seen restored: the entry is dropped ("not activated"). Seen at DEBUG: kept, the sweep finishes it. Seen at anything
    else: kept and LEFT ALONE. With `contradiction` (a reload or restart that was asked of a DEBUG file and answered "restored") the entry is kept
    whatever the second look says: it names the contradiction. Every write here is checked (F4)."""
    restored, revert_lines = _revert_file(server, "investigation logging on failed: log level put back")
    head = lines + revert_lines + step_lines
    if restored:
        entry.update(file="restored")
        state = observe(server, entry)
        if contradiction:
            entry.update(daemon="other", seen=CONTRADICTION, contradiction=True, pending=None)
            entry.pop("error", None)
            stored = _put(record, key, entry)
            tail = [f"Logging was not activated: {CONTRADICTION}."] + ([] if stored else [UNSTORED])
            return {"ok": False, "mode": "", "lines": head + tail, "until": ""}
        if state == "restored" and _still_running(held):
            # (Q216 AA22, seed 207) the entry under this id is a session whose daemon was seen at DEBUG: the turn-on that did not take does not end it. The stored entry is put back as it was,
            # saying what happened to this attempt; the sweep restores it at its deadline.
            kept = dict(held)
            kept["error"] = "a later turn-on did not take; this session is still on"
            if armed:  # (second pass, row 6) the host was armed for this attempt's later deadline: the record and the host say the same deadline
                kept["until"] = entry["until"]
            stored = _put(record, key, kept)
            return {
                "ok": False,
                "mode": "",
                "lines": head
                + [
                    "Logging was not turned on again; the session that was already on is still kept and Jen restores it at its deadline."
                ]
                + ([] if stored else [UNSTORED]),
                "until": "",
            }
        if state == "restored":
            if _drop(record, key):
                if armed:  # (second pass, row 6) nothing is on: the host's record of the failed attempt would refuse the next turn-on until its deadline - settle it now (best effort)
                    _abandon_host_arm(server)
                return {"ok": False, "mode": "", "lines": head + ["Logging was not activated."], "until": ""}
            _put(record, key, entry)
            return {
                "ok": False,
                "mode": "",
                "lines": head
                + ["Logging was not activated; Jen could not clear its own record, and the next sweep does."],
                "until": "",
            }
        entry.update(pending=None if state == "other" else "reload")
        entry.pop("error", None)
        stored = _put(record, key, entry)
        if state == "debug":
            tail = [
                "Kea applied the change although its API did not confirm it. The file is back and the sweep asks Kea to re-read it within a "
                "minute; the entry stays until Jen has seen Kea back at its original level."
            ]
        else:
            tail = [f"The file is back. {_seen_line(entry)} The entry stays until Jen has seen Kea restored."]
        if not stored:
            tail.append(UNSTORED)
        return {"ok": False, "mode": "", "lines": head + tail, "until": ""}
    note = "❌ The config file still carries the DEBUG marker and could not be put back; Jen keeps trying every minute."
    observe(server, entry)
    entry.update(pending="reload", error=note[:300])
    if contradiction:
        entry.update(daemon="other", seen=CONTRADICTION, contradiction=True)
    stored = _put(record, key, entry)
    return {"ok": False, "mode": "", "lines": head + [note] + ([] if stored else [UNSTORED]), "until": ""}


def _holds_the_logger(turn_on_fn):
    """(Q250) The whole of a turn-on holds the server's logger (`kea_log_trace.hold_log_output`), the hold the Kea logging card's change takes from its first read to its
    last write. A turn-on that arrives while that change is between its write and its proof would arm the Kea host on an output nothing has proven, and the marker it sets
    then refuses the card's put-back: Kea was left at DEBUG writing to a file it could not write. It never waits: a server that is held is refused, with nothing changed.
    Turning logging OFF, the sweep and the host's own restore are never held back by it."""

    @functools.wraps(turn_on_fn)
    def held(server: dict, minutes: int, actor: str = "", service: str = "dhcp4", consent: str = "") -> dict:
        # (Q283) the hold is the SERVER's, for both daemons: two turn-ons on one host never run at once, whichever daemon each is for
        if not _klt.hold_log_output(server):
            return {"ok": False, "mode": "", "lines": [_klt.busy_sentence(_name(server))], "until": ""}
        try:
            said = {} if service == "dhcp4" else {"service": service}
            return turn_on_fn(server, minutes, actor, **said, **({"consent": consent} if consent else {}))
        finally:
            _klt.release_log_output(server)

    return held


def _on_elsewhere(record: dict, server: dict) -> list[str]:
    """(Q283, D10) The names of the entries that are ANOTHER server's: one SERVER at a time per Jen, and a session of the same server's second daemon is not "another
    server". The walk's I20 (`tests/test_investigation_model.py`) is the rule, and its mutation check takes this function away."""
    return [e["name"] for other, e in record["servers"].items() if _parse_key(other)[0] != str(server.get("id"))]


@_holds_the_logger
def turn_on(server: dict, minutes: int, actor: str = "", service: str = "dhcp4", consent: str = "") -> dict:
    """Investigation logging on `server` for `minutes` (one of DURATIONS), through apply_change. Refused while ANOTHER server has
    it on (one at a time per Jen). Returns {"ok", "mode", "lines", "until"}.

    (Q291, E26; INV-016) `consent` is the token of the box a superadmin ticked: the running Kea has what its file does not hold, and the reload ends it. Without the token of exactly that state nothing
    is written, and the answer carries `box` (its sentence, places and token) for the page. With it the audit row names the places.

    (Q283, D10) `service` is the daemon: `dhcp4` or `dhcp6`. One SERVER at a time per Jen, and on that server both daemons may be on, each with its own deadline,
    marker, host record and restore. kea-dhcp6 also needs Jen's IPv6 switch on (D11) and helper build 24 (D12); a Read-only server is refused for either daemon (D13).

    v5.68.0-beta.23 (Q158): the daemon is OBSERVED after the reload (and after a restart) rather than inferred from the reply. A reload whose reply
    was lost HAS been applied, so an unconfirmed reload reverts the file and then LOOKS: seen at its original level, the entry is dropped; seen at
    DEBUG, the entry is kept (file restored, daemon debug, reload owed) and the sweep finishes it; not seen, it is kept as unknown. A daemon seen
    at neither level after a restart or reload did not take it (the file is put back, no second restart), and a daemon seen at its ORIGINAL level
    right after a reload or restart that succeeded is a contradiction, not a refusal: it is not the daemon whose file Jen edited."""
    if not enabled():
        from jen.models import user as _user

        if not _user.settings_ever_loaded():
            # the switch itself could not be read: that is the reason, not "off" (Q164: unavailable is not empty)
            return {
                "ok": False,
                "mode": "",
                "lines": [SETTINGS_UNAVAILABLE + "; investigation logging is refused until they can be read"],
                "until": "",
            }
        return {
            "ok": False,
            "mode": "",
            "lines": [
                "Investigation logging is not switched on (early access in 5.68, off by default): a superadmin turns it on under Settings -> Kea. Nothing was changed."
            ],
            "until": "",
        }
    if minutes not in DURATIONS:
        return {"ok": False, "mode": "", "lines": [f"Choose {', '.join(map(str, DURATIONS))} minutes."], "until": ""}
    if service not in SERVICES:
        return {"ok": False, "mode": "", "lines": ["Choose kea-dhcp4 or kea-dhcp6."], "until": ""}
    if service == "dhcp6" and not _ipv6_on():
        return {"ok": False, "mode": "", "lines": [IPV6_OFF], "until": ""}
    server = _for_daemon(server, service)
    name = _name(server)
    key = _key_of(server)
    # v5.68.0-beta.28 (Q164, item 3): the whole of turn-on holds `identity_lock` (inside this module's `_lock`; the order everywhere is `_lock` ->
    # `identity_lock` -> the config writer's locks). A Settings save that passed the identity check and was about to write cannot commit between "no entry"
    # and this entry being recorded: the save waits, then the guard sees the entry and refuses. The cost is that a save of ANY config key waits for a running
    # turn-on (seconds: its SSH round trips).
    with _lock, _config.identity_lock:
        record = _record()
        if record.get("damaged"):
            return {
                "ok": False,
                "mode": "",
                "lines": [
                    SETTINGS_UNAVAILABLE + "; investigation logging is refused until they can be read"
                    if record.get("unavailable")
                    else "Jen's record of investigation logging cannot be read; see Health → No DEBUG logging left on"
                ],
                "until": "",
            }
        current = next((s for s in (extensions.KEA_SERVERS or []) if str(s.get("id")) == str(server.get("id"))), None)
        if current is None or _config.normalized_identity(current) != _config.normalized_identity(server):
            # the other ordering of the same race: a save that held the lock first changed where this server is reached, and `server` is what the page read
            # BEFORE it - turning logging on against it would edit one Kea's file and record another. Nothing is written.
            return {
                "ok": False,
                "mode": "",
                "lines": [
                    f"The connection settings of {name} changed while this was starting (or the server was removed): nothing was changed - "
                    "open Servers again and retry."
                ],
                "until": "",
            }
        if _read_only(server):
            return {"ok": False, "mode": "", "lines": [READ_ONLY.format(name=_name(_srv(server)))], "until": ""}
        others = _on_elsewhere(record, server)
        if others:
            return {
                "ok": False,
                "mode": "",
                "lines": [
                    f"Investigation logging is already on for {', '.join(others)}; turn that off first (one server at a time)."
                ],
                "until": "",
            }
        held = record["servers"].get(key)
        if held is not None and not _entry_matches(held, server):
            # (v5.68.0-beta.28, Q163) writing a fresh entry under this id would REPLACE the one for the Kea that is still at DEBUG
            return {"ok": False, "mode": "", "lines": [_other_kea_sentence(held, server)], "until": ""}
        if held is not None and (
            held.get("contradiction") or held.get("marker_invalid") or held.get("file", "debug") == "restored"
        ):
            # (v5.68.0-beta.28, Q163, seed 486) an unfinished restore - or one whose evidence is contradictory or whose marker is damaged - is not replaced by a
            # fresh entry: the fresh one would be judged by the same unreliable observation, found "restored" and dropped while the Kea is still at DEBUG
            return {
                "ok": False,
                "mode": "",
                "lines": [
                    f"The earlier investigation logging on {name} is not finished (Health → No DEBUG logging left on says what is left): finish it - Turn it off, or "
                    "restore it by hand and press Forget - before turning it on again."
                ],
                "until": "",
            }
        gate = helper_gate(server, held)
        if gate:
            return {"ok": False, "mode": "", "lines": [gate], "until": ""}
        until = _iso(_now() + timedelta(minutes=minutes))
        running_until = _edit._parse_until(held.get("until")) if held is not None else None
        if running_until is not None and running_until > _edit._parse_until(until):
            # (v5.68.0-beta.30, Q167, found by the walk) a session is only ever EXTENDED: the host's record does not accept an earlier deadline (INV-008), and an attempt that got as far as
            # the arm would have had to put the whole session back. Turn it off first to shorten it.
            return {
                "ok": False,
                "mode": "",
                "lines": [
                    f"Investigation logging is already on for {name} until {_iso(running_until)}, later than {minutes} minutes from now: a running session is only extended. "
                    "Turn it off first to end it sooner. Nothing was changed."
                ],
                "until": "",
            }
        captured: dict = {}
        # (Q291, E20) what the write mode's own question proved about the file, before it was replaced; (E26) and the box that question was answered with
        proved: dict = {"consent": consent} if consent else {}

        def mutate(cfg):
            new_cfg, code = _edit.set_investigation_logging(cfg, until, **_kw(server))
            marker = _edit.investigation_marker(new_cfg, **_kw(server)) if code == "ok" else None
            if marker is not None:  # what the logger WAS: the daemon is later judged "restored" against it
                captured["restore"] = marker.get("restore")
                captured["log_path"] = kea_log_path(cfg, **_kw(server))
            return new_cfg, code

        result, use_reload, _support = _change(
            server,
            mutate,
            f"investigation logging on for {minutes} min",
            f"this config has no {_SECTION[_svc(server)]} section to log from",
            refuse_unknown=True,
            compare=True,
            proved=proved,
        )
        if result is None:
            # Kea's API did not answer: turning ON must never become a restart of a production daemon. Nothing was written.
            return {
                "ok": False,
                "mode": "",
                "lines": [
                    f"{_unreachable_note(server)}, and Jen will not turn logging on by restarting Kea. "
                    "Check Settings → Kea → Probe, then try again."
                ],
                "until": "",
            }
        lines = [text for _kind, text in result.lines]
        entry = _entry_for(server, until, actor)
        if captured.get("restore") is not None:
            entry["restore"] = captured["restore"]
        entry["log_path"] = captured.get("log_path") or ""

        if result.status == "rollback_failed":
            # the change set could not put the file back after a failed restart: the file may carry the marker and the daemon is
            # in an unknown state - take responsibility for it rather than forgetting it
            entry.update(daemon="unknown", pending="restart", error=(lines[-1] if lines else "rollback failed")[:300])
            if not _put(record, key, entry):
                lines.append(
                    "❌ Jen could not record this either: the next ten-minute scan finds the marker in the file."
                )
            return {"ok": False, "mode": "", "lines": lines, "until": ""}
        if result.status != "ok":
            return {"ok": False, "mode": "", "lines": lines, "until": "", **_the_box(proved, lines)}
        if "ended" in proved:
            # the decision is on record before the daemon is asked to read the file, whatever becomes of the turn-on after this
            _audit("INVESTIGATION_LOGGING_ENDS", name, _ended_words(proved["ended"]))

        # (v5.68.0-beta.29, Q165) the file carries DEBUG 55: before the daemon is asked to read it - and before anything else can fail - the HOST is asked to put it
        # back by itself. If it will not, the file is reverted and nothing is on (a daemon already restarted onto the file by the change set is looked at, as ever).
        armed, arm_lines, written, _conflict = _arm_host(server, entry, until)
        if not armed:
            if written:
                _abandon_host_arm(server)
            return _file_is_back(server, proved, _did_not_take(server, record, key, entry, lines, arm_lines, held=held))

        if not use_reload:  # the change set restarted the daemon: file and daemon moved together - and the daemon is looked at, not assumed
            entry["restarted"] = True
            state = observe(server, entry, wait_s=OBSERVE_AFTER_RESTART_S)
            if state in ("restored", "other"):
                # the restart SUCCEEDED, so a daemon at its original level is not a refusal (F3: it is not the daemon whose file was edited), and a
                # daemon at some third level did not take the file either (F2): put the file back, restart nothing again, look again
                shown = entry.get("seen") or "not at DEBUG"
                step_lines = [
                    "Kea was restarted, but its running logger is "
                    + (
                        f"{shown}, the level it had before"
                        if state == "restored"
                        else f"{shown}, neither DEBUG nor what it was before"
                    )
                    + " - the change did not take."
                ]
                return _did_not_take(
                    server,
                    record,
                    key,
                    entry,
                    lines,
                    step_lines,
                    contradiction=(state == "restored"),
                    held=held,
                    armed=True,
                )
            entry.update(pending=None if state == "debug" else "reload", mode="restart")
            if not _put(record, key, entry):
                return _undo_activation(server, record, "Jen could not record that logging is on")
            _audit("INVESTIGATION_LOGGING_ON", name, f"DEBUG 55 until {until} (restart)")
            tail = [] if state == "debug" else [_seen_line(entry)]
            return {
                "ok": True,
                "mode": "restart",
                "lines": lines + ["Kea has no config-reload here, so it was restarted."] + tail,
                "until": until,
            }

        # The file now carries DEBUG 55: Jen is responsible for it from this moment, so the entry is saved BEFORE the daemon is asked - and when it
        # cannot be saved the daemon is NOT asked (a DEBUG daemon with no stored entry is exactly what this module exists to prevent).
        entry.update(daemon="unknown", pending="reload")
        if not _put(record, key, entry):
            restored, revert_lines = _revert_file(server, "investigation logging on failed: Jen could not record it")
            _abandon_host_arm(server)  # (Q288, ME) left armed, the host refuses every Turn on until the deadline
            _file_is_back(server, proved, {})
            note = ["Jen could not record this (its database did not take the write), so nothing was activated."]
            if not restored and _file_carries_marker(server) is False:
                note.append(
                    "Jen could not put the config file back itself; the Kea host did, and the DEBUG marker is gone."
                )
            elif not restored:
                note.append(
                    "❌ The config file still carries the DEBUG marker and could not be put back; the ten-minute scan finds the marker and "
                    "the sweep puts it back when it is due."
                )
            return {"ok": False, "mode": "", "lines": lines + revert_lines + note, "until": ""}
        moved = _moved_since(server, proved)
        if moved:
            step = {"ok": False, "mode": "", "lines": [moved]}
        else:
            step = _daemon_step(server, use_reload=True, allow_restart=False, record=True)
        if step["ok"]:
            state = observe(server, entry)
            if state == "debug":
                entry.update(pending=None, mode=step["mode"])
                entry.pop("error", None)
                if not _put(record, key, entry):
                    return _undo_activation(server, record, "Jen could not record that logging is on")
                _audit("INVESTIGATION_LOGGING_ON", name, f"DEBUG 55 until {until} ({step['mode']})")
                return {"ok": True, "mode": step["mode"], "lines": lines + step["lines"], "until": until}
            if state == "unknown":
                # Kea said it reloaded; its API then did not answer a config-get. The reload was confirmed, the level was not READ BACK
                entry.update(pending=None, mode=step["mode"])
                if not _put(record, key, entry):
                    logger.warning("investigation_logging: the unconfirmed-on entry for %s could not be stored", name)
                _audit(
                    "INVESTIGATION_LOGGING_ON",
                    name,
                    f"DEBUG 55 until {until} ({step['mode']}; the running level was not read back)",
                )
                return {
                    "ok": True,
                    "mode": step["mode"],
                    "lines": lines
                    + step["lines"]
                    + [
                        "Jen could not read Kea's running log level back to confirm it; the entry stays and the sweep looks again."
                    ],
                    "until": until,
                }
            # the reload SUCCEEDED and the daemon shows something else: at its original level that is a contradiction, at a third level it did not take
            shown = entry.get("seen") or "not at DEBUG"
            step = {
                "ok": False,
                "mode": "",
                "lines": [f"Kea said it reloaded, but its running logger is {shown} - the change did not take."],
            }
            return _did_not_take(
                server,
                record,
                key,
                entry,
                lines,
                step["lines"],
                contradiction=(state == "restored"),
                held=held,
                armed=True,
            )
        # The daemon did not (visibly) take it: put the file straight back, WITHOUT a restart - and then look
        return _file_is_back(
            server,
            proved,
            _did_not_take(server, record, key, entry, lines, step["lines"], held=held, armed=True),
        )


#: (Q291, E26) the session's key for the box of the last turn-on that was declined for what only the running Kea has; the next page with the buttons shows it once
ENDS_BOX = "investigation_ends_box"


def _the_box(proved: dict, lines: list) -> dict:
    """(Q291, E26) `{"box": ...}` of a turn-on that was declined for what only the running Kea has, or {}. A box that was ticked for another state says so in `lines`."""
    from jen.services import kea_api_config as _api  # lazy, as in `_declared_api`

    if not proved.get("asks"):
        return {}
    if proved.get("consent"):
        lines.append(_api.ENDS_STALE + ".")
    return {"box": _api.ends_box(proved["asks"], _api.TURNING_ON)}


def _ended_words(places: list) -> str:
    from jen.services import kea_api_config as _api  # lazy, as in `_declared_api`

    return _api.ends_audit(places)


#: (Q283, D11) turning kea-dhcp6's logging ON with Jen's IPv6 switch off. Only turning ON asks: a kea-dhcp6 session that exists is shown, turned off and restored whatever the switch says.
IPV6_OFF = (
    "Investigation logging for kea-dhcp6 needs IPv6 switched on in Jen (Settings → Kea → Kea6 Control Plane). Nothing was changed. "
    "A kea-dhcp6 session that is already on is still shown, and is still put back at its deadline."
)
#: (Q283, D13) a Read-only server takes no write of Jen's, for either daemon - and turning logging on is a write of the daemon's file.
READ_ONLY = "{name} is Read-only in Jen (Settings → Kea → Write mode), and turning investigation logging on writes the daemon's configuration file. Nothing was changed."


def _read_only(server: dict) -> bool:
    from jen.services import kea_api_config as _api  # lazy, as in `_declared_api`

    return bool(_api.server_is_read_only(_srv(server)))  # (pure: a setting read, no I/O)


OBSERVE_AFTER_HUP_S = 6  # a SIGHUP is not acknowledged: look this long for the daemon to show the restored level before calling it still at DEBUG


def _settled(server: dict, entry: dict, seconds: float) -> str:
    """`observe`, repeated once a second while the daemon still shows DEBUG for up to `seconds` - the host's SIGHUP is asynchronous."""
    state = observe(server, entry)
    waited = 0.0
    while state == "debug" and waited < seconds:
        _sleep(1.0)
        waited += 1.0
        state = observe(server, entry)
    return state


#: (Q284, M3; helper build 25) The host's evidence for a restore that told no daemon anything: none was running. Beside `how: "nothing"` only.
HOST_NOT_RUNNING = "not-running"
LEFT_STOPPED = "The Kea host put the logger back in the file; the daemon was not running and was left stopped."
#: (Q285, HS) the same end reached by Jen's own path: the file is restored (by Jen now, or by the host before) and Jen's restart was not issued
LEFT_STOPPED_BY_JEN = (
    "The logger is back in the file; the daemon was not running and was left stopped, so nothing was restarted."
)
#: (Q288, LW) stopped after Jen's own restart was accepted: the verb was issued, and nothing starts the daemon again
STOPPED_AFTER_RESTART = "The logger is back in the file and Kea was restarted; the daemon was then stopped and was left stopped. It reads the restored file when it is started."
UNIT_HAD_FAILED = " Its unit had failed."


def _left_stopped_sentence(unit_state, by_jen: bool = False, after_restart: bool = False) -> str:
    if after_restart:
        return STOPPED_AFTER_RESTART
    return (LEFT_STOPPED_BY_JEN if by_jen else LEFT_STOPPED) + (UNIT_HAD_FAILED if unit_state == "failed" else "")


def _host_left_stopped(server: dict, entry: dict, reply: dict) -> str | None:
    """Did the Kea host close THIS session over a daemon that was not running (helper build 25: the file restored, no signal sent, nothing started)? The unit's
    state as systemd named it ("inactive", "failed"; "" when the host did not say), or None when it did not. Two answers say so: the disarm that did it now carries
    the evidence itself, and a disarm that answers "already restored" (the host's timer did it at the deadline) is followed by ONE read of the host's record.
    A record whose deadline is not the entry's (found by the walk, seed 480: an extension the database did not record) still says no daemon is running; it closes
    the entry only when the FILE, read now, carries no marker - else Jen's own path goes on, as it always did."""
    if reply.get("evidence") == HOST_NOT_RUNNING:
        return str(reply.get("unit_state") or "")
    if reply.get("how") == "nothing" and not reply.get("restored") and reply.get("detail") == "already restored":
        status = _host.investigation_status(_srv(server), **_kw(server))
        due = _edit._parse_until(entry.get("until"))
        closed = status.get("ok") and status.get("restored_at") and status.get("evidence") == HOST_NOT_RUNNING
        mine = due is not None and _edit._parse_until(status.get("until") or "") == due
        if closed and (mine or _file_carries_marker(server) is False):
            return str(status.get("unit_state") or "")
    return None


def _finish_left_stopped(
    record: dict, key: str, entry: dict, unit_state: str, by_jen: bool = False, after_restart: bool = False
) -> dict:
    """(Q284, M3) The host restored the FILE and found no daemon to tell: the session is over. The entry is dropped and NOTHING is asked of the daemon - no
    `config-get`, no reload, no restart, no `service` op: a daemon its operator stopped is not started by a log level being put back, and when it is started it
    reads the restored file. (Until Q284 the unanswered `config-get` kept the entry, and the next sweep restarted - that is, STARTED - the daemon.)"""
    lines = [_left_stopped_sentence(unit_state, by_jen, after_restart)]
    if not _drop(record, key):
        lines.append(
            "Jen could not clear its own record of this (its database did not take the write); the next sweep does."
        )
    return {"ok": True, "mode": "nothing", "lines": lines, "left_stopped": True}


def _restore_via_host(server: dict, record: dict, key: str, entry: dict):
    """(v5.68.0-beta.29, Q165) An entry the host holds a restore for is restored by the HOST: `investigation-disarm` runs the same routine its timer runs (the file
    from its own state, `-t`, the SIGHUP). Returns the outcome dict of the whole restore when the host did it, or - when it could not - the list of lines saying
    what it answered, and the caller goes on with Jen's own file-writing path (an old helper, a host that is not reachable over SSH, a `-t` the host refused)."""
    reply = _host.investigation_disarm(_srv(server), **_kw(server))
    if not reply.get("ok"):
        text = f"the Kea host could not restore the log level itself ({reply.get('detail') or reply.get('code')}); Jen tries it from here."
        entry["host_error"] = text[:300]
        return [text]
    stopped = _host_left_stopped(server, entry, reply)
    if stopped is not None:
        return _finish_left_stopped(record, key, entry, stopped)
    if reply.get("how") == "nothing" and not reply.get("restored"):
        # (v5.69.0-beta.1, Q170) "not armed" is an OK answer and not a restore: the host holds no session - its state file was removed by hand after the deadline, say - and the
        # file may still carry DEBUG 55. Reading it as "the host already put the logger back" recorded a restore nobody had made; Jen's own path is the one that finishes it.
        text = (
            f"the Kea host holds no session to restore ({reply.get('detail') or 'not armed'}); Jen tries it from here."
        )
        entry["host_error"] = text[:300]
        return [text]
    how = reply.get("how") or "reload"
    entry.pop("error", None)
    entry.pop("host_error", None)
    entry.update(file="restored", pending="reload", armed=False, host_restored_at=_iso(_now()))
    if how == "restart":
        entry["restarted"] = True
        entry["restore_restarted"] = True
    if not _put(record, key, entry):
        logger.warning("investigation_logging: the host-restored entry for %s could not be stored", _name(server))
    state = _settled(server, entry, OBSERVE_AFTER_HUP_S if how != "nothing" else 0.0)
    # (second pass, row 2) what the daemon runs after the host's restore, so the next read does not call Jen's own turn-off a change made outside Jen. (Q291, RE) Where the host RELOADED
    # Kea for it, the commit the host read right after its reload goes with it (`kea_api_config.note_the_reload` then asks whether that is still the daemon's last)
    _record_daemon_after_reload(server, _host_reload(reply))
    said = {
        "reload": "The Kea host put the logger back and told Kea to re-read its config.",
        "restart": "The Kea host put the logger back and restarted Kea.",
    }.get(how, "The Kea host had already put the logger back.")
    if how == "reload" and reply.get("signalled") is False:
        said = "The Kea host put the logger back and found Kea already running the restored file."
    if state == "debug":
        # the host answered ok and the daemon still shows DEBUG: Jen's bounded reload and restart finish it, as they always did
        return _daemon_phase(server, record, entry, [said], fresh=True)
    return _finish(server, record, entry, state, how if how in ("reload", "restart") else "nothing", [said])


def _restore(server: dict, record: dict, now: datetime | None, summary: str) -> dict:
    """Put `server`'s logger back (see `_restore_core`). When the HOST could not do it and Jen's own file-writing path did, the host's record is still unresolved and would block the next
    session until its deadline: ask it once more, best effort, so a clean file and a verified reload resolve it (v5.68.0-beta.30, Q167)."""
    held = record["servers"].get(_key_of(server))
    was_armed = bool(held and held.get("armed"))
    outcome = _restore_core(server, record, now, summary)
    if outcome.get("ok") and was_armed and not outcome.get("hosted"):
        _abandon_host_arm(server)
    return outcome


def _restore_core(server: dict, record: dict, now: datetime | None, summary: str) -> dict:
    """Put `server`'s logger back and make the daemon take it. `now=None` restores unconditionally (the button); a datetime
    restores only what is due (the sweep). The entry is dropped only when the file is restored AND the daemon was SEEN restored (v5.68.0-beta.23,
    Q158): every reload and restart is followed by a `config-get`, and a daemon Jen could not see, or saw at anything else, keeps the entry pending.

    Fixup 4 (F1): the daemon step is BOUNDED. A daemon seen at neither level ("other") after the file is restored is LEFT ALONE - no reload, no restart,
    Health fails with the by-hand text. A daemon seen at DEBUG gets `RELOAD_TRIES` reloads and then ONE restart per entry, and then nothing: the
    prose has always said "Jen keeps trying every minute" and the code did, for ever, restarting a production daemon a minute.
    Returns {"ok", "mode", "lines"}; caller holds the lock."""
    key = _key_of(server)
    entry = record["servers"].get(key)
    host_lines: list[str] = []
    if entry is not None and entry.get("armed"):
        done = _restore_via_host(server, record, key, entry)
        if isinstance(done, dict):
            done["hosted"] = True
            return done
        host_lines = done  # the host could not: what it said, and Jen's own path below carries on
    captured: dict = {}

    def mutate(cfg):
        marker = _edit.investigation_marker(cfg, **_kw(server))
        if marker is not None and not _edit.restore_problem(marker.get("restore")):
            captured["restore"] = marker["restore"]
        if _edit.validate_investigation_marker(cfg, **_kw(server)):
            captured["raw_marker"] = _raw_marker_text(cfg, _svc(server))
        return _edit.clear_investigation_logging(cfg, now=now, **_kw(server))

    # v5.68.0-beta.28 (Q163, found by the walk): a daemon with no `config-reload` (or one whose API is silent) is restored by ONE restart per entry, whether or not it
    # worked, so that the sweep does not restart a production daemon whose unit will not start every minute. A person pressing Turn off is the person's own act.
    # (Q286, JN) the write never carries that restart inside the change set any more (its verb was `restart`, which starts a stopped unit, and its rollback wrote DEBUG
    # back): the file is written, and the restart is `_restore_restart`'s
    allow_restart = now is None or not (entry and entry.get("restore_restarted"))
    result, use_reload, support = _change(server, mutate, summary, "", allow_restart=False)
    lines = host_lines + [text for _kind, text in result.lines]
    if result.status == "aborted" and result.last_code == "marker-invalid":
        # v5.68.0-beta.13 (Q148): the marker's restore object is missing or malformed. Nothing was written (the change set aborted before
        # any write), the entry is KEPT so the Health row and the Servers page keep saying so, and a person is told how to finish it.
        entry = entry or _entry_for(server, _iso(now or _now()))
        text = marker_invalid_text(server, entry)
        entry.update(marker_invalid=True, error=text[:900])
        if captured.get("raw_marker") and "damaged_marker" not in entry:
            entry["damaged_marker"] = captured[
                "raw_marker"
            ]  # (Q167) the Kea-file guard lets this very text through and nothing else
        _put(record, key, entry)
        return {"ok": False, "mode": "", "lines": [f"❌ {text}"]}
    fresh = False
    if result.status == "ok":
        entry = entry or _entry_for(server, _iso(now or _now()))
        if captured.get("restore") is not None and entry.get("restore") is None:
            entry["restore"] = captured["restore"]
        # the file is clean, the daemon not yet looked at: say so in the index before the daemon is asked
        entry.pop("error", None)
        entry.update(file="restored", pending="reload")
        _put(record, key, entry)
        if not use_reload and allow_restart:
            step = _daemon_step(server, use_reload=False, allow_restart=True)
            if step.get("left_stopped") is not None:
                done = _finish_left_stopped(
                    record,
                    key,
                    entry,
                    step["left_stopped"],
                    by_jen=True,
                    after_restart=step.get("after_restart", False),
                )
                done["lines"] = lines + done["lines"]
                return done
            if step.get("not_restarted"):
                return _keep_not_restarted(record, key, entry, lines, step)
            _restart_was_sent(entry)
            if not step["ok"]:
                entry.update(pending="restart", error=step["lines"][-1][:300])
                _put(record, key, entry)
                return {"ok": False, "mode": "", "lines": lines + step["lines"]}
            entry["pending"] = None
            state = observe(server, entry, wait_s=OBSERVE_AFTER_RESTART_S)
            why = (
                f"{_unreachable_note(server)}, so Kea was restarted to take the restore (DEBUG 55 has to come off)."
                if support == "unknown"
                else "Kea has no config-reload here, so it was restarted."
            )
            return _finish(server, record, entry, state, "restart", lines + [why])
        fresh = True
    elif result.status == "nothing":
        # no marker in the file: nothing to write. The daemon may still be at DEBUG - the very case a forgotten reload leaves - so LOOK before acting.
        if entry is None:
            return {"ok": True, "mode": "nothing", "lines": lines}
        entry.pop("error", None)
        entry.update(file="restored")
        if entry.get("contradiction"):
            # fixup 5 (F10): the daemon this entry's API answers for is NOT the one whose file was edited, so what it shows - the captured original level
            # - proves nothing about the box SSH restarted on the DEBUG file. No observation is believed here: only Forget (after a look) ends it
            return _left_alone(record, key, entry, lines)
        before = entry.get("daemon")
        state = observe(server, entry)
        if state == "restored":
            return _finish(server, record, entry, state, "nothing", lines)
        if state == "other":
            # neither investigation DEBUG nor what it was: a hand edit, another tool, or the API answering for a different Kea. Jen has nothing to
            # put back and a reload or restart would not be the fix: it is left alone, said so, and a person decides (Forget, after a look)
            return _left_alone(record, key, entry, lines)
        if state == "unknown" and before != "debug" and now is not None and not entry.get("not_restarted"):
            # Kea's API did not answer and the daemon was NOT last seen at DEBUG: the sweep does not reload or restart on a guess (a restart every
            # minute of a daemon Jen cannot see is not a fix). One that was last SEEN at DEBUG, or a person pressing Turn off, goes on to the
            # documented fallback below - and the observation after it moves `daemon` off "debug", so that happens once.
            entry["pending"] = entry.get("pending") or "reload"
            _put(record, key, entry)
            return {"ok": False, "mode": "", "lines": lines + [_seen_line(entry)]}
        entry["pending"] = entry.get("pending") or "reload"
        _put(record, key, entry)
    else:
        if entry is not None:
            entry["error"] = (lines[-1] if lines else "restore failed")[:300]
            _put(record, key, entry)
        return {"ok": False, "mode": "", "lines": lines}
    return _daemon_phase(server, record, entry, lines, fresh=fresh)


def _daemon_phase(server: dict, record: dict, entry: dict, lines: list[str], *, fresh: bool) -> dict:
    """The daemon step of a restore, bounded (F1): up to RELOAD_TRIES reloads, then ONE restart per entry, then nothing. `fresh` is the call that
    wrote the file back: a reload Kea refuses may fall back to the restart at once (the documented behavior of Turn off and the expiry), once."""
    key = _key_of(server)
    tries = int(entry.get("reload_tries") or 0)
    # (Q286) the RESTORE's one restart. A turn-on's restart (`restarted`) is not it: a daemon with no `config-reload` is restarted once to turn on and once to restore
    restarted = bool(entry.get("restore_restarted"))
    reload_now = _reload_support(server)
    can_reload = entry.get("pending") != "restart" and reload_now == "yes"
    if can_reload and tries < RELOAD_TRIES:
        entry["reload_tries"] = tries + 1
        step = _daemon_step(
            server,
            use_reload=True,
            allow_restart=fresh and not restarted,
            verify=lambda: observe(server, entry) == "restored",
            refused_note=f"Kea's API did not confirm the reload (try {tries + 1} of {RELOAD_TRIES}); Jen looks at the daemon and tries again.",
        )
    elif not restarted:
        step = _daemon_step(server, use_reload=False, allow_restart=True)
        if step.get("left_stopped") is None and not step.get("not_restarted"):
            _restart_was_sent(
                entry
            )  # one restart per entry, whether or not it worked: a failing unit is not restarted every minute either
    else:
        entry["pending"] = None
        _put(record, key, entry)
        return {"ok": False, "mode": "", "lines": lines + [hand_text(_row(key, entry, _now()))]}
    if step.get("left_stopped") is not None:
        # (Q285, HS) the file is restored and the unit does not run: the session is over and nothing was started
        done = _finish_left_stopped(
            record, key, entry, step["left_stopped"], by_jen=True, after_restart=step.get("after_restart", False)
        )
        done["lines"] = lines + done["lines"]
        return done
    if step.get("not_restarted"):
        return _keep_not_restarted(record, key, entry, lines, step)
    entry.pop("not_restarted", None)
    entry.pop("outside_unit", None)
    if step["mode"] == "restart":
        _restart_was_sent(entry)
    state = observe(server, entry, wait_s=OBSERVE_AFTER_RESTART_S if step["mode"] == "restart" else 0.0)
    why = (
        [f"{_unreachable_note(server)}, so Kea was restarted to take the restore (DEBUG 55 has to come off)."]
        if reload_now == "unknown" and step["mode"] == "restart"
        else []
    )
    if step["ok"]:
        return _finish(server, record, entry, state, step["mode"], lines + step["lines"] + why)
    entry.update(
        pending="reload" if reload_now == "yes" else "restart",
        error=step["lines"][-1][:300],
    )
    _put(record, key, entry)
    return {"ok": False, "mode": "", "lines": lines + step["lines"]}


def _restart_was_sent(entry: dict) -> None:
    """The entry's one restore restart is spent, and what an earlier try said about restarting nothing no longer holds."""
    entry.update(restarted=True, restore_restarted=True)
    entry.pop("not_restarted", None)
    entry.pop("outside_unit", None)


def _keep_not_restarted(record: dict, key: str, entry: dict, lines: list[str], step: dict) -> dict:
    """(Q286, JN, KD) Nothing was restarted and nothing is proved: the file is restored, the entry is kept with the sentence (Health shows it) and the restart stays
    unspent. The sweep asks the unit again every minute; a question is all it costs."""
    entry.pop("error", None)
    said = step["not_restarted"] + _forget_hint(
        entry
    )  # (Q288, LW) the way out is part of the sentence: Turn off, the Servers page and Health
    entry.update(not_restarted=said, outside_unit=bool(step.get("outside_unit")))
    entry["pending"] = entry.get("pending") or "reload"
    if not _put(record, key, entry):
        logger.warning("investigation_logging: the entry for %s could not be stored", entry.get("name"))
    return {"ok": False, "mode": "", "lines": lines + step["lines"][:-1] + [said]}


def _left_alone(record: dict, key: str, entry: dict, lines: list[str]) -> dict:
    """The daemon is seen at neither level after the file was restored: nothing is reloaded or restarted, the entry is kept (so Health says so and a
    person can Forget it after a look), and the lines say what to check."""
    entry["pending"] = None
    if not _put(record, key, entry):
        logger.warning("investigation_logging: the left-alone entry %s could not be stored", key)
    if entry.get("contradiction"):
        return {"ok": False, "mode": "", "lines": lines + [hand_text(_row(key, entry, _now()))]}
    return {"ok": False, "mode": "", "lines": lines + [_seen_line(entry), by_hand_running(entry)]}


def _finish(server: dict, record: dict, entry: dict, state: str, mode: str, lines: list[str]) -> dict:
    """The daemon step is over and the daemon has been looked at. Seen restored: the entry is dropped (and if the record cannot be cleared the
    next sweep drops it - the restore itself is done). Anything else keeps the entry and says what was seen; a daemon seen at neither level is left
    alone (nothing is owed), at DEBUG or unseen the step is still owed."""
    key = _key_of(server)
    if entry.get("contradiction"):
        return _left_alone(record, key, entry, lines)  # never dropped on an observation (fixup 5, F10)
    if state == "restored":
        if not _drop(record, key):
            entry["pending"] = None
            return {
                "ok": True,
                "mode": mode,
                "lines": lines
                + [
                    "Jen could not clear its own record of this (its database did not take the write); the next sweep does."
                ],
            }
        return {"ok": True, "mode": mode, "lines": lines}
    entry["pending"] = None if state == "other" else (entry.get("pending") or "reload")
    if not _put(record, key, entry):
        logger.warning("investigation_logging: the entry for %s could not be stored after the daemon step", key)
    extra = [by_hand_running(entry)] if state == "other" else []
    return {"ok": False, "mode": "", "lines": lines + [_seen_line(entry)] + extra}


def turn_off(server: dict, actor: str = "", reason: str = "investigation logging off", service: str = "dhcp4") -> dict:
    """Put `server`'s logger back now. Returns {"ok", "mode", "lines"}; the index entry is dropped only when the file AND the daemon
    are restored, so a restore the daemon did not take is retried by the sweep.

    (Q283) `service` is the daemon whose logger is put back; the session of the server's second daemon, if it has one, is not read, written or restored by this.
    Never gated: not by the opt-in switch, not by Jen's IPv6 switch."""
    server = _for_daemon(server, service)
    name = _name(server)
    with _lock:
        record = _record()
        if record.get("damaged"):
            return {
                "ok": False,
                "mode": "",
                "lines": [
                    "Jen's record of investigation logging cannot be read; the scan rebuilds it from the servers within a minute (see Health → No DEBUG logging left on)"
                ],
            }
        held = record["servers"].get(_key_of(server))
        if held is not None and not _entry_matches(held, server):
            # (v5.68.0-beta.28, Q163) the server this id names is not the Kea the entry is about: restoring "through" it would see ITS level, find nothing to put
            # back and drop the entry while the first Kea stays at DEBUG
            return {"ok": False, "mode": "", "lines": [_other_kea_sentence(held, server)]}
        outcome = _restore(server, record, None, reason)
        if outcome["ok"]:
            _audit("INVESTIGATION_LOGGING_OFF", name, f"{reason} ({outcome['mode']}) by {actor or 'the sweep'}")
        return outcome


def blocking_removal(server_ids) -> list[dict]:
    """The index entries of the servers in `server_ids` (ints or strings) - investigation logging is on there, or a restore is
    still owed - for the settings routes that would stop Jen from reaching them. Removing such a server is refused until turn_off
    succeeds: Jen would otherwise lose the only way it has to put the log level back."""
    wanted = {str(i) for i in server_ids}
    record = _record()
    if record.get("damaged"):
        # v5.68.0-beta.26 (Q161, item 1): an unreadable record is not evidence that this server is NOT at investigation DEBUG. beta.24 made the record
        # `damaged` and this reader still read its empty server map as "nothing blocks the removal" - so a server running DEBUG 55 whose entry was in the
        # unreadable value could be removed, and with it the only way to put it back.
        return [{"server_id": sid, "name": f"Server {sid}", "damaged_record": True} for sid in sorted(wanted)]
    # (Q283, D10) a server is blocked while EITHER of its daemons has an entry: one row per entry, `server_id` the server's own id
    return [
        {"server_id": _parse_key(key)[0], **entry}
        for key, entry in record["servers"].items()
        if _parse_key(key)[0] in wanted
    ]


def _removal_sentence(names: str) -> str:
    return (
        f"Investigation logging is on for {names}, or its restore is not finished: turn it off from Servers first. Removing the "
        "server now would leave its Kea at DEBUG with no way for Jen to put it back."
    )


def removal_refusal(server_ids, actor: str = "") -> str:
    """ "" when none of `server_ids` has an index entry, else the sentence a settings route flashes (and an audit row is written)."""
    blocked = blocking_removal(server_ids)
    if not blocked:
        return ""
    if any(b.get("damaged_record") for b in blocked):
        _audit(
            "INVESTIGATION_LOGGING_REMOVAL_REFUSED",
            ", ".join(b["name"] for b in blocked),
            "removal refused while Jen's record of investigation logging is unreadable"
            + (f" (by {actor})" if actor else ""),
        )
        return (
            "Jen's record of investigation logging cannot be read, so it cannot tell whether this server is at investigation DEBUG. Repair the record "
            "first (Health → No DEBUG logging left on) — removing the server now could leave its Kea at DEBUG with no way for Jen to put it back."
        )
    names = ", ".join(b.get("name") or f"Server {b['server_id']}" for b in blocked)
    _audit(
        "INVESTIGATION_LOGGING_REMOVAL_REFUSED",
        names,
        f"removal of a Kea server refused while investigation logging is on or owed a restore{' (by ' + actor + ')' if actor else ''}",
    )
    return _removal_sentence(names)


def _unconfirmed_for_an_hour(entry: dict) -> bool:
    """An entry whose daemon could not be seen, for over an hour past its deadline: nothing will ever be learned by waiting longer."""
    due = _edit._parse_until(entry.get("until"))
    return bool(
        entry.get("daemon") == "unknown"
        and entry.get("file") == "restored"
        and due
        and _now() - due > timedelta(hours=1)
    )


#: The four settings that say WHICH Kea Jen reaches for a server (v5.68.0-beta.27, Q162; moved to `jen.config.IDENTITY_KEYS`, with the guard that uses them,
#: in v5.68.0-beta.28, Q164). Credentials (api_user, api_pass, the SSH key) and the display name are NOT identity: they change nothing about which Kea is
#: reached, and a wrong one is corrected by changing it back (Health shows the server unreachable meanwhile).
IDENTITY_FIELDS = _config.IDENTITY_KEYS
_MODE = _config.MODE_KEY
IDENTITY_ACTION = "INVESTIGATION_LOGGING_IDENTITY_CHANGE_REFUSED"
UNREADABLE_IDENTITY_SENTENCE = (
    "Jen's record of investigation logging cannot be read, so it cannot tell whether this server is at investigation DEBUG; repair the record first "
    "(Health → No DEBUG logging left on) — changing where Jen reaches this Kea could leave the old one at DEBUG with no way back."
)
UNAVAILABLE_IDENTITY_SENTENCE = (
    "Jen's settings could not be read (its database is unavailable), so it cannot tell whether a server is at investigation DEBUG; changes to where Jen "
    "reaches a Kea are refused until they can be read - changing them now could leave a Kea at DEBUG with no way back."
)


def _actor_suffix(actor: str = "") -> str:
    """` (by alice)` - the explicit actor, else whoever the current request is; nothing outside a request."""
    if not actor:
        try:
            from jen.models import user as _user

            username = _user._audit_identity()[1]
            actor = "" if username == "system" else (username or "")
        except Exception:
            actor = ""
    return f" (by {actor})" if actor else ""


def _server_label(sid) -> str:
    server = next((s for s in (extensions.KEA_SERVERS or []) if str(s.get("id")) == str(sid)), None)
    return _name(server) if server else f"Server {sid}"


def identity_guard(before: dict, after: dict, actor: str = "") -> str:
    """The config choke point's question (v5.68.0-beta.28, Q164): this write changes which Kea Jen reaches (`jen.config.identity_view` differs) - may it?
    "" yes, else the sentence that refuses it, with an audit row. `before` and `after` are identity views: {server id: its four identity values,
    "__mode__": the connection mode}.

    Beta.27 (Q162) asked this on three save routes and a review found six paths that write the same keys. A write is refused when the settings cannot be
    read (unreadable or unavailable record: "not on" cannot be told from "unknown"), when the GLOBAL connection mode changes while ANY server has an entry
    (the mode is how EVERY Kea is reached), when a server with an entry is removed, and when a server with an entry has one of its four fields changed. A
    server with no entry, a server being ADDED, and every other key are not its business - except that a server ADDED under the number of a live entry must name
    the Kea that entry is about (v5.68.0-beta.28, Q163: a server removed by hand-editing jen.config and the next one added usually get the same number). It
    takes no lock and reads nothing but the settings."""
    removed = [sid for sid in before if sid != _MODE and sid not in after]
    changed = [sid for sid in before if sid != _MODE and sid in after and before[sid] != after[sid]]
    mode = (before.get(_MODE), after.get(_MODE)) if before.get(_MODE) != after.get(_MODE) else None
    added = [sid for sid in after if sid != _MODE and sid not in before]
    if not removed and not changed and mode is None and not added:
        return ""
    by = _actor_suffix(actor)
    fields = sorted({k for sid in changed for k in IDENTITY_FIELDS if before[sid].get(k) != after[sid].get(k)})
    what = fields + (["removal"] if removed else []) + ([f"connection mode ({mode[0]} -> {mode[1]})"] if mode else [])
    record = _record()
    if record.get("damaged") and not (removed or changed or mode is not None):
        return ""  # a server ADDED while the record is unreadable changes nothing that any entry could be about
    if record.get("damaged"):
        names = ", ".join(_server_label(sid) for sid in removed + changed) or "the connection mode"
        why = (
            "the settings could not be read"
            if record.get("unavailable")
            else "Jen's record of investigation logging is unreadable"
        )
        _audit(IDENTITY_ACTION, names, f"change of {', '.join(what)} refused while {why}{by}")
        return UNAVAILABLE_IDENTITY_SENTENCE if record.get("unavailable") else UNREADABLE_IDENTITY_SENTENCE
    # (Q283) the views are keyed by SERVER id and an entry by its record key: every live entry is grouped under the server it is on, so a server with a session
    # on either daemon (or on both) is the server these questions are about
    live = [(_parse_key(key)[0], e) for key, e in record["servers"].items() if not e.get("removed")]
    if not live:
        return ""
    entries = {sid: [e for other, e in live if other == sid] for sid, _e in live}

    def _names(sids) -> str:
        return ", ".join(e.get("name") or f"Server {sid}" for sid in sids for e in entries[sid])

    sentences = []
    if mode is not None:
        names = _names(entries)
        _audit(
            IDENTITY_ACTION,
            names,
            f"change of connection mode ({mode[0]} -> {mode[1]}) refused while investigation logging is on or owed a restore{by}",
        )
        sentences.append(
            f"Investigation logging is on for {names}, or its restore is not finished: turn it off from Servers first. The connection mode is how Jen reaches "
            "EVERY Kea, and changing it now could leave that one at DEBUG with no way back."
        )
    gone = [sid for sid in removed if sid in entries]
    if gone:
        names = _names(gone)
        _audit(
            "INVESTIGATION_LOGGING_REMOVAL_REFUSED",
            names,
            f"removal of a Kea server refused while investigation logging is on or owed a restore{by}",
        )
        sentences.append(_removal_sentence(names))
    # a server id ADDED with a live entry for it must still name the Kea the entry is about (a server removed by hand-editing jen.config and the next one added
    # usually get the same number): the entry records the SSH host and config path it was turned on against
    readded = [
        sid
        for sid in after
        if sid != _MODE
        and sid not in before
        and sid in entries
        and any(
            (e.get("ssh_host") or after[sid]["ssh_host"]) != after[sid]["ssh_host"]
            or (e.get("kea_conf") or after[sid]["kea_conf"]) != after[sid]["kea_conf"]
            for e in entries[sid]
        )
    ]
    if readded:
        names = _names(readded)
        _audit(
            IDENTITY_ACTION,
            names,
            f"adding a server under the number of an unfinished investigation entry, for a different Kea, refused{by}",
        )
        sentences.append(
            f"Investigation logging was turned on for {names} under that server number and its restore is not finished: the new server would be a different Kea. "
            "Turn it off from Servers first (or restore it by hand and press Forget), or give the new server a new number."
        )
    moved = [sid for sid in changed if sid in entries]
    if moved:
        names = _names(moved)
        which = sorted({k for sid in moved for k in IDENTITY_FIELDS if before[sid].get(k) != after[sid].get(k)})
        _audit(
            IDENTITY_ACTION,
            names,
            f"change of {', '.join(which)} refused while investigation logging is on or owed a restore{by}",
        )
        sentences.append(
            f"Investigation logging is on for {names}, or its restore is not finished: turn it off from Servers first. Changing its {', '.join(which)} now would "
            "point Jen at a different Kea while this one is still at DEBUG."
        )
    return " ".join(sentences)


def _identity_views_from_servers(server_id, proposed: dict) -> tuple[dict, dict]:
    """(before, after) identity views for a PROPOSAL made against the servers Jen has loaded: `proposed` may carry any subset of the four fields of one server;
    a field it does not carry is not being changed."""
    before = {str(s.get("id")): _config.normalized_identity(s) for s in (extensions.KEA_SERVERS or [])}
    before[_MODE] = "direct" if getattr(extensions, "KEA_CONNECTION_MODE", "ca") == "direct" else "ca"
    after = {k: (dict(v) if isinstance(v, dict) else v) for k, v in before.items()}
    key = str(server_id)
    if key in after:
        after[key] = _config.normalized_identity(
            {**after[key], **{k: v for k, v in proposed.items() if k in IDENTITY_FIELDS}}
        )
    return before, after


def endpoint_change_refusal(server_id, proposed: dict, actor: str = "") -> str:
    """ "" when `proposed` leaves the server's identity alone, or the server has no outstanding investigation state; else the sentence a caller shows (and an audit
    row is written). Since v5.68.0-beta.28 (Q164) NO route calls this - the config writer asks `identity_guard` for every write - it is the same question put
    to the servers Jen has loaded, for a caller that wants the answer before it builds a change (and for the tests of the rule itself).

    v5.68.0-beta.27 (Q162, item 1): the removal guard (Q144) protects a server's PRESENCE. The same id with a new SSH host, SSH user, config path or API URL
    passed it - and then every later observation, reload and restore went to a DIFFERENT Kea, while the one that was at DEBUG 55 was left there. `proposed` may
    carry any subset of the four; a field it does not carry is not being changed, and a blank config path is the default one."""
    if not any(str(s.get("id")) == str(server_id) for s in (extensions.KEA_SERVERS or [])):
        return ""
    before, after = _identity_views_from_servers(server_id, proposed)
    return identity_guard(before, after, actor)


_config.register_identity_guard(identity_guard)


def _raw_marker_text(cfg, service: str = "dhcp4") -> str:
    """The `jen-investigation` marker of `cfg` as canonical JSON, whatever type it is (a string, a list, an object); "" when there is none."""
    _section, loggers = _edit._loggers(cfg, service, create=False)
    logger_entry = _edit._logger_entry(loggers or [], service)
    context = logger_entry.get("user-context") if isinstance(logger_entry, dict) else None
    if not isinstance(context, dict) or _edit.INVESTIGATION_KEY not in context:
        return ""
    try:
        return json.dumps(context[_edit.INVESTIGATION_KEY], sort_keys=True)[:2000]
    except (TypeError, ValueError):
        return ""


SWEEP_INTERVAL_SECONDS = 60  # the scheduler's `jen_investigation_sweep` runs every minute (jen/services/scheduler.py); the HOST's timer ticks every 60 s too


def _entries_about(record: dict, server: dict) -> list[dict]:
    """The entries that are about THIS daemon of THIS Kea: the live entry under the daemon's own key, and an entry of the same daemon under another server id that
    names this Kea (SSH host and config path), removed or not - the server it was made for is gone, the Kea is not (Q165, Q216 AA15). (Q283) An entry of the
    server's second daemon is never among them: a record of one daemon is not read as the other's."""
    mine = _key_of(server)
    own = record["servers"].get(mine)
    found = [own] if own and not own.get("removed") else []
    return found + [
        e
        for other, e in record["servers"].items()
        if other != mine and _parse_key(other)[1] == _svc(server) and e.get("ssh_host") and _entry_matches(e, server)
    ]


def restore_window_for(server: dict, service: str, now: datetime | None = None) -> str:
    """`restore_window` for the daemon `service` of `server` (Q283): what a write of kea-dhcp6's configuration over ITS API asks. (A caller that writes kea-dhcp4 keeps
    calling `restore_window(server)`, the name the tests of every kea-dhcp4 writer stand in for.)"""
    return restore_window(_for_daemon(server, service), now)


def restore_window(server: dict, now: datetime | None = None) -> str:
    """Q212 (BB9 d): a sentence when a write over the daemon's API must not be sent now, else "". An API write to a server whose investigation entry has a deadline within +/- two sweep intervals of
    `now` could land over the HOST's restore: Jen's `config-hash-get` is read, the host's timer puts the logger back, and Jen's `config-set` (built before the restore, marker and all) puts DEBUG 55
    back over a resolved session. The file path cannot do this (the helper's per-file lock and sha guard refuse the stale write); the API has no compare-and-set, so the window is Jen's to keep
    empty - and it stays empty for as long as an entry whose deadline has passed is unresolved (the host's restore may be retrying). An entry whose file and daemon are both already restored has nothing to protect. The host also keeps verifying after a restore (helper build 19), so what lands anyway is put back."""
    record = _record()
    if record.get("damaged"):
        return ""  # `file_write_refusal` answers for a record that cannot be read
    # (Q216 AA15) the entry is about a KEA, as in `file_write_refusal`: this server's own live entry, or one under another id that names this Kea (SSH host and config path), removed or not
    candidates = _entries_about(record, server)
    now = now or datetime.now(timezone.utc)
    for entry in candidates:
        if entry.get("file", "debug") != "debug" and entry.get("daemon", "debug") != "debug":
            continue
        due = _edit._parse_until(entry.get("until"))
        if due is None:
            continue
        if abs((due - now).total_seconds()) <= 2 * SWEEP_INTERVAL_SECONDS:
            return f"the host is restoring logging at {due.isoformat(timespec='seconds')}; try again after it"
        if due <= now:
            # (found by the walk, seed 283) past the window but still UNRESOLVED: the host's restore may be failing and retrying every minute, and it can land at any moment - including between Jen's
            # `config-hash-get` and its `config-set`. Until the entry is resolved the host's restore is pending, whatever the clock says.
            return f"logging was due to be restored at {due.isoformat(timespec='seconds')} and the host has not finished; try again after it has"
    return ""


def file_write_refusal(server: dict, cfg) -> str:
    """`file_write_refusal_for` asked of kea-dhcp4: the name `kea_host.guard_kea_write` calls for a kea-dhcp4 write (and the one its tests stand in for)."""
    return file_write_refusal_for(server, cfg, "dhcp4")


def file_write_refusal_for(server: dict, cfg, service: str = "dhcp4") -> str:
    """The Kea-FILE half of the identity invariant (v5.68.0-beta.28, Q164): "" when `cfg` may be written over `server`'s kea-dhcp4 (kea-dhcp6: `service`) config by a writer that is not
    investigation logging, else the sentence `kea_host.apply_config` returns as its `detail` (code `investigation-on`).

    (Q283, D13) The question is the DAEMON's: a write of kea-dhcp6's file is judged against kea-dhcp6's entry and kea-dhcp6's marker, a write of kea-dhcp4's against
    kea-dhcp4's, and neither against the other's. `kea_host.guard_kea_write` asks this by name for a kea-dhcp6 write (`kea_host.DHCP6_REFUSAL_NAME`).

    A config-history restore (`servers.py`), the import push (`subnets.py`) and Author Kea Config (`authoring.py`) each wrote a candidate over a file that carried
    the investigation-logging marker - the only record of what to put back - while the daemon stayed at DEBUG 55. Refused: a candidate WITHOUT the marker for a
    server whose entry says the file still carries it, and any write while Jen's record is unreadable or unavailable (it cannot be told whether the server has an
    entry). A candidate that keeps the marker - an ordinary subnet or option edit, which starts from the config it just read - is not touched by any of this; a
    marker that is itself damaged counts as carried (a write that leaves it alone does not remove it)."""
    server = _for_daemon(server, service)
    unit = _unit(service)
    record = _record()
    by = _actor_suffix()
    label = _name(server)
    if record.get("damaged"):
        why = (
            "the settings could not be read"
            if record.get("unavailable")
            else "Jen's record of investigation logging is unreadable"
        )
        _audit(
            "INVESTIGATION_LOGGING_FILE_WRITE_REFUSED",
            label,
            f"a write of {unit}'s config was refused while {why}{by}",
        )
        if record.get("unavailable"):
            return (
                "Jen's settings could not be read (its database is unavailable), so it cannot tell whether this Kea is at investigation DEBUG; writes to a Kea "
                "config are refused until they can be read - the write could remove the marker that tells Jen what to put back."
            )
        return (
            "Jen's record of investigation logging cannot be read, so it cannot tell whether this Kea is at investigation DEBUG; repair the record first "
            "(Health → No DEBUG logging left on) - this write could remove the marker that tells Jen what to put back."
        )
    # (v5.68.0-beta.29, Q165; found by the walk) the entry is about a KEA, not a server number: a server removed by hand and another pointed at the same Kea (or the same
    # Kea reached under a second server id) writes to the file that carries the marker with no entry under ITS id. The entry under this server's own id counts when it is live;
    # an entry under another id counts when it names this Kea (SSH host and config path), `removed` or not - the server it was made for is gone, the Kea is not.
    candidates = _entries_about(record, server)
    entry = next((e for e in candidates if e.get("file", "debug") == "debug"), None)
    if entry is None:
        return ""
    marker = _edit.investigation_marker(cfg, **_kw(server))
    problem = _edit.validate_investigation_marker(cfg, **_kw(server))
    recorded_restore = "restore" in entry and not _edit.restore_problem(entry["restore"])
    if problem:
        # v5.68.0-beta.30 (Q167): a MALFORMED marker in the candidate (`restore: {}`, a string, a list, an unreadable object) used to count as "carried" and was let through over a file
        # whose entry recorded a valid restore - the one write that damages the record of what to put back. Refused whenever the entry has a valid restore to compare with. An entry that
        # is itself `marker_invalid` has none: it lets through only the very marker it recorded as damaged at adoption (`damaged_marker`), nothing else.
        if entry.get("marker_invalid"):
            if entry.get("damaged_marker") is not None and _raw_marker_text(cfg, service) == entry["damaged_marker"]:
                return ""
            what = (
                "differs from the damaged marker Jen recorded"
                if entry.get("damaged_marker") is not None
                else "cannot be compared with a damaged marker Jen did not record"
            )
        elif recorded_restore:
            what = f"is malformed ({problem})"
        else:
            return ""  # a legacy entry with no recorded restore and no damage flag: nothing to compare with, as before
        _audit(
            "INVESTIGATION_LOGGING_FILE_WRITE_REFUSED",
            label,
            f"a write of {unit}'s config whose investigation-logging marker {what} was refused{by}",
        )
        return (
            f"Investigation logging is on for {label}: the candidate's investigation-logging marker {what}; this write would damage the record of what to put back. "
            "Turn it off from Servers first."
        )
    if marker is not None:
        # v5.68.0-beta.29 (Q165, edge 2): a marker that is PRESENT is not enough - a config-history restore of a revision recorded during an EARLIER session carries that
        # session's marker, with its own restore object and deadline, over the file the entry (and the Kea host's state) describe. Compared, not validated: whatever the
        # candidate's marker says must be what was recorded when logging went on. An entry that never recorded a restore (an adopted one whose object was unreadable) or whose
        # deadline was unreadable has nothing to compare that field with.
        different = []
        if "restore" in entry and not entry.get("marker_invalid") and marker.get("restore") != entry["restore"]:
            different.append("restore object")
        held = _edit._parse_until(entry.get("until"))
        if held is not None and not entry.get("deadline_malformed") and _edit._parse_until(marker.get("until")) != held:
            different.append("deadline")
        if not different:
            return ""
        _audit(
            "INVESTIGATION_LOGGING_FILE_WRITE_REFUSED",
            label,
            f"a write of {unit}'s config whose investigation-logging marker has a different {' and '.join(different)} than the one recorded was refused{by}",
        )
        return (
            f"Investigation logging is on for {label}: this config carries an investigation-logging marker with a different {' and '.join(different)} than the one Jen "
            "and the Kea host recorded when it was turned on (a config from an earlier session?). Turn it off from Servers first."
        )
    _audit(
        "INVESTIGATION_LOGGING_FILE_WRITE_REFUSED",
        label,
        f"a write of {unit}'s config that would remove the investigation-logging marker was refused{by}",
    )
    return f"Investigation logging is on for {label}: this write would remove the marker that tells Jen what to put back. Turn it off from Servers first."


def forget(server_id, actor: str = "", service: str = "dhcp4") -> bool:
    """Drop the index entry of a server that was removed from Jen, whose marker was damaged, or whose daemon Jen sees at neither level (or has not been
    able to see for over an hour), after a person put it right by hand. Refuses (False) any other entry: a live server with a readable marker is put
    back with turn_off, never forgotten. Jen LOOKS before it lets go (fixup 4, F5): it refuses while the running Kea is seen at investigation DEBUG,
    reads the config file to check the marker is gone ("I fixed it" is checked, not believed), and writes the audit row only when the entry is
    really gone."""
    with _lock:
        record = _record()
        if record.get("damaged"):
            return False  # nothing in an unreadable record can be forgotten (Q161): it is rebuilt first
        if service not in SERVICES:
            return False
        key = _key(server_id, service)
        entry = record["servers"].get(key)
        if not entry:
            return False
        removed = bool(entry.get("removed"))
        damaged = bool(entry.get("marker_invalid"))
        seen_other = entry.get("daemon") == "other" and entry.get("file") == "restored"
        if not (removed or damaged or seen_other or _unconfirmed_for_an_hour(entry)):
            return False
        if not removed:
            server = next((s for s in _ssh_servers() if str(s.get("id")) == str(server_id)), None)
            if server is None:
                return False
            server = _for_daemon(server, service)
            probe = dict(entry)
            state = observe(server, probe)
            if state == "debug":
                return False  # Kea is running investigation DEBUG: put it back, do not forget it
            if seen_other and not damaged and state == "unknown":
                return False  # "left at something else" was an observation; forgetting needs a fresh one
            try:
                cfg, _sha = _host.read_config_versioned(_srv(server), service)
            except Exception:
                return False
            if (
                not cfg
                or _edit.investigation_marker(cfg, **_kw(server)) is not None
                or _edit.validate_investigation_marker(cfg, **_kw(server))
            ):
                return False
        if not _drop(record, key):
            return False
    _audit(
        "INVESTIGATION_LOGGING_FORGOTTEN",
        entry.get("name") or str(server_id),
        f"restored by hand; entry dropped by {actor or 'an admin'}",
    )
    return True


def _revision_before_on(server_id, service: str = "dhcp4") -> int | None:
    """The Config history revision a person starts from when the marker is damaged: the one recorded just BEFORE the oldest consecutive
    "investigation logging on" revision - the config as it was before Jen touched the logger. None when there is no such revision."""
    try:
        from jen.services import config_revisions as _rev

        rows = _rev.list_revisions(int(server_id), service, limit=200)  # newest first
    except Exception:
        return None
    on = "investigation logging on for"
    i = next((n for n, r in enumerate(rows) if str(r.get("summary") or "").startswith(on)), None)
    if i is None:
        return None
    while i + 1 < len(rows) and str(rows[i + 1].get("summary") or "").startswith(on):
        i += 1
    return rows[i + 1]["id"] if i + 1 < len(rows) else None


def marker_invalid_text(server: dict, entry: dict) -> str:
    """The sentence for a marker Jen will not guess at: shown by turn_off, recorded on the entry for the sweep, and the Health row. It
    finds the Config history revision to start from and keeps it on the entry (the Servers page links it)."""
    entry.setdefault("server_id", str(server.get("id")))
    if not entry.get("history_revision"):
        entry["history_revision"] = _revision_before_on(server.get("id"), **_kw(server))
    return (
        f"the investigation-logging marker on {_name(server)} is damaged, so Jen cannot tell what the logger was before and changed "
        f"nothing — {by_hand_damaged(entry)}"
    )


HOST_COMMAND = "sudo jen-kea-helper --self-restore --now"


def _host_sentence(entry: dict, tail: str = "") -> str:
    """What a person does for an entry the Kea HOST holds a restore for (v5.68.0-beta.29, Q165): the host has its own record of the old values and does not need the
    marker, Jen, or anything Jen knows - so the by-hand text is one command on that host."""
    host = entry.get("ssh_host") or "the Kea host"
    # (Q283) the command puts back EVERY session that host holds: said for a kea-dhcp6 entry, whose host may hold kea-dhcp4's too
    every = (
        "" if _esvc(entry) == "dhcp4" else " (it puts back every session that host holds, kea-dhcp4's too if one is on)"
    )
    return (
        f"on {host} run `{HOST_COMMAND}` - the host armed its own restore when logging went on, keeps the original log level in its own state file and "
        "puts it back and tells Kea to re-read it" + every + tail
    )


def _where(entry: dict) -> tuple[str, str, str]:
    """(the daemon's name, which is its logger's; its section; the file a person edits) for an entry or a row: `kea-dhcp4`, `Dhcp4` and the server's `kea_conf`, or
    `kea-dhcp6`, `Dhcp6` and the kea-dhcp6 file beside it (`kea_host._conf_path(server, "dhcp6")`, kept on the entry as `conf`)."""
    service = _esvc(entry)
    unit = _unit(service)
    path = entry.get("kea_conf") if service == "dhcp4" else entry.get("conf")
    return unit, _SECTION[service], path or f"its {unit}.conf"


def by_hand_damaged(entry: dict) -> str:
    """What a person does when the marker's own record of the old values is damaged. The marker cannot be the source - it is the thing
    that is damaged - so the guidance goes to Servers -> Config history, to the config as it was before Jen turned the logging on.
    (An entry the host holds a restore for needs none of that: the host's state file does not depend on the marker.)"""
    if entry.get("armed"):
        return _host_sentence(entry, ", then press Forget here")
    unit, section, where = _where(entry)
    host = entry.get("ssh_host") or "the Kea host"
    revision = entry.get("history_revision")
    server_id = entry.get("server_id")
    found = (
        f"revision {revision} (Servers → Config history → /servers/{server_id}/config-history/{revision})"
        if revision and server_id
        else "the revision recorded just before the one summarized “investigation logging on” (none is on record for this server — "
        "use a backup of the file instead)"
    )
    return (
        f"Jen no longer knows the logger's original settings. Open Servers → Config history and look at {found}: that is the config "
        f"as it was before the logging went on. Then on {host}, in {where}: in the `{unit}` entry of {section} → loggers set severity and "
        "debuglevel back to what that config has (remove a key it does not have; remove the whole entry if it had none), delete the "
        "`jen-investigation` entry under that logger's `user-context`, check the file with Kea's own config test, reload or restart Kea, "
        "then press Forget here"
    )


def by_hand(entry: dict) -> str:
    """The two-line config edit that undoes investigation logging on a server Jen can no longer reach."""
    if entry.get("armed"):
        return _host_sentence(entry, " (it also does that by itself at the deadline), then press Forget here")
    unit, section, where = _where(entry)
    host = entry.get("ssh_host") or "the Kea host"
    return (
        f"on {host}, in {where}: in the `{unit}` entry of {section} → loggers set severity and debuglevel back to what the marker's "
        "`restore` object under `user-context` → `jen-investigation` says (remove a key it records as absent, and remove the whole "
        "entry when it says `created`), delete that `jen-investigation` user-context, then reload or restart Kea"
    )


def _original_text(entry: dict) -> str:
    restore = entry.get("restore")
    if not isinstance(restore, dict) or _edit.restore_problem(restore):
        return "unknown (this entry is from before Jen kept the original)"
    if restore.get("created"):
        return f"no `{_unit(_esvc(entry))}` logger entry at all (Jen created it)"
    severity, level = restore.get("severity", "absent"), restore.get("debuglevel", "absent")
    return f"severity {'not set' if severity == 'absent' else severity}, debuglevel {'not set' if level == 'absent' else level}"


def by_hand_daemon(entry: dict) -> str:
    """The config file is already restored but the RUNNING Kea is not: a person makes it re-read the file."""
    if entry.get("armed"):
        return _host_sentence(entry, ", then press Forget here once Kea shows its original level")
    unit, _section, where = _where(entry)
    host = entry.get("ssh_host") or "the Kea host"
    return (
        f"on {host} run `config-reload` (or restart {unit}) yourself - the config file {where} is already back as it was "
        f"({_original_text(entry)}) and Kea is still running the DEBUG settings it loaded earlier - then press Forget here once Kea shows its original level"
    )


def by_hand_running(entry: dict) -> str:
    """The running Kea is at neither level: a person looks, sets what they want, and tells Jen."""
    unit, _section, where = _where(entry)
    if entry.get("armed"):
        return (
            f"Check the `{unit}` logger on {entry.get('ssh_host') or 'the Kea host'}: it was {_original_text(entry)} before. If it is not what you want, "
            f"{_host_sentence(entry)} - or set it by hand - then press Forget here"
        )
    host = entry.get("ssh_host") or "the Kea host"
    return (
        f"Check the `{unit}` logger on {host}: it was {_original_text(entry)} before. If the running level is not what you want, set it in {where}, "
        "reload or restart Kea, then press Forget here"
    )


# ── the sweep ────────────────────────────────────────────────────────────────


def _ssh_servers() -> list[dict]:
    return [s for s in extensions.KEA_SERVERS or [] if s.get("ssh_host")]


def _other_kea_sentence(entry: dict, server: dict) -> str:
    return (
        f"Investigation logging was turned on at {entry.get('ssh_host') or 'another Kea'} under server number {server.get('id')} and its restore is not finished "
        f"there, but that number now names {server.get('ssh_host') or 'a different Kea'}: restore the first one by hand and press Forget on Servers, or give the "
        "new server a new number. Nothing was changed."
    )


def _entry_matches(entry: dict, server: dict) -> bool:
    """Is `server` the Kea this entry was made for? An entry is about a KEA - the SSH host and config path it was turned on against - and a server id is only
    a number: after a server is removed (by hand-editing jen.config, which no route can refuse) and another is added, the next free id is often the same one
    (v5.68.0-beta.28, Q163, found by the walk). An entry written before beta.9 carries no host and matches whatever the id now names."""
    host = entry.get("ssh_host") or ""
    if host and host != (server.get("ssh_host") or ""):
        return False
    conf = entry.get("kea_conf") or ""
    return not conf or conf == (server.get("kea_conf") or _config.DEFAULT_KEA_CONF)


def _file_carries_marker(server: dict) -> bool | None:
    """Does the config file on `server` carry a jen-investigation marker? None when it could not be read - never a guess. A damaged marker (one that is not an
    object, say) is carried all the same (Q288, LF): the session is not known to be over, and the full scan flags it."""
    try:
        cfg, _sha = _host.read_config_versioned(_srv(server), _svc(server))
    except Exception:
        return None
    if not cfg:
        return None
    return _edit.investigation_marker(cfg, **_kw(server)) is not None or bool(
        _edit.validate_investigation_marker(cfg, **_kw(server))
    )


def _says_debug(entry: dict) -> bool:
    """Does the entry say that its server's file carries investigation DEBUG, and is it one the sweep acts on? (A damaged marker is a person's.)"""
    return entry.get("file", "debug") == "debug" and not entry.get("removed") and not entry.get("marker_invalid")


def _closed_outside(entry: dict, *, host_holds_it: bool) -> None:
    """(Q288, LF) The file this entry is about carries no investigation marker: the session was ended outside this Jen (a second Jen turned it off, or a person put
    the Kea back by hand and removed the host's record). The host is not armed over it: the restore path finishes the entry now, with a look at the daemon.
    `host_holds_it` is False when the host has just answered that it holds no session: there is nothing to disarm."""
    entry.update(file="restored", pending=entry.get("pending") or "reload")
    if not host_holds_it:
        entry["armed"] = False
    entry.pop("host_error", None)
    entry.pop("host_conflict", None)


def _known(record: dict) -> dict:
    """{record key: the daemon} of every daemon the sweep may act on (Q283): kea-dhcp4 of every server with SSH, as ever, and kea-dhcp6 of a server that HAS a
    kea-dhcp6 entry (a session that exists is restored whatever Jen's IPv6 switch says, D11) or - with the switch on - of every server with SSH, so the ten-minute scan
    finds a kea-dhcp6 marker nobody indexed. A record that cannot be read names no entry: there kea-dhcp6 is examined when the switch is on or kea-dhcp6's
    own setting (`investigation_logging6`, Q284) holds anything at all, readable or not. With the switch off and no kea-dhcp6 session, nothing of kea-dhcp6 is read on any host."""
    ipv6 = None
    known: dict = {}
    for server in _ssh_servers():
        known[_key(server.get("id"))] = server
        mine = _key(server.get("id"), "dhcp6")
        wanted = mine in record["servers"] or (bool(record.get("damaged")) and bool(record.get("has6")))
        if not wanted:
            if ipv6 is None:
                ipv6 = _ipv6_on()
            wanted = ipv6
        if wanted:
            known[mine] = _for_daemon(server, "dhcp6")
    return known


#: What the last recovery attempt could and could not examine - read by the Health row (v5.68.0-beta.25, Q160). {"at", "problems", "rebuilt"}.
_recovery_status: dict = {"at": "", "problems": [], "rebuilt": None}


def record_banner() -> dict:
    """What the Servers page needs about the record: whether it is unreadable, and what the last rebuild could not examine."""
    status = recovery_status()
    return {"damaged": bool(_record().get("damaged")), "problems": status["problems"], "at": status["at"]}


def recovery_status() -> dict:
    return {
        "at": _recovery_status["at"],
        "problems": list(_recovery_status["problems"]),
        "rebuilt": _recovery_status["rebuilt"],
    }


def _candidate_ready(entry: dict, now: datetime) -> bool:
    """Make a rebuilt entry one `_record` will accept, or say it cannot be (v5.68.0-beta.27, Q162, item 2). The recovery copied an unparseable `until` from
    the marker into the entry; `_valid_entry` rejects it, so the record it wrote read as damaged on the next load and the loop repeated. An unreadable deadline
    is treated as DUE NOW (the entry carries `deadline_malformed` and the ordinary restore finishes it - it is never "no deadline, leave it on"); the
    restore object is kept. Then the entry is validated before it can be written."""
    if _edit._parse_until(entry["until"]) is None:
        entry["until"] = _iso(now)
        entry["deadline_malformed"] = True
    return _valid_entry(entry)


def _recovery_candidates(known: dict, now: datetime) -> tuple[dict, list[str]]:
    """Examine EVERY SSH server - its config file AND its running daemon - into an in-memory candidate record. Nothing is written here. A server whose
    config or whose daemon could not be read is recorded as a problem: it may be the one running DEBUG, so the record is not rebuilt without it.
    Returns (entries by server id, problems)."""
    entries: dict = {}
    problems: list[str] = []
    for key, server in known.items():
        name = _name(server)
        try:
            cfg, _sha = _host.read_config_versioned(_srv(server), _svc(server))
        except Exception as e:
            problems.append(f"{name}: config unreadable ({type(e).__name__})")
            continue
        if not cfg and _svc(server) == "dhcp6" and _sha == "":
            continue  # (Q283) the host has no kea-dhcp6 file at all (the helper's answer for a file that is not there): there is no kea-dhcp6 to examine
        if not cfg:
            problems.append(f"{name}: config unreadable")
            continue
        try:
            seen = daemon_logger(server)
        except Exception as e:
            problems.append(f"{name}: running daemon not observed ({type(e).__name__})")
            continue
        marker = _edit.investigation_marker(cfg, **_kw(server))
        damaged_marker = _edit.validate_investigation_marker(cfg, **_kw(server))
        if (
            seen is None
            and _svc(server) == "dhcp6"
            and marker is None
            and not damaged_marker
            and not server.get("api6_url")
        ):
            continue  # (Q283) a kea-dhcp6 file with no marker on a server Jen has no kea-dhcp6 address for (the package's own file, the daemon not in use): nothing to ask, nothing owed
        if seen is None:
            problems.append(f"{name}: running daemon not observed (Kea's API did not answer)")
            continue
        if marker is not None or damaged_marker:
            until = str((marker or {}).get("until") or _iso(now))
            entry = _entry_for(server, until)
            entry["mode"] = "adopted"
            if damaged_marker:
                entry["marker_invalid"] = True
                if _raw_marker_text(cfg, _svc(server)):
                    entry["damaged_marker"] = _raw_marker_text(cfg, _svc(server))
                entry["error"] = marker_invalid_text(server, entry)[:900]
            elif not _edit.restore_problem(marker.get("restore")):
                entry["restore"] = marker["restore"]
            observe_from(entry, seen)
            entry["pending"] = None if entry["daemon"] == "debug" else "reload"
            if not _candidate_ready(entry, now):
                problems.append(f"{name}: its marker cannot be read into a valid entry")
                continue
            entries[key] = entry
        elif seen["marker"] is not None and _at_investigation_level(seen):
            # the file is clean and the running Kea is at investigation DEBUG: the daemon step is owed, and the NEXT sweep (once the record is healthy)
            # asks for it
            entry = _entry_for(server, str(seen["marker"].get("until") or _iso(now)))
            entry.update(
                file="restored",
                daemon="debug",
                pending="reload",
                mode="adopted",
                observed_at=_iso(now),
                seen=_describe(seen, _svc(server)),
            )
            if not _edit.restore_problem(seen["marker"].get("restore")):
                entry["restore"] = seen["marker"]["restore"]
            if not _candidate_ready(entry, now):
                problems.append(f"{name}: its marker cannot be read into a valid entry")
                continue
            entries[key] = entry
    return entries, problems


def acknowledge_damaged(actor: str, *, all_subnets: bool = False) -> bool:
    """A person's decision that the unreadable record may be replaced by an empty one (v5.68.0-beta.26, Q161, item 2). Allowed only for an admin with
    access to every subnet (the caller says so), only while the record is damaged, and only when the last rebuild recorded something it could not examine
    - there is a thing a person had to decide about. The old value is kept in `investigation_logging.damaged`, an EMPTY record is written, the problems
    and the actor go into the audit row, and the recovery status is cleared. Returns True when the record was replaced."""
    if not all_subnets:
        return False
    from jen.models import user as _user

    with _lock:
        # re-read under the lock (v5.68.0-beta.27, Q162, item 3): a second concurrent call sees a healthy record and returns False
        record = _record()
        problems = list(_recovery_status["problems"])
        if not record.get("damaged") or record.get("unavailable") or not problems:
            return False  # (an unavailable settings table is not a record a person can replace: there is nothing to keep and nowhere to write - Q164)
        # the old value first, once - as `_save` does - and nothing is overwritten if it cannot be kept
        if not _keep_damaged(record):
            return False
        # (Q284, M2) the transaction below carries ONE setting, and it must be the write that makes the record readable again: until it is in, the record is
        # still unreadable and this decision is not made. With both halves unreadable kea-dhcp6's is emptied first (its value is kept above) and kea-dhcp4's
        # goes with the audit row; with one, that one does. A half that reads is left as it is: the person decided about what could not be read.
        last = RECORD_KEY if record.get("raw") else RECORD6_KEY
        if last == RECORD_KEY and record.get("raw6") and _user.set_global_setting(RECORD6_KEY, "") is False:
            return False
        # the empty record AND the audit row are ONE transaction: the decision is on record or it did not happen. `_audit` is not used on this path.
        if not _user.set_global_setting_and_audit(
            last,
            "",
            "INVESTIGATION_LOGGING_RECORD_ACKNOWLEDGED",
            actor or "an admin",
            "replaced Jen's unreadable record of investigation logging with an empty one; could not be examined: "
            + "; ".join(problems),
        ):
            return False
        _recovery_status.update(at="", problems=[], rebuilt=None)
    return True


def _recover(record: dict, known: dict, now: datetime, summary: dict) -> dict:
    """The damaged-index recovery (v5.68.0-beta.25, Q160, items 1 and 2): a SEPARATE phase that writes nothing until it is complete. beta.24 rebuilt the
    record inside the ordinary full scan, where every discovery was written at once and the first write cleared the damaged flag - one adopted server
    plus one unreadable server left the index healthy with one entry, and the unreadable server may have been the one at DEBUG 55; and a clean file whose
    daemon could not be read counted as examined. Now every server's file and daemon are examined into a candidate; if any could not be, NOTHING is
    written and the record stays damaged (turn-on refused, Health naming the server, the next minute's sweep trying again); if all were, ONE `_save`
    stores the candidate, keeping the old value in `investigation_logging.damaged` first."""
    if record.get("unavailable"):
        # v5.68.0-beta.28 (Q164, item 4): nothing can be stored or kept while the settings cannot be read, so there is nothing to rebuild INTO
        problems = [SETTINGS_UNAVAILABLE]
        _recovery_status.update(at=_iso(now), problems=problems, rebuilt=False)
        summary["errors"].extend(problems)
        return summary
    no_ssh = [
        f"{_name(s)}: no SSH, so its file and daemon cannot be examined"
        for s in (extensions.KEA_SERVERS or [])
        if not s.get("ssh_host")
    ]
    if not known:
        # v5.68.0-beta.26 (Q161, item 2): with no SSH server there is nothing to examine, and "nothing examined" used to read as "nothing found": the
        # damaged value was replaced by an empty healthy record. It stays damaged until a PERSON says (acknowledge_damaged).
        problems = ["no Kea server with SSH is configured, so nothing could be examined"] + no_ssh
        _recovery_status.update(at=_iso(now), problems=problems, rebuilt=False)
        summary["errors"].extend(problems)
        return summary
    entries, problems = _recovery_candidates(known, now)
    problems = problems + no_ssh  # a half-configured server (no ssh_host) holds the damaged state too
    if not problems and not all(_valid_entry(e) for e in entries.values()):
        problems = [
            "a rebuilt entry failed validation, so the record was not written"
        ]  # belt and braces: the write below is the one that counts
    if problems:
        _recovery_status.update(at=_iso(now), problems=problems, rebuilt=False)
        summary["errors"].extend(problems)
        return summary
    final = {"servers": entries, "damaged": True, "raw": record["raw"], "raw6": record.get("raw6", "")}
    if not _save(final):
        note = "the rebuilt record could not be stored"
        _recovery_status.update(at=_iso(now), problems=[note], rebuilt=False)
        summary["errors"].append(
            "Jen's record of investigation logging could not be rebuilt (its database did not take the write)"
        )
        return summary
    _recovery_status.update(at=_iso(now), problems=[], rebuilt=True)
    for entry in entries.values():
        summary["adopted"].append(entry["name"])
        _audit(
            "INVESTIGATION_LOGGING_ADOPTED",
            entry["name"],
            "found while rebuilding Jen's unreadable record of investigation logging (until " + entry["until"] + ")",
        )
    return summary


#: (Q288, LF) the audit detail of a session the sweep finished because its file no longer carries the marker
ENDED_OUTSIDE = "ended outside this Jen (its configuration file carries no investigation marker); finished by the sweep"


def _host_phase(known: dict, record: dict, now: datetime, ended: set) -> set:
    """(v5.68.0-beta.29, Q165; v5.68.0-beta.30, Q167) Read the host's own report (`investigation-status`) for every live entry: the host's `last_error` is shown beside the entry; an entry
    the host is not armed for is armed again while there is time left (an entry from before build 15, an adopted one, a state file somebody removed) - unless the host holds an unresolved
    session that is NOT this entry's, which is recorded as `host_conflict` and never overwritten (INV-008); a timer that is not running is started again (`investigation-timer`), once per
    sweep, and counted (`timer_down`: Health warns, then fails after three sweeps); a host that says a person has to act (`needs_hand`) is shown; and a host that has already restored is
    returned so the sweep finishes the entry now (observe the daemon, drop the entry) rather than at the entry's own deadline. Returns the server ids whose host reports the restore done.

    (Q288, LF) The host is never armed over a file that was read and carries no marker: that session is over (`_closed_outside`; its key is added to `ended`)."""
    done: set = set()
    watched = (
        "armed",
        "host_error",
        "host_restored_at",
        "host_timer",
        "host_conflict",
        "host_needs_hand",
        "timer_down",
        "file",
    )
    for key, entry in record["servers"].items():
        server = known.get(key)
        if (
            server is None
            or entry.get("removed")
            or entry.get("marker_invalid")
            or entry.get("file", "debug") != "debug"
        ):
            continue
        before = tuple(repr(entry.get(k)) for k in watched)
        status = _host.investigation_status(_srv(server), **_kw(server))
        due = _edit._parse_until(entry.get("until"))
        if not status.get("ok"):
            entry["host_error"] = (
                f"the Kea host's report could not be read: {status.get('detail') or status.get('code')}"[:300]
            )
            if status.get("code") in ("missing", "old"):
                entry["armed"] = False
            elif status.get("code") == "bad-state":
                # build 17 (Q168, INV-009): the host's record exists and cannot be read - an unreadable conflict, not "no session" (Health fails through `conflicted`)
                entry["host_conflict"] = {"unreadable": True, "detail": status.get("detail")}
                entry["armed"] = False
                entry["host_error"] = conflict_sentence(entry["host_conflict"])[:300]
        else:
            same_restore = "restore" not in entry or status.get("restore") == entry.get("restore")
            mine = due is not None and _edit._parse_until(status.get("until") or "") == due and same_restore
            if status.get("restored_at") and mine:
                # (Q284, M3) `not-running`: the host found no daemon and left it stopped - there is nothing the daemon runs to record, and the restore below drops the entry
                if (
                    entry.get("host_restored_at") != str(status["restored_at"])
                    and status.get("evidence") != HOST_NOT_RUNNING
                ):
                    # (row 2) the host's own timer restored it: once per restore, what the daemon runs now. (Q291, RE; A1-9) Where it RELOADED Kea, the commit in the host's own
                    # record goes with it, so that the server takes changes after a session that ended at its deadline as after one Jen ended
                    _record_daemon_after_reload(server, _host_reload(status))
                entry["host_restored_at"] = str(
                    status["restored_at"]
                )  # (`armed` stays: the restore asks the host once more, which answers "already restored")
                entry.pop("host_error", None)
                entry.pop("host_conflict", None)
                if status.get("evidence") == HOST_NOT_RUNNING:
                    # (Q284, M3; found by the walk) the host holds THIS session's record whatever Jen's entry says of the arm (an entry rebuilt after a damaged
                    # record does not say it): the restore goes through the host's answer, never through Jen's own file path and its one restart
                    entry["armed"] = True
                done.add(key)
            elif status.get("armed") and mine:
                entry["armed"] = True
                entry.setdefault("host_timer", "systemd")
                entry.pop("host_conflict", None)
                last_error, timer_error = status.get("last_error"), status.get("timer_error")
                if last_error and timer_error:
                    # (build 18 fixup) the timer is down AND the restore failed: "retried every minute" would be false - nothing runs the retry
                    line = f"{timer_error}; the last restore attempt failed: {last_error}"
                elif last_error:
                    line = f"the Kea host's restore failed and is retried every minute: {last_error}"
                elif timer_error:
                    line = str(timer_error)  # the timer's own line, never the restore's reason overwritten by it
                else:
                    line = ""
                if line and last_error and status.get("socket_note"):
                    # the host fell back to the log or the process because it could not ask Kea: said only when the restore also failed, so a working restore stays quiet
                    line += f" (the host could not ask Kea directly: {status['socket_note']})"
                if line:
                    entry["host_error"] = line[:300]
                else:
                    entry.pop("host_error", None)
                entry["host_needs_hand"] = bool(status.get("needs_hand"))
                if status.get("timer_active") is False:
                    entry["timer_down"] = int(entry.get("timer_down") or 0) + 1
                    _host.investigation_timer(
                        _srv(server)
                    )  # the next report says whether it took (ONE timer on the host, for both daemons)
                else:
                    entry.pop("timer_down", None)
            elif status.get("armed"):
                # an UNRESOLVED session on the host that is not this entry's: the host's record is authoritative and is not touched
                entry["host_conflict"] = {
                    k: status.get(k) for k in ("armed_at", "until", "restore", "jen", "log_path") if k in status
                }
                entry["armed"] = False
                entry["host_error"] = conflict_sentence(status)[:300]
            elif due is not None and due > now and _file_carries_marker(server) is False:
                _closed_outside(entry, host_holds_it=False)  # (Q288, LF)
                ended.add(key)
            elif due is not None and due > now:
                armed, lines, written, conflict = _arm_host(server, entry, entry["until"])
                if armed:
                    entry.pop("host_error", None)
                else:
                    if written:
                        _abandon_host_arm(server)
                    entry["armed"] = False
                    entry["host_error"] = (lines[0] if lines else "the Kea host could not be armed")[:300]
                    if conflict is not None:
                        entry["host_conflict"] = conflict
        if tuple(repr(entry.get(k)) for k in watched) != before and not _put(record, key, entry):
            logger.warning("investigation_logging: the host's report for %s could not be stored", _name(server))
    return done


def sweep(now: datetime | None = None, full: bool = False) -> dict:
    """Restore every expired investigation marker, and finish every restore that left the daemon behind. The cheap path looks only at
    the index; `full=True` also reads every SSH server's config (so a marker this Jen did not index - another Jen, a restored
    database, a person - is restored when expired and indexed when live). A failed restore keeps its index entry (with the error, which
    the Health row shows) and is retried next minute. An entry whose server is no longer in Jen is KEPT, marked removed: Jen can no
    longer reach it, and the Health row says how to restore it by hand.
    Returns {"restored": [names], "adopted": [names], "errors": [text]}."""
    now = now or _now()
    summary = {"restored": [], "adopted": [], "errors": []}
    with _lock:
        record = _record()
        known = _known(record)
        if record.get("damaged"):
            # a damaged record is a STOP: nothing else runs (no restores, no cheap-path observation, no orphan marking) until it has been rebuilt from
            # the servers; those run on the next minute's sweep, once the record is healthy (v5.68.0-beta.25, Q160)
            return _recover(record, known, now, summary)
        # v5.68.0-beta.28 (Q163, found by the walk): an entry is acted on only through the Kea it is about. A server id that now names a DIFFERENT Kea (the id of
        # a server removed by hand-editing jen.config, given to the next one added) used to be restored through the new server - which has no marker, so it was
        # "seen restored" and the entry dropped while the old Kea stayed at DEBUG - and a server that came back never lost the `removed` flag the sweep had set
        # while it was gone, so nothing protected it. Now: the same Kea back (same SSH host and config path) resumes its entry; a different one leaves it orphaned.
        elsewhere = {}
        resumed = []
        for key, entry in record["servers"].items():
            server = known.get(key)
            if server is None:
                continue
            if not _entry_matches(entry, server):
                elsewhere[key] = known.pop(key)  # not this entry's Kea: nothing below touches it for this entry
            elif entry.get("removed"):
                entry.pop("removed", None)
                entry.pop("error", None)
                resumed.append(key)
        if resumed:
            for key in resumed:
                _audit(
                    "INVESTIGATION_LOGGING_RESUMED",
                    record["servers"][key].get("name") or key,
                    "its server is back in Jen with the same SSH host and config path; the entry is live again",
                )
            if not _save(record):
                logger.warning("investigation_logging: the resumed entries %s could not be stored", resumed)
        ended: set = set()  # (Q288, LF) the entries whose file was read and carries no marker: ended outside this Jen
        host_done = _host_phase(known, record, now, ended)
        due = [
            (key, known[key])
            for key, entry in record["servers"].items()
            if key in known
            and (
                entry.get("file") == "restored"
                or key in host_done
                or (_edit._parse_until(entry.get("until")) or now) <= now
            )
        ]
        for key, entry in record["servers"].items():
            if key not in known and not entry.get("removed"):
                entry["removed"] = True
                if key in elsewhere:
                    entry["error"] = (
                        f"{entry.get('name') or 'This server'}: logging was turned on at {entry.get('ssh_host') or 'its host'}, but server {_parse_key(key)[0]} now names "
                        f"{elsewhere[key].get('ssh_host') or 'another Kea'}; Jen cannot put the log level back on {entry.get('ssh_host') or 'the first one'}"
                    )
                    why = f"its server id now names another Kea ({elsewhere[key].get('ssh_host')}); the log level on {entry.get('ssh_host')} is not restored"
                else:
                    entry["error"] = (
                        f"{entry.get('name') or 'This server'} was removed from Jen while investigation logging was on; "
                        "Jen cannot put its log level back"
                    )
                    why = "its server was removed from Jen with the log level not restored"
                _audit("INVESTIGATION_LOGGING_ORPHANED", entry.get("name") or key, why)
                if not _save(record):
                    logger.warning(
                        "investigation_logging: the removed-server flag for %s could not be stored",
                        entry.get("name") or key,
                    )
        scanned = {key for key, _s in due}
        # v5.68.0-beta.23 (Q158): an entry whose daemon state is not KNOWN (a reload that said ok and could not be read back, a daemon seen at
        # something else) is looked at again every minute - one config-get - so the Health row says "unconfirmed" only for as long as it is true
        for key, entry in record["servers"].items():
            if (
                key in known
                and key not in scanned
                and entry.get("file", "debug") == "debug"
                and entry.get("daemon") in ("unknown", "other")
                and not entry.get("marker_invalid")
            ):
                before = (entry.get("daemon"), entry.get("pending"), entry.get("file"))
                state = observe(known[key], entry)
                carries = _file_carries_marker(known[key])
                if carries is False:
                    # the STORED entry says the file carries DEBUG and it does not (a write after a lost reply was never stored): the file is the
                    # truth - the entry becomes "file restored", the restore path above finishes it next minute (fixup 4, F4)
                    entry["file"] = "restored"
                    entry["pending"] = entry.get("pending") or "reload"
                elif state == "debug" and carries is True:
                    entry["pending"] = None
                if (entry.get("daemon"), entry.get("pending"), entry.get("file")) != before and not _put(
                    record, key, entry
                ):
                    logger.warning(
                        "investigation_logging: the observed state of %s could not be stored", entry.get("name") or key
                    )
        if full:
            for key, server in known.items():
                if key in scanned:
                    continue
                try:
                    cfg, _sha = _host.read_config_versioned(_srv(server), _svc(server))
                except Exception as e:
                    summary["errors"].append(f"{_name(server)}: could not read its config ({type(e).__name__})")
                    continue
                # v5.68.0-beta.14 (Q149): every marker the scan reads is validated NOW, not at its deadline. A damaged one is
                # indexed (or its entry marked) damaged at once - Health red, the by-hand text, the DEBUG left exactly as it is
                problem = _edit.validate_investigation_marker(cfg, **_kw(server)) if cfg else ""
                if problem:
                    entry = record["servers"].get(key) or _entry_for(server, _iso(now))
                    first_time = not entry.get("marker_invalid")
                    entry["marker_invalid"] = True
                    if _raw_marker_text(cfg, _svc(server)) and "damaged_marker" not in entry:
                        entry["damaged_marker"] = _raw_marker_text(cfg, _svc(server))
                    entry["error"] = marker_invalid_text(server, entry)[:900]
                    _put(record, key, entry)
                    if first_time:
                        summary["errors"].append(
                            f"{_name(server)}: the investigation-logging marker is damaged ({problem})"
                        )
                        _audit(
                            "INVESTIGATION_LOGGING_MARKER_DAMAGED",
                            _name(server),
                            f"the marker's own record of the old log level is unreadable ({problem}); Jen changed nothing",
                        )
                    continue
                marker = _edit.investigation_marker(cfg, **_kw(server)) if cfg else None
                held = record["servers"].get(key)
                if cfg and not marker and held and _says_debug(held):
                    # (Q288, LF) the entry says the file carries DEBUG and the file that was just read does not: the session was ended outside this Jen. The host
                    # may still hold its record of it (`armed` stays, so the restore below disarms it)
                    _closed_outside(held, host_holds_it=True)
                    ended.add(key)
                    if not _put(record, key, held):
                        logger.warning(
                            "investigation_logging: the ended entry for %s could not be stored", _name(server)
                        )
                    due.append((key, server))
                    continue
                if not marker:
                    # v5.68.0-beta.23 (Q158): the FILE is clean. The scan reads the DAEMON too - a running logger at DEBUG carrying the
                    # jen-investigation marker with no entry is the "file restored, daemon DEBUG, nothing owed" state a lost reload reply used
                    # to leave, whatever caused it. It is indexed with the daemon step owed and finished below (reload, then the documented
                    # restart), and the daemon is observed again afterward.
                    seen = daemon_logger(server)
                    if (
                        record["servers"].get(key) is None
                        and seen is not None
                        and seen["marker"] is not None
                        and _at_investigation_level(seen)
                    ):
                        entry = _entry_for(server, str(seen["marker"].get("until") or _iso(now)))
                        entry.update(file="restored", daemon="debug", pending="reload", mode="adopted")
                        entry["observed_at"], entry["seen"] = _iso(now), _describe(seen, _svc(server))
                        if not _edit.restore_problem(seen["marker"].get("restore")):
                            entry["restore"] = seen["marker"]["restore"]
                        if not _put(record, key, entry):
                            logger.warning(
                                "investigation_logging: the adopted entry for %s could not be stored", _name(server)
                            )
                        summary["adopted"].append(_name(server))
                        _audit(
                            "INVESTIGATION_LOGGING_ADOPTED",
                            _name(server),
                            "the running Kea was at investigation DEBUG with its config file already clean; Jen is asking it to re-read the file",
                        )
                        due.append((key, server))
                    continue
                if held and held.get("marker_invalid"):
                    # a person repaired the marker by hand: it reads again, so the entry stops saying it is damaged
                    held.pop("marker_invalid", None)
                    held.pop("error", None)
                    _put(record, key, held)
                if (_edit._parse_until(marker.get("until")) or now) <= now:
                    due.append((key, server))
                elif key not in record["servers"]:
                    entry = _entry_for(server, marker["until"])
                    entry["mode"] = "adopted"
                    if not _edit.restore_problem(marker.get("restore")):
                        entry["restore"] = marker["restore"]
                    observe(server, entry)
                    entry["pending"] = None if entry["daemon"] == "debug" else "reload"
                    if not _put(record, key, entry):
                        logger.warning(
                            "investigation_logging: the adopted entry for %s could not be stored", _name(server)
                        )
                    summary["adopted"].append(_name(server))
                    _audit(
                        "INVESTIGATION_LOGGING_ADOPTED",
                        _name(server),
                        f"found a live investigation-logging marker (until {marker['until']}) that this Jen had not indexed",
                    )
        for key, server in due:
            name = _name(server)
            outcome = _restore(server, record, now, "investigation logging expired: log level put back")
            if outcome["ok"]:
                summary["restored"].append(name)
                why = ENDED_OUTSIDE if key in ended else "expired; restored by the sweep"
                _audit("INVESTIGATION_LOGGING_OFF", name, f"{why} ({outcome['mode']})")
            else:
                text = (outcome["lines"] or ["restore failed"])[-1]
                entry = record["servers"].get(key)
                if (
                    entry is None
                ):  # e.g. a marker found by the full scan whose restore failed: index it so the Health row sees it
                    entry = _entry_for(server, _iso(now))
                    entry["error"] = text[:300]
                    _put(record, key, entry)
                summary["errors"].append(f"{name}: {text}")
    return summary


def run_sweep_job() -> dict:
    """What the one-minute scheduler job calls: a full scan every FULL_SCAN_EVERY-th run, the cheap path otherwise."""
    _runs["n"] += 1
    # a damaged record is rebuilt by a full read of every server on EVERY tick until it is healthy again (v5.68.0-beta.25, Q160), not every tenth
    damaged = _record().get("damaged")
    return sweep(full=bool(damaged) or (_runs["n"] % FULL_SCAN_EVERY == 1))

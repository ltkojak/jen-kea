"""
jen/services/kea_api_config.py
──────────────────────────────
Q212 (7.0.0-beta.1) - a Kea server's configuration changed over the daemon's OWN API: `config-get`, `config-hash-get`, `config-test`, `config-set`, `config-write`.
No SSH, no restart. This is the ONE module that sends `config-set`, `config-write` or `config-hash-get` (a source test pins it, `tests/test_kea_host.py`), it posts only through
`jen.services.kea.kea_command` (so `credentials.resolve` chooses every credential and nothing here can name a host), and it imports nothing that speaks SSH.

Every function answers the HostResult shape the file path already answers (`kea_host._from_helper_test`): `{"ok", "code", "detail", "via": "api", "sha256"?}` - so the
change set, the restore and the import dispatch on the transport and read nothing new. `code` is one of:

    ok | conflict | testerror | guard | set-failed | write-failed | unverified | unknown | noanswer | investigation-on | nokey | noservice

`needs_hands` (a bool, beside the code) is set when the daemon may be in a state Jen cannot name: the line a person reads says both digests.

**A file or a daemon that cannot be read is not a difference; a write's own guards decide** (Q217, AB8). `apply` step (8) and `api_daemon_differs` both cite this: a write the daemon's own digest proved
is `ok` with a note when the file cannot be read back; only a file that WAS read and does not carry what the daemon runs is `unverified`.

What this module knows of Kea, from the rows of `tests/kea_compat/test_config_write.py` (docs/ARCHITECTURE.md 3.17):
  - `config-get` is not redacted (database passwords in plain text): a reply is NEVER logged, nor is a `config-set` payload; this module logs command names and digests only.
  - the digest is under `arguments.hash` on `config-get`, `config-set` and `config-hash-get`; Jen cannot compute it, so it is only ever compared with another digest the daemon gave.
  - Kea has NO compare-and-set (a stale `config-set` is accepted): `apply` compares first, and the daemon's own `config-get` afterward is the record.
  - a refused `config-set` does NOT always leave the old configuration serving (Q282, T11; lane S2's records `F6-refused-set-*` in `pass/q282/s2/out/<version>/F-dhcp6.jsonl` and `F-dhcp4.jsonl`, the same on kea-dhcp4
    and kea-dhcp6, on 3.0.5, 3.2.1 and 3.3.4; the process is alive in every case). (a) A parser refusal leaves the old document, its hash and a daemon that serves. (b) A lease-database or commit refusal
    (`max-queue-size` 0 with updates on, a lease file in a missing directory) leaves the OLD document and the SAME hash and NO lease manager: the daemon cannot serve. (c) A D2-client start refusal (a `sender-ip`
    that is not the host's) leaves the NEW document and a new hash although the set was refused. In (b) and (c) a `config-set` of the old document restores everything. So a refusal is followed by the previous
    configuration sent again and proved by the daemon's own `config-get` (`_undo`), never by an assumption and never by a question whose answer (a digest) is the same in (a) and (b).
  - (Q283, D2; the pass on 7.4.0-beta.3, rows R1 = C7 = C2, C3 and C4) the ONE proof rule of a `config-set`: **a `config-set` that got no answer is sent again, the same document, up to `SET_ATTEMPTS` times;
    the first reply Kea MADE is the answer; no answer at all is `needs_hands`. A digest, a canonical compare or `_carries` never stands in for an answer to a `config-set`.** After a set that was not answered,
    every question Jen can ask reads the same in "the set never arrived", "it was refused and the daemon holds the old document with no lease manager" (b) and, for the candidate, "it was applied" and
    "it was refused and is held" (c). So an undo is proved only when Kea ANSWERED the undo's own set with success, and a forward set that was never answered ends `noanswer`, whatever `config-get` then shows.
    The SETTLEMENT of the pending row such a change leaves (`_reconcile_pending`; lane S of Q283) holds to the same rule: before it removes a row whose BEFORE digest the daemon shows, it sends the daemon
    its own `config-get` document with `config-set` and removes the row only on Kea's success (which, in (b), also gives the daemon its lease manager back); before it writes the file of a row whose
    candidate the daemon carries, it sends the daemon the configuration it shows with `config-set` (never the candidate, a subset of it when somebody added to the daemon since) and writes only on Kea's success (in (c) Kea refuses it again: the row stays and nothing is written). A restore over a row the
    daemon carries asks the same question (`_stale_pending`).
  - `config-write` (no filename) persists what runs, in place; a change a restart would lose did not stand.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import pathlib
import re
import time

from jen.services import config_revisions as _rev
from jen.services import dhcp_options as _opts
from jen.services import kea as _kea
from jen.services import kea_config_edit as _edit
from jen.services import kea_host as _host

logger = logging.getLogger(__name__)

# (Q282) kea-dhcp6 takes the path kea-dhcp4 has, by parameter: this table is what "served over the API" means, and `kea_changeset._transport` says `file` or `off` for every service not in it
# (D2 stays there). Until 7.4.0-beta.3 it held kea-dhcp4 only: ISC's own dhcp4 image has no kea-dhcp6 binary, so Q211's row 10 could not be built against a real daemon (run 41703269176).
SERVICE_KEY = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6"}

# Kea cuts a control connection at 10 s (not configurable); one second more than that is the whole wait, and a test narrows it.
COMMAND_TIMEOUT = 15
# `config-write` writes what runs and is idempotent: it is re-sent when no answer came, never when Kea answered.
WRITE_ATTEMPTS = 3
# (Q283, D2) `config-set` of one document is idempotent too: it is re-sent while no answer came, and the first reply Kea MADE is the answer (`_set_until_answered`).
# Two, not three (lane S of Q283): each unanswered attempt is one `COMMAND_TIMEOUT` under the change lock, a settlement may send a set of its own before the change's, and a request ends inside
# gunicorn's 120 s (the measured paths are in `pass/q283/s/for_merge.md`).
SET_ATTEMPTS = 2

PENDING = "pending"

TRANSPORTS = ("api", "file", "off")


def server_is_read_only(server: dict) -> bool:
    """(Q282, T1; Q283, F1) Read-only is the server's, for both daemons, and it is ONE reading: no change set writes to kea-dhcp4 there. That is `config_transport` `off` or a value that reads as `off`,
    and equally the server Read-only by derivation: no `config_transport` and no SSH host, or `file` with no SSH host (`kea_changeset._transport(server, "dhcp4")` is `off` for exactly these)."""
    declared = declared_transport(server, "dhcp4")
    return declared == "off" or (declared == "file" and not server.get("ssh_host"))


def declared_transport(server: dict, service: str = "dhcp4") -> str:
    """The server's `config_transport` setting, in ONE place (the change set, the file path's choke point and the capability badge all read it here): `api | file | off`. ABSENT (or blank) is exactly
    today's behavior - `file` when the server has an SSH host, `off` when it has none (an API-only server was never a write target and stays one until its operator switches it). A value that is not
    one of the three, spelled exactly, reads as `off`: `API`, `yes` and `ssh` are mistakes, and a mistake never grants a write path.

    (Q282, T1) Each daemon has its own write mode. For `dhcp6` the answer is: `off` when the server is Read-only (`server_is_read_only`: an `off`, a value that reads as `off`, or a server with no write
    path for kea-dhcp4 at all - Q283, F1: a server whose pages say Read-only never has kea-dhcp6 on Live API); `api` when the server's
    `config_transport6` is exactly `api`; else what kea-dhcp6 has always had, `file` with an SSH host and `off` without. So a server whose kea-dhcp4 is on Live API keeps kea-dhcp6 on the file
    path until a superadmin switches kea-dhcp6 too, and the server's Read-only still covers both daemons. Any other service reads as kea-dhcp4 does."""
    raw = server.get("config_transport")
    absent = raw is None or str(raw).strip() == ""
    if service == "dhcp6":
        if server_is_read_only(server):
            return "off"
        if str(server.get("config_transport6") or "").strip() == "api":
            return "api"
        return "file" if server.get("ssh_host") else "off"
    if absent:
        return "file" if server.get("ssh_host") else "off"
    value = str(raw).strip()
    return value if value in TRANSPORTS else "off"


def _for(service: str) -> dict:
    """(Q282, T3) The keyword a call carries for a daemon other than kea-dhcp4: nothing for `dhcp4`, so every call kea-dhcp4 makes is the call it made before this release (a caller, or a test, that
    stands in for `stored_probe(server_id)`, `probe_gate(server, source)` or `_bound(server)` is still called exactly so), and `service=` for the daemon that is not."""
    return {} if service == "dhcp4" else {"service": service}


def dhcp6_address(server: dict) -> str:
    """The address kea-dhcp6 is asked at on `server` (`kea.configured_url`: the server's `api6_url`, which is its `api_url` in Control Agent mode), or `""` when it has none."""
    return (
        server.get("api6_url", "") or ""
    )  # `kea.configured_url(server, "dhcp6")` for a server dict, and a dict read: the gate reaches nothing remote (`tests/test_the_gate_is_a_read.py`)


def endpoint_key(url) -> str:
    """The identity of a Kea endpoint as two sections can disagree about it (Q219 BI5 b, AD8): the lower-cased host and port of an `api_url`, never its path, never user-info. `""` for no address."""
    from urllib.parse import urlsplit

    text = str(url or "").strip()
    if not text:
        return ""
    try:
        parts = urlsplit(text if "://" in text else f"http://{text}")
        host = (parts.hostname or "").lower()
        return f"{host}:{parts.port}" if parts.port else host
    except ValueError:
        return text.lower()


def _endpoint_of(server: dict, service: str) -> str:
    """(Q282, T3) The endpoint a daemon is reached at: kea-dhcp4's `api_url`, kea-dhcp6's resolved address (`dhcp6_address`)."""
    return endpoint_key(dhcp6_address(server) if service == "dhcp6" else server.get("api_url"))


def shares_endpoint(server: dict, servers, service: str = "dhcp4") -> bool:
    """Does another server of `servers` name the same Kea endpoint as `server`? (Two sections on one daemon make every change set abort with "changed since you started": the second server's write sees the
    first's.) (Q282) For `dhcp6` the endpoints compared are the two servers' kea-dhcp6 addresses."""
    mine = _endpoint_of(server, service)
    return bool(mine) and any(
        s is not server and s.get("id") != server.get("id") and _endpoint_of(s, service) == mine for s in servers or []
    )


def _name(server: dict) -> str:
    return server.get("name") or server.get("ssh_host") or f"Server {server.get('id')}"


def _result(ok: bool, code: str, detail: str = "", sha256: str | None = None, **extra) -> dict:
    out = {"ok": ok, "code": code, "via": "api"}
    if detail:
        out["detail"] = detail
    if sha256:
        out["sha256"] = sha256
    out.update(extra)
    return out


def _cmd(server: dict, service: str, command: str, arguments: dict | None = None, timeout=None) -> dict:
    """The one sender: `kea_command` with this module's wait. Logs the command's name and its result code, never an argument or a reply."""
    reply = _kea.kea_command(command, service, arguments, server=server, timeout=timeout or COMMAND_TIMEOUT)
    logger.debug("kea_api_config: %s on %s -> result %s", command, _name(server), reply.get("result"))
    return reply


def _answered(reply: dict) -> bool:
    """Kea sent this reply (a refusal included); False for one Jen fabricated for a transport fault - read by the `transport` key, never by the sentence."""
    return "transport" not in reply


def _ok(reply: dict) -> bool:
    return _answered(reply) and reply.get("result") == 0


def _text(reply: dict) -> str:
    return str(reply.get("text") or "").strip()[:300]


def _digest(reply: dict) -> str | None:
    value = (reply.get("arguments") or {}).get("hash") if isinstance(reply.get("arguments"), dict) else None
    return value if isinstance(value, str) and value else None


def _section(cfg: dict | None, service: str) -> dict:
    # (Q227, AM13) a configuration whose top level is not an object (a hand-written file that is a JSON array) has no section: this raised AttributeError out of the rollback gate
    if not isinstance(cfg, dict):
        return {}
    return cfg.get(SERVICE_KEY.get(service, ""), {}) or {}


# Kea renders some singular keys of a file as lists in `config-get` (docs/ARCHITECTURE.md 3.17: `hosts-database` comes back as `hosts-databases`, `control-socket` as `control-sockets`). The table's SOURCE is a
# compat row (`tests/kea_compat/test_config_write.py::test_11_what_config_get_renames`, Q216 BF4): a row and this table that disagree are settled by the row, and the table is edited.
RENAMED_KEYS = {"hosts-database": "hosts-databases", "control-socket": "control-sockets"}

# The ONE kind of string Kea re-renders: a pool "a - b" is reported as "a-b" (compat run 41712142556). The spacing rule is for a string AT one of these paths (indexes blanked; a shared network's
# subnets are the same shape one level down) and nowhere else: a `user-context.pool` and a top-level `pool` compare exactly. A path the compat row reports that is not one of these is a new entry
# here, named, never a wider rule (Q216 BF5, Q217 AB15).
SPACE_INSENSITIVE_PATHS = frozenset({"subnet4[].pools[].pool", "subnet6[].pools[].pool", "subnet6[].pd-pools[].prefix"})
_INDEX = re.compile(r"\[\d+\]")
# (Q282, T12) The identifier of kea-dhcp6's `server-id` is hexadecimal and `config-get` writes it in CAPITALS whatever the file said (`02aaa00017b1` is `02AAA00017B1`; the pass on Q281, lane S2, all of 3.0.5, 3.2.1 and 3.3.4,
# and the real run of this Q). A file a person wrote in lower case, which the daemon loaded, was therefore never "the daemon's configuration". The rule is for a string at THIS path of the section (`Dhcp6.server-id.identifier`
# or the path without its section) and nowhere else, and compares the characters of one hexadecimal string without their case.
CASE_INSENSITIVE_PATHS = frozenset({"server-id.identifier"})


def _case_insensitive(path: str) -> bool:
    blank = _INDEX.sub("[]", path)
    return any(
        blank == known or blank == f"{key}.{known}" for known in CASE_INSENSITIVE_PATHS for key in SERVICE_KEY.values()
    )


#: THE one reading of a pool string lives in the pure module `kea_config_edit` (it needs `ipaddress`, which this module does not import)
_pool_range = _edit.pool_range


def _same_pool(running: str, candidate: str) -> bool:
    """(Q282, T12) Two spellings of one pool: `config-get` reports a range that is exactly a prefix AS the prefix (`2001:db8:5::100-2001:db8:5::1ff` is `2001:db8:5::100/120`; kea-dhcp4 and kea-dhcp6 on
    3.0.5, 3.2.1 and 3.3.4 alike, lane S2's F10 and this Q's real run). The same first and last address, in one family, is one pool; a string that is not a pool is only ever equal to itself."""
    a, b = _pool_range(running), _pool_range(candidate)
    return a is not None and a == b


def _is_pool_path(path: str) -> bool:
    blank = _INDEX.sub("[]", path)
    return blank.endswith("pools[].pool") and "pd-pools" not in blank and "user-context" not in blank


def _space_insensitive(path: str) -> bool:
    blank = _INDEX.sub("[]", path)
    return any(blank == known or blank.endswith("." + known) for known in SPACE_INSENSITIVE_PATHS)


# (Q269, BR4) The TWO things Kea re-renders in a list of reservations, measured on kea-dhcp4 3.0.5, 3.2.1 and 3.3.4 (the pass on v7.3.0-beta.4, reader D; kea-compat rows test_11 and
# test_12): `config-get` lists a reservation list in ascending order of the identifier's BYTES, whatever its type and whatever the file's order, and it re-spells the identifier itself
# (`client-id`, `circuit-id` and `flex-id` as plain hex in capitals, text in single quotes as its bytes; `hw-address` and `duid` in lower case with colons). A file a person wrote in the
# spelling of ISC's own documentation was therefore never "the daemon's configuration", and every write to that server was refused. So, at these paths and nowhere else: a reservation
# list is compared entry by entry AFTER each of the file's entries is put beside the daemon's entry for the same identifier (same key name, same bytes), and an identifier is compared by
# its bytes. Everything else of a reservation (its address, hostname, options, classes) is compared exactly, as before. A list whose identifiers cannot be matched one to one (an entry
# without one, the same one twice, one the other side lacks) is compared by position, as before, and so reads as a difference. Nothing under a `user-context` is touched.
RESERVATION_LIST_KEY = "reservations"
RESERVATION_IDENTIFIER_KEYS = _edit.RESERVATION_IDENTIFIERS


def _is_reservation_list(path: str) -> bool:
    blank = _INDEX.sub("[]", path)
    return "user-context" not in blank and (blank == RESERVATION_LIST_KEY or blank.endswith("." + RESERVATION_LIST_KEY))


def _is_reservation_identifier(path: str) -> bool:
    blank = _INDEX.sub("[]", path)
    holder, _dot, key = blank.rpartition(".")
    return key in RESERVATION_IDENTIFIER_KEYS and holder.endswith("[]") and _is_reservation_list(holder[:-2])


#: THE one reading of a reservation identifier lives in the pure module `kea_config_edit` (Q270, lane T's rule moved so that the file's
#: reservations are keyed by it too); this is the same function under the name this module has always had.
identifier_bytes = _edit.identifier_bytes


def _same_identifier(running: str, candidate: str) -> bool:
    """Two spellings of one identifier: the same bytes by `identifier_bytes`. A value that is not an identifier Kea would read is only ever equal to itself."""
    a, b = identifier_bytes(running), identifier_bytes(candidate)
    return running == candidate if a is None or b is None else a == b


def _reservation_identity(entry: object):
    """`((key name, bytes as hex), ...)` for the identifier keys a reservation carries, or None for an entry that carries none Kea would read."""
    if not isinstance(entry, dict):
        return None
    found = []
    for key in RESERVATION_IDENTIFIER_KEYS:
        if key in entry:
            hexed = identifier_bytes(entry[key])
            if hexed is None:
                return None
            found.append((key, hexed))
    return tuple(found) or None


def _is_subnet_list(path: str) -> bool:
    """Is `path` a list of subnets: `subnet4` or `subnet6` of the section or of a shared network?"""
    return _INDEX.sub("[]", path).rpartition(".")[2] in ("subnet4", "subnet6")


def _subnet_identity(entry: object):
    """A subnet's `id` (a whole number, never a bool), or None."""
    found = entry.get("id") if isinstance(entry, dict) else None
    return found if isinstance(found, int) and not isinstance(found, bool) else None


# (Q288, MR) The lists `config-get` returns in an order of its own, measured with `config-set` on real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4: subnets by `id`, shared networks by `name`, pools and
# delegated-prefix pools by the range they name, reservations by identifier, `option-data` and `option-def` grouped by option space (the order within one space is kept), and two lists that are
# sets of strings (`interfaces-config.interfaces`, kea-dhcp6's `relay-supplied-options`). Every other list measured (client classes, hook libraries, loggers, relay addresses, the classes of a
# pool or a subnet, `host-reservation-identifiers`, `mac-sources`) comes back as it was sent and is compared by position.
_SET_LIST_PATHS = ("interfaces-config.interfaces", "relay-supplied-options")
_SPACE_GROUPED_LISTS = ("option-data", "option-def")


def _pool_identity(entry: object):
    """The first and last address a pool names (`_pool_range`), or None."""
    found = entry.get("pool") if isinstance(entry, dict) else None
    return _pool_range(found) if isinstance(found, str) else None


def _pd_pool_identity(entry: object):
    """The prefix a delegated-prefix pool names, as its range, or None."""
    if not isinstance(entry, dict):
        return None
    prefix, length = entry.get("prefix"), entry.get("prefix-len")
    if not isinstance(prefix, str) or not isinstance(length, int) or isinstance(length, bool):
        return None
    return _pool_range(f"{prefix.strip()}/{length}")


def _network_identity(entry: object):
    """A shared network's `name`, or None."""
    found = entry.get("name") if isinstance(entry, dict) else None
    return found if isinstance(found, str) and found else None


def _space_identities(entries: list, default: str) -> list:
    """`(space, n)` for each option or option definition: the n-th of its option space. That is what stays the same when Kea groups such a list by space. None for an entry that is no object."""
    seen: dict = {}
    out: list = []
    for entry in entries:
        space = entry.get("space", default) if isinstance(entry, dict) else None
        if not isinstance(space, str):
            out.append(None)
            continue
        seen[space] = seen.get(space, 0) + 1
        out.append((space, seen[space]))
    return out


def _identities(running: list, candidate: list, blank: str):
    """`(the daemon's identities, the file's)` for the list at `blank` (indexes blanked), or None for a list Kea keeps in the order it was sent."""
    key = blank.rpartition(".")[2]
    if key in _SPACE_GROUPED_LISTS:
        # (an entry that says no space is one of the daemon's own: `config-get` always writes the space out)
        default = (
            "dhcp6" if any(isinstance(e, dict) and e.get("space") == "dhcp6" for e in running + candidate) else "dhcp4"
        )
        return _space_identities(running, default), _space_identities(candidate, default)
    if key == "pools":
        identify = _pool_identity
    elif key == "pd-pools":
        identify = _pd_pool_identity
    elif key == "shared-networks":
        identify = _network_identity
    elif _is_subnet_list(blank):
        identify = _subnet_identity
    elif _is_reservation_list(blank):
        identify = _reservation_identity
    else:
        return None
    return [identify(entry) for entry in running], [identify(entry) for entry in candidate]


def _in_the_daemons_order(running: list, candidate: list, path: str) -> list:
    """`candidate` with each entry beside the daemon's entry for the same thing, when `path` is a list Kea returns in an order of its own and the two lists name the same things, each once; else
    `candidate` as it is. The lists are the same length (the caller checked). Nothing inside a `user-context` or a hook library's `parameters` is touched.

    (Q285; the pass on Q284, HL 1) A list of SUBNETS is matched by `id`: Kea reports a network's subnets sorted by id, and Jen appends a subnet it moves into a network, so a move
    into a network that holds a subnet with a higher id was compared by position, read "neither the state before it nor the change" and could never be settled.
    (Q288, MR) The same held for every other list above: a shared network added beside one whose name sorts later, a pool added below an existing one."""
    if _kept_verbatim(path):
        return candidate
    blank = _INDEX.sub("[]", path)
    if any(blank == known or blank.endswith("." + known) for known in _SET_LIST_PATHS):
        entries = running + candidate
        same = all(isinstance(e, str) for e in entries) and sorted(running) == sorted(candidate)
        return list(running) if same else candidate
    found = _identities(running, candidate, blank)
    if found is None:
        return candidate
    theirs, identities = found
    mine = {}
    for identity, entry in zip(identities, candidate, strict=True):
        if identity is None or identity in mine:
            return candidate
        mine[identity] = entry
    if None in theirs or len(set(theirs)) != len(theirs) or set(theirs) != set(mine):
        return candidate
    return [mine[identity] for identity in theirs]


# Keys of `interfaces-config` that `config-get` OMITS when they hold their default (compat row 11, Kea 3.0.5, 3.2.1 and 3.3.3: a file carrying `service-sockets-require-all: false` and
# `service-sockets-max-retries: 0` comes back without them). A file that carries one at its default is carried by a daemon that does not report it; any other value is a difference.
# (Q228, F1) `dhcp-socket-type: "raw"` is the third: the first real walk of the Write mode card (the maintainer's kea-dhcp4, 2026-11-11) answered "the file says "raw", the daemon nothing"
# for a file the daemon had loaded a month after it was written, and asked for a consent to discard an edit that did not exist. Kea reports the key only when it is `udp`. The compat
# job never met it because its own file says `udp` (a runner's NICs); row 15 now starts a daemon on a file that says `raw` and records what each version reports for this key and for
# the three other keys of `interfaces-config` an operator can write at their default. An entry is added here on that row's evidence or a daemon's own answer, never on the manual's.
OMITTED_AT_DEFAULT = {
    "service-sockets-require-all": False,
    "service-sockets-max-retries": 0,
    "dhcp-socket-type": "raw",
    # (Q229) measured by kea-compat row 15 on Kea 3.0.5, 3.2.1 and 3.3.3 (run 43110001320): `config-get` omits both at these values, as it omits `dhcp-socket-type: raw`
    "outbound-interface": "same-as-inbound",
    "service-sockets-retry-wait-time": 5000,
}


_MISSING = object()


def _comment_moved(running: dict, key: str, value: object) -> bool:
    """(Q282, T12) `config-get` does not keep a `comment` key: Kea's parser moves it into the object's `user-context` (`{"comment": "..."}`; the pass on Q281, lane S2, kea-dhcp4 and kea-dhcp6 on 3.0.5, 3.2.1 and 3.3.4
    alike). A file that says `comment` at one object is carried by a daemon whose SAME object holds that text at `user-context.comment`, and by nothing else."""
    context = running.get("user-context")
    return key == "comment" and isinstance(value, str) and isinstance(context, dict) and context.get("comment") == value


def _kept_verbatim(path: str) -> bool:
    """(Q283, C11) Is the object at `path` inside a `user-context` or a hook library's `parameters`? Kea keeps both maps as they were written, so a `comment` key there is a key like any other and is
    never moved: `{"user-context": {"comment": "x"}}` is not carried by a daemon whose `user-context` holds `{"user-context": {"comment": "x"}}`."""
    return any(part in ("user-context", "parameters") for part in _INDEX.sub("", path).split("."))


def _same_bytes(running: dict, candidate: dict) -> bool:
    """(Q288) Are two `option-data` entries the same bytes? Jen writes a custom option's hex in small letters and Kea answers it in capitals (3.0.5, 3.2.1 and 3.3.4)."""
    if candidate.get("csv-format") is not False or running.get("csv-format") is not False:
        return False
    a, b = running.get("data"), candidate.get("data")
    return isinstance(a, str) and isinstance(b, str) and a.upper() == b.upper()


def _unnamed_bytes(running: dict, candidate: dict) -> bool:
    """(Q288) Is `running` the entry `candidate` with no name? Kea keeps no name for a code it has no definition of, so the `custom-224` Jen writes beside a custom option's
    bytes is not in `config-get` (3.0.5, 3.2.1 and 3.3.4). The code stays the identity and is compared."""
    return "name" not in running and candidate.get("csv-format") is False and running.get("csv-format") is False


def _walk(running: object, candidate: object, under: str | None = None, path: str = ""):
    """THE one walk (Q217 BG3 b): `None` when the configuration the daemon RUNS carries everything the candidate said, else `(path, candidate_leaf, running_leaf)` for the FIRST thing it does not -
    the path built as the walk descends (`Dhcp4.subnet4[2].pools[0].pool`; the caller prefixes the section). `config-get` returns the daemon's configuration with Kea's own defaults written out (45 keys
    at the top of `Dhcp4`, 13 per subnet and one per pool - docs/ARCHITECTURE.md 3.17, row 08), so a candidate Jen built is a SUBSET of what the daemon reports after it takes it: every key present with
    an equal value, lists the same length and elementwise the same. Equality would never hold for a subnet Jen just added. Used with a check of the BEFORE state FIRST, never alone: a candidate that only
    deletes is a subset of the configuration it came from. `under` is the key a value sits below: a candidate key Kea renames (`RENAMED_KEYS`) is carried by the list that took its place, and a string
    is compared without its spaces only under a `pool` key."""
    if isinstance(candidate, dict):
        if not isinstance(running, dict):
            return (path, candidate, running)
        for k, v in candidate.items():
            here = f"{path}.{k}" if path else k
            if under == "option-data" and (
                (k == "data" and _same_bytes(running, candidate))
                or (k == "name" and _unnamed_bytes(running, candidate))
            ):
                continue
            if k in running:
                found = _walk(running[k], v, k, here)
                if found is not None:
                    return found
                continue
            renamed = running.get(RENAMED_KEYS.get(k, ""))
            if isinstance(renamed, list) and len(renamed) == 1:
                found = _walk(
                    renamed[0], v, k, here
                )  # (the list Kea reports in the key's place: descend, so a difference is named at its own path, never as the whole object)
                if found is None:
                    continue
                return found
            if isinstance(renamed, list):
                return (
                    here,
                    v,
                    renamed,
                )  # (Q218 BH5 c, AC16) the daemon runs MORE (or fewer) than the one the file says: named by its count, never "nothing"
            if not _kept_verbatim(path) and _comment_moved(running, k, v):
                continue
            if (
                under == "interfaces-config"
                and k in OMITTED_AT_DEFAULT
                and v == OMITTED_AT_DEFAULT[k]
                and type(v) is type(OMITTED_AT_DEFAULT[k])
            ):
                continue
            return (here, v, _MISSING)
        return None
    if isinstance(candidate, list):
        if not isinstance(running, list):
            return (path, candidate, running)
        if len(running) != len(candidate):
            return (path, candidate, running)
        candidate = _in_the_daemons_order(running, candidate, path)
        for i, (r, c) in enumerate(zip(running, candidate, strict=True)):
            found = _walk(r, c, under, f"{path}[{i}]")
            if found is not None:
                return found
        return None
    if isinstance(running, str) and isinstance(candidate, str):
        if _space_insensitive(path):
            same = running.replace(" ", "") == candidate.replace(" ", "")
            if not same and _is_pool_path(path):
                same = _same_pool(running, candidate)
        elif _case_insensitive(path):
            same = running.upper() == candidate.upper()
        elif _is_reservation_identifier(path):
            same = _same_identifier(running, candidate)
        else:
            same = running == candidate
        return None if same else (path, candidate, running)
    if isinstance(running, bool) or isinstance(candidate, bool):  # (AB3) Python says True == 1: Kea does not
        return None if type(running) is type(candidate) and running == candidate else (path, candidate, running)
    return None if running == candidate else (path, candidate, running)


def _carries(running: object, candidate: object, under: str | None = None) -> bool:
    """Does the configuration the daemon RUNS carry everything the candidate said? `first_difference` answers the same question with the path; this is its negation, so they cannot disagree."""
    return _walk(running, candidate, under) is None


def first_difference(running: object, candidate: object, under: str | None = None, path: str = "") -> str:
    """The FIRST path of `candidate` that `running` does not carry (`""` when it is carried): the one walk, as a path."""
    found = _walk(running, candidate, under, path)
    return "" if found is None else (found[0] or "/")


def _is_the_change(server: dict, service: str, cfg: dict | None, candidate: dict | None) -> bool | str:
    """(Q284, S3; the pass on Q283, FK 3) Is the configuration the daemon SHOWS the change a pending record holds, and nothing else? `_carries` alone is a subset walk: it does not look for what
    a change took AWAY (a client class detached from a subnet is "carried" by a daemon that still has it), nor for what somebody added since. So a settlement may call a change the daemon's only
    when the two documents are EQUAL under the walk's own rules, asked in both directions: everything the change says is in the daemon (`_carries`), and everything the daemon runs is in the change
    (`_carries` the other way round), or is one of the defaults Kea writes out for its version (`_lacks` with `defaults_for`: the reverse walk the file proof uses), or is an EMPTY list or object
    (`empties`: nothing a change can have taken away is left in it, and a real kea-dhcp4 writes `option-data: []` into a class, which the vector of its version does not list).

    `True`: it is the change. `False`: the daemon does not carry what the change wrote. A SENTENCE: it carries all of it and Jen cannot tell whether that is all - the reason, for `CANNOT_TELL`
    (no vector for this daemon's version, or the first key the daemon runs that the change does not say). Never finished on a sentence."""
    running, said = _section(cfg, service), _section(candidate, service)
    if not isinstance(running, dict) or not isinstance(said, dict) or not said or not _carries(running, said):
        return False
    if _carries(said, running):
        return True
    defaults, _facts = defaults_for(server, service)
    if defaults is None:
        return "Jen has no record of the defaults this version of Kea writes out, so it cannot say whether the daemon holds anything the change took away"
    extra = _lacks(running, said, defaults, empties=True)
    if extra is None:
        return True
    return (
        f"it also holds {extra[0] or '/'}, which the change does not say (something the change took away that never arrived, something added since, "
        "or a default this version of Kea writes out that Jen does not know)"
    )


CANNOT_TELL = (
    "a change of {at} is unresolved: the daemon's configuration holds everything the change wrote, and {why}. Jen cannot tell whether the daemon's configuration is this change: "
    "compare the two by hand in Config history, then restore the revision you want from there"
)


class DefaultsSet(frozenset):
    """Kea's written-out default key paths for one minor version (`load_vector`), with `populated`: the paths whose default is a NON-EMPTY list (`host-reservation-identifiers`), that list, and
    `scalars`: the value the daemon wrote out for a scalar path (Q218 D1), `None` for a vector recorded before values were (the path rule then stands, as before)."""

    populated: dict = {}
    scalars: dict | None = None


def _same_scalar(a: object, b: object) -> bool:
    """Equal as JSON scalars: a boolean is never a number (Python says True == 1, Kea does not)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    return type(a) is type(b) and a == b


_BOUND_OF = {
    "min-valid-lifetime": "valid-lifetime",
    "max-valid-lifetime": "valid-lifetime",
    "min-preferred-lifetime": "preferred-lifetime",
    "max-preferred-lifetime": "preferred-lifetime",
}


_NETWORK_SUBNET = re.compile(r"^shared-networks\[\]\.(subnet[46]\[\]\.)")


def _vector_path(blank: str, defaults: frozenset) -> str | None:
    """(Q285; the pass on Q284, HL 2) The path a key is recorded under in the defaults vector: its own, or - for a key of a subnet INSIDE a shared network that the vector does not list - the
    path of the same key in a top-level subnet. Kea writes a subnet's defaults out wherever the subnet stands; the kea-dhcp6 vectors were recorded with no subnet inside a network, so
    `always-send` under `shared-networks[].subnet6[].option-data[]` was "something the change does not say" and a subnet with DNS servers added into a network never settled."""
    if blank in defaults:
        return blank
    plain = _NETWORK_SUBNET.sub(r"\1", blank)
    return plain if plain != blank and plain in defaults else None


#: nosec B104 below - Kea's spelling of "no address" in a reply, compared and never bound
_OWN_EMPTY = {"next-server": "0.0.0.0", "server-hostname": "", "boot-file-name": "", "hostname": ""}  # nosec B104


def _holds_its_own_boot_fields(blank: str) -> bool:
    """Is the key at `blank` a field of a reservation or of a client class itself?"""
    holder = blank.rpartition(".")[0]
    return holder.endswith("[]") and (_is_reservation_list(holder[:-2]) or holder[:-2].endswith("client-classes"))


def is_default(path: str, value: object, defaults: frozenset, chain: tuple = ()) -> bool:
    """Is a key the daemon runs and the file does not say one of Kea's own written-out defaults? (Q217 row 1 of the second pass; Q218 D1.) Its path must be in the vector AND its VALUE must be what a
    default is: an empty list, an object whose every child is itself a default, the recorded list for a list that Kea defaults to non-empty - so a populated `option-data`, `reservations`, `relay` or
    `shared-networks` deleted from the file is a difference, never "a default" - and a SCALAR only when it is the value the daemon wrote out for that path (`defaults.scalars`) or the value of the
    same-named key in an enclosing scope of the running configuration (Kea inherits an omitted scalar from the scope above it: a subnet's `valid-lifetime` is the global one). A scalar the operator
    DELETED from the file while the daemon runs another value is a difference: a `config-write` would put it back. `chain` is the running objects from the section down to the one that holds this
    key. A vector with no recorded scalar values (`scalars is None`) judges a scalar by its path alone - the limit `docs/ARCHITECTURE.md` 3.17 names for a vector not yet re-recorded."""
    blank = _vector_path(_INDEX.sub("[]", path), defaults)
    if blank is None:
        return False
    if isinstance(value, dict):
        return all(is_default(f"{path}.{k}", v, defaults, chain + (value,)) for k, v in value.items())
    if isinstance(value, list):
        return not value or getattr(defaults, "populated", {}).get(blank) == value
    key = re.split(r"[.\[\]]+", path)[-1]
    if key in _OWN_EMPTY and _holds_its_own_boot_fields(blank):
        # (Q288, MA) a reservation and a client class carry these fields themselves: Kea writes the empty value into each whatever the scopes above say (real kea-dhcp4 3.0.5, 3.2.1 and 3.3.4 with
        # a `next-server` and a `boot-file-name` at the top, a PXE network), so the value is never one inherited from them
        return _same_scalar(_OWN_EMPTY[key], value)
    lifetime = _BOUND_OF.get(key)
    if lifetime is not None:
        # (Q282, T12, T13) `config-get` writes `min-<lifetime>` and `max-<lifetime>` into a subnet, a shared network and the section (kea-dhcp4 and kea-dhcp6 on 3.0.5, 3.2.1 and 3.3.4; lane S1's part H).
        # (Q290, D-I9) Each says the lifetime in force there, OR - measured on the same three - the bound a scope above set itself, which Kea writes into every scope below. 7.4.2 knew the first only,
        # so a file with a `max-valid-lifetime` at the top was never the daemon's own. A scope above set the bound itself when it is the section (the section carries a bound only when the file
        # does) or when its bound differs from its own lifetime
        in_force = next((s[lifetime] for s in reversed(chain) if isinstance(s, dict) and lifetime in s), _MISSING)
        if in_force is not _MISSING and _same_scalar(in_force, value):
            return True
        for depth in range(len(chain) - 2, -1, -1):
            above = chain[depth]
            if isinstance(above, dict) and key in above and (depth == 0 or above[key] != above.get(lifetime)):
                return _same_scalar(above[key], value)
        if in_force is not _MISSING:
            return False
    scalars = getattr(defaults, "scalars", None)
    if scalars is None:
        return True
    for scope in reversed(chain[:-1]):
        if isinstance(scope, dict) and key in scope:
            return _same_scalar(
                scope[key], value
            )  # (Q219, AD1) Kea inherits an omitted scalar from the NEAREST scope above that carries it: that scope decides, never a value some recording saw
    return blank in scalars and _same_scalar(scalars[blank], value)


def _option_key_derived(path: str, key: str, candidate: dict) -> bool:
    """(Q282, T12) An option written by its `code` comes back with its `name`, and one written by its `name` with its `code` (lane S2's P0; kea-dhcp4 and kea-dhcp6 on 3.0.5, 3.2.1 and 3.3.4 alike): the
    other half of the pair is Kea reading its own table, never a key a person deleted. The entry at an `option-data` list that says one of the two does not lack the other."""
    blank = _INDEX.sub("[]", path)
    other = {"name": "code", "code": "name"}.get(key)
    return other is not None and other in candidate and blank.endswith("option-data[]." + key)


def _lacks(
    running: object, candidate: object, defaults: frozenset, path: str = "", scope: tuple = (), empties: bool = False
):
    """THE reverse walk (Q217 AB6): `None` when everything the daemon RUNS is either in the file or one of Kea's own written-out defaults (`defaults`: key paths with indexes blanked, relative to the
    section), else `(path, _MISSING, running_leaf)` for the FIRST key the daemon runs that the file does not say - a key DELETED from the file (a `hooks-libraries` entry, a subnet's option) reads as
    "the file says nothing" and the next `config-write` would destroy the deletion. Run only after `_walk` passed (lists are the same length then). A key Kea renames is matched by its alias."""
    if isinstance(running, dict) and isinstance(candidate, dict):
        accounted = set()
        for k, v in candidate.items():
            here = f"{path}.{k}" if path else k
            if k in running:
                accounted.add(k)
                seen = running[k]
                if (
                    k == "user-context"
                    and isinstance(seen, dict)
                    and isinstance(v, dict)
                    and "comment" not in v
                    and "comment" in candidate
                    and not _kept_verbatim(path)
                ):
                    seen = {
                        kk: vv
                        for kk, vv in seen.items()
                        if kk != "comment" or not _comment_moved(running, "comment", candidate["comment"])
                    }
                found = _lacks(seen, v, defaults, here, scope + (running,), empties)
                if found is not None:
                    return found
                continue
            alias = RENAMED_KEYS.get(k, "")
            renamed = running.get(alias)
            if isinstance(renamed, list) and len(renamed) == 1:
                accounted.add(alias)
                # (Q223, AH10) the children are walked under the DAEMON's spelling (`hosts-databases[0]`): the defaults vector records the paths the daemon writes out, so a written-out default
                # under the renamed key is a default here too, and a difference is named at a path Kea uses
                found = _lacks(
                    renamed[0],
                    v,
                    defaults,
                    f"{path}.{alias}[0]" if path else f"{alias}[0]",
                    scope + (running,),
                    empties,
                )
                if found is not None:
                    return found
        for k, v in running.items():
            if k in accounted:
                continue
            here = f"{path}.{k}" if path else k
            if (
                k == "user-context"
                and isinstance(v, dict)
                and set(v) == {"comment"}
                and not _kept_verbatim(path)
                and _comment_moved(running, "comment", candidate.get("comment"))
            ):
                continue  # (the text the file says as `comment`: see `_comment_moved`)
            if _option_key_derived(here, k, candidate):
                continue
            if is_default(here, v, defaults, scope + (running,)):
                continue
            if empties and isinstance(v, (list, dict)) and not v:
                continue  # (Q284, S3) the settlement's question alone: an empty list or object holds nothing a change took away
            return (here, _MISSING, v)
        return None
    if isinstance(running, list) and isinstance(candidate, list) and len(running) == len(candidate):
        candidate = _in_the_daemons_order(running, candidate, path)
        for i, (r, c) in enumerate(zip(running, candidate, strict=True)):
            found = _lacks(r, c, defaults, f"{path}[{i}]", scope, empties)
            if found is not None:
                return found
    return None


def file_in_daemon(
    file_cfg: dict | None, live_cfg: dict | None, service: str, defaults: frozenset | None = None
) -> bool:
    """Is the FILE the daemon's configuration, in both directions? Everything the file says is carried by what the daemon runs (a file Jen authored, or an older Kea-written one, is a subset of the
    daemon's configuration with its defaults written out - fix row 7: equality never held for an authored file) AND, when `defaults` is known (Kea's own written-out key paths for the daemon's
    minor version, `defaults_for`), every key the daemon runs that is not one of those defaults is in the file: a key deleted from the file is a difference, not an agreement (Q217 AB6). Without
    `defaults` only the first direction can be asked."""
    running, said = _section(live_cfg, service), _section(file_cfg, service)
    if not isinstance(said, dict) or not said or not isinstance(running, dict):
        # (Q225, AK17; Q226, AL29) a file with no section for this service, or a "section" that is not an object (a string, a number), says nothing, and nothing is carried vacuously:
        # it is not the daemon's configuration. `_section` collapses the falsy shapes; a truthy non-dict fell through to `running == candidate` and two equal scalars answered True
        return False
    if not _carries(running, said):
        return False
    return defaults is None or _lacks(running, said, defaults) is None


def mirrors(file_cfg: dict | None, live_cfg: dict | None, service: str) -> bool:
    """Are the FILE and the daemon's running configuration two renderings of one configuration - every key the file says carried by the daemon, and every key the daemon runs said by the file
    (Q224, AJ2)? Asked of a file Kea itself wrote (`config-write` after a change over the API): Kea renders the configuration it runs into the file and into `config-get` alike, so a key in one
    and not the other is a hand edit - one deleted from the file, or one added to it. No defaults vector: a rendering carries the defaults written out on both sides. Not for a file Jen
    authored (`file_in_daemon` is that question, one direction, the vector naming the keys Kea adds)."""
    running, said = _section(live_cfg, service), _section(file_cfg, service)
    if not isinstance(said, dict) or not isinstance(running, dict) or not said:
        # (Q225, AK17; Q226, AL29, AL30) two renderings mirror each other only when both are objects and the file's is not empty (an empty daemon section against a non-empty file fails
        # the second `_carries` on its own, so no clause is needed for it). `_get` refuses a reply with no `Dhcp4` KEY (`nokey`) before this is asked; a reply whose `Dhcp4` is an empty
        # object reaches here and is answered False by the caller's own sentence (`mirrors_refusal`)
        return False
    return _carries(running, said) and _carries(said, running)


def _secret_path(path: str) -> bool:
    """Is any segment of `path` a key whose VALUE is a secret? (`hosts-databases[0].password` is on a path Jen prints.) The one definition is `secret_keys.is_secret_key` (LEAK-001)."""
    from jen.services.secret_keys import is_secret_key

    return any(is_secret_key(segment) for segment in re.split(r"[.\[\]]+", path) if segment)


def _is_container(value: object) -> bool:
    return isinstance(value, (dict, list))


def _kind(value: object) -> str:
    """What a value IS, never what it says: the shape of a container, the type of a scalar (`nothing` for a key that is absent)."""
    if value is _MISSING:
        return "nothing"
    if isinstance(value, (dict, list)):
        return _leaf(value)
    if isinstance(value, bool):
        return "a boolean"
    if isinstance(value, (int, float)):
        return "a number"
    if isinstance(value, str):
        return "a string"
    return "a null" if value is None else "a value"


def _leaf(value: object) -> str:
    if value is _MISSING:
        return "nothing"
    if isinstance(value, dict):
        return f"an object with {len(value)} key{'' if len(value) == 1 else 's'}"  # (a container is never printed: it may hold a secret the path does not name; Q219 BI6 c: plural by count)
    if isinstance(value, list):
        return f"a list of {len(value)} {'entry' if len(value) == 1 else 'entries'}"
    if isinstance(value, str):
        from jen.services.secret_keys import (
            without_credentials,
        )  # (lazy, pure) the one definition; this module never imports `auth`, which holds the SSH helpers

        # (Q221, AE12) a key Kea does not call a secret may still hold an address with a password in it. (Q241, AZ2) And a query value, a token after `#`
        # and the password of an address that is not http(s): this was `without_userinfo`, so the sentence printed what Config history masks
        value = without_credentials(value)
    text = json.dumps(value, sort_keys=True, default=str)
    return text if len(text) <= 60 else text[:59] + "…"


def difference_text(
    file_cfg: dict | None, live_cfg: dict | None, service: str, defaults: frozenset | None = None
) -> str:
    """Where the file and the daemon differ, in a sentence an operator can act on: `at <path>: the file says <a>, the daemon <b>` (each leaf cut to 60 characters, and the values replaced by an
    ellipsis when any segment of the path names a secret) - or `""` when the file is the daemon's (`file_in_daemon`, both directions). The path is prefixed with the section (`Dhcp4.`)."""
    section = SERVICE_KEY.get(service, service)
    running, said = _section(live_cfg, service), _section(file_cfg, service)
    found = _walk(running, said, None, section)
    if found is None and defaults is not None:
        found = _lacks(running, said, defaults)
        if found is not None:
            found = (f"{section}.{found[0]}", found[1], found[2])
    if found is None:
        return ""
    path, mine, theirs = found
    if _secret_path(path):
        return f"at {path}: the file and the daemon differ (the values are not shown)"
    key = re.split(r"[.\[\]]+", path)[-1] if path else ""
    if key in RENAMED_KEYS and isinstance(theirs, list) and mine is not _MISSING:
        return f"at {path}: the file says one {key}, the daemon runs {len(theirs)} {RENAMED_KEYS[key]}"  # (Q218 BH5 c)
    if _is_container(mine) != _is_container(theirs):
        # (Q218 BH5 b, AC15) a difference of KIND is named at the parent, and the scalar on one side may sit where the other side keeps a secret one level below: a container prints its shape and the scalar only its type
        return f"at {path}: the file says {_kind(mine)}, the daemon {_kind(theirs)}"
    shown_mine, shown_theirs = _leaf(mine), _leaf(theirs)
    if shown_mine == shown_theirs:
        # (Q222, AG4) the two values differ and print alike: the user name or password inside an address, which `_leaf` removes (AE12), or anything past the 60th character. Printing one
        # value on both sides would read as no difference
        return f"at {path}: the file and the daemon differ only in what is not shown ({shown_mine}): a user name or password inside an address, a query value or what follows its #, or past the 60th character"
    return f"at {path}: the file says {shown_mine}, the daemon {shown_theirs}"


# ── Kea's written-out defaults, per minor version (Q217 AB6) ─────────────────────────────────────────────────────────────
# `config-get` writes Kea's defaults out, so "the daemon runs a key the file does not say" is a deletion only when that key is NOT one of them. The set is the daemon's own answer, never a guess:
# `tests/kea_compat/test_config_write.py` row 12 sends a rich minimal configuration, reads `config-get`, and records every key path that appeared and was not sent; the recorded file is committed
# under `jen/data/` (keys only, one per Kea minor and per service: `kea_defaults_` is kea-dhcp4's, `kea_defaults6_` kea-dhcp6's, Q282) and the row FAILS when the daemon's answer differs from it, so a Kea release that adds a default is caught by the weekly run.
KEA_DEFAULTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "data"
_VERSION = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")
_VECTOR_NAME = re.compile(r"kea_defaults_(\d+)\.(\d+)\.json")
# (Q282, T12) the same recording for kea-dhcp6, in files of their own: the daemon writes out other keys (`preferred-lifetime`, `pd-pools`, `server-id`...) and none of dhcp4's `subnet4[]...`. The dhcp4 name,
# its regex and the way it is loaded are exactly as they were; a service's files are never read for the other.
_VECTOR_NAME6 = re.compile(r"kea_defaults6_(\d+)\.(\d+)\.json")
_VECTOR_PREFIX = {"dhcp4": "kea_defaults_", "dhcp6": "kea_defaults6_"}


def vector_path(major: int, minor: int, service: str = "dhcp4") -> pathlib.Path:
    return KEA_DEFAULTS_DIR / f"{_VECTOR_PREFIX[service]}{major}.{minor}.json"


def load_vector(
    version: str, directory: pathlib.Path | None = None, service: str = "dhcp4"
) -> tuple[frozenset | None, str]:
    """`(paths, vector_name)` for a Kea version text: the vector of its own major.minor, else the nearest LOWER minor of the same major (a newer Kea that has not been recorded yet), else
    `(None, "")` - nothing is known about its defaults and the reverse compare is not asked (Q217 AB6). `service` picks the family of files (`kea_defaults_` for kea-dhcp4, `kea_defaults6_`
    for kea-dhcp6, Q282 T12); an unknown service has none."""
    name_pattern = _VECTOR_NAME if service == "dhcp4" else _VECTOR_NAME6 if service == "dhcp6" else None
    if name_pattern is None:
        return None, ""
    m = _VERSION.search(version or "")
    if not m:
        return None, ""
    major, minor = int(m.group(1)), int(m.group(2))
    directory = directory or KEA_DEFAULTS_DIR
    best = None
    try:
        for entry in directory.iterdir():
            f = name_pattern.fullmatch(entry.name)
            if f and int(f.group(1)) == major and int(f.group(2)) <= minor:
                key = int(f.group(2))
                if best is None or key > best[0]:
                    best = (key, entry)
    except OSError:
        return None, ""
    if best is None:
        return None, ""
    try:
        data = json.loads(best[1].read_text(encoding="utf-8"))
        raw_paths, raw_populated, raw_scalars = data["paths"], data.get("populated", {}), data.get("scalars")
        if (
            not isinstance(raw_paths, list)
            or not all(isinstance(p, str) for p in raw_paths)
            or not isinstance(raw_populated, dict)
            or not all(isinstance(v, list) for v in raw_populated.values())
            or (
                raw_scalars is not None
                and not (
                    isinstance(raw_scalars, dict)
                    and all(isinstance(v, (str, int, float, bool)) or v is None for v in raw_scalars.values())
                )
            )
        ):
            raise ValueError(
                "the vector's shape is not `paths: [str]`, `populated: {str: list}`, `scalars: {str: scalar}`"
            )  # (Q218 BH5 d, AC23; D1)
        paths = DefaultsSet(raw_paths)
        paths.populated = {str(k): v for k, v in raw_populated.items()}
        paths.scalars = None if raw_scalars is None else {str(k): v for k, v in raw_scalars.items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        logger.warning("kea_api_config: the defaults vector %s cannot be read", best[1].name)
        return None, ""  # a vector that cannot be read asks nothing: the first direction still decides
    return paths, f"{major}.{best[0]}"


def daemon_version(server: dict, service: str = "dhcp4") -> str:
    """The daemon's own version text from `version-get` (`3.0.1`), or `""` when it did not answer."""
    reply = _cmd(server, service, "version-get")
    if not _ok(reply):
        return ""
    args = reply.get("arguments") if isinstance(reply.get("arguments"), dict) else {}
    m = _VERSION.search(str(args.get("extended") or reply.get("text") or ""))
    return m.group(0) if m else ""


def defaults_for(server: dict, service: str = "dhcp4") -> tuple[frozenset | None, dict]:
    """`(paths, facts)` for the daemon on `server`: its defaults vector (recorded per minor and per service, Q282 T12) and `{"version", "vector", "exact"}`. `paths` is None when the version is unknown or
    no vector covers it, and the facts say which (the card reads them)."""
    facts = {"version": "", "vector": "", "exact": False}
    if service not in _VECTOR_PREFIX:
        return None, facts
    version = daemon_version(server, service)
    facts["version"] = version
    # a dhcp4 call is exactly the call it was (a test that stands in for `load_vector` takes two arguments)
    paths, name = load_vector(version, **({} if service == "dhcp4" else {"service": service}))
    facts["vector"] = name
    m = _VERSION.search(version)
    facts["exact"] = bool(paths is not None and m and name == f"{m.group(1)}.{m.group(2)}")
    return paths, facts


def compare(server: dict, service: str, file_cfg: dict | None, live_cfg: dict | None) -> tuple[bool, str]:
    """`(same, where)` - the first place a file and a daemon differ, as a sentence, and NOTHING ELSE (Q219): since beta.5 this model of Kea's written-out defaults decides no write. `file_proof` asks the host
    and the daemon themselves (when was the file written, when did the daemon last load a configuration, what did Jen last render, what did the Plan prove); this walk only names a path for the sentence,
    best effort, and `file_proof` is its one caller (`TestTheModuleIsTheOneSender`). `where` is "" when the walk finds no difference."""
    defaults, _facts = defaults_for(server, service)
    where = difference_text(file_cfg, live_cfg, service, defaults=defaults)
    return where == "", where


def _canonical(cfg: dict | None, service: str) -> str:
    """The service's own section in the stored canonical form (key order and Kea's formatting do not matter; the `hash` beside it is never part of it)."""
    return _rev.canonical({SERVICE_KEY[service]: _section(cfg, service)})


def _body(cfg: dict, service: str) -> dict:
    """What `config-set` / `config-test` take: the service's section only."""
    key = SERVICE_KEY[service]
    return {key: cfg[key]}


def _split(reply: dict, service: str) -> tuple[dict | None, str | None]:
    """(cfg, digest) of a `config-get` reply that Kea answered with result 0 - the service's own key REQUIRED and the digest stripped out of the cfg - or (None, None)."""
    key = SERVICE_KEY[service]
    args = reply.get("arguments") if isinstance(reply.get("arguments"), dict) else {}
    if not _ok(reply) or key not in args:
        return None, None
    return {k: v for k, v in args.items() if k != "hash"}, _digest(reply)


def _get(server: dict, service: str, timeout=None) -> tuple[dict | None, str | None, str]:
    """`config-get`: (cfg, digest, "") or (None, None, <why>). A reply without a digest is a FAILED read - never `config-hash-get` as a substitute (the two are not the same instant)."""
    if service not in SERVICE_KEY:
        return None, None, f"{service} is not configured over the API"
    reply = _cmd(server, service, "config-get", timeout=timeout)
    if not _answered(reply):
        return None, None, _text(reply) or f"{_name(server)} did not answer"
    if reply.get("result") != 0:
        return None, None, _text(reply) or f"{_name(server)} refused config-get"
    cfg, digest = _split(reply, service)
    if cfg is None:
        return None, None, f"{_name(server)} answered config-get without a {SERVICE_KEY[service]} section (nokey)"
    if not digest:
        return None, None, f"{_name(server)} answered config-get without a digest"
    return cfg, digest, ""


def hash(server: dict, service: str = "dhcp4", timeout=None) -> str | None:
    """`config-hash-get`: the daemon's current digest, or None when it did not answer one."""
    if service not in SERVICE_KEY:
        return None
    reply = _cmd(server, service, "config-hash-get", timeout=timeout)
    return _digest(reply) if _ok(reply) else None


#: (Q286, JO; the pass on Q285) How often a READ of the change path is asked before its silence is believed. A read changes nothing, so one lost reply must not end a change `unverified`: in a
#: pair that rolled the first server back and left the second running the change, two configurations. Each attempt waits the command's own timeout.
READ_ATTEMPTS = 3


def _get_again(server: dict, service: str) -> tuple[dict | None, str | None, str]:
    """`_get`, asked up to `READ_ATTEMPTS` times while it brings nothing back. For the change path only (`apply` and the settlement): a page that reads a daemon that is down asks once."""
    for _ in range(READ_ATTEMPTS):
        cfg, digest, why = _get(server, service)
        if cfg is not None:
            break
    return cfg, digest, why


def _hash_again(server: dict, service: str) -> str | None:
    """`hash`, asked up to `READ_ATTEMPTS` times while it brings nothing back (Q286, JO)."""
    for _ in range(READ_ATTEMPTS):
        seen = hash(server, service)
        if seen is not None:
            break
    return seen


def _capture(server: dict, service: str, cfg: dict, digest: str) -> None:
    """The file path's own capture rule, for `kea` rows (Q212, BB1 e): no `kea` row yet -> a baseline; a digest unlike the latest `kea` row's -> `external` (a hand `config-set` on the daemon
    shows in Config history the way a hand edit of the file does). A `raw` row is never compared with a `kea` digest, and a PENDING row is not a baseline."""
    sid = server.get("id")
    if sid is None:
        return
    try:
        if _rev.pending(sid, service) is not None:
            return  # a pending change is not a baseline: the daemon runs its candidate (`latest_of_kind` no longer returns a pending or a damaged row, Q218 BH2 e)
        last = _rev.latest_of_kind(sid, service, "kea")
        if last is None:
            _rev.record(
                sid,
                service,
                cfg,
                digest,
                "initial baseline - first config Jen read from the daemon",
                hash_kind="kea",
                source="baseline",
            )
        elif last.get("sha256") and last["sha256"] != digest:
            _rev.record(sid, service, cfg, digest, "changed outside Jen", hash_kind="kea", source="external")
    except Exception as e:  # a failed history write never fails the read it rode on
        logger.warning("kea_api_config: capture failed for server %s/%s: %s", sid, service, type(e).__name__)


def read(
    server: dict,
    service: str,
    *,
    errors: list | None = None,
    timeout: int | None = None,
    capture: bool = True,
    helper_only: bool = False,  # accepted so the dispatch in `kea_host.read_config` is kwarg-compatible; an API read has no helper
    notes: list | None = None,
) -> tuple[dict | None, str | None]:
    """`(cfg, digest)` from the daemon's own `config-get`, or `(None, None)` with a sentence appended to `errors`. The digest comes from the reply, beside the service's section, and is
    STRIPPED from `cfg` before anything reads it.

    A pending change of Jen's own (BB9 c: Jen died between `config-set` and the verify) is CLASSIFIED by content on this read and the line it earns goes to `notes`; a read never settles it (Q216,
    AA19: a read that reconciles is a write path - it sent `config-write` and changed the store from a GET, outside the change lock). Settlement is `settle_pending`, under the lock."""
    cfg, digest, why = _get(server, service, timeout)
    if cfg is None:
        if errors is not None:
            errors.append(why)
        return None, None
    try:
        _classify_pending(server, service, cfg, digest, notes)
    except _rev.RevisionStoreUnreadable:
        if notes is not None:
            notes.append(unreadable_sentence(server))
    if capture:
        _capture(server, service, cfg, digest)
    return cfg, digest


RENDERING_NOT_RECORDED = "the file Kea wrote on {host} could not be recorded in Config history, so the next change to it will ask you to restart Kea there (or reload its configuration) first"
PROOF_HOWS = ("rendering", "planned", "loaded", "no-file", "unreadable", "none")
NO_PLANNED_SENTENCE = (
    "the file on {host} cannot be proved against the file this change was planned over; tick the box beside Settle it now to keep what the daemon runs (the file as it stands is kept in Config "
    "history first, then written over with the daemon's configuration) - or restart Kea there to run the file instead of the change, then Settle it now"
)  # (Q222, AG3; Q223, AH2) the box is named first: it keeps the daemon's state, which is what a row left by a rollback or a half-done change wants kept; the restart runs the FILE, which may carry
# the change the rollback undid. A row from before 7.0.0-beta.5 carries no planned file, and the box is the operator's word on the file whatever it holds


def _utc(ts: int) -> str:
    """A time as the proof prints it (Q219, Decided 1): UTC, to the second."""
    from datetime import datetime, timezone

    try:
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return "an unreadable time"


def _proof(
    ok: bool,
    how: str,
    *,
    sha256: str | None = None,
    mtime: int | None = None,
    loaded_at: int | None = None,
    started_at: int | None = None,
    where: str = "",
    why: str = "",
) -> dict:
    return {
        "ok": ok,
        "how": how,
        "sha256": sha256,
        "mtime": mtime,
        "loaded_at": loaded_at,
        "started_at": started_at,
        "where": where,
        "why": why,
    }


def _int_or_none(value) -> int | None:
    """A time or an age the helper reported, or None: an integer in a plausible range (0 to the year 2100) - anything else is no time at all (a bound the printing and the comparison both rely on)."""
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 4_102_444_800 else None


def file_proof(server: dict, service: str = "dhcp4", *, planned_sha: str | None = None, capture: bool = True) -> dict:
    """THE one definition of "the file on the host is one the daemon has loaded, or Jen rendered, or the Plan proved" (Q219, CFG-004): the question every `config-write` asks before it replaces a file.
    It reads the file ONCE (`kea_host.read_config_proof`: the content, its sha256 and - from a helper at build 22 - the file's mtime and the host's `now` and the daemon's own `status-get`, all from the
    host's one clock), then, in this order, the first that holds decides:
      (R) `rendering` - the file's sha256 is the newest `rendering` row's: the file Kea itself wrote after a change over the API;
      (P) `planned`   - `planned_sha` is the file's sha256: byte for byte the file the Plan proved before any `config-set`;
      (L) `loaded`    - the daemon last loaded a configuration at or after the file was written (`mtime <= now - reload`), the file is in the daemon one way (a reload that did not take is not a
                        load), and no `pending` change is on record (then the daemon's last commit is Jen's own `config-set` and the time proves nothing).
    A file that cannot be read is `unreadable` (never overwritten, CFG-005); a server with no SSH host has no file (`no-file`, ok). None of (R), (P), (L) is `none`, with the TIMES in `why` - and a path
    in `where`, best effort, from the one walk that names it (`compare`): a model of Kea's defaults never decides. `capture=False` is for a caller that only reads."""
    if not _has_ssh(server) or service not in SERVICE_KEY:
        return _proof(True, "no-file")
    host = server.get("name") or server.get("ssh_host") or "the host"
    file_cfg, sha, times = _host.read_config_proof(server, service, capture=capture)
    if (
        file_cfg is None
    ):  # (Q286, JO) a read changes nothing: one lost SSH answer at step (6) must not end a change whose set has landed
        file_cfg, sha, times = _host.read_config_proof(server, service, capture=capture)
    if file_cfg is None:
        return _proof(
            False,
            "unreadable",
            why=f"the file on {host} could not be read, so a write cannot be proved against it (check the SSH connection)",
        )
    sid = server.get("id")
    if (
        times is not None
        and service == "dhcp6"
        and not _host.helper_reads_dhcp6_clock((times or {}).get("helper_build"))
    ):
        # (Q282, T4) a helper below build 23 answers `config-loaded` from kea-dhcp4's control socket section only, so for kea-dhcp6 it knows no load time: what it did report is not the daemon's own
        # answer, and the proof is made as it is for a host with no `config-loaded` at all
        times = None
    mtime = _int_or_none((times or {}).get("mtime"))
    now = _int_or_none((times or {}).get("now"))
    daemon = (times or {}).get("daemon") if isinstance((times or {}).get("daemon"), dict) else None
    reload_s = _int_or_none((daemon or {}).get("reload"))
    uptime_s = _int_or_none((daemon or {}).get("uptime"))
    loaded_at = now - reload_s if now is not None and reload_s is not None else None
    started_at = now - uptime_s if now is not None and uptime_s is not None else None
    facts = {"sha256": sha, "mtime": mtime, "loaded_at": loaded_at, "started_at": started_at}

    rendering = _rev.latest_rendering(sid, service) if sid is not None else None  # (R)
    if rendering and sha and rendering.get("sha256") == sha:
        return _proof(True, "rendering", **facts)
    if planned_sha and sha and planned_sha == sha:  # (P)
        return _proof(True, "planned", **facts)

    pending_row, pending_unreadable = None, False  # (L) - the record is read ONCE
    if sid is not None:
        try:
            pending_row = _rev.pending(sid, service)
        except _rev.RevisionStoreUnreadable:
            pending_unreadable = True
    live, digest = None, None
    if (
        mtime is not None
        and loaded_at is not None
        and mtime <= loaded_at
        and pending_row is None
        and not pending_unreadable
    ):
        live, digest, _why = _get_again(server, service)  # (Q286, JO) a proof that ends a change asks its read again
        # (Q289, OS) bytes Kea does not report are "" in its answer and never a difference: a file with such an option read as an edit the daemon had not loaded for as long as it was there
        if live is not None and file_in_daemon(_as_reported(file_cfg, live, service), live, service):
            return _proof(True, "loaded", **facts)

    where = ""
    try:
        if live is None:
            live, digest, _why = _get(server, service)
        if live is not None:
            where = compare(server, service, _as_reported(file_cfg, live, service), live)[1]
    except (
        Exception
    ) as e:  # naming a path never decides anything: the proof is already `none` (S10: it fails closed here)
        logger.warning("kea_api_config: file_proof could not name a path for %s: %s", sid, type(e).__name__)
    at = f" ({where})" if where else ""
    way_out = "restart Kea there (or `config-reload`) to load it, or discard it from the server's Write mode card"
    # (Q221, AE11) with a change unsettled the card's discard is refused (`pending_block`), so the sentence names the control that is offered: the box beside *Settle it now*
    settle_way_out = (
        "restart Kea there (or `config-reload`) to run the file instead of the change, "
        "or tick the discard box beside Settle it now on the server's Write mode card to keep the change"
    )
    written = (
        f"the file on {host} was written at {_utc(mtime)}"
        if mtime is not None
        else f"the file on {host} is not one Jen rendered or proved"
    )
    if times is None:
        need = (
            f"the daemon's own load time needs helper build {_host.CONFIG_LOADED_MIN_HELPER_BUILD}"
            if service == "dhcp4"
            else f"the daemon's own load time for kea-dhcp6 needs helper build {_host.CONFIG_LOADED6_MIN_HELPER_BUILD}"
        )  # (Q282, T4) the sentence for kea-dhcp4 is the one it always was
        why = f"{written}; {need} on {host} - press Update helper{at}"
    elif daemon is None or loaded_at is None:
        why = f"{written}; the daemon's own load time could not be read on {host} ({(times or {}).get('socket_note') or 'no answer'}){at}"
    elif planned_sha and mtime is not None and mtime <= loaded_at:
        # (Q290, QC) the daemon HAS taken a configuration since the file was written (a hand edit and a restart while the change waited, or Jen's own set): "has not loaded that edit" was
        # not true there. What is true: while the change waits, a load time cannot say whether the daemon runs the file
        why = (
            f"the file on {host} is not the file this change was planned over (written at {_utc(mtime)}); the daemon loaded a configuration at {_utc(loaded_at)}, after that, and while the "
            "change waits Jen cannot tell from that whether it runs the file - tick the discard box beside Settle it now on the server's Write mode card to keep the change "
            "(the file as it stands is kept in Config history)"
        )
    elif planned_sha:
        written_at = f"written at {_utc(mtime)}" if mtime is not None else "its time could not be read"
        why = (
            (
                f"the file on {host} is not the file this change was planned over ({written_at}, the daemon last loaded its configuration at {_utc(loaded_at)}); "
                f"the daemon has not loaded that edit - {settle_way_out}"  # (no path: against a daemon that runs the change, the first difference is the change itself)
            )
            + _restart_ends(server, service, live, digest, file_cfg, times)
        )
    elif pending_row is not None or pending_unreadable:
        why = (
            f"{written} and the daemon last loaded its configuration at {_utc(loaded_at)}; an earlier change on {host} is unresolved, so the daemon's load time proves nothing - "
            f"settle it first (Settle it now on the server's Write mode card)"
        )
    elif mtime is not None and mtime > loaded_at:
        why = f"{written} and the daemon last loaded its configuration at {_utc(loaded_at)}; the daemon has not loaded that edit{at} - {way_out}"
        why += _restart_ends(server, service, live, digest, file_cfg, times)
    elif mtime is None:
        # (Q223, AH11) the host answered a time that is no time (out of range, or not an integer): the proof says so instead of placing the write before a load it cannot place
        why = f"{written}; the time it was written could not be read on {host}, and the daemon does not run it{at} - {way_out}"
    else:
        why = f"{written}, before the daemon's last load at {_utc(loaded_at)}, but the daemon does not run it{at} - {way_out}"
    return _proof(False, "none", where=where, why=why, **facts)


def _as_reported(file_cfg: dict | None, live: dict | None, service: str) -> dict | None:
    """(Q289, OS) `file_cfg` with the bytes Kea does not report left out, as its `config-get` leaves them out (`dhcp_options.with_what_kea_reports`)."""
    said = _section(file_cfg, service)
    reported = _opts.with_what_kea_reports(said, _section(live, service), "v6" if service == "dhcp6" else "v4")
    return file_cfg if reported is said else {SERVICE_KEY[service]: reported}


def _ask_the_file(
    server: dict, service: str, *, planned_sha: str | None = None, discard: bool = False, capture: bool = True
) -> tuple[dict | None, dict]:
    """CFG-005 - the question every `config-write` asks first, and the whole of it: `file_proof`. `(refusal, proof)`: `refusal` is `None` when the write may go, else `{"ok": False, "code": "unloaded-edit", ...}`
    whose `detail` is the proof's `why`; `proof` is what was asked (a caller with no Plan keeps its `sha256`). A server with no SSH host has no file to ask. `discard` is the one way past a `none`, and a caller passes it only when `discard_file_edit` was given on THIS act; a
    file that cannot be read is never overwritten, with or without it. The read is a CAPTURING one by default: an edit is a row in Config history before it can be lost."""
    proof = file_proof(server, service, planned_sha=planned_sha, capture=capture)
    if proof["ok"] or (discard and proof["how"] == "none"):
        return None, proof
    return _result(False, "unloaded-edit", proof["why"]), proof


def record_rendering_after_write(
    server: dict, service: str, summary: str, *, cfg: dict | None = None, raw: str | None = None
) -> bool:
    """The file Kea itself just rendered is a `raw` row of source `rendering` in Config history - ALWAYS that source (Q219, Decided 14): it is what `file_proof`'s (R) reads, and a file Jen wrote over
    SSH whose restart failed is never one. Without it the NEXT capturing read finds a file the store has not seen and records Jen's own write as `external`. `cfg` and `raw` are the file as the caller
    already read it (apply's step 8: the bytes that were verified); with none the file is read now. A server with no SSH host, a read that fails and a helper that answers no raw hash record nothing."""
    sid = server.get("id")
    if sid is None or not _has_ssh(server):
        return False
    if cfg is None or not raw:
        cfg, raw = _host.read_config_versioned(server, service, capture=False)
    if cfg is None or not raw or str(raw).startswith(_host._CANONICAL_SENTINEL_PREFIX):
        return False
    return _rev.record(sid, service, cfg, raw, summary, hash_kind="raw", source="rendering") is not None


def _send_write(server: dict, service: str, attempts: int) -> tuple[dict | None, bool, bool]:
    """THE sender of `config-write` (CFG-005; the only `_cmd(..., "config-write")` in the tree, held by `TestTheModuleIsTheOneSender`): re-sent when no answer came, up to `attempts` times (it is
    idempotent: it writes what runs). `(last reply, answered 0, an earlier attempt got NO answer - it may have written)`. Nothing calls this without having asked the file first."""
    reply, silent = None, False
    for _ in range(attempts):
        reply = _cmd(server, service, "config-write")
        if _ok(reply) or _answered(reply):
            break
        silent = True
    return reply, _ok(reply or {}), silent and _answered(reply or {})


def write_file(server: dict, service: str = "dhcp4", *, planned_sha: str | None = None, discard: bool = False) -> dict:
    """`config-write` of what runs, no filename - the switch's and the settlement's own call, and the ONE place that sends it outside `apply`'s step (6) (CFG-005, Q218 BH1, Q219). The file must be one
    `file_proof` accepts: Jen's own rendering, the file the Plan proved (`planned_sha`, the settlement's - the row's `file_sha256`), or one the daemon has loaded; `discard` writes over a `none` the
    capturing read has just put in Config history, and over nothing else. `ok`, `write-failed` (Kea's own words), `noanswer`, or `unloaded-edit` with NOTHING sent."""
    if service not in SERVICE_KEY:
        return _result(False, "noservice", f"{service} is not configured over the API")
    refusal, _proof = _ask_the_file(server, service, planned_sha=planned_sha, discard=discard)
    if refusal is not None:
        return refusal
    reply, ok, _maybe = _send_write(server, service, 1)
    if ok:
        # (Q226, AL28) the result says whether an edit was DISCARDED by this write (the proof was `none` and the caller said to write over it), so a caller's audit line names a discard
        # only when one was made
        return _result(True, "ok", discarded=bool(discard and (_proof or {}).get("how") == "none"))
    if not _answered(reply):
        return _result(False, "noanswer", _text(reply))
    return _result(False, "write-failed", _text(reply) or "config-write was refused")


def test(server: dict, service: str, cfg: dict) -> dict:
    """`config-test` of a candidate (advisory: Kea's own validation before anything is set). `ok`, `testerror` (Kea's words) or `noanswer`."""
    if service not in SERVICE_KEY:
        return _result(False, "noservice", f"{service} is not configured over the API")
    reply = _cmd(server, service, "config-test", _body(cfg, service))
    if _ok(reply):
        return _result(True, "ok")
    if not _answered(reply):
        return _result(False, "noanswer", _text(reply))
    return _result(False, "testerror", _text(reply) or "config-test refused the configuration")


# ── the API-only guard (step 2) ───────────────────────────────────────────────────────────────────────────────────────


GUARD_SENTENCE = (
    "a change to the control socket, a hook library or its parameters, or TLS material goes through the file path"
)


#: (Q282, T11) kea-dhcp6's `server-id`: `config-get` upper-cases the identifier, shows a PERSISTED one as `""`, and SENDING an identifier replaces the persisted DUID (`pass/q282/s2/FACTS.md` F14). The
#: candidate is built from what the daemon answered, so it sends back what the daemon holds; until the default (no `server-id`, a persisted DUID-LLT) has been measured the API path may not CHANGE the key.
SERVER_ID_SENTENCE = "a change to kea-dhcp6's server-id goes through the file path"


def _hooks(sec: dict) -> list:
    """The `hooks-libraries` list AS VALUES - each entry's `library` and its `parameters`, in order (Q216 AA4): an HA peer's address or a lease_cmds setting is a hook's `parameters`, and a restore
    of a revision from before such a change would otherwise be sent over the API with the paths and the order unchanged."""
    return list(sec.get("hooks-libraries") or [])


#: (Q283, R4) what kea-dhcp6 writes into `server-id` that a file need not say, with the value it writes (`server-id.enterprise-id` and `server-id.time` of `jen/data/kea_defaults6_3.{0,2,3}.json`)
SERVER_ID_WRITTEN_OUT = {"enterprise-id": 0, "time": 0}


def _same_server_id(running: object, candidate: object) -> bool:
    """(Q283, R4) Does the candidate say the `server-id` the daemon holds, as the proof reads the two (`_walk`): the identifier's hexadecimal digits without their case, and the keys the daemon writes
    out at their default may be left unsaid by a file (`SERVER_ID_WRITTEN_OUT`), no more: an identifier the candidate does not say is a change. The key on one side only is a change, as it was."""
    a, b = running or None, candidate or None
    if not isinstance(a, dict) or not isinstance(b, dict):
        return a == b
    unsaid = {k: v for k, v in a.items() if k not in b}
    return _walk(a, b, None, "server-id") is None and all(
        k in SERVER_ID_WRITTEN_OUT and type(v) is int and v == SERVER_ID_WRITTEN_OUT[k] for k, v in unsaid.items()
    )


def _host_material_guard(service: str, running: dict | None, candidate: dict) -> str:
    """The candidate's `control-sockets`, `hooks-libraries` (each entry as a value: the library AND its parameters, in order) and every TLS path Jen's own certificate files appear at must equal the running configuration's: a change to
    the socket the command arrives on is never sent over that socket, and a hook library or a certificate is host material the file path checks (`tlsmissing`) and this path cannot. This is what
    makes the direct-socket callers, the restore and the import safe over the API without each writer knowing the rule."""
    from jen.services import kea_authoring as _auth
    from jen.services import kea_tls as _tls

    before, after = _section(running, service), _section(candidate, service)
    for key in ("control-sockets", "control-socket"):
        if (before.get(key) or None) != (after.get(key) or None):
            return GUARD_SENTENCE
    if _hooks(before) != _hooks(after):
        return GUARD_SENTENCE
    if service == "dhcp6" and not _same_server_id(before.get("server-id"), after.get("server-id")):
        return SERVER_ID_SENTENCE  # a key absent on both sides is equal
    tls = _tls.remote_tls_paths(service)
    if sorted(_auth.referenced_tls_paths(running or {}, tls)) != sorted(_auth.referenced_tls_paths(candidate, tls)):
        return GUARD_SENTENCE
    return ""


def _api_only_guard(
    service: str,
    running: dict | None,
    candidate: dict,
    server: dict | None = None,
    *,
    digest: str | None = None,
    witness=None,
) -> str:
    """What may not be changed over the API: the host's own material (`_host_material_guard`), then a value the daemon does not report (`unreported_guard`)."""
    return _host_material_guard(service, running, candidate) or unreported_guard(
        service, running, candidate, server, digest=digest, witness=witness
    )


# ── what Kea does not report (Q288, CFG-017; Q289, D3 to D9) ──────────────────────────────────────────────────────────


#: what a switch's rendering says in its revision summary since Q289. (Q290, PN) Nothing READS it any more: a file Kea wrote is evidence of nothing, whatever its row says (`_Witness`)
RENDERED_WHOLE = " (no option value was left out)"

# (Q290, PN; measured on kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4, eighteen cells: `pass/q290/k/FACTS.md`) Three facts decide who may say that an option Kea shows with no value has none:
#   - Kea's digest does NOT move when only bytes it does not report change: set, removed or replaced, the hash and the whole `config-get` answer stay the same while a client is served otherwise;
#   - `config-write` writes "" for such an option whatever the daemon holds, so the FILE Kea wrote is a second copy of the same answer and never a second witness (7.4.2 asked it, and erased values);
#   - `status-get` counts `reload` from the last configuration the daemon TOOK (its start, a `config-set` even of the same document, a reload) and from nothing else: not from `config-write`,
#     `config-test`, `config-get` or a set it refused. So "now less `reload`" names the daemon's last commit, and it moves when anybody commits anything.
# What a daemon holds is the last document committed to it. Jen therefore knows it in two cases and in no other (`_Witness`): the daemon's last commit is a `config-set` of a document Jen itself
# sent, which brought no such bytes (the VOUCH, recorded by THE sender of `config-set`); or the daemon has committed nothing since it started, and its file is older than that start.
VOUCH_KEY = "kea_unreported_vouch:{}:{}"
#: one commit is read twice, by two requests, and `reload` is whole seconds: this far apart is the same commit. A `config-set` by another program inside it is not seen, and one up to a
#: second later may not be (a reading moves by up to a second): registered as three seconds after the answer to Jen's own set, CFG-017
VOUCH_SLACK_SECONDS = 2
#: how long after its start a daemon's first commit may come and still be its start (a slow lease database). A `config-set` by another program inside it is seen only where it changed something
#: Kea reports (the file must still be what the daemon shows)
BOOT_COMMIT_SECONDS = 10


def vouch_key(server_id, service: str = "dhcp4") -> str:
    """(Q290) THE one place the settings key of a vouch is built: one record for each server and daemon."""
    return VOUCH_KEY.format(server_id, service)


def _now() -> float:
    """Jen's clock for a commit: one name, so the two readings of one commit are taken from the same clock."""
    return time.time()


def _committed_at(server: dict, service: str) -> float | None:
    """When the daemon last took a configuration, by JEN's clock: now less the `reload` of the daemon's own `status-get`. None when it did not say."""
    reply = _cmd(server, service, "status-get")
    args = reply.get("arguments") if _ok(reply) else None
    since = _int_or_none(args.get("reload")) if isinstance(args, dict) else None
    return None if since is None or since < 0 else _now() - since


def stored_vouch(server_id, service: str = "dhcp4") -> dict | None:
    """The stored vouch of this server's daemon, or None. A settings read, never a Kea call. It proves nothing alone: `_Witness` compares it with what the daemon answers now."""
    if server_id is None:
        return None
    from jen.models import user as _user

    try:
        raw = _user.get_global_setting(vouch_key(server_id, service))
        data = json.loads(raw) if raw else None
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _store_vouch(
    server: dict, service: str, digest: str, committed: float, way: str, sent: float | None = None
) -> bool:
    """`committed` is the moment Jen read the answer to its set (or, for a start, the daemon's own last commit). (Q290, QZ) `sent` is the moment that set went out: Kea committed it between
    the two, and a slow answer puts them far apart."""
    from jen.models import user as _user

    record = {"digest": digest, "committed": round(committed, 3), "way": way, "at": _now_iso()}
    if sent is not None:
        record["sent"] = round(min(sent, committed), 3)
    return bool(_user.set_global_setting(vouch_key(server.get("id"), service), json.dumps(record, sort_keys=True)))


def _forget_vouch(server: dict, service: str) -> None:
    from jen.models import user as _user

    if stored_vouch(server.get("id"), service) is not None:
        _user.set_global_setting(vouch_key(server.get("id"), service), "")


def _vouch_the_set(server: dict, service: str, document: dict, reply: dict, sent: float | None = None) -> None:
    """(Q290) Called by THE sender of `config-set`, and by nothing else, for a set Kea answered 0: the daemon now holds `document` and nothing besides. Where that document brings no bytes Kea
    would not report, the commit is recorded with the digest Kea answered and the moment it answered: until the daemon commits again, what it shows with no value has none. A document that brings
    such bytes, or an answer with no digest, takes the record away: no record is "nobody knows"."""
    if server.get("id") is None or service not in SERVICE_KEY:
        return
    digest = _digest(reply)
    if not digest or _opts.brings(_section(document, service), _family(service)):
        _forget_vouch(server, service)
        return
    _store_vouch(server, service, digest, _now(), "set", sent)


class _Witness:
    """(Q290, PN, CFG-017) Who knows what the DAEMON holds where it shows an option with no value: the question a `config-set` asks, because the set replaces what the daemon holds. Calling it
    answers True (the daemon's own answer is whole), the section of the file the daemon is known to run, or None with `why` and `why_not` set. It asks when first called and once; `losses` calls
    it only when a holder is empty. `running` and `digest` are ONE `config-get` (the configuration and the digest it came with); without them nothing is vouched and nobody knows.

    `writes` says a `config-write` follows the set (every change, restore and rollback; not a settlement that sends the daemon its own configuration and writes no file): the write replaces
    Kea's file, so where the daemon's answer is whole the FILE is read too, and `also_file` is its section: bytes it has are lost by the write (`_lost`). `file` is the section of Kea's file
    whenever it was read, witness or not: a sentence may say what the file has, and only a file the daemon runs decides anything."""

    def __init__(
        self,
        server: dict | None,
        service: str,
        running: dict | None = None,
        digest: str | None = None,
        writes: bool = True,
        proved: tuple | None = None,
    ):
        # (Q290, QL) `proved` is `(file, times)` as `file_proof` already read them: the question is then answered with no further read or call, and nothing is recorded
        self.proved = proved
        self.server, self.service, self.running, self.digest, self.writes = (
            server or {},
            service,
            running,
            digest,
            writes,
        )
        self.why, self.why_not, self.how, self.file, self.also_file = "", "", "", None, None
        self._answer, self.asked = None, False

    def __call__(self):
        if not self.asked:
            self.asked = True
            self._answer = self._ask()
            if self.writes and self.file is not None and self._answer is not self.file:
                self.also_file = (
                    self.file
                )  # the write after the set replaces this file, whoever knows what the daemon holds
        return self._answer

    def _nobody(self, why: str, why_not: str) -> None:
        self.why, self.why_not = why, why_not

    def _committed(self) -> float | None:
        """`_committed_at`, or the same from the daemon's `reload` that came with the file."""
        if self.proved is None:
            return _committed_at(self.server, self.service)
        daemon = (self.proved[1] or {}).get("daemon")
        since = _int_or_none(daemon.get("reload")) if isinstance(daemon, dict) else None
        return None if since is None or since < 0 else _now() - since

    def _ask(self):
        host = self.server.get("name") or self.server.get("ssh_host") or "the host"
        sid = self.server.get("id")
        if sid is None or not self.digest or not isinstance(self.running, dict):
            return self._nobody("no-read", "the configuration Kea runs was not read together with its digest")
        held = stored_vouch(sid, self.service)
        if held is not None and held.get("digest") == self.digest and isinstance(held.get("committed"), (int, float)):
            committed = self._committed()
            # (Q290, QZ; `pass/q290/O/GATE-3.md`, a real Kea behind a link that held its answer 5 s) Kea committed Jen's set between the moment it went out and the moment its answer was
            # read. With the answer's moment alone, a set answered more than the slack late read as somebody else's commit, and every later change was refused until Kea restarted
            first = held.get("sent") if isinstance(held.get("sent"), (int, float)) else held["committed"]
            if (
                committed is not None
                and first - VOUCH_SLACK_SECONDS <= committed <= held["committed"] + VOUCH_SLACK_SECONDS
            ):
                self.how = str(held.get("way") or "set")
                if not self.writes or not _has_ssh(self.server):
                    return True
                cfg, _sha = _host.read_config_versioned(self.server, self.service, capture=False)
                if cfg is None:
                    return self._nobody(
                        "unreadable", f"the file on {host} could not be read (check the SSH connection)"
                    )
                said = _section(cfg, self.service)
                self.file = said if isinstance(said, dict) else {}
                return True
            if committed is not None and committed - held["committed"] > VOUCH_SLACK_SECONDS:
                # (Q290, QW; measured on Kea 3.0.5, 3.2.1 and 3.3.4, `pass/q290/O/GATE-2.md` item 3) the daemon has committed AFTER the set this record is of, so the record is of a
                # commit that is no longer its last and can never be true again. `reload` is whole seconds, so "now less `reload`" moves by up to a second from one reading to the next:
                # with the record kept, a change refused here was let through on a later press, and erased the value. The record goes at the first reading that says so. A reading EARLIER
                # than the record is a slow answer to Jen's own set, refused and kept.
                _forget_vouch(self.server, self.service)
        if not _has_ssh(self.server):
            return self._nobody("no-ssh", "Jen has no SSH host for this server and cannot look in Kea's file")
        if self.proved is None:
            cfg, _sha, times = _host.read_config_proof(self.server, self.service, capture=False)
        else:
            cfg, times = self.proved
        if cfg is None:
            return self._nobody("unreadable", f"the file on {host} could not be read (check the SSH connection)")
        said = _section(cfg, self.service)
        self.file = said if isinstance(said, dict) else None
        times = times or {}
        if self.service == "dhcp6" and not _host.helper_reads_dhcp6_clock(times.get("helper_build")):
            times = {}  # (as `file_proof` reads it) such a helper's clock is kea-dhcp4's
        daemon = times.get("daemon") if isinstance(times.get("daemon"), dict) else {}
        mtime, now, uptime, since = (
            _int_or_none(v) for v in (times.get("mtime"), times.get("now"), daemon.get("uptime"), daemon.get("reload"))
        )
        if mtime is None or now is None or uptime is None or since is None or self.file is None:
            build = (
                _host.CONFIG_LOADED6_MIN_HELPER_BUILD
                if self.service == "dhcp6"
                else _host.CONFIG_LOADED_MIN_HELPER_BUILD
            )
            return self._nobody(
                "no-clock",
                f"the Kea host's helper on {host} did not say when Kea started (that needs helper build {build}), so Jen cannot tell whether Kea runs its file",
            )
        if mtime > now - uptime:
            return self._nobody(
                "written-since",
                f"Kea on {host} has not started from its file since that file was last written, and the file therefore does not say what Kea holds",
            )
        if uptime - since > BOOT_COMMIT_SECONDS:
            return self._nobody(
                "set-since",
                f"Kea on {host} took a configuration {uptime - since} s after it started, which Jen has no record of sending, and its file therefore does not say what Kea holds",
            )
        if not file_in_daemon(_as_reported(cfg, self.running, self.service), self.running, self.service):
            # a set Kea answered 1 can leave the daemon holding the refused document with `reload` untouched (FACTS F7): the clock alone is not the proof
            return self._nobody(
                "set-since",
                f"Kea on {host} does not run what its file says, and the file therefore does not say what Kea holds",
            )
        self.how = "start"
        section = _section(self.running, self.service)
        if self.proved is None and not _opts.losses(section, section, _family(self.service), lambda: said):
            # the file the daemon started from has no bytes anywhere the daemon shows none: recorded, so that a `config-write` (the switch's, a change's) does not take the witness away
            committed = _committed_at(self.server, self.service)
            if committed is not None:
                _store_vouch(self.server, self.service, self.digest, committed, "start")
        return self.file


def note_the_start(server: dict | None, service: str, running: dict | None, digest: str | None) -> None:
    """(Q290, PN) Asked by the switch to Live API BEFORE its `config-write`: while Kea's file is still the one the daemon started from, the witness can say what the daemon holds, and it
    records that (a vouch, way `start`) when the file has no value anywhere the daemon shows none. After the write the file is newer than the start and says nothing. It refuses nothing."""
    _Witness(server, service, running, digest, writes=False)()


def unknown_in_file(
    server: dict | None, service: str, running: dict | None, digest: str | None
) -> tuple[str, bool, int]:
    """(Q290, PV) For the switch to File over SSH: the words for the places the daemon shows with no value about which nobody knows (the witness answers None because Kea's file was written, or a
    configuration taken, since the daemon started) and Kea's file has no value either; whether the Options page can save a value at EVERY one of them once the server is on File over SSH
    (`_may_save_on_file`); and how many they are. ("", False, 0) when there is none."""
    return _unknown_words(_Witness(server, service, running, digest, writes=False), service, running)


def _unknown_words(witness, service: str, running: dict | None) -> tuple[str, bool, int]:
    lost = [x for x in _losses(service, running, running, witness) if x.why == "unknown"]
    if witness.why not in ("written-since", "set-since") or witness.file is None:
        return "", False, 0
    section = _section(running, service)
    said = _opts.said_by(witness.file, section, lost, _family(service))
    lost = [x for x in lost if said.get((x.where, x.code)) is not True]
    if not lost:
        return "", False, 0
    return _opts.lost_words(lost, every=True), all(_may_save_on_file(x, section) for x in lost), len(lost)


# (Q290, QL) what a restart or a reload does to a value only the running Kea may hold, said where `file_proof` sends the operator to one
RESTART_ENDS = " Kea shows {what} with no value and its file has none there: a value the running Kea serves there is in no file, and a restart or a reload ends it."


def _restart_ends(server: dict, service: str, live: dict | None, digest: str | None, file_cfg, times) -> str:
    """(Q290, QL) `RESTART_ENDS` as the end of a `file_proof` reason (which carries no period: its callers go on with "; ..."), or "". It reads nothing and calls no host: the file, the times and
    the running configuration are the ones the proof holds."""
    if live is None:
        return ""
    witness = _Witness(server, service, live, digest, writes=False, proved=(file_cfg, times))
    what, _may, _count = _unknown_words(witness, service, live)
    return f".{RESTART_ENDS.format(what=what).rstrip('.')}" if what else ""


def _may_save(x, section: dict) -> bool:
    """(Q288) Whether saving that option on the Options page can put bytes there that Kea reports: option 43 only, not one defined with the type empty, and not where a binary definition would
    make Kea refuse the configuration."""
    return (
        x.kind in _opts.LEVELS
        and x.code == 43
        and not x.empty_type
        and _opts.definition43(section, (x.entry,)) != "sub-options"
    )


def _may_save_on_file(x, section: dict) -> bool:
    """(Q290, QX; measured on Kea 3.0.5 and 3.2.1 with options 82, 56 and 43: `pass/q290/O/GATE-2.md` item 2) Whether the Options page can put a value at that place on File over SSH, where Jen
    writes Kea's FILE and the value need not be one Kea reports (`_may_save` asks that, the question of a change over the API): a place the page edits, a code of the family's own space that
    the page takes (`custom_code_refused`), not an option defined with the type empty, and not where a binary definition would make Kea refuse the configuration."""
    return (
        x.kind in _opts.LEVELS
        and isinstance(x.code, int)
        and not x.empty_type
        and not (x.code == 43 and _opts.definition43(section, (x.entry,)) == "sub-options")
        and not _opts.custom_code_refused(x.code, x.family, str(x.entry.get("name") or "") or None)
    )


class _FileNow:
    """Kea's FILE as it stands, for the question a `config-write` asks: Kea's own rendering replaces the file, so the bytes of the FILE are what that write would lose (the daemon keeps what
    it holds). Calling it answers the file's section, or None with `why` and `why_not` set. Read when first called and once, and nothing is captured. It is NEVER the witness of what a daemon
    holds (`_Witness`): that was PN."""

    def __init__(self, server: dict | None, service: str):
        self.server, self.service, self.why, self.why_not, self.how, self.file = (
            server or {},
            service,
            "",
            "",
            "file",
            None,
        )
        self.also_file, self.asked = None, False

    def __call__(self) -> dict | None:
        if not self.asked:
            self.asked = True
            self.file = self._ask()
        return self.file

    def _ask(self) -> dict | None:
        host = self.server.get("name") or self.server.get("ssh_host") or "the host"
        if not _has_ssh(self.server):
            self.why, self.why_not = "no-ssh", "Jen has no SSH host for this server and cannot look in Kea's file"
            return None
        cfg, _sha = _host.read_config_versioned(self.server, self.service, capture=False)
        if cfg is None:
            self.why, self.why_not = "unreadable", f"the file on {host} could not be read (check the SSH connection)"
            return None
        said = _section(cfg, self.service)
        return said if isinstance(said, dict) else None


UNREPORTED_SENTENCE = "Kea does not report the bytes of {what} over its API, so sending this configuration would replace them with nothing; nothing was sent."
#: (Q289, D3) the same refusal where nobody can say whether there are bytes: true of an option that has none
UNKNOWN_SENTENCE = (
    "Kea reports {what} with no value over its API, and it answers the same for an option that has none and for one whose bytes it does not report; {why_not}, "
    "so sending this configuration could replace a value with nothing; nothing was sent."
)
_SECTION_43 = 'Troubleshooting, "Kea does not report the bytes of option ..."'


def _family(service: str) -> str:
    return "v6" if service == "dhcp6" else "v4"


def _losses(service: str, running: dict | None, candidate: dict | None, file) -> list:
    return _opts.losses(_section(running, service), _section(candidate, service), _family(service), file)


def _who_knows(server: dict | None, service: str, running: dict | None, digest: str | None, over: str):
    """The witness for a question about `running`: `_Witness` for a `config-set` (`over` "daemon": what the daemon holds), `_FileNow` for a `config-write` (`over` "file": what the file has)."""
    return _FileNow(server, service) if over == "file" else _Witness(server, service, running, digest)


def _lost(service: str, running: dict | None, candidate: dict | None, witness) -> list:
    """(Q290) What an act would lose, by its witness: what the daemon holds (the `config-set`), and, where the daemon's own answer is whole and a `config-write` follows, the bytes Kea's FILE
    has at a place the candidate sends with no value (`_Witness.also_file`): the write replaces them."""
    lost = _losses(service, running, candidate, witness)
    if witness is not None and witness.also_file is not None:
        in_file = {
            (x.where, x.code): x
            for x in _losses(service, running, candidate, lambda: witness.also_file)
            if x.why == "held"
        }
        known = [in_file.pop((x.where, x.code), x) if x.why == "unknown" else x for x in lost]
        lost = known + [x for key, x in in_file.items() if key not in {(y.where, y.code) for y in lost}]
    return lost


def unreported_guard(
    service: str,
    running: dict | None,
    candidate: dict | None,
    server: dict | None = None,
    *,
    digest: str | None = None,
    over: str = "daemon",
    witness=None,
) -> str:
    """(Q288; Q289, D3; Q290, PN) `""`, or the sentence for a `candidate` whose sending would lose a value `config-get` does not report (`dhcp_options.losses`): what, why, and a way out that works on
    THIS server. Asked by `apply` (through `_api_only_guard`), by the change set at its Plan (nothing is written to any server), by a settlement, and by the transport switch before its two
    `config-write` calls. `over` says what the act replaces, which decides who the witness is: "daemon" for a `config-set` (`digest` is the digest `running` was read with; with none, nobody
    knows), "file" for a `config-write`, which puts what the daemon reports over its file and loses the FILE's bytes."""
    file = witness or _who_knows(server, service, running, digest, over)
    lost = _lost(service, running, candidate, file)
    if not lost:
        return ""
    prior = [x for x in lost if x.prior]
    if prior:
        # (Q290, QA) the way out is chosen by the places the RUNNING configuration has: deleting one of two is refused over the other, whatever the candidate still sends
        several = len([x for x in _lost(service, running, running, file) if x.prior]) > 1
        return f"{_prior_sentence(prior, file)} {_prior_way(service, candidate, prior, file, several=several)}"
    return _brought_sentence(service, candidate, lost, server)


def unreported_words(service: str, running: dict | None, server: dict | None = None) -> str:
    """`option 43 at subnet 1`: what of the configuration the daemon runs a `config-write` would replace in its FILE with nothing, or ""."""
    return _opts.lost_words(_losses(service, running, running, _FileNow(server, service)))


def _prior_sentence(prior: list, file) -> str:
    what = _opts.lost_words(prior)
    if any(x.why == "held" for x in prior):
        return UNREPORTED_SENTENCE.format(what=what)
    return UNKNOWN_SENTENCE.format(what=what, why_not=file.why_not or "Kea's file does not have that option there")


#: (Q290, PV) what a refusal says of Kea's FILE where the file is not the witness: a restart, and every change on File over SSH, makes Kea run it
FILE_HAS_THEM = " Kea's file has bytes there, so a restart of Kea keeps them."
FILE_HAS_NONE = (
    " Kea's file has no value there: a value the running Kea serves there (an earlier release of Jen could save one over the API) is in no file, "
    "and it ends when Kea restarts or when that option is saved or deleted."
)
FILE_HAS_SOME = " Kea's file does not have a value at each of those places: a value the running Kea serves at one of them may be in no file, and it then ends when Kea restarts."


# (Q290, PN) with more than one value only the running Kea may hold, saving the first one on File over SSH restarts Kea and ends the rest
FIRST_SAVE_RESTARTS = " The first save on File over SSH restarts Kea, so a value that is in no file ends with the first one you save: write each value down before that."


def _file_words(service: str, candidate: dict | None, prior: list, file) -> str:
    """What Kea's file has at the places of `prior`, for a refusal whose file was read and is not the witness; "" where it was not read or decided."""
    if file.why not in ("no-clock", "written-since", "set-since") or file.file is None:
        return ""
    said = set(_opts.said_by(file.file, _section(candidate, service), prior, _family(service)).values())
    # (Q290, QY) a place the file has no entry for has no value there either: one such place read "not at each of those places"
    return FILE_HAS_THEM if said == {True} else FILE_HAS_NONE if True not in said else FILE_HAS_SOME


def _prior_way(service: str, candidate: dict | None, prior: list, file, *, several: bool = False) -> str:
    """The way out for a value the daemon may hold. One change over the API sends the whole configuration, so it can end ONE such place (the entry it saves or deletes); with more than one the
    way is the file. (Q290) `several`: the RUNNING configuration has more than one such place, whatever `prior` (the candidate's) holds. A Read-only server takes no change on any page, so it
    is sent to File over SSH first (with an SSH host) or to the file on its host (without one), never to the Options page."""
    ssh = _has_ssh(file.server)
    mode = declared_transport(file.server, service)
    in_file_mode = ssh and mode == "file"  # the switch to Live API asks
    read_only = mode == "off"
    held = any(x.why == "held" for x in prior)
    if several or len(prior) > 1:
        if in_file_mode:
            return "Save or delete them on the Options page first."
        if ssh:
            words = _file_words(service, candidate, prior, file)
            return (
                "There is more than one, and every change over the API sends them all: switch this server to File over SSH on its Write mode card, and save or delete them there."
                + words
                + (FIRST_SAVE_RESTARTS if words in (FILE_HAS_NONE, FILE_HAS_SOME) else "")
            )
        return (
            "There is more than one, and every change over the API sends them all: on that host, give option 43 its definition in Kea's configuration file, or delete the ones that are not needed, "
            f"and restart Kea ({_SECTION_43})."
        )
    x = prior[0]
    may_save = _may_save(x, _section(candidate, service))
    if read_only and ssh and (x.kind in _opts.LEVELS or x.kind == "reservation"):
        way = _read_only_way(x, held, may_save)
    elif read_only and (x.kind in _opts.LEVELS or x.kind == "reservation"):
        way = "Delete that option from Kea's configuration file on that host and restart Kea"
    elif x.kind in _opts.LEVELS:
        if held:
            way = f"{'Save or delete' if may_save else 'Delete'} that option on the Options page"
        else:
            way = "If it is meant to have no value, delete it on the Options page" + (
                "; if it has bytes, save them there again" if may_save else ""
            )
    elif x.kind == "reservation":
        way = "Delete that reservation (add it again without the option if it is still needed)"
    else:
        way = "Delete that option from Kea's configuration file on that host and restart Kea"
    if (in_file_mode or (read_only and ssh)) and held:
        return f"{way} first." if in_file_mode else f"{way}."
    if ssh and held:
        return f"{way}, or switch this server to File over SSH on its Write mode card."
    if ssh and file.why == "unreadable":
        return f"{way}, or try again when the file can be read."
    if ssh and file.why == "no-clock":
        return f"{way}, or update the helper on that host (Settings, Kea, SSH) and restart Kea there, which then runs what its file says.{_file_words(service, candidate, prior, file)}"
    if ssh:
        return f"{way}, or restart Kea on that host, which then runs what its file says.{_file_words(service, candidate, prior, file)}"
    return f"{way}, or give this server an SSH host under Settings, Kea, so that Jen can look in the file."


def _read_only_way(x, held: bool, may_save: bool) -> str:
    """(Q290, PU) `_prior_way` for a Read-only server with an SSH host, where no page takes a change until the server is on File over SSH."""
    switch = "Switch this server to File over SSH on its Write mode card first"
    if x.kind == "reservation":
        return f"{switch}, and delete that reservation there (add it again without the option if it is still needed)"
    if held:
        return f"{switch}, and {'save or delete' if may_save else 'delete'} that option there"
    save = "; if it has bytes, save them there again" if may_save else ""
    return f"If it is meant to have no value, switch this server to File over SSH on its Write mode card and delete it there{save}"


def _brought_sentence(service: str, candidate: dict | None, lost: list, server: dict | None) -> str:
    """For bytes the CANDIDATE brings that Kea would take and then not report: the next change would replace them with nothing, and `config-write` leaves them out of the file at once."""
    what = _opts.lost_words(lost)
    whys = {x.why for x in lost}
    tail = "so they would be missing from its file and gone at the next change; nothing was sent."
    file_mode = (
        "Use File over SSH for this server."
        if _has_ssh(server or {})
        else "That option needs File over SSH: give this server an SSH host under Settings, Kea, first."
    )
    if "dropped" in whys:
        return (
            f"This configuration defines {what} with the type empty and no option space, and Kea keeps no bytes for such an option; nothing was sent. "
            f"Give it a definition of type binary instead ({_SECTION_43})."
        )
    if "defined-empty" in whys:
        return f"This configuration defines {what} with the type empty, for sub-options, and Kea would not report the bytes over its API, {tail} {file_mode}"
    if whys == {"undefined"}:
        blocked = _opts.definition43(_section(candidate, service), [x.entry for x in lost]) == "sub-options"
        why = (
            "this configuration uses option 43 for sub-options, or sends it with no value, in another place, and Kea takes no binary definition beside that"
            if blocked
            else "this configuration has no definition of type binary for option 43"
        )
        return f"Kea would not report the bytes of {what} over its API ({why}), {tail} " + (
            file_mode if blocked else "Save that option on the Options page, which adds the definition."
        )
    return f"Kea would not report the bytes of {what} over its API, and Jen has no definition that changes that, {tail} {file_mode}"


def _gone(lost: list) -> str:
    """`without the bytes of option 43 at subnet 1, which Kea had not reported`: said wherever a configuration was sent with a value left out on purpose (D6, D7)."""
    maybe = "" if any(x.why == "held" for x in lost) else " (if it had any)"
    return f"without the bytes of {_opts.lost_words(lost, every=True)}{maybe}, which Kea had not reported"


#: the revisions Jen did not write: what it found
NOT_JENS = ("external", "baseline")


def _put_back(
    server: dict, service: str, running: dict | None, candidate: dict, source: str, witness=None
) -> tuple[str, list]:
    """(Q289, D6) `(refusal, left out)` for a configuration that is put BACK. A rollback is never refused for a value Kea does not report: the change it undoes is live, and refusing left a pair with
    two configurations and no way to make them equal again. A restore of a revision Jen itself wrote (`source` "jen-restore") is let through the same way, except where the daemon has such a value
    NOW at a place the revision sends: that one would be lost by the restore, not by the past. (Q290) `witness` is who knows what the daemon holds (`_Witness`); with none, nobody does."""
    if source == "rollback":
        return "", _lost(service, running, candidate, witness)
    lost = _lost(service, running, candidate, witness)
    now = {(x.where, x.code) for x in _lost(service, running, running, witness)}
    if any(not x.prior or (x.where, x.code) in now for x in lost):
        return unreported_guard(service, running, candidate, server, witness=witness or _Witness(server, service)), []
    return "", lost


# (Q289, D7; Q290, PI) the settlement's own consent. Its value is a token of exactly what the card showed (`replace_token`): the waiting change, the daemon, what the settlement would do and every
# place it would leave out. A yes for one of those is never a yes for another.
REPLACE_FIELD = "replace_unreported"
REPLACE_STALE = "what would be left out is not what the card showed when the box was ticked: open the server's Write mode card again and read the box"


def replace_token(row: dict, digest: str, act: str, lost: list) -> str:
    """(Q290, PI) The value of the card's box: the first 32 hex characters of the sha256 of what the box was shown for - the pending row (`id`, `sha256`), the daemon's `digest` read for the card,
    the `act` ("before": the daemon is sent its own configuration and no file is written; "change": the change is finished and the file written) and each loss's `[where, code, why]`."""
    places = sorted(([x.where, x.code, x.why] for x in lost), key=lambda p: (p[0], str(p[1]), p[2]))
    said = {"act": act, "digest": digest or "", "id": row.get("id"), "lost": places, "sha256": row.get("sha256") or ""}
    return hashlib.sha256(json.dumps(said, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:32]


SETTLE_WAY = "Tick the box beside Settle it now on the server's Write mode card to finish it without them"


def _shows_before(row: dict, digest: str) -> bool:
    return bool(row.get("sha256")) and digest == row["sha256"]


SWITCH_WAY = "Tick the box for it in the Live API panel of the server's Write mode card to finish it without them as part of the switch"


def _settlement_loss(
    server: dict,
    service: str,
    cfg: dict,
    replace: str = "",
    switching_to: str | None = None,
    *,
    digest: str | None = None,
    writes: bool = True,
    row: dict | None = None,
) -> tuple[str, list]:
    """`(refusal, left out)` for the document a settlement sends, which is the one the daemon shows. (Q290) `digest` is the digest `cfg` was read with, `writes` whether the settlement writes Kea's
    file afterward (it does where the daemon runs the change, and not where it sends the daemon the state before it), and `row` the pending row. `replace` is the operator's word, the token the
    card showed (`replace_token`): one that is not the token of the state as it is now is refused (`REPLACE_STALE`), and nothing is sent."""
    file = _Witness(server, service, cfg, digest, writes=writes)
    lost = _lost(service, cfg, cfg, file)
    if replace:
        now = replace_token(row or {}, digest or "", "change" if writes else "before", lost)
        return ("" if replace == now else REPLACE_STALE), lost
    if not lost:
        return "", lost
    ways = (SWITCH_WAY if switching_to else SETTLE_WAY) + (
        ", or switch this server to File over SSH there with the discard box ticked, which keeps the file as it is and drops the change"
        if _has_ssh(server)
        else ""
    )
    said = _prior_sentence(lost, file) if all(x.prior for x in lost) else _brought_sentence(service, cfg, lost, server)
    return f"{said} {ways}.", lost


def end_unsettled(row: dict) -> bool:
    """(Q289, D8) End an unfinished change with nothing sent: its record stays in Config history as `damaged` and no longer blocks. For the switch to File over SSH alone, which takes the
    file as it is; True when the record was ended. (Q290, PC) Config history says it was ended on purpose by that switch, not that its record could not be read."""
    return _rev.end_on_purpose(row["id"], row.get("summary") or "")


def unsettled_again(row: dict | None) -> None:
    """(Q289, D8) The switch that ended an unfinished change did not come about: its record is pending again, as it was."""
    if row is not None:
        _rev.finish(row["id"], source=PENDING, sha256=row.get("sha256") or "")


def pending_replace(server: dict, service: str = "dhcp4") -> dict | None:
    """(Q289, D7) For the card, beside *Settle it now*, and for the switch: `{"what", "label", "token", "places"}` (no label where the settlement would send nothing) when a change is pending and its settlement would send Kea a configuration that leaves out a value Kea does not report;
    None when nothing is pending or nothing would be left out. `what` names every place, `places` is the same as a list, `token` is what the box posts (`replace_token`). A READ. The label says what is lost where the settlement would lose it: a change that is not in the daemon is ended by sending
    the daemon its own configuration, which takes the bytes out of the running Kea and writes no file; a change the daemon runs is finished by sending it once more and writing the file. Whether
    that daemon serves the bytes cannot be read (a file edited by hand and a restart since the change put them there), so the label says what happens if it does."""
    sid = server.get("id")
    if sid is None or service not in SERVICE_KEY:
        return None
    row = _rev.pending(sid, service)
    if row is None:
        return None
    cfg, digest, _why = _get(server, service)
    if cfg is None:
        return None
    candidate = _pending_candidate(row, service)
    before = _shows_before(row, digest)
    if candidate is None and not before:
        return None  # a damaged record of a daemon in another state is ended with nothing sent
    refusal, lost = _settlement_loss(server, service, cfg, digest=digest, writes=not before, row=row)
    if not refusal:
        return None
    what = _opts.lost_words(lost, every=True)
    # (Q290, QY) "the bytes of ... in the file" names the places the file HAS bytes at; the box named every place there, where the file had bytes at one of five
    in_file = _opts.lost_words([x for x in lost if x.why == "held"], every=True)
    rest = _opts.lost_words([x for x in lost if x.why != "held"], every=True)
    if before:
        label = (
            f"Settle it and take the bytes of {in_file} out of the running Kea. Its file keeps them: restart Kea on that host afterward to serve them again."
            + (f" If {rest} has bytes, they go out of the running Kea too." if rest else "")
            if in_file
            else f"Settle it. If {what} has bytes, they go out of the running Kea; its file is not written, so a restart of Kea on that host brings back what the file has."
        )
    elif _is_the_change(server, service, cfg, candidate) is not True:
        label = ""  # the settlement sends nothing here: there is nothing to say yes to
    else:
        label = (
            f"Finish it and replace the bytes of {in_file} in the file with nothing. If the running Kea has them, they go out of it too."
            + (
                f" If {rest} has bytes in Kea's file or in the running Kea, they are replaced with nothing."
                if rest
                else ""
            )
            if in_file
            else f"Finish it. If {what} has bytes in Kea's file or in the running Kea, they are replaced with nothing."
        )
    token = replace_token(row, digest, "before" if before else "change", lost)
    return {"what": what, "label": label, "token": token, "places": _opts.lost_places(lost)}


def settlement_effect(server: dict, service: str, row: dict, cfg: dict, digest: str) -> str:
    """(Q290, PU) What `_reconcile_pending` would do with `row` now, asked by the switch before it lets anything be sent: "sends" (the daemon its own configuration; Kea's file is not written),
    "writes" (the change is sent again and the file written), "ends" (a damaged record is marked, nothing is sent) or "waits" (nothing at all)."""
    candidate = _pending_candidate(row, service)
    before = _shows_before(row, digest)
    if candidate is None and not before:
        return "ends"
    if candidate is not None and _row_age_seconds(row) < PENDING_SETTLE_SECONDS:
        return "waits"
    if before:
        return "sends"
    return "writes" if _is_the_change(server, service, cfg, candidate) is True else "waits"


def file_once_settled(server: dict, service: str, live: dict, *, sends: bool) -> dict:
    """(Q290, PU) `file_proof` as it will answer after a settlement that does NOT write Kea's file: the record is gone, so the daemon's load time counts again, and where the settlement `sends`
    the daemon its own configuration that load is then. The file must still say what the daemon runs."""
    proof = file_proof(server, service, capture=False)
    if proof["ok"] or proof["how"] == "unreadable" or proof["mtime"] is None or proof["loaded_at"] is None:
        return proof
    cfg, _sha = _host.read_config_versioned(server, service, capture=False)
    host = server.get("name") or server.get("ssh_host") or "the host"
    written = f"the file on {host} was written at {_utc(proof['mtime'])}"
    if cfg is None or not file_in_daemon(_as_reported(cfg, live, service), live, service):
        return dict(proof, why=f"{written} and does not say what the daemon runs")
    if sends or proof["mtime"] <= proof["loaded_at"]:
        return dict(proof, ok=True, how="loaded", why="")
    return dict(
        proof,
        why=f"{written} and the daemon last loaded its configuration at {_utc(proof['loaded_at'])}; the daemon has not loaded that edit",
    )


# ── the pending record (step 3) and its reconciliation ────────────────────────────────────────────────────────────────────


UNDROPPED = "; the record of the attempt could not be removed from Config history - the next change, or Settle it now, removes it"  # (Q223, AH12)
PENDING_SETTLE_SECONDS = 120  # an apply finishes inside its commands' waits; a pending row younger than this belongs to one in flight and no reader may settle it (fix row 3)


def _row_age_seconds(row: dict) -> float:
    """Seconds since a revision row was written. The store measures it (`age_seconds`, Q223 AH1): `created_at` is the DATABASE host's clock and the comparison is made by that same clock, so a
    database a day ahead of Jen never makes a row read "in progress" for a day. A row with no measured age (a fake, an older reader) is judged against Jen's clock as before; 0-age cannot be told
    apart from "unknown", so an unreadable stamp counts as old."""
    from datetime import datetime, timezone

    measured = row.get("age_seconds")
    if isinstance(measured, (int, float)) and not isinstance(measured, bool):
        # (Q224, AJ1) a NEGATIVE age is a stamp the database could not have written yet - its own clock stepped back since (an NTP step, a resumed virtual machine, a restored snapshot) - and
        # is not a row in flight: the same rule `_age_days`'s consumers apply to the readiness result (AG5). It reads as old, like an unreadable stamp
        return float(measured) if measured >= 0 else PENDING_SETTLE_SECONDS + 1
    stamp = row.get("created_at")
    try:
        when = stamp if isinstance(stamp, datetime) else datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return PENDING_SETTLE_SECONDS + 1
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - when).total_seconds()


def unreadable_sentence(server: dict) -> str:
    return f"the record of an earlier change on {_name(server)} cannot be read; nothing is sent until it can"


def record_unreadable(server: dict, service: str = "dhcp4") -> str:
    """A refusal sentence when the record of pending changes cannot be READ, else "" (Q216, AA11): `None` from the store means nothing is pending, and a store that could not be asked is not that."""
    sid = server.get("id")
    if sid is None or service not in SERVICE_KEY:
        return ""
    try:
        _rev.pending(sid, service)
    except _rev.RevisionStoreUnreadable:
        return unreadable_sentence(server)
    return ""


DAMAGED_SENTENCE = "the record of an earlier change on {name} is damaged; Settle it now compares digests and removes it"


def _pending_candidate(row: dict, service: str = "dhcp4") -> dict | None:
    """THE one place a pending row's body is parsed (Q217 AB10-AB12): the candidate configuration it holds, or `None` when the row is DAMAGED - a body that is not JSON, not an object, or whose
    service section is empty or missing. A damaged row is never "live" and never "nothing pending": it blocks, and `settle_pending` compares digests and removes it."""
    try:
        parsed = json.loads(row["config"])
    except (TypeError, ValueError, KeyError):
        return None
    section = _section(parsed, service) if isinstance(parsed, dict) else None
    if not isinstance(section, dict) or not section:
        return None  # (Q218 BH2 f) a service section that is a list, a string, a number or a boolean is no configuration: damaged, never "unresolved" for ever
    return parsed


def _file_waits(server: dict, service: str, row: dict) -> str:
    """READ ONLY (no capture, no write): what a settlement of this LIVE pending row would wait on - `""` when its `config-write` would overwrite nothing the proof does not accept, else the sentence the
    settlement itself would print (the proof's, or the row's having no planned file: a row an earlier release wrote). A server with no SSH host has no file."""
    if not _has_ssh(server):
        return ""
    if not row.get("file_sha256"):
        return NO_PLANNED_SENTENCE.format(host=server.get("name") or server.get("ssh_host") or "the host")
    refusal, _proof = _ask_the_file(server, service, planned_sha=row["file_sha256"], capture=False)
    return "" if refusal is None else str(refusal.get("detail") or "")


def pending_note(server: dict, service: str = "dhcp4") -> str:
    """The line the read says about a pending change (`_classify_pending`), for the card to print above *Settle it now* (Q218 BH1 e): `""` when nothing is pending, the daemon did not answer or the record
    cannot be read. A read: nothing is sent and no row changes."""
    cfg, digest, _why = _get(server, service)
    if cfg is None:
        return ""
    notes: list[str] = []
    try:
        _classify_pending(server, service, cfg, digest, notes)
    except _rev.RevisionStoreUnreadable:
        return ""
    return notes[0] if notes else ""


def _classify_pending(server: dict, service: str, cfg: dict, digest: str, notes: list | None) -> None:
    """What a pending row would be settled as, said in a line - and nothing else: no command is sent, no row changes (a read is not a write path, Q216 AA19). Raises `RevisionStoreUnreadable`."""
    sid = server.get("id")
    if sid is None or service not in SERVICE_KEY or notes is None:
        return
    row = _rev.pending(sid, service)
    if row is None:
        return
    candidate = _pending_candidate(row, service)
    if candidate is None:
        notes.append(DAMAGED_SENTENCE.format(name=_name(server)))
        return
    at = str(row.get("created_at") or "an earlier time")
    if _row_age_seconds(row) < PENDING_SETTLE_SECONDS:
        notes.append(
            f"a change of {at} is in progress; it is not settled until it has had {PENDING_SETTLE_SECONDS} s ({_young_words(row)})"
        )
    elif row.get("sha256") and digest == row["sha256"]:
        # (Q283, lane S) a read cannot say "never reached the daemon": the digest is the same when the set was refused and left no lease manager. The settlement asks Kea with a set
        notes.append(
            f"a change of {at} does not show in the daemon (its digest is the one before the change); the next change, or Settle it now, "
            "asks Kea to apply its own configuration again and removes the record when Kea accepts it"
        )
    elif isinstance(change := _is_the_change(server, service, cfg, candidate), str):
        notes.append(CANNOT_TELL.format(at=at, why=change))  # (Q284, S3)
    elif change:
        waits = _file_waits(
            server, service, row
        )  # (Q218 BH1 e, Q219) the settlement's own question, asked as a read: the card says what it waits on
        # (Q284, S6; the pass on Q283, FQ) a read cannot say "is live" either: after a refusal of kind (c) the daemon shows a document it REFUSED. The words are those of the branch above
        notes.append(
            f"a change of {at} shows in the daemon's configuration; the next change, or Settle it now, asks Kea to apply its own configuration again and, when Kea accepts it, "
            + (f"writes its file, which now waits: {waits}" if waits else "writes its file and finishes the record")
        )
    else:
        notes.append(
            f"a change of {at} is unresolved: the daemon runs {digest}, which is neither the state before it ({row.get('sha256') or 'unknown'}) nor the change; resolve it from Config history"
        )


def settle_pending(
    server: dict, service: str = "dhcp4", *, discard: bool = False, replace: str = ""
) -> tuple[list[str], bool]:
    """Settle a pending row NOW (`_reconcile_pending`: Kea is asked with a `config-set`, and its answer settles) - the two places that may (Q216 AA19), both under `kea_changeset.change_lock`: this,
    called by the card's "settle" route, and `pending_block`, asked by the Plan of a change set and by `apply`. `(lines, settled)`: the lines say what happened, `settled` is True only when a row was finished or removed (Q217 AB13).
    `discard` and `replace` are the two boxes beside the button, the operator's word on THIS settlement (Q289, D7: `pending_replace`)."""
    notes: list[str] = []
    cfg, digest, why = _get(server, service)
    if cfg is None:
        return [f"{_name(server)} did not answer ({why}); nothing was settled"], False
    try:
        _cfg, _digest, settled = _reconcile_pending(
            server, service, cfg, digest, notes, discard=discard, replace=replace
        )
    except _rev.RevisionStoreUnreadable:
        return [unreadable_sentence(server)], False
    return notes or ["there is no pending change to settle"], settled


def _daemon_on(server: dict, service: str) -> str:
    """The host and the daemon, for a line a person acts on: `kea-dhcp6 on kea-a`."""
    return f"kea-{service} on {_name(server)}"


SETTLEMENT_NOT_API = (
    "{who} is no longer in write mode Live API, and a settlement sends a configuration only to a daemon that is: "
    "switch {who} back to Live API on the Write mode card"
)
CHECK_IT_SERVES = "check that Kea on that host answers clients, and restart it there if it does not"


def _settlement_waits(
    server: dict,
    service: str,
    cfg: dict,
    document: dict,
    *,
    switching_to: str | None = None,
    consented: bool = False,
    replace: str = "",
    digest: str | None = None,
    writes: bool = True,
    row: dict | None = None,
) -> str:
    """(Q283, lane S) What a settlement's `config-set` of `document` waits on, asked BEFORE anything is sent: `""`, or the sentence. A settlement's set is a write over the API like any
    other, so it asks what `apply` and the change set ask before theirs, in their order: the server's write mode for this daemon is still Live API (`kea_changeset._transport` chose `apply` by it; a
    server switched to File over SSH or to Read-only since the row was written gets nothing); the investigation marker (`guard_kea_write`, INV-005) and the host's restore window (`apply` (1), (1a));
    the stored readiness result and the operator's consent (`probe_gate`, (1b), as a restore asks it: a remembered refusal of `config-write` does not stop a settlement, whose own `config-write` is the
    next evidence; no `refresh_if_stale`, which reads the host: the gate is a read and a stale result is a refusal that names the readiness check); and the API-only guard ((2): `document` against the
    configuration the daemon runs now). A settlement sends the daemon the document it shows, so the host's material never differs; a value Kea does not report is missing from that document all the
    same, and it waits for `replace`, the operator's word for exactly those options (Q289, D7: `_settlement_loss`).

    `switching_to` is the write mode a SWITCH is taking this daemon to (`kea_transport_switch.switch`, the one caller in the tree that passes it, under the change lock it already holds): the
    first question then reads that mode in place of the stored one, so the switch back to Live API can settle the row a daemon in File over SSH or Read-only was left with. Every other question
    is asked as usual.

    (Q284, S5; the pass on Q283, FS) `consented` is the switch's word too, and only the switch to Live API gives it: the readiness check was run in THIS request, for the server as it is now, and
    the consents the request carries cover its facts (`consent_gap` answered ""). The stored consent is then not asked (`probe_gate`): it is bound to the address and the paths the server had when it
    was given, the readiness check drops it when one of them changes, and the one control that records it again is the switch, which settles first. Every other question is asked as usual.

    (Q284, S8) Last, the pair: a settlement sent to another server a moment ago is waited for (`_pair_waits`)."""
    if (switching_to or declared_transport(server, service)) != "api":
        return SETTLEMENT_NOT_API.format(who=_daemon_on(server, service))
    from jen.services import (
        investigation_logging as _inv,  # lazy: that module imports the change set, which imports this one
    )

    waits = _host.guard_kea_write(server, document, service) or (
        _inv.restore_window(server) if service == "dhcp4" else _inv.restore_window_for(server, service)
    )  # (Q283) kea-dhcp6's own session has a window of its own
    return (
        waits
        or ("" if consented else probe_gate(server, "restore", **_for(service)))
        or _host_material_guard(service, cfg, document)
        or _settlement_loss(server, service, document, replace, switching_to, digest=digest, writes=writes, row=row)[0]
        or _pair_waits(server, service)
    )


# (Q284, S8; the pass on Q283, FU, reader C's C6) A `config-set` puts a member of an HA pair in WAITING for about two seconds, and its partner does not take over meanwhile. The change set waits for
# that between two servers' commits (`kea_changeset._wait_for_ha`); two SETTLEMENTS in one Plan went out 0.07 s apart and for 2.1 to 3.1 s neither server of a real pair served. So the server a
# settlement's set was last sent to is remembered here (one entry per daemon kind, for `PAIR_WINDOW_SECONDS`), and the next settlement of ANOTHER server asks it `ha-heartbeat` first: no HA state
# (Kea has no such command there: not a member) or a state it rests in -> go on; else wait, at most `PAIR_SETTLE_SECONDS`; still not resting -> this settlement sends nothing and its record stays.
PAIR_WINDOW_SECONDS = 60.0
PAIR_SETTLE_SECONDS = 15.0
PAIR_SETTLE_STEP = 0.5
PAIR_SENTENCE = (
    "{first} was sent its configuration a moment ago and has not returned to its HA state; settle this one when it has"
)
_LAST_SETTLEMENT_SET: dict = {}  # service -> {server id: (the server dict, the monotonic time)}; on `tests/test_cache_resets.py`'s list


def _pair_clock() -> float:
    import time

    return time.monotonic()


def _pair_sleep(seconds: float) -> None:
    import time

    time.sleep(seconds)


def _settlement_sent(server: dict, service: str, reply: dict) -> None:
    """A settlement's `config-set` went out to `server` (answered or not: a set whose answer was lost may have arrived): the next settlement of another server waits for this one (`_pair_waits`).
    Each server is remembered on its own (Q286, KB): a server in no pair takes no pair member's place, so the pair's second member still waits for the first."""
    if reply.get("sent") is not False:
        _LAST_SETTLEMENT_SET.setdefault(service, {})[server.get("id")] = (server, _pair_clock())


def _pair_waits(server: dict, service: str) -> str:
    """`""` when no settlement's set went to ANOTHER server of this daemon kind inside the window, or each such server is back in an HA state it rests in (or is no HA member); else the sentence."""
    sent = _LAST_SETTLEMENT_SET.get(service, {})
    now = _pair_clock()
    others = [
        (sid, one, at) for sid, (one, at) in sent.items() if sid != server.get("id") and now - at <= PAIR_WINDOW_SECONDS
    ]
    if not others:
        return ""
    from jen.services import kea_changeset as _cs  # lazy: the change set imports this module

    # (Q285; the pass on Q284, HY R4) the wait is for the two members of ONE pair. The server about to be settled is asked first: Kea answers that it has no HA command (or reports no
    # state), so it is in no pair and waits for nobody. Until this Q a settlement on any server waited fifteen seconds and was refused "for an HA state" after a settlement on a server that
    # then died, in an installation with no HA at all. No answer from this server is not that answer: the wait stands.
    mine = _cmd(server, service, "ha-heartbeat", timeout=3)
    if _answered(mine) and not _kea.ha_text(_kea.ha_arguments(mine) or {}, "state", ""):
        return ""
    deadline = _pair_clock() + PAIR_SETTLE_SECONDS
    for sid, first, _at in others:
        while True:
            reply = _cmd(first, service, "ha-heartbeat", timeout=3)
            args = _kea.ha_arguments(reply)
            if args is not None:
                state = _kea.ha_text(args, "state", "")
                if not state or state in _cs.HA_RESTING_STATES:
                    break
            elif _answered(reply):
                break  # Kea answered and has no HA command (or refused it): not a member of a pair
            if _pair_clock() >= deadline:
                return PAIR_SENTENCE.format(first=_daemon_on(first, service))
            _pair_sleep(PAIR_SETTLE_STEP)
        sent.pop(sid, None)
    return ""


def _set_refused_or_silent(server: dict, service: str, reply: dict, what: str) -> str:
    """How a settlement's `config-set` of `what` ended when Kea did not accept it, for the line: Kea's own refusal, or no answer after `SET_ATTEMPTS`."""
    if reply.get("stopped"):
        return _stopped_sentence(server, service, reply)  # (Q284, S1, S2)
    if not _answered(reply):
        return f"{_daemon_on(server, service)} did not answer config-set of {what} ({SET_ATTEMPTS} attempts)"
    said = _text(reply) or "config-set was refused"
    if LEASE_CLEANUP_TEXT in said.lower():
        said = f"{said} {LEASE_CLEANUP_SENTENCE}"
    return f"{_daemon_on(server, service)} refused {what} ({said})"


def _settled(server: dict, service: str, cfg: dict | None) -> str:
    """(Q286, KU, KA) A settlement ended a pending change on `server` (`cfg`: what the daemon runs when it was finished, None when it was removed). The change set clears the notice of the
    change Kea never proved, and writes Jen's own list where that was owed. Best effort: it never changes what the settlement says. Returns what else is to be said of it (Q288, MD 3: the
    servers the change set put back do not have the change just finished), or ""."""
    try:
        from jen.services import kea_changeset as _cs  # lazy: the change set imports this module

        return _cs.settled(server, service, cfg)
    except Exception as e:
        logger.warning("kea_api_config: the note of a settled change could not be updated: %s", type(e).__name__)
        return ""


def _reconcile_pending(
    server: dict,
    service: str,
    cfg: dict,
    digest: str,
    notes: list | None,
    *,
    discard: bool = False,
    switching_to: str | None = None,
    consented: bool = False,
    told: list | None = None,
    replace: str = "",
    sent: list | None = None,
) -> tuple[dict, str, bool]:
    """If Jen died between `config-set` and the verify, or a `config-set` was never answered (`noanswer`), the next change finds a `pending` row and settles it. Content only says which QUESTION to
    ask (Jen cannot compute Kea's digest, and a digest or `_carries` is the same when the set was applied and when it was refused: the module's proof rule); the answer is Kea's own, to a `config-set`
    sent through `_set_until_answered` after the settlement's guards (`_settlement_waits`: nothing is sent to a daemon that is no longer on Live API, inside an investigation session or the host's
    restore window, or past the gate). ONE rule for both questions: the daemon is sent the document it SHOWS (the `config-get` document in hand), never the row's candidate - `_carries` is a
    subset match, and the candidate sent whole would take out of the daemon whatever somebody added to it since:

      - the daemon's digest equals the row's BEFORE digest -> the daemon is sent ITS OWN configuration (the `config-get` document in hand, which is the before document; what `_undo` sends). Kea
        accepts it: nothing of the change is there and the daemon runs a configuration it accepted (after a refusal of kind (b) this gives it its lease manager back) - the row is deleted. Kea
        refuses it or does not answer: the row STAYS and the line says the daemon needs a person.
      - the daemon carries the candidate -> the daemon is sent the configuration it shows, which carries the change. Kea accepts it: that change is live, the file is asked and `config-write`
        is sent (idempotent) and verified against the digest that set returned (`apply`'s steps (5) to (7), one definition), the row becomes `jen`. Kea refuses it (kind (c): it holds a document
        it refused, and refuses it again - measured on kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4): the row STAYS, nothing is written to the file, and the line names the way out - a restore
        from Config history, which asks the same question and supersedes the row (`_stale_pending`), or a restart. No answer: the row stays.
      - neither -> the row stays and the line names both digests.

    A DAMAGED row (`_pending_candidate`) is removed when the daemon's digest is the row's BEFORE digest - after the same set of the daemon's own configuration - and otherwise marked `damaged` with
    the daemon's digest named; never "live". Returns `(cfg, digest, settled)`: the configuration the daemon runs NOW and whether a row was finished or removed. A WRITER: never from a read - the
    caller holds the change lock. Raises `RevisionStoreUnreadable`.

    (Q290, PU) `sent`, when given, receives one word for each thing this settlement DID: a `config-set` it put on the wire, a record it ended with nothing sent."""
    sid = server.get("id")
    if sid is None or service not in SERVICE_KEY:
        return cfg, digest, False
    row = _rev.pending(sid, service)
    if row is None:
        return cfg, digest, False
    at = str(row.get("created_at") or "an earlier time")
    candidate = _pending_candidate(row, service)
    shows_before = _shows_before(row, digest)
    left_out = ""  # (Q289, D7) said in the settlement's last line when the operator's word let a value go
    if replace:
        # asked BEFORE anything is sent: the settlement's own set makes the daemon's answer whole, and what it took out can no longer be read then
        lost = _lost(service, cfg, cfg, _Witness(server, service, cfg, digest, writes=not shows_before))
        left_out = f", {_gone(lost)}" if lost else ""

    def _say(line: str) -> None:
        if notes is not None:
            notes.append(line)

    def _did(reply: dict | None = None) -> None:
        if sent is not None and (reply is None or reply.get("sent") is not False):
            sent.append("set" if reply is not None else "ended")

    if candidate is None and not shows_before:
        done = _rev.mark_damaged(row["id"])
        if done:
            _did()
        _say(
            f"the record of a change of {at} is damaged and the daemon runs {digest}; restore from Config history if that is not what you expect"
            if done
            else f"the record of a change of {at} is damaged and could not be marked - try again (the daemon runs {digest})"
        )
        return cfg, digest, bool(done)
    if candidate is not None and _row_age_seconds(row) < PENDING_SETTLE_SECONDS:
        _say(
            f"a change of {at} is in progress; it is not settled until it has had {PENDING_SETTLE_SECONDS} s ({_young_words(row)})"
        )
        return cfg, digest, False
    if shows_before:
        # (Q283, lane S) "never reached the daemon" is not something a digest can say: after a refusal of kind (b) the daemon shows this digest and has no lease manager. Kea is asked
        waits = _settlement_waits(
            server,
            service,
            cfg,
            cfg,
            switching_to=switching_to,
            consented=consented,
            replace=replace,
            digest=digest,
            writes=False,
            row=row,
        )
        if waits:
            _say(f"a change of {at} is not settled yet: {waits}")
            return cfg, digest, False
        reply = _set_if_unchanged(server, service, cfg, digest)
        _settlement_sent(server, service, reply)
        _did(reply)
        if not _ok(reply):
            _say(
                f"a change of {at} is not settled: {_set_refused_or_silent(server, service, reply, 'its own configuration')}; the record stays - settle it again"
                if reply.get("sent") is False
                else f"a change of {at} is not settled: {_set_refused_or_silent(server, service, reply, 'its own configuration')}{left_out}; "
                f"the record stays and the daemon needs a person - {CHECK_IT_SERVES}"
            )
            return cfg, digest, False
        done = _rev.discard(row["id"])
        if done:
            _settled(server, service, None)
        damaged = "" if candidate is not None else " (its record was damaged)"
        _say(
            f"a change of {at} is not in the daemon{damaged}: {_daemon_on(server, service)} accepted its own configuration again{left_out}, and the record was removed"
            + ("; restart Kea on that host to load its file, which was not written" if left_out else "")
            if done
            else f"a change of {at} is not in the daemon{damaged}: {_daemon_on(server, service)} accepted its own configuration again{left_out}, and the record could not be removed - try again"
        )
        return cfg, _digest(reply) or digest, bool(done)
    # (Q284, S3) "the daemon carries the candidate" is EQUALITY, in both directions: a subset walk called a detach that never arrived finished
    change = _is_the_change(server, service, cfg, candidate)
    if isinstance(change, str):
        _say(CANNOT_TELL.format(at=at, why=change))
        return cfg, digest, False
    if change:
        # (second pass, row 5; Q283, lane S) the settlement's `config-set` and `config-write` are writes of this server: they ask what every other writer asks first
        waits = _settlement_waits(
            server,
            service,
            cfg,
            cfg,
            switching_to=switching_to,
            consented=consented,
            replace=replace,
            digest=digest,
            row=row,
        )
        if waits:
            _say(f"a change of {at} is not settled yet: {waits}")
            return cfg, digest, False
        # (Q290, QC) what the file write after the set would wait on is asked BEFORE the set: a set sent over a file that then stops the write took bytes out of the running Kea and finished
        # nothing. The question is `write_file`'s own (the planned sha, the operator's discard word), read without capturing
        # (Q218 BH1 b, Q219) a row that carries no planned file (an earlier release wrote it) cannot be proved, and a settlement that cannot prove the file never overwrites it. (Q222, AG3) with
        # the box ticked the file is judged by `_ask_the_file` like any settlement's
        refusal = ""
        if _has_ssh(server) and not row.get("file_sha256") and not discard:
            refusal = NO_PLANNED_SENTENCE.format(host=server.get("name") or server.get("ssh_host") or "the host")
        else:
            asked, _proof_of_it = _ask_the_file(
                server, service, planned_sha=row.get("file_sha256"), discard=discard, capture=False
            )
            refusal = str(asked.get("detail") or "") if asked is not None else ""
        if refusal:
            if _has_ssh(server):
                # the edit that stops the write is put in Config history here, as the write's own read put it there
                _host.read_config_proof(server, service, capture=True)
            _say(f"a change of {at} is live and its file write waits: {refusal}; nothing was sent")
            return cfg, digest, False
        # (Q283, lane S) `_carries` never stands in for an answer to a `config-set`: after a refusal of kind (c) the daemon carries a document it REFUSED. Kea is asked, with the document
        # the daemon shows - not the candidate, which is a subset of it when somebody has added to the daemon since
        reply = _set_if_unchanged(server, service, cfg, digest)
        _settlement_sent(server, service, reply)
        _did(reply)
        if not _ok(reply):
            _say(
                f"a change of {at} is not settled: {_set_refused_or_silent(server, service, reply, 'the change its configuration shows')}; "
                "nothing was written to its file and the record stays - settle it again"
                if reply.get("sent") is False
                else f"a change of {at} is not settled: {_set_refused_or_silent(server, service, reply, 'the change its configuration shows')}{left_out}; "
                "nothing was written to its file and the record stays. The daemon may not be serving: restore the revision you want from Config history "
                "(a restore replaces this record), or restart Kea on that host, which reloads its file"
            )
            return cfg, digest, False
        answered = _digest(
            reply
        )  # (Q224, AJ19) as `apply` step (5): a set that answers no digest is proved by CONTENT at the verify below
        h1 = answered or _hash_again(server, service)
        if not h1:
            _say(
                f"a change of {at} is live, but {_daemon_on(server, service)} returned no digest for it{left_out}; its file was not written and the record stays"
            )
            return cfg, digest, False
        # (Q221, AE11) `discard` is the operator's word on THIS settlement (the box beside *Settle it now*): the capturing read has put the file's edit in Config history, then the daemon's
        # configuration - the change - is written over it. Only `settle_pending` passes it; `pending_block` (the Plan, `apply`, the switch) never does
        wrote = write_file(server, service, planned_sha=row.get("file_sha256"), discard=discard)
        if wrote.get("code") == "unloaded-edit":  # the file changed between the question above and the write
            _say(f"a change of {at} is live and its file write waits{left_out}: {wrote.get('detail')}")
            return cfg, h1, False
        again, digest2, _ = _get_again(server, service)
        if (
            wrote.get("ok")
            and again is not None
            and digest2 == h1
            and (answered or _is_the_change(server, service, again, candidate) is True)
        ):  # `apply` step (7): the daemon's `config-get` carries the digest the set returned
            finished = _rev.finish(row["id"], source="jen", sha256=h1, cfg=again)
            recorded = record_rendering_after_write(server, service, f"settled a change of {at}")  # (Q218 D8)
            if not finished:  # (Q218 BH2 a) the third store write of this function: a False is no settlement
                _say(
                    f"a change of {at} is live and its file was written{left_out}, but its record could not be finished - try again (the daemon runs {h1})"
                )
                return again, h1, False
            owed = _settled(server, service, again)
            _say(
                f"a change of {at} was finished now{left_out}"
                + (
                    ""
                    if recorded or not _has_ssh(server)
                    else f" ({RENDERING_NOT_RECORDED.format(host=_name(server))})"
                )
                + ("." if owed else "")  # (Q290, QT) the sentence that follows is one of its own
            )
            if owed:  # (Q288, MD 3) said in the settlement's lines, and handed to a caller that shows no settlement lines of its own
                _say(owed)
                if told is not None:
                    told.append(owed)
            return again, h1, True
        if wrote.get("ok"):
            _say(
                f"a change of {at} is live and its file was written{left_out}, but the daemon did not confirm it afterward "
                f"(it runs {digest2 or 'nothing it would name'}, not the {h1} the set returned); the record stays"
            )
            return cfg, digest, False
        _say(
            f"a change of {at} is live but its file write is not proved ({wrote.get('detail') or 'no answer'}){left_out}; the daemon runs {h1}"
        )
        return cfg, h1, False
    _say(
        f"a change of {at} is unresolved: the daemon runs {digest}, which is neither the state before it ({row.get('sha256') or 'unknown'}) nor the change; resolve it from Config history (restore the revision you want - if the file on the host is not what the daemon runs either, restart Kea there first)"
    )
    return cfg, digest, False


def _stale_pending(server: dict, service: str) -> str:
    """For a restore (Q219): `""` when no pending record is on file, `"stale"` when one is and the daemon does NOT carry its change (it never reached the daemon, the body is damaged, or the daemon runs neither
    state) - the record is MARKED `damaged` (kept in Config history, no longer pending), so the restore's own can be written and a restore that is then refused has still lost nothing - `"live"`
    when the daemon carries it (or it is younger than a change takes), `"unprovable"` when it is live and carries no planned file (an earlier release, or a rollback that could not read the file), and
    `"unknown"` when the daemon could not be asked.

    (Q283, lane S) "The daemon carries it" is not "it is live": after a refusal of kind (c) the daemon carries a document it refused, and the settlement keeps that row and names the restore as the
    way out. So a restore asks what the settlement asks - the configuration the daemon shows, sent with `config-set` (`apply` has asked its guards (1) to (2) before it comes here): Kea accepts it -> `"live"` or
    `"unprovable"` as before; Kea REFUSES it -> the record is stale and the restore supersedes it; no answer -> `"unknown"`."""
    sid = server.get("id")
    if sid is None:
        return ""
    row = _rev.pending(sid, service)
    if row is None:
        return ""
    candidate = _pending_candidate(row, service)
    if candidate is not None:
        cfg, digest, _why = _get(server, service)
        if cfg is None:
            return "unknown"
        if _row_age_seconds(row) < PENDING_SETTLE_SECONDS:
            return "live"
        # (Q284, S3) equality, as the settlement asks it; a record Jen cannot tell about (`None`) is stale here: the restore is the operator's own way out of it
        if (
            not (row.get("sha256") and digest == row["sha256"])
            and _is_the_change(server, service, cfg, candidate) is True
        ):
            reply = _set_if_unchanged(server, service, cfg, digest)  # (Q284, S2)
            if not _answered(reply):
                return "unknown"
            if _ok(reply):
                return "unprovable" if _has_ssh(server) and not row.get("file_sha256") else "live"
    if candidate is None:
        _rev.mark_damaged(row["id"])
    else:
        _rev.supersede(row["id"], row.get("summary") or "")  # (Q290, QP) a record that was read
    return "stale"


def pending_block(
    server: dict,
    service: str,
    *,
    switching_to: str | None = None,
    consented: bool = False,
    told: list | None = None,
    replace: str = "",
    notes: list | None = None,
    sent: list | None = None,
) -> str:
    """A sentence when a pending change is on record and nothing settled it (read, reconcile: the daemon is in neither of its states, a guard of the settlement says wait, or Kea refused or did
    not answer the settlement's `config-set`); else "". `apply` refuses on it (a restore, which is the operator's way out, passes `source="restore"` and is not stopped). A DAMAGED row blocks
    with the same sentence the read gives; only `settle_pending` removes it.

    (Q230, AP4; Q283, lane S) A WRITER, like `_reconcile_pending` which it runs: it sends the daemon a `config-set` of the configuration it shows and, on Kea's
    success, removes the record or writes the change to the host's file and finishes its revision here. The caller holds the change lock. `switching_to` and `consented` are the switch's alone
    (`_settlement_waits`), and so is `replace` (Q289, D7): the switch's own box. (Q288, MD 3) `told`, when given, receives what a settlement made here owes the operator. (Q290, PU) `notes`
    receives every line of the settlement and `sent` what it did (`_reconcile_pending`), for a caller that must say them whatever its own end."""
    sid = server.get("id")
    if sid is None:
        return ""
    try:
        row = _rev.pending(sid, service)
        if row is None:
            return ""
        if _pending_candidate(row, service) is None:
            return DAMAGED_SENTENCE.format(name=_name(server))
        notes = [] if notes is None else notes
        cfg, digest, why = _get(server, service)
        if cfg is None:
            return f"an earlier change on {_name(server)} is unresolved and the daemon did not answer ({why})"
        _reconcile_pending(
            server,
            service,
            cfg,
            digest,
            notes,
            switching_to=switching_to,
            consented=consented,
            told=told,
            replace=replace,
            sent=sent,
        )
        if _rev.pending(sid, service) is None:
            return ""
    except _rev.RevisionStoreUnreadable:
        return unreadable_sentence(
            server
        )  # (Q216 AA11) a store that cannot be asked is a refusal, never "nothing is pending"
    return notes[-1] if notes else f"an earlier change on {_name(server)} is unresolved; resolve it from Config history"


# ── apply: the nine steps, in this order and no other ─────────────────────────────────────────────────────────────────────


def _unproved(code: str, detail: str, **extra) -> dict:
    return _result(False, code, detail, needs_hands=True, **extra)


def _set_until_answered(server: dict, service: str, document: dict, expect_hash: str | None, also: tuple = ()) -> dict:
    """(Q283, D2) THE sender of `config-set` (the only `_cmd(..., "config-set")` in the tree): the same document re-sent while no answer came (a transport fault), up to `SET_ATTEMPTS` times. The reply
    returned is the first one Kea MADE (an acceptance or a refusal), or the last transport fault when Kea made none: the caller reads `_ok` and `_answered`, and nothing else is an answer to a set.

    (Q284, S1; the pass on Q283, FK 1) Kea has no compare-and-set, and an attempt nobody answered can hold the whole `COMMAND_TIMEOUT`: in that time another client's `config-set`, or a restart on an
    edited file, may have changed the daemon, and a second attempt would put the older document over it. So `expect_hash` is the digest the CALLER compared before the first attempt, and before
    every attempt after the first the daemon is asked `config-hash-get`: equal to `expect_hash` (or to one of `also`: the undo's own target, which is no change to write over) -> the document is
    sent again; different, or no answer -> NOTHING more is sent and the transport fault is returned with `stopped` (`"changed"` or `"unread"`), `seen_hash` and `expect_hash`. A caller with no
    digest to compare gets one attempt. The digest says only that the document did not change: it never stands in for an answer to the set."""
    body = _body(document, service)
    reply: dict = {}
    for attempt in range(SET_ATTEMPTS):
        if attempt:
            seen = _hash_again(
                server, service
            )  # (Q286, JO) two lost messages in a row (the set and this question) split a pair too
            if seen is None or not (expect_hash and seen == expect_hash or seen in also):
                return dict(
                    reply, stopped="unread" if seen is None else "changed", seen_hash=seen, expect_hash=expect_hash
                )
        sent = _now()  # (Q290, QZ) of THIS attempt: the one Kea answers is the one it committed last
        reply = _cmd(server, service, "config-set", body)
        if _answered(reply):
            break
    if _ok(reply):
        # (Q290, PN) the daemon holds this document and nothing besides
        _vouch_the_set(server, service, document, reply, sent)
    return reply


def _set_if_unchanged(server: dict, service: str, document: dict, digest: str) -> dict:
    """(Q284, S2; the pass on Q283, FK 2) A SETTLEMENT's `config-set`, and a restore's question over a pending record: `document` is the configuration the daemon SHOWED (`config-get`, whose reply
    carries `digest`: both in one step), and between that read and this set stand the settlement's guards. So the digest is asked again immediately before the set: unchanged -> the set goes out
    through `_set_until_answered` with that digest (S1's rule for a second attempt); changed, or no answer -> nothing is sent at all, and the reply says `stopped` as S1's does, with `sent` False.
    What is left open is one request wide: Kea has no compare-and-set, so a change that lands between this `config-hash-get` and the `config-set` behind it is still written over."""
    seen = _hash_again(server, service)
    if seen is None or seen != digest:
        return {
            "result": 1,
            "transport": "not-sent",
            "text": "",
            "stopped": "unread" if seen is None else "changed",
            "seen_hash": seen,
            "expect_hash": digest,
            "sent": False,
        }
    return _set_until_answered(server, service, document, digest)


def _ask_where_the_change_shows(server: dict, service: str, document: dict, reply: dict) -> dict:
    """(Q285; the pass on Q284, HJ) A `config-set` nobody answered whose second attempt was held back because the digest MOVED (`stopped: "changed"`): most often the first attempt arrived and
    its answer was lost. Q284 ended there, `unverified`; in a change set that counted as a failed target, the servers already changed were rolled back and this one kept the change - a pair left
    with two configurations after one lost reply. So the daemon is asked once what it runs, and when that IS the change and nothing else (`_is_the_change` is True: equality, S3's rule), it is sent
    the document it shows through `_set_if_unchanged` - exactly what a settlement sends, at once, under the change lock this request already holds. Kea's answer to THAT set is the answer:
    `apply` goes on with it as it does with any answered set (an acceptance is proved and written to the file; a refusal puts the previous configuration back). The daemon shows anything else,
    cannot be read, or does not answer this set either: `reply` comes back as it was and the change ends `unverified` as before. Nothing is ever sent over a document that is not the change."""
    if _answered(reply) or reply.get("stopped") != "changed":
        return reply
    got, digest, _why = _get_again(server, service)
    if got is None or not digest:
        return reply
    if _is_the_change(server, service, got, document) is not True:
        return dict(reply, shown=False)
    again = _set_if_unchanged(server, service, got, digest)
    if _answered(again):
        return again
    # (Q286, KC; the pass on Q285) `again`'s own `stopped` is kept: a proving set that was never SENT (somebody's set, a restart, or the daemon's death came first) is not one that
    # "was not answered", and the daemon that ran the change a moment ago may run anything now. Sent and held back before a second attempt is a third thing.
    if again.get("sent") is False:
        return dict(reply, proof="unsent", proof_stopped=again.get("stopped"))
    if again.get("stopped"):
        return dict(reply, proof="held", proof_stopped=again.get("stopped"))
    # the set that would have proved it got no answer either: the line must not say the daemon does not show the change, for Jen has just read that it does (the cells of the pass, 3 lost replies)
    return dict(reply, shown=True)


#: (Q286, KC) what a line says while a record is too young to be settled or restored over
WAIT_SENTENCE = (
    "Jen keeps the record {seconds} s before it can be settled or restored over, because a slow Kea may still be applying the set: "
    "wait that long first."
)


def _wait_sentence() -> str:
    return WAIT_SENTENCE.format(seconds=PENDING_SETTLE_SECONDS)


def _young_words(row: dict) -> str:
    """For a row still inside `PENDING_SETTLE_SECONDS`: how long is left."""
    return f"try again in {max(1, -int(-(PENDING_SETTLE_SECONDS - _row_age_seconds(row)) // 1))} s"


def _stopped_sentence(server: dict, service: str, reply: dict) -> str:
    """(Q284, S1, S2) The words for a `config-set` that was held back (`_set_until_answered`, `_set_if_unchanged`): what Jen saw, and that nothing more was sent."""
    who = _daemon_on(server, service)
    unread = reply.get("stopped") == "unread"
    digests = f" (its digest was {reply.get('expect_hash') or 'unknown'} and is now {reply.get('seen_hash')})"
    if reply.get("sent") is False:
        if unread:
            return f"the digest of {who} could not be read before the set, so nothing was sent"
        return f"the configuration of {who} changed before the set{digests}, so nothing was sent"
    if unread:
        return f"{who} did not answer config-set, and its digest could not be read before a second attempt, so nothing more was sent"
    return f"{who} did not answer config-set, and its configuration changed before a second attempt{digests}, so nothing more was sent"


def _undo(server: dict, service: str, before_cfg: dict | None, before_hash: str) -> bool:
    """Put the previous configuration back over the API and PROVE it: Kea ANSWERED the undo's own `config-set` with success (Q283, D2: re-sent while no answer came), and the daemon's own `config-get`
    afterward equals it (or carries the digest it had). An undo Kea refused, or never answered, is not proved, whatever `config-get` says: after a refusal of kind (b) the daemon holds the previous document
    and its digest BEFORE any undo arrives, and has no lease manager."""
    if before_cfg is None:
        return False
    # (Q284, S1) the digest the daemon shows before the undo's first attempt is the one a second attempt is held to; the digest the undo is going back to is no change to write over either
    reply = _set_until_answered(server, service, before_cfg, _hash_again(server, service), also=(before_hash,))
    if not _ok(reply):
        return False
    got, digest, _why = _get_again(server, service)
    return got is not None and (digest == before_hash or _canonical(got, service) == _canonical(before_cfg, service))


#: (Q269, BR3) Kea 3.0.x refuses a `config-set` that lands during its lease file cleanup ("unable to load leases from files while the lease file cleanup is in progress")
#: and, after that refusal, can answer no DHCP until the next good `config-set` or a restart. Jen cannot fix Kea: it says so, with the way out.
LEASE_CLEANUP_TEXT = "lease file cleanup"
LEASE_CLEANUP_SENTENCE = (
    "Kea 3.0 can stop answering DHCP after this error until its configuration is applied again. "
    "Save the change again in a minute, or restart Kea on that host."
)


def _after_a_set_failure(
    server: dict,
    service: str,
    expect_hash: str,
    reply: dict,
    before_cfg: dict | None = None,
    back_lost: list | None = None,
) -> dict:
    """`config-set` was refused by Kea (Q282, T11). With `before_cfg` known the previous configuration is SENT AGAIN (`_undo`, proved by the daemon's own `config-get`): a refusal may leave the old document
    and no lease manager (b), or the new document (c), and no question has one answer for all three - the previous configuration is the answer. Proved: `set-failed`, and the sentence says Jen applied it again.
    Not proved (refused, no answer, or the daemon holds something else): `noanswer` when no `config-get` came back, else `unverified` with both digests, `needs_hands` either way. Without `before_cfg` the daemon is
    asked for its digest and a digest equal to the one before is a `set-failed`, as before."""
    said = _text(reply) or "config-set was refused"
    if LEASE_CLEANUP_TEXT in said.lower():
        said = f"{said} {LEASE_CLEANUP_SENTENCE}"
    if before_cfg is not None:
        if _undo(server, service, before_cfg, expect_hash):
            # (Q288; Q289; Q290) only a change that replaced them gets here. `back_lost` is what the previous configuration shows with no value where the daemon held bytes or nobody knew,
            # asked BEFORE the change was sent (`apply`): after the put-back the daemon's answer is whole and can no longer say what it lost
            lost = back_lost or []
            if lost:
                return _result(
                    False,
                    "set-failed",
                    f"{said}. Kea refused the change; Jen applied the previous configuration again, {_gone(lost)}: "
                    "restart Kea on that host, which reloads its file.",
                )
            return _result(
                False, "set-failed", f"{said}. Kea refused the change; Jen applied the previous configuration again."
            )
        now = _hash_again(server, service)
        stopped = (
            f"{_name(server)} refused the change and the previous configuration could not be applied again; the daemon may have stopped serving - "
            "restart Kea on that host (a restart reloads its file, which this change never touched)"
        )
        if LEASE_CLEANUP_TEXT in said.lower():
            stopped = f"{stopped}. {LEASE_CLEANUP_SENTENCE}"
        if now is None:
            return _unproved("noanswer", stopped)
        return _unproved("unverified", stopped, before_hash=expect_hash, after_hash=now)
    now = _hash_again(server, service)
    if now == expect_hash:
        return _result(False, "set-failed", said)
    if now is None:
        return _unproved(
            "noanswer",
            f"{_name(server)} refused the change and then did not answer; the daemon may have stopped serving - a restart reloads its file, which this change never touched",
        )
    return _unproved(
        "unverified",
        f"{_name(server)} refused the change but now runs a configuration with digest {now}, not the {expect_hash} it had; "
        "the daemon may have stopped serving - a restart reloads its file, which this change never touched",
        before_hash=expect_hash,
        after_hash=now,
    )


def _after_a_set_without_an_answer(server: dict, service: str, expect_hash: str, reply: dict | None = None) -> dict:
    """`config-set` got no answer, `SET_ATTEMPTS` times (Q283, D2). Nothing Jen can ask afterward is an answer to it: a daemon that shows the previous configuration may have refused the set and lost
    its lease manager (b), and one that shows the candidate may hold it refused (c). The result is `noanswer` and `needs_hands`, always; the one `config-get` asked here only puts both digests in the
    line a person reads.

    (Q284, S1) A set held back before its second attempt (`reply["stopped"]`) is `unverified` and `needs_hands`: the daemon's digest moved, or could not be read, after an attempt nobody answered. The
    first attempt may have arrived (its answer lost), or something else changed the daemon: a digest cannot say which, so nothing more is sent, nothing is written to the file and the record stays.

    (Q285) Every result of this function says `unanswered`: the change set names such a target NOT PROVED (`kea_changeset._not_proved_line`). A target Kea REFUSED, or one nothing was sent to,
    is not marked and keeps the by-hand line."""
    if reply and reply.get("stopped"):
        shown = reply.get("shown")
        kept = "The record of the change stays; Settle it now on the server's Write mode card asks Kea what it runs, and restoring the revision you want from Config history puts it in place"
        if reply.get("proof"):
            why = (
                "its configuration changed"
                if reply.get("proof_stopped") == "changed"
                else "its digest could not be read"
            )
            what = (
                f"Jen then read the daemon running this change, but {why} before the set that would have proved it "
                + ("was sent" if reply["proof"] == "unsent" else "could be sent again")
                + ", so that set was "
                + ("never sent" if reply["proof"] == "unsent" else "not answered and not sent again")
                + f" and what the daemon runs now is not known. {kept}"
            )
        elif shown is True:
            what = (
                "Jen then read the daemon and it runs this change and nothing else; the set that would have proved it was sent and not answered either. The record of the change stays; "
                "Settle it now on the server's Write mode card finishes it"
            )
        elif shown is False:
            what = (
                "Jen then read the daemon and it does not run this change and nothing else: Kea may have refused it and kept part of it, or something else changed the daemon. "
                "The record of the change stays, and Settle it now will not finish it: restore the revision you want from Config history, which puts it in place"
            )
        elif reply.get("stopped") == "unread":
            what = f"Jen does not know what the daemon runs now. {kept}"  # (Q288, MU 10) the sentence before it says that nothing more was sent
        else:
            what = f"The daemon could not be read afterward. {kept}"
        return _unproved(
            "unverified",
            f"{_stopped_sentence(server, service, reply)}. {what}. {_wait_sentence()}",
            before_hash=expect_hash,
            after_hash=reply.get("seen_hash"),
            unanswered=True,
            shown=True if shown is True and not reply.get("proof") else (False if shown is False else None),
        )
    got, digest, why = _get_again(server, service)
    if got is None:
        return _unproved(
            "noanswer",
            f"{_name(server)} did not answer the change or the question that followed it ({why}); the daemon may or may not carry it. {_wait_sentence()}",
            unanswered=True,
        )
    return _unproved(
        "noanswer",
        f"{_name(server)} did not answer config-set ({SET_ATTEMPTS} attempts) and now answers with digest {digest} (before the change: {expect_hash}); "
        "a digest cannot say whether the change was applied, refused or left the daemon not serving - check that Kea on that host answers clients, "
        f"and restart it there if it does not (a restart reloads its file, which this change never touched). {_wait_sentence()}",
        before_hash=expect_hash,
        after_hash=digest,
        unanswered=True,
    )


def _write_with_retries(server: dict, service: str) -> tuple[dict | None, bool, bool]:
    """`config-write` of `apply`'s step (6), re-sent when no answer came: `_send_write` with `WRITE_ATTEMPTS`. `apply` asks the file (`_ask_the_file`) immediately before it."""
    return _send_write(server, service, WRITE_ATTEMPTS)


def _has_ssh(server: dict) -> bool:
    return bool(server.get("ssh_host"))


def apply(
    server: dict,
    service: str,
    cfg: dict,
    expect_hash: str | None,
    summary: str,
    source: str = "jen",
    *,
    before_cfg: dict | None = None,
    planned_sha: str | None = None,
    refreshed: bool = False,
    jens_own: bool = False,
) -> dict:
    """Write `cfg` to the daemon over its own API: compare, set, write, verify - the HostResult of the file path's `apply_config`. `refreshed` (Q222, AG6) is the change set's word that its Plan
    asked `refresh_if_stale` for this change already: one change re-reads the facts once; a caller with no Plan leaves it False and the re-read is made here. `expect_hash` is the digest read with the configuration
    this change was built from (the Plan read); `before_cfg` is that configuration (the undo's target and the API-only guard's reference; read here when a caller has none). `planned_sha` (Q219) is the
    sha256 of the FILE the Plan proved before any `config-set`: the pending row carries it, and step (6) checks the file is still that one. A caller with no Plan (a restore, an import) proves the
    file itself before anything is sent (`guard`, nothing sent, when it cannot); a rollback has none and rests on Jen's own rendering. `jens_own` (Q289, D6) is the restore route's word that the
    revision is one Jen wrote (`NOT_JENS`): it is put back even where it holds an option Kea did not report, and the result says so in `left_out`.

    The sequence, in this order and no other:
      (1) `guard_kea_write` (INV-005: the investigation marker) - a refusal is `guard`, nothing sent.
      (2) the API-only guard - a socket, a hook library or a TLS path that differs from the running configuration's is `guard`.
      (3) the pending record is written (the candidate, with the BEFORE digest and the file the Plan proved), so the next change, or Settle it now, can settle a half-applied change (Kea is asked with a set of its own configuration).
      (4) `config-hash-get` equals `expect_hash` or `conflict` (nothing sent); no `expect_hash` at all is `conflict` too - a compare that is not asked for is not a compare (Q216 BF3).
      (5) `config-set` -> h1, re-sent while no answer came (`_set_until_answered`). A refusal: the previous configuration is sent again (`_after_a_set_failure`); no answer at all: `noanswer`, `needs_hands`.
      (6) the file is still the one the Plan proved or Jen's own rendering (`file_proof`; the daemon's last commit is Jen's own `config-set`, so a load time proves nothing here), else `unverified`
          with the record kept; then `config-write` (re-sent on a missing answer); a refusal undoes the set (`write-failed`); no answer is never `ok`.
      (7) `config-get` carries h1, or `unverified` (NOT undone: a different digest may be someone else's change).
      (8) where SSH exists the helper reads the FILE and the daemon's `config-get` must carry everything it says.
      (9) the revision recorded (the pending row, finished in place), `{"ok": True, "code": "ok", "sha256": h1}`.
    """
    if service not in SERVICE_KEY:
        return _result(False, "noservice", f"{service} is not configured over the API in this release")
    sid = server.get("id")

    refusal = _host.guard_kea_write(server, cfg, service)  # (1)
    if refusal:
        return _result(False, "guard", refusal)
    if source != "rollback":
        # (1a) BB9 d: never inside the window in which the HOST restores logging - a rollback undoes a change that stood, and is not a new write over the restore
        from jen.services import (
            investigation_logging as _inv,
        )  # lazy: that module imports the change set, which imports this one

        # (Q283) each daemon's own session: a write to kea-dhcp6 waits on kea-dhcp6's deadline, never on kea-dhcp4's
        window = _inv.restore_window(server) if service == "dhcp4" else _inv.restore_window_for(server, service)
        if window:
            return _result(False, "investigation-on", window)
    # (1b) no write without the probe's facts, the operator's consent and a daemon that is not known to refuse its file
    if not refreshed:
        refresh_if_stale(
            server, service
        )  # (Q221, AE8) a caller with no Plan - a restore, an import - is never refused on a stored fact a restart has already answered; (Q222, AG6) the Plan's caller says it has asked
    gated = probe_gate(server, source, **_for(service))
    if gated:
        return _result(False, "guard", gated)

    if before_cfg is None:
        before_cfg, before_digest, why = _get_again(server, service)
        if before_cfg is None:
            return _result(False, "noanswer", f"the running configuration of {_name(server)} could not be read ({why})")
        expect_hash = expect_hash or before_digest
    if (
        not expect_hash
    ):  # (Q216 BF3) the digest compare is the only compare the API has: a call that brings none sends nothing
        return _result(False, "conflict", "no digest to compare against - read the daemon first")
    gone: list = []
    # (Q290, PN) ONE witness of what the daemon holds, for this change's guard and for what a put-back of `before_cfg` would leave out: it is asked before anything is sent
    witness = _Witness(server, service, before_cfg, expect_hash)
    if source == "rollback" or (source == "restore" and jens_own):  # (2)
        guarded = _host_material_guard(service, before_cfg, cfg)
        if not guarded:
            guarded, gone = _put_back(server, service, before_cfg, cfg, source, witness)
    else:
        guarded = _api_only_guard(service, before_cfg, cfg, server, witness=witness)
    if guarded:
        return _result(False, "guard", guarded)
    back_lost = _losses(service, before_cfg, before_cfg, witness)
    unreadable = record_unreadable(server, service)
    if unreadable:
        return _result(
            False, "unreadable", unreadable
        )  # (Q217 AB9) nothing was sent and nobody's hands are needed: the record has to be readable again
    superseded = None
    if source == "restore":
        if sid is not None:
            try:
                superseded = _rev.pending(sid, service)
            except _rev.RevisionStoreUnreadable:
                return _result(False, "unreadable", unreadable_sentence(server))
        # (Q219 BI2 b, AD5) a restore never plants a second pending row (the store refuses one): over a LIVE record - the daemon runs a change whose file write is owed - it asks for the settlement first;
        # over a stale one (the daemon runs neither state, the change never reached it, the body is damaged) the restore IS the way out, as it has always been, and supersedes it
        stale = _stale_pending(server, service)
        if stale == "live":
            waiting = ""
            if superseded is not None and _row_age_seconds(superseded) < PENDING_SETTLE_SECONDS:
                waiting = f" (it is not {PENDING_SETTLE_SECONDS} s old yet: {_young_words(superseded)})"  # (Q286, KC)
            return _unproved(  # (Q288, MD2) in all three of these nothing of the restore was sent
                "unverified",
                f"settle the unresolved change on {_name(server)} first - Settle it now on its Write mode card{waiting}",
                sent=False,
            )
        if stale == "unprovable":
            return _unproved(
                "unverified",
                f"an earlier change on {_name(server)} is live and its file cannot be proved: "
                + NO_PLANNED_SENTENCE.format(host=server.get("name") or server.get("ssh_host") or "the host"),
                sent=False,
            )
        if stale == "unknown":
            return _unproved(
                "unverified",
                f"an earlier change on {_name(server)} is unresolved and the daemon did not answer, so a restore cannot be placed over it",
                sent=False,
            )
        if stale != "stale":
            superseded = None

    def _as_it_was(outcome: dict) -> dict:
        """(Q285; the pass on Q284, HX) A restore that ends BEFORE anything is sent - the file proof refuses it, or its own record cannot be written - leaves the record it was to be placed
        over as it found it: `_stale_pending` marked that record `damaged` so that the restore's own could be written, and the daemon still runs what it ran. Until this Q only a restore
        that was sent and did not take put it back (`_drop_pending`, Q284 S7); after these two the daemon ran a change whose file write was owed with nothing pending, and Kea's next
        restart dropped it with no line saying so."""
        if superseded is not None:
            _rev.finish(superseded["id"], source=PENDING, sha256=superseded.get("sha256") or "")
        return outcome

    if source != "restore":
        blocked = pending_block(server, service)
        if blocked:
            return _unproved(
                "unverified", blocked, sent=False
            )  # (Q226, AL27) hands are needed for the EARLIER change; this one was never sent
    if planned_sha is None and source != "rollback" and _has_ssh(server):
        # (Q219) a caller with no Plan (a restore, an import) proves the file itself, BEFORE anything is sent: the proof is true now, while no pending row makes the daemon's last commit Jen's own
        refusal, proof = _ask_the_file(server, service)
        if refusal is not None:
            return _as_it_was(_result(False, "guard", refusal["detail"]))
        planned_sha = proof["sha256"]

    row_sha = planned_sha if _has_ssh(server) else None
    if row_sha is None and source == "rollback" and _has_ssh(server):
        # (Q219 E10) a rollback brings no Plan: its row carries the file as it stands now, so an interrupted rollback can be settled over the file it started from. (Q223, AH2) When that file
        # says what the daemon runs NOW - the change this rollback undoes, as Kea itself rendered it - the rollback proves its own step (6) against this same sha, as its settlement would: the
        # forward change's rendering row may be missing (its read-back failed, or the store refused the row), and then (R) alone would leave the daemon rolled back and the file carrying the
        # change. A file that says something the daemon does not run is a hand edit, and a rollback is refused over it as before (the read is a capturing one: the edit is in Config history).
        # (Q224, AJ2) the question is asked in BOTH directions (`mirrors`): the file this rollback may write over is Kea's OWN rendering of what the daemon runs, so every key the daemon
        # runs is in it and every key in it the daemon runs; a file from which a key was DELETED is not that rendering, and the one-way ask made it the rollback's planned file and
        # wrote over the deletion. No defaults vector is needed or used (Q219: the vector decides no write): two renderings by one daemon of one configuration carry the same keys.
        # (AJ3) a file this ask does not prove is NOT the row's either: a settlement over such a row accepted the file by proof (P) and wrote over the edit
        file_now, row_sha = _host.read_config_versioned(server, service, capture=True)
        why_not = f"the file on {_name(server)} could not be read"
        if file_now is not None and row_sha:
            live_now, _digest_now, why_now = _get_again(server, service)
            if live_now is None:
                why_not = f"the running configuration of {_name(server)} could not be read ({why_now})"
            elif mirrors(file_now, live_now, service):
                planned_sha = row_sha
            elif not isinstance(live_now, dict):
                # (Q228, AN20) the top level first: `_section` answers {} for a configuration that is not an object, so the sentence below was never reached for the shape it names
                why_not = f"the running configuration of {_name(server)} is not one Jen can read (it is not an object); the file was not judged"
            elif not isinstance(_section(live_now, service), dict):
                # (Q227, AM28) and one sentence per cause here too: a section that is not an object is not "empty"
                why_not = f"the running configuration of {_name(server)} is not one Jen can read (its {SERVICE_KEY.get(service, service)} section is not an object); the file was not judged"
            elif not _section(live_now, service):
                # (Q226, AL31) one sentence per cause: a daemon that answers an empty section is the daemon's doing, not the file's, and the operator was pointed at a
                # Config-history row holding an unedited file
                why_not = f"the running configuration of {_name(server)} came back empty; the file was not judged"
            else:
                why_not = f"the file on {_name(server)} does not say what the daemon runs (it was edited since Kea wrote it; the file as it stands is in Config history)"
        if planned_sha is None:
            # (Q224, AJ9) a rollback whose file is not proved is refused BEFORE the set, never at step (6) after it: the daemon and its file both keep the change this rollback would
            # have undone, which is one state and not two. Step (6)'s refusal left the daemon rolled back, the file carrying the change, and a row that named a restart first (AH2) or
            # a settlement over a file Jen had not proved (AJ3); and the one `config-get` this ask needs is asked BEFORE anything is sent, so a Control Agent that stops answering
            # refuses the rollback whole instead of leaving half of it
            return _result(
                False,
                "guard",
                f"{why_not}; nothing was sent - the daemon and its file both keep the change this rollback would have undone (Config history holds the configuration before it: restore it from there)",
            )
    if not (isinstance(row_sha, str) and len(row_sha) == 64):
        row_sha = None  # (a canonical sentinel, from a host with no raw hash, is no sha256 and the column is CHAR(64))
    pending_id = None
    if sid is not None:  # (3)
        try:
            pending_id = _rev.record(
                sid,
                service,
                cfg,
                expect_hash or "",
                summary,
                hash_kind="kea",
                source=PENDING,
                file_sha256=row_sha,
            )
        except Exception as e:  # (Q219 BI2 c, AD9) a store that RAISES is the same refusal as one that answers None
            logger.warning("kea_api_config: the pending record could not be written: %s", type(e).__name__)
            pending_id = None
        if (
            pending_id is None
        ):  # (Q218 BH2 b) a change nobody can find the record of is never sent: the daemon would run it with nothing on file to settle it by
            return _as_it_was(
                _result(
                    False,
                    "unreadable",
                    "the record of this change could not be written to Config history; nothing was sent - the database refused the row, or an earlier change on this server is still on record",
                )
            )

    def _stays(outcome: dict, *, written: bool) -> dict:
        """(Q288, LZ; the pass on Q286) An outcome that leaves this change's record on file says so: the change set names such a target NOT PROVED and the settlement that removes the record ends the
        notice (`kea_changeset.settled`). The record decides, not the step the change stopped at. `file_untouched` says no `config-write` was sent, so the file does not hold the change."""
        if pending_id is not None:
            outcome["record_stays"] = True
            if not written:
                outcome["file_untouched"] = True
        return outcome

    def _drop_pending(outcome: dict) -> dict:
        # (Q223, AH12) a `discard` that answers False leaves a `pending` row behind a result that says nothing was sent: the result says so (the next change's `pending_block`, or
        # `settle_pending`, removes it on Kea's answer to a set of its own configuration when the daemon runs the state before it)
        if pending_id is not None and not _rev.discard(pending_id):
            outcome["detail"] = str(outcome.get("detail") or "") + UNDROPPED
            if outcome.get("needs_hands"):
                _stays(outcome, written=False)
        elif superseded is not None:
            # (Q284, S7; the pass on Q283, reader C's C9) a restore that did not take leaves the record it was placed over as it found it: `_stale_pending` marked that record `damaged` so that
            # the restore's own could be written, and the daemon still shows what it showed. The same row is `pending` again (`finish` rewrites the source of that row and nothing else)
            _rev.finish(superseded["id"], source=PENDING, sha256=superseded.get("sha256") or "")
        return outcome

    now = _hash_again(server, service)  # (4)
    if now is None:
        return _drop_pending(
            _result(False, "noanswer", f"{_name(server)} did not answer the digest question; nothing was sent")
        )
    if expect_hash and now != expect_hash:
        return _drop_pending(
            _result(
                False,
                "conflict",
                f"the daemon on {_name(server)} runs digest {now}, not the {expect_hash} this change was built from",
                before_hash=expect_hash,
                after_hash=now,
            )
        )

    reply = _set_until_answered(server, service, cfg, expect_hash or now)  # (5)
    reply = _ask_where_the_change_shows(
        server, service, cfg, reply
    )  # (Q285, HJ) a lost answer over a daemon that shows the change
    if _ok(reply):
        answered = _digest(
            reply
        )  # (Q224, AJ19) a set that answers no digest is proved by CONTENT at (7), as a set with no answer is: a digest read in a second call is a different instant
        h1 = answered or _hash_again(server, service)
        if not h1:
            return _stays(
                _unproved("unverified", f"{_name(server)} accepted the change but returned no digest; it may be live"),
                written=False,
            )
    elif _answered(reply):
        outcome = _after_a_set_failure(server, service, expect_hash or now, reply, before_cfg, back_lost)
        if outcome.get("needs_hands") and superseded is not None and outcome.get("after_hash") == (expect_hash or now):
            # (Q284, S7; C9) Kea refused the restore and the previous configuration could not be proved back, and the daemon shows the digest it had BEFORE the restore (a lease database that is
            # away refuses every set and changes no document): the restore is not in the daemon, so its record goes and the record it was placed over is the pending one again
            outcome["detail"] = (
                str(outcome.get("detail") or "")
                + "; the record of the earlier change stays and is settled when Kea accepts a configuration again"
            )
            return _drop_pending(outcome)
        if not outcome.get("needs_hands"):
            return _drop_pending(outcome)
        outcome["refused"] = True  # Kea refused this change: the change set keeps its by-hand line
        return _stays(outcome, written=False)
    else:
        # (Q283, D2) never answered: the pending row STAYS. `_reconcile_pending` settles it later, and only on Kea's own ANSWER to a `config-set` it sends then (the daemon's own
        # configuration when the daemon shows the digest before this change, this candidate when the daemon carries it): content never closes this row
        return _stays(_after_a_set_without_an_answer(server, service, expect_hash or now, reply), written=False)

    if _has_ssh(
        server
    ):  # (6) the file `config-write` is about to replace is still the one the Plan proved (or Jen's own rendering): else an edit the daemon never loaded
        refusal, _proof = _ask_the_file(server, service, planned_sha=planned_sha)
        if refusal is not None:
            refused = _unproved(  # the daemon took the change and the file waits: nothing is undone, and the pending row STAYS - `_reconcile_pending` settles it (Kea is asked with a set first)
                "unverified",
                f"live in the daemon on {_name(server)}, not yet in its file: {refusal.get('detail')}; the record of the change stays",
                before_hash=expect_hash or now,
                after_hash=h1,
            )
            return _stays(refused, written=False)
    wrote, wrote_ok, maybe_written = _write_with_retries(server, service)  # (6)
    unwritten = ""
    if not wrote_ok:
        if wrote is not None and _answered(wrote):
            remember_refusal(
                server, _text(wrote), **_for(service)
            )  # BB9 a: a fleet does not undo the same change on every edit; cleared only by evidence
            proved_back = _undo(server, service, before_cfg, expect_hash or now)
            if proved_back and maybe_written:
                said = f"{_text(wrote) or 'config-write was refused'}; an earlier attempt got no answer and may have written the file, so it may carry a change the daemon no longer runs"
                return _stays(_unproved("write-failed", said, after_hash=h1), written=True)
            if proved_back:
                # (Q290, QC) said here as after a refused set: the put-back sent the previous configuration as Kea reports it
                left = (
                    f"; Jen applied the previous configuration again, {_gone(back_lost)}: restart Kea on that host, which reloads its file"
                    if back_lost
                    else ""
                )
                return _drop_pending(
                    _result(False, "write-failed", (_text(wrote) or "config-write was refused") + left)
                )
            said = f"{_text(wrote) or 'config-write was refused'}; the change could not be proved undone - the daemon may run it without the file carrying it"
            return _stays(_unproved("write-failed", said, after_hash=h1), written=maybe_written)
        unwritten = "the file may not carry this change"

    got, digest, why = _get_again(
        server, service
    )  # (7) (Q286, JO) a read: one lost reply of it must not end the change `unverified`
    if got is None or digest != h1 or (not answered and not _carries(_section(got, service), _section(cfg, service))):
        if not why:
            # (Q225, AK4) the sentence names the check that fired: a set that answered no digest is proved by content, and "its digest is X, not the X the set returned" was the digest
            # sentence printed with the same digest twice
            why = (
                f"its digest is {digest}, not the {h1} the set returned"
                if digest != h1
                else f"its configuration does not carry what was sent ({first_difference(_section(got, service), _section(cfg, service))})"
            )
        unconfirmed = _unproved(
            "unverified",
            f"{_name(server)} did not confirm the change ({why}); the daemon's own answer is the record and nothing was undone",
            before_hash=expect_hash or now,
            after_hash=digest,
        )
        return _stays(unconfirmed, written=True)

    raw_sha = None
    note = ""
    if _has_ssh(server):  # (8)
        file_cfg, raw_sha = _host.read_config_versioned(server, service, capture=False)
        if file_cfg is None and not unwritten:
            # (Q217 AB8) the daemon proved the write (its digest is the set's); a file that cannot be READ BACK is not a difference - a write's own guards decide
            note = f"the file on {_name(server)} could not be read back; Config history carries what the daemon runs"
            raw_sha = None
        elif (
            file_cfg is None
            or not file_in_daemon(file_cfg, got, service)
            or bool(unwritten and planned_sha and raw_sha == planned_sha)
        ):  # Kea's own rendering carries everything the daemon runs (Q219, Decided 16); a write that may not have run and a file that is still the one the Plan proved did not take it
            differs = _unproved(
                "unverified",
                f"the file on {_name(server)} does not carry what the daemon runs"
                + (f" ({unwritten})" if unwritten else ""),
                before_hash=expect_hash or now,
                after_hash=h1,
            )
            return _stays(differs, written=True)
    elif unwritten:
        return _stays(_unproved("unverified", f"{_name(server)}: {unwritten}", after_hash=h1), written=True)

    finished = True
    if pending_id is not None:  # (9)
        finished = _rev.finish(pending_id, source=source, sha256=h1, cfg=got)
        if finished:
            _rev.discard_pending(
                sid, service
            )  # (fix row 2) an unresolved row an earlier crash left is superseded by a change that stood
    if (
        raw_sha
        and sid is not None
        and not record_rendering_after_write(server, service, summary or f"{source} {service}", cfg=got, raw=raw_sha)
    ):
        note = (note + "; " if note else "") + RENDERING_NOT_RECORDED.format(host=_name(server))
    if not finished:
        # (Q218 BH2 c) the pending row is the ONE record of what the daemon runs: it is not discarded, and the change is not "ok" - the next change, or Settle it now, finishes it on Kea's answer to a `config-set` of it (`_reconcile_pending`)
        open_row = _unproved(
            "unverified",
            "the change is live and its file written, but its record could not be finished; the next change, or Settle it now, asks Kea to apply its own configuration again and finishes the record when Kea accepts it",
            before_hash=expect_hash or now,
            after_hash=h1,
        )
        return _stays(open_row, written=True)
    said = {"note": note} if note else {}
    if gone:
        said["left_out"] = f"put back {_gone(gone)}; set them again if they are needed"
    return _result(True, "ok", sha256=h1, **said)


def revert(
    server: dict, service: str, cfg: dict, expect_hash: str | None, summary: str, *, before_cfg: dict | None = None
) -> dict:
    """`apply` with `source="rollback"`: put a configuration this module wrote back, guarded by the digest that write returned."""
    return apply(server, service, copy.deepcopy(cfg), expect_hash, summary, source="rollback", before_cfg=before_cfg)


def record_daemon_after_file_change(server: dict, service: str, summary: str, source: str = "jen") -> bool:
    """A change reached this server by the FILE path (its daemon was restarted on the new file): record what the daemon runs NOW as a `kea` row, from `config-get`, so the next API write
    does not read this one as somebody else's change. Best effort and never raises: a daemon that does not answer records nothing, and the next read captures it as it would any hand edit."""
    sid = server.get("id")
    if sid is None or service not in SERVICE_KEY:
        return False
    cfg, digest, _why = _get(server, service)
    if cfg is None:
        return False
    return (
        _rev.record(sid, service, cfg, digest, summary or f"{source} {service}", hash_kind="kea", source=source)
        is not None
    )


def api_daemon_differs(server: dict, service: str, restore: bool = False, must_answer: bool = False) -> str:
    """The choke point's question for a FILE-path write onto a server whose transport is `api` (Q212, BB2 e): does the file the writer is about to replace carry what the daemon runs? A sentence
    naming both digests when BOTH answered and differ - the next logging toggle would otherwise erase an `unverified` apply or a hand `config-set` - else "". A file or a daemon that cannot be read
    is not a difference (the write's own guards decide), so a host whose daemon is down can still be put back - UNLESS a change is pending for it (below): a pending change needs
    the daemon's answer to settle, so with one on record and the daemon silent the write is refused (Q230, AP13).

    (Q230, AP4) THIS QUESTION CAN WRITE. `pending_block` runs `_reconcile_pending`, which is a writer: when the daemon is in one of the pending change's two states it sends
    `config-write`, rewrites the host's Kea file and finishes or discards the pending revision. So this function is called only by a caller that holds the change lock
    (`kea_changeset.change_lock`; `kea_host.apply_config` is reached through `apply_change`), never from a page read.

    (Q229, AO24) A change that is PENDING is asked first, with the question the API writer asks (`pending_block`): an `unverified` apply is exactly what leaves a pending row, and the
    digest test below used to be skipped while one existed - so the state this guard exists for was the one state it did not ask in, and a file write (a control-socket change,
    which always takes the file path) replaced the file and restarted the daemon over a change nobody had settled. A pending change that settles here lets the write go on; one
    that does not, or a record that cannot be read, refuses it with `pending_block`'s own sentence. A restore is the operator's way out and is not stopped by a pending change,
    as on the API path (`restore=True`).

    (Q230, AP12) No caller passes `restore=True` for a server this function asks anything of: the restore route sends a server whose transport is `api` to `_restore_over_api`
    before its file branch, and that branch's server answers "" on the first line here. The parameter is kept for a caller that restores a file under an `api` server; the
    operator's way out of a refusal today is Settle it now, or a restore over the API.

    (Q236, AU3) `must_answer=True` is the turn-on of investigation logging (INV-016): the one write that may always be declined. A daemon that cannot be read is then a
    refusal and not "no difference" - the reload that follows that write would take out of the daemon whatever its file lacks, and nobody could say there was nothing."""
    if declared_transport(server, service) != "api" or service not in SERVICE_KEY:
        return ""
    if not restore:
        unresolved = pending_block(server, service)
        if unresolved:
            return unresolved
    live, digest, why = _get(server, service)
    if live is None:
        if must_answer:
            # (Q237, AV11) with `_get`'s own reason: a daemon that did not answer, one that refused `config-get` and one whose answer has no section or no
            # digest used to be one sentence that said "did not answer"
            return (
                f"Jen could not read what the daemon on {_name(server)} runs ({why}), so it cannot tell whether its file carries that; "
                "nothing was written. Try again when Kea's API answers config-get"
            )
        return ""
    sid = server.get("id")
    try:
        last = _rev.latest_of_kind(sid, service, "kea") if sid is not None else None
        in_flight = restore and sid is not None and _rev.pending(sid, service) is not None
    except Exception as e:  # a history read never decides this question: containment below is the fallback
        logger.warning("kea_api_config: api_daemon_differs could not read the history of %s: %s", sid, type(e).__name__)
        last, in_flight = None, False
    if not in_flight and last is not None and last.get("sha256") and last["sha256"] != digest:
        # (Q216 AA - the blind spot) a hand `config-set` of a key the FILE omits (one of the 45 defaults `config-get` writes out) is invisible to containment; the DIGEST of the last configuration Jen
        # recorded for this daemon is the check, and containment is the fallback for a server with no `kea` row yet (docs/ARCHITECTURE.md 3.17 says that is its limit)
        return (
            f"the daemon on {_name(server)} runs a configuration that is not the one Jen last recorded for it (the daemon {digest[:12]}, Jen's record {str(last['sha256'])[:12]}); "
            "restore or resolve it from Config history first"
        )
    proof = file_proof(
        server, service, capture=False
    )  # (Q219, Decided 16) the daemon's own clock, not a model of its defaults
    if proof["how"] != "none":
        return ""  # a file that cannot be read is not a difference either: the write's own guards decide
    return (
        f"the daemon on {_name(server)} runs a configuration its file does not carry ({proof['why']}; the daemon {digest[:12]}, the file {str(proof['sha256'] or 'unknown')[:12]}); "
        "restore or resolve it from Config history first"
    )


# ── the stored probe: the facts are the gate (Q212, BB3 c/d) ──────────────────────────────────────────────────────────────


PROBE_KEY = "config_transport_probe:{}"
PROBE_KEY6 = "config_transport_probe:{}:dhcp6"  # (Q282, T3) kea-dhcp6's own record; kea-dhcp4's key is the one every earlier release wrote, and nothing of it is rewritten


def probe_key(server_id, service: str = "dhcp4") -> str:
    """(Q282, T3) THE one place the settings key of a stored readiness check is built, from the server and the daemon: the check, the consents and the remembered refusal of kea-dhcp4 and of
    kea-dhcp6 are two records, and a reader or a writer of one never touches the other. Every reader and writer of the record goes through here (`TestTheProbeKeyIsOne`)."""
    return (PROBE_KEY6 if service == "dhcp6" else PROBE_KEY).format(server_id)


# (Q241, AZ2) which rule masked the values of a stored `agree_at`. A stored result without it was written by a release whose sentence printed a query value,
# what follows a `#` and the password of an address that is not http(s); `stored_probe` withholds the values of such a sentence at every read
AGREE_AT_RULE = 2
AGREE_AT_WITHHELD = "the file and the daemon differ at an address (an earlier release of Jen checked this and printed more of an address than Jen shows now: run the readiness check on the server's Write mode card again to see the values)"


def _agree_at_as_read(data: dict) -> dict:
    """`data` with the values of an `agree_at` that an earlier rule masked withheld: the path is kept, the two values are not. Only a sentence that holds an
    address (`://`) is touched, and the sentence put in its place holds none, so a result stored again from this answer reads the same."""
    said = data.get("agree_at")
    if not isinstance(said, str) or "://" not in said or data.get("agree_at_rule") == AGREE_AT_RULE:
        return data
    path = said.split(": the file", 1)[0] if ": the file" in said else ""
    held = f"{path}: {AGREE_AT_WITHHELD}" if path and "://" not in path else AGREE_AT_WITHHELD
    return dict(data, agree_at=held)


PROBE_MAX_AGE_DAYS = 7
PROBE_SENTENCE = "run the readiness check on the server's Write mode card first"
PROBE_SENTENCE6 = "run the readiness check of kea-dhcp6 on the server's Write mode card first"  # (Q282, T5) the card has a block for each daemon


def _probe_sentence(service: str) -> str:
    return PROBE_SENTENCE6 if service == "dhcp6" else PROBE_SENTENCE


def _who(server: dict, service: str) -> str:
    """(Q282) What a sentence about the gate calls the thing that is gated: the server for kea-dhcp4 (as it always did), `<server> (kea-dhcp6)` for kea-dhcp6."""
    return (
        _name(server) if service == "dhcp4" else f"{_name(server)} ({'kea-dhcp6' if service == 'dhcp6' else service})"
    )


def _now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def stored_probe(server_id, service: str = "dhcp4") -> dict | None:
    """The stored result of the last probe of this server's daemon (`settings` key `config_transport_probe:<id>`, and `...:<id>:dhcp6` for kea-dhcp6; `probe_key`), or None. It is what
    `capabilities.derive` reads and what the card renders - a settings read, never a Kea call."""
    if server_id is None:
        return None
    from jen.models import user as _user

    try:
        raw = _user.get_global_setting(probe_key(server_id, service))
        data = json.loads(raw) if raw else None
    except (TypeError, ValueError):
        return None
    return _agree_at_as_read(data) if isinstance(data, dict) else None


def store_probe(server_id, data: dict, service: str = "dhcp4") -> bool:
    from jen.models import user as _user

    return bool(_user.set_global_setting(probe_key(server_id, service), json.dumps(data, sort_keys=True)))


def _age_days(iso: str | None) -> float | None:
    from datetime import datetime, timezone

    try:
        when = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - when).total_seconds() / 86400


BOUND_KEYS = (
    "api_url",
    "ssh_host",
    "ssh_user",
    "kea_conf",
)  # (Q223, AH9) the four identity keys of a server (CLAUDE.md, "Configuration is a single choke point")


def _bound(server: dict, service: str = "dhcp4") -> str:
    """Which Kea, and which FILE, a stored probe was read from: a hash of the four identity keys (never stored in the clear). Server ids are reused (the next free number) and `api_url` can be re-pointed,
    so consent given to one Kea must not carry to another that inherits its number (fix row 6); `include`, `agree` and `write` are facts about the file `ssh_user` reads at `kea_conf`, so a re-pointed
    user or path is a different file (Q223, AH9). A result bound by the two keys an earlier release hashed (`_bound_legacy`) is checked again, never taken for the current file.

    (Q282, T3) kea-dhcp6's record is bound to the address kea-dhcp6 is asked at (`dhcp6_address`), `ssh_host`, `ssh_user` and kea-dhcp6's own configuration path (`kea_authoring.conf_path_for`: the sibling of
    `kea_conf`, which is why a re-pointed `kea_conf` is a different file for it too)."""
    import hashlib

    if service == "dhcp6":
        from jen.services import (
            kea_authoring as _auth,  # lazy, and pure: the path of kea-dhcp6's file is a string made from `kea_conf`
        )

        parts = [
            "dhcp6",
            dhcp6_address(server),
            server.get("ssh_host") or "",
            server.get("ssh_user") or "",
            _auth.conf_path_for(server, "dhcp6") or "",
        ]
        return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:16]
    return hashlib.sha256("|".join(str(server.get(k) or "") for k in BOUND_KEYS).encode()).hexdigest()[:16]


def _bound_legacy(server: dict) -> str:
    """The two-key binding of 7.0.0-beta.1 to beta.8: recognized so its sentence can say WHY the server is checked again."""
    import hashlib

    return hashlib.sha256(f"{server.get('api_url') or ''}|{server.get('ssh_host') or ''}".encode()).hexdigest()[:16]


CONSENTS = ("consent_rendering", "consent_unauthenticated", "discard_file_edit", "confirm_no_include")
# A stored result with no `consents` list (beta.1's shape) has accepted the file rewrite - and, for a server with no SSH, the structural confirmation that no later fact can change - and nothing
# else (Q217 AB2): an endpoint that has lost its authentication, or a file that no longer matches, blocks until the card's step 3 is ticked again.
LEGACY_CONSENTS = ("consent_rendering", "confirm_no_include")


def consent_gap(name: str, facts: dict | None, consents, *, has_ssh: bool, strict: bool = True) -> tuple[str, str]:
    """(sentence, needs): the FIRST thing that stands between these `facts` and an operator's named `consents` - "" when nothing does. THE one definition of whether the operator's consents cover the facts (Q216
    AA1): the switch's rules of BB8 moved here verbatim, asked by the switch, by `probe(consent=True)` and - for the facts a refresh brought - by the gate. `needs` is the consent field that would answer
    the sentence (or the helper grant, `allow_config_write`). With `strict=False` a fact that is ABSENT from a stored result (an older release wrote none; a test stores three keys) is not an unknown one."""
    facts = facts or {}
    consents = set(consents or ())

    def known(key):
        return strict or key in facts

    if not facts.get("config_api"):
        return (
            f"{name}: the daemon could not be read over its API ({facts.get('read_error') or 'no answer'}); nothing was changed",
            "",
        )
    if facts.get("test_ok") is False:
        return (
            f"{name}: the daemon did not accept its own configuration in a config-test ({facts.get('test_detail') or 'refused'}); nothing was changed",
            "",
        )
    if facts.get("include"):
        return (
            f"{name}: the file carries an include ({', '.join(facts['include'])}); the daemon reports the merged configuration and config-write renders one flat file, so Live API is not recommended here",
            "",
        )
    if has_ssh and (
        (known("agree") and facts.get("agree") is None)
        or (known("include") and facts.get("include") is None)
        or (known("write") and not isinstance(facts.get("write"), dict))
    ):
        return (
            f"{name}: SSH is configured but the host's facts could not be read (is the helper installed at build 19 or later, and does SSH answer?), so the file could not be compared with the daemon; nothing was changed",
            "",
        )
    if not has_ssh and "confirm_no_include" not in consents:
        return (
            f"{name} has no SSH host, so Jen cannot see its file: confirm that the file carries no include and no edit the daemon has not loaded, then switch again",
            "confirm_no_include",
        )
    if has_ssh and facts.get("agree") is False and "discard_file_edit" not in consents:
        from jen.services import write_mode as _words  # (Q223, AH4) the box is named by the label the card prints

        return (
            f"{name}: the file on the host carries a configuration the daemon is not running - restart Kea first, or tick '{_words.CONSENT_TEXTS['discard_file_edit']}' (the switch makes the file the daemon's configuration)",
            "discard_file_edit",
        )
    write = facts.get("write")
    if has_ssh and isinstance(write, dict) and write.get("may_write") is False:
        return (
            f"{name}: the daemon's account ({write.get('account') or 'unknown'}) may not write its file ({write.get('mode')}); press Allow the daemon to write its file, then switch again",
            "allow_config_write",
        )
    if "consent_rendering" not in consents:
        return (
            f"{name}: Kea writes its file in its own form - comments and key order are not kept (a 1,932-byte file became 4,769). This is the one moment they are lost: tick the confirmation to go on",
            "consent_rendering",
        )
    if facts.get("auth") == "none" and "consent_unauthenticated" not in consents:
        return (
            f"{name}: this endpoint has no authentication; anything that can reach it can change this daemon's configuration. Confirm that, then switch again",
            "consent_unauthenticated",
        )
    return "", ""


def consents_called_for(facts: dict | None, *, has_ssh: bool) -> list[str]:
    """The consents the FACTS call for, in the order `consent_gap` names them (Q217 BG2): the card's row 3 and the gate's table are one list (a test walks `consent_gap` one refusal at a time and
    compares). `consent_rendering` is asked of every switch."""
    facts = facts or {}
    out = []
    if not has_ssh:
        out.append("confirm_no_include")
    if has_ssh and facts.get("agree") is False:
        out.append("discard_file_edit")
    out.append("consent_rendering")
    if facts.get("auth") == "none":
        out.append("consent_unauthenticated")
    return out


def consent_allowed(name: str, facts: dict | None, consents, *, has_ssh: bool, strict: bool = True) -> str:
    """`consent_gap`'s sentence alone: "" when the named consents cover the facts."""
    return consent_gap(name, facts, consents, has_ssh=has_ssh, strict=strict)[0]


def probe_gate(server: dict, source: str = "jen", service: str = "dhcp4") -> str:
    """NO API write without it: a sentence for a server whose stored result is absent, older than 7 days, has `config_api` false, carries no `consented_at` (the operator's named consent, from
    the card), carries a fact the consent given does not cover (a refresh found an include, or the endpoint lost its authentication - Q216 AA12), or remembers a refused write (BB9 a); "" otherwise. A
    server added through Settings with `api` written by the save route therefore cannot be written to until its operator has read the probe's facts once: the probe is a click, the facts are the gate.
    A READ (Q221, AE8): a settings read and pure rules - it never asks Kea or a host and never writes the stored result, because every page that prints the badge derives it from this. The write path
    refreshes a stored fact before it asks (`refresh_if_stale`), and the file itself is judged live, there, by `file_proof`."""
    again = check_again(server, service)
    if again:
        return again
    stored = stored_probe(server.get("id"), **_for(service))
    who = _who(server, service)
    if not stored.get("consented_at"):
        return f"changes over the API to {who} have not been allowed yet - read the facts and allow them from the server's card"
    # the consent on record covers the facts it was given for; a stored result from before the consents were recorded (7.0.0-beta.1) counts as having been given all of them
    given = stored.get("consents", LEGACY_CONSENTS)
    uncovered = consent_allowed(who, stored, given, has_ssh=_has_ssh(server), strict=False)
    if uncovered:
        prefix = f"{who}: "
        return (
            uncovered[len(prefix) :] if uncovered.startswith(prefix) else uncovered
        )  # (the caller names the server: "❌ kea-d: ...")
    return (
        "" if source in ("rollback", "restore") else refusal_sentence(server, **_for(service))
    )  # a rollback puts back a change that DID stand on this server, and a restore is the way out of a REFUSED write (Q216 AA14, Q219 BI2 d): a remembered refusal must not stop either. A restart of Kea (or a reload of its configuration) is the way out of an UNLOADED edit - the attention note names which


def check_again(server: dict, service: str = "dhcp4") -> str:
    """The first of `probe_gate`'s sentences that only a readiness check answers: there is no stored result, it names another Kea or none, its time cannot be true or is older than a week, or the
    daemon could not be read when it ran. "" when the stored result is current."""
    stored = stored_probe(server.get("id"), **_for(service))
    who, again, first = (
        _who(server, service),
        _probe_sentence(service).replace("first", "again"),
        _probe_sentence(service),
    )
    if not stored:
        return first
    if not stored.get("bound"):
        # (Q218 BH3 d, AC6) a stored result that names no endpoint cannot say which Kea it was read from: it is checked again, never taken for the current one
        return f"{who} was checked before this version recorded which Kea it was - {again}"
    if stored["bound"] != _bound(server, **_for(service)):
        if service == "dhcp4" and stored["bound"] == _bound_legacy(server):
            # (Q223, AH9) a result from before this version was bound to the API url and the SSH host alone, not to the user and the path the file is read by
            return f"{who} was checked before this version recorded which file its facts were read from (the SSH user and the config path) - {again}"
        return (
            f"{who} now points at a different Kea, or reads a different file, than the one that was checked - {again}"
        )
    age = _age_days(stored.get("at"))
    if age is not None and age < 0:
        # (Q222, AG5) a time this box could not have written yet - the clock was ahead when the check was stored and has been put right since - is not a fresh check
        return f"the last check of {who} is dated in the future ({stored.get('at')}); the clock was wrong when it was stored - {again}"
    if age is None or age > PROBE_MAX_AGE_DAYS:
        return f"the last check of {who} is older than {PROBE_MAX_AGE_DAYS} days - {again}"
    if not stored.get("config_api"):
        return f"the daemon on {who} could not be read over its API at the last check - {again}"
    return ""


def refusal_sentence(server: dict, service: str = "dhcp4") -> str:
    """BB9 a: after a `write-failed` the stored result carries `refused` (Kea's own text) and a change set refuses to PLAN against the server, so a fleet does not undo the same change on every edit."""
    stored = stored_probe(server.get("id"), **_for(service))
    if stored and stored.get("refused"):
        check = (
            "the readiness check on the server's Write mode card"
            if service == "dhcp4"
            else "the readiness check of kea-dhcp6 on the server's Write mode card"
        )
        return f"the daemon on {_who(server, service)} may not write its file ({stored['refused']}); fix it, then run {check}"
    return ""


def remember_refusal(server: dict, text: str, service: str = "dhcp4") -> bool:
    """Record Kea's own refusal of `config-write` in the stored result. Cleared only by evidence (`probe` with the helper's `config-write-check` saying the account may write, or the operator's
    "I have fixed it" with its audit row) - never by a probe that proves nothing."""
    sid = server.get("id")
    if sid is None:
        return False
    stored = stored_probe(sid, **_for(service)) or {"at": _now_iso()}
    stored["refused"] = (text or "config-write was refused")[:300]
    return store_probe(sid, stored, **_for(service))


def clear_refusal(server_id, service: str = "dhcp4") -> bool:
    stored = stored_probe(server_id, **_for(service))
    if not stored or "refused" not in stored:
        return True
    stored.pop("refused", None)
    return store_probe(server_id, stored, **_for(service))


def _endpoint_facts(server: dict, service: str) -> dict:
    """How the endpoint is authenticated and whether it is reached over TLS - read from what `credentials.resolve` gave the server dict, never sent anywhere. Kea draws no line between a client that reads
    and one that writes (RBAC is subscriber-only), so the credential that reads is the credential that writes and NOTHING new is created on Kea."""
    endpoint = _kea._endpoint_for(server, service)
    if isinstance(endpoint, dict):
        return {"auth": "unknown", "tls": None}
    url, user, pwd = endpoint
    tls = str(url).lower().startswith("https://")
    if user or pwd:
        auth = "password"
    elif tls and _kea._tls_client_cert():
        auth = "client certificate"
    else:
        auth = "none"
    return {"auth": auth, "tls": tls}


PROBE_REFRESH_AFTER_HOURS = 24


def refresh_probe(server: dict, service: str = "dhcp4") -> bool:
    """Keep the FACTS fresh without asking the operator again (Q216 AA12): re-run the probe for a server whose operator has consented, leaving `consented_at` and `consents` exactly as they are while `bound`
    is unchanged. True when the stored facts were replaced. A daemon (or a host's helper) that does not answer keeps the previous facts and their age - reachability is runtime (BB2 b) - and a fact that
    now stands outside the consent given closes the gate with its own sentence (`probe_gate`)."""
    sid = server.get("id")
    stored = stored_probe(sid, **_for(service))
    if not stored or not stored.get("consented_at") or service not in SERVICE_KEY:
        return False
    if not stored.get("bound") or stored["bound"] != _bound(server, **_for(service)):
        return False  # a re-pointed server is for its operator to check again - and so is a result that names no endpoint (Q218 BH3 d): the refresh never binds a consent to a Kea nobody checked
    cfg, _digest, _why = _get(server, service)
    if cfg is None:
        return False
    fresh = probe(server, service, persist=False)
    if _has_ssh(server) and (
        fresh.get("include") is None or fresh.get("agree") is None or not isinstance(fresh.get("write"), dict)
    ):
        return False  # (second pass, row 4) the host did not answer this time - or its file could not be read: what was known stays known, never an unknown that closes the gate
    latest = (
        stored_probe(sid, **_for(service)) or {}
    )  # (row 10) re-read just before the write: a consent or a refusal given while the facts were being read is the operator's, not ours to discard
    for key in ("consented_at", "consents", "refused"):
        if key in latest:
            fresh[key] = latest[key]
        else:
            fresh.pop(key, None)
    return store_probe(sid, fresh, **_for(service))


def refresh_if_stale(server: dict, service: str = "dhcp4") -> bool:
    """The WRITE PATH's refresh, asked before the gate by the change set's Plan and by `apply`: facts older than a day are re-read, and so is a stored `agree` of False on a server with an SSH host
    (Q219 E1, moved here from the gate by Q221, AE8): a restart or a reload since the check may have made the file the daemon's, and a change must not be refused on a fact the operator has already
    answered. One `at` covers every fact a refresh stores (AE10). True when the stored facts were replaced. While the file stays unloaded every change re-reads once (Q222, AG6: the question is
    whether a restart happened since the last change, and only the host can answer it), and never twice - `apply(refreshed=True)` is the Plan's word that it has asked."""
    stored = stored_probe(server.get("id"), **_for(service))
    if not stored:
        return False
    age = _age_days(stored.get("at"))
    stale = (
        age is None or age < 0 or age * 24 >= PROBE_REFRESH_AFTER_HOURS
    )  # (Q222, AG5) a time the gate refuses - unreadable, or in the future - is re-read like an old one, and the re-read stores a time this box wrote
    unloaded = _has_ssh(server) and stored.get("agree") is False
    if not (stale or unloaded):
        return False
    return refresh_probe(server, service)


def probe(server: dict, service: str = "dhcp4", *, consent: bool = False, consents=(), persist: bool = True) -> dict:
    """The facts an operator reads before the first change over the API, from a GUARDED `config-get` (never `config-hash-get`, which the Control Agent also answers), a `config-test` of the running
    configuration, how the endpoint is authenticated, and - where SSH exists - the helper's `config-write-check` and a compare of the file with the daemon. Stored (BB3 d) and returned.
    `consent` records the operator's named consent (`consented_at`, and the `consents` it was given with) ONLY when `consent_allowed` answers "" for the consents the caller carries - the switch's terms
    exactly (Q216 AA1). `persist=False` returns the facts without storing them (the refresh decides)."""
    sid = server.get("id")
    prev = stored_probe(sid, **_for(service)) or {}
    out = {"at": _now_iso(), "service": service, "bound": _bound(server, **_for(service))}
    if prev.get("bound") != out["bound"]:
        prev = {}  # a different endpoint - or a result that names none (Q218 BH3 d): nothing carries over (consent, a remembered refusal)
    cfg, _digest, why = _get(server, service)
    out["config_api"] = cfg is not None
    if cfg is None:
        out["read_error"] = why
    else:
        tested = test(server, service, cfg)
        out["test_ok"] = bool(tested["ok"])
        if not tested["ok"]:
            out["test_detail"] = tested.get("detail", "")
    out.update(_endpoint_facts(server, service))
    out["authored"] = False
    if sid is not None:
        try:
            out["authored"] = any(
                r.get("source") in ("jen", "authoring") for r in _rev.list_revisions(sid, service, limit=500)
            )
        except Exception as e:  # a history read never fails the probe
            logger.warning("kea_api_config: probe could not read the history of %s: %s", sid, type(e).__name__)
    refused = prev.get("refused")
    if _has_ssh(server):
        check = _host.config_write_check(server, service)
        out["write"] = (
            {
                "may_write": bool(check.get("may_write")),
                "owner_uid": check.get("owner_uid"),
                "owner_gid": check.get("owner_gid"),
                "mode": check.get("mode"),
                "account": (check.get("account") or {}).get("name") if check.get("account") else "root",
                "daemon_is_root": bool(check.get("daemon_is_root")),
            }
            if check.get("ok")
            else {"unavailable": check.get("detail") or check.get("code")}
        )
        out["include"] = list(check.get("includes") or []) if check.get("ok") else None
        if not check.get("ok"):
            # (Q217 BG3 a) SSH EXISTS here: the helper did not answer. The card names that cause (a helper below build 19, SSH down), never "without SSH"
            out["include_unavailable"] = str(check.get("detail") or check.get("code") or "the helper did not answer")[
                :300
            ]
        out["agree"] = None
        out["proof"] = None
        out["file_written_at"] = None
        out["daemon_loaded_at"] = None
        if cfg is not None:
            # (Q219) the facts are the proof's: `agree` is True when the file is Jen's own rendering, the one the Plan proved or one the daemon has loaded, False when it is none of them, None when it
            # cannot be read. While a change is pending the proof is asked against the file it planned over (Decided 5).
            planned = None
            if sid is not None:
                try:
                    planned = (_rev.pending(sid, service) or {}).get("file_sha256")
                except _rev.RevisionStoreUnreadable:
                    planned = None
            proof = file_proof(server, service, planned_sha=planned, capture=False)
            out["proof"] = proof["how"]
            out["file_written_at"] = proof["mtime"]
            out["daemon_loaded_at"] = proof["loaded_at"]
            if proof["how"] in ("rendering", "planned", "loaded"):
                out["agree"] = True
            elif proof["how"] == "none":
                out["agree"] = False
                out["agree_at"] = proof["where"] or proof["why"]
                out["agree_at_rule"] = AGREE_AT_RULE  # (Q241, AZ2) masked by the rule `stored_probe` shows whole
        if check.get("ok") and check.get("may_write"):
            refused = None  # evidence: the host says the daemon's account may write its file
    else:
        out["write"] = "unknown until the first change - Jen undoes a change whose write fails"
        out["include"] = None  # cannot be known without the host; the switch asks the operator to confirm there is none
        out["agree"] = None
    if refused:
        out["refused"] = refused
    if prev.get("consented_at"):
        out["consented_at"] = prev["consented_at"]
        if "consents" in prev:
            out["consents"] = prev["consents"]
    if consent:
        given = sorted(set(consents or ()) & set(CONSENTS))
        gap = consent_allowed(_who(server, service), out, given, has_ssh=_has_ssh(server))
        if not gap:
            out["consented_at"] = _now_iso()
            out["consents"] = given
        else:
            out["consent_refused"] = gap
    if persist:
        store_probe(sid, out, **_for(service))
    return out

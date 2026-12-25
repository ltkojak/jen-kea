"""
jen/services/kea_ha.py
───────────────────────
v5.21.0 (Q16) — HA status normalization, HA config summary, and the
per-subnet lease-count comparison behind the /servers HA console.

`ha_status()` and `compare_assigned()` talk to Kea (via `jen.services.kea`);
`ha_config()` is pure, reading the `Dhcp4` config map already fetched by
the caller. `HA_ACTIONS` is the fixed allowlist of HA commands a route can
send — nothing outside it reaches `kea_command()`.
"""

from __future__ import annotations

import re

HA_ACTIONS = {
    "heartbeat": {
        "command": "ha-heartbeat",
        "role": "admin",
        "help": "Check this server's current HA state right now.",
        "confirm": "Send a heartbeat and refresh this server's HA state?",
    },
    "sync": {
        "command": "ha-sync",
        "role": "superadmin",
        "help": "Pull the partner's lease database onto this server.",
        "confirm": "Sync leases from the partner onto this server? This can take a while on a large lease database.",
    },
    "scopes": {
        "command": "ha-scopes",
        "role": "superadmin",
        "help": "Force which server serves which scope.",
        "confirm": "Change which scopes this server serves?",
    },
    "continue": {
        "command": "ha-continue",
        "role": "superadmin",
        "help": "Leave a waiting/terminated state and resume normal HA operation.",
        "confirm": "Tell this server to leave its current waiting/terminated state and continue?",
    },
    # v5.32.1 — direction fixed. Kea's ha-maintenance-start goes to the
    # server that KEEPS serving: it tells its partner to enter
    # in-maintenance and takes over every scope itself (partner-in-
    # maintenance). The 5.21.0 wording promised the opposite — that the
    # clicked server was the one being taken down — so an operator would
    # click the node they meant to patch and leave it serving all traffic.
    "maintenance-start": {
        "command": "ha-maintenance-start",
        "role": "superadmin",
        "help": (
            "Put this server's PARTNER into maintenance: this server takes over all DHCP traffic "
            "so the partner can be shut down for planned work."
        ),
        "confirm": (
            "Put this server's partner into maintenance? THIS server will answer all DHCP traffic "
            "while the partner is taken down; shut the partner down only after its state shows in-maintenance."
        ),
    },
    "maintenance-cancel": {
        "command": "ha-maintenance-cancel",
        "role": "superadmin",
        "help": (
            "Return this server and its partner to their previous states — only while this server "
            "is still partner-in-maintenance (once the partner is actually down, it recovers on its own when it returns)."
        ),
        "confirm": "Cancel the maintenance handover and return both servers to their previous states?",
    },
    "reset": {
        "command": "ha-reset",
        "role": "superadmin",
        "help": "Re-run the HA state machine from scratch.",
        "confirm": "Reset the HA state machine on this server? Only do this when Kea's own HA docs direct you to.",
    },
}

_SUBNET_ASSIGNED_RE = re.compile(r"^subnet\[(\d+)\]\.assigned-addresses$")


def ha_status(server: dict, service: str = "dhcp4") -> dict | None:
    """`status-get`'s `high-availability[0]` block, normalized to a
    local/remote dict. None when the server has no HA hook loaded (a
    non-HA server still answers `status-get` successfully — it just
    carries no `high-availability` key) or the command otherwise fails.

    (Q282) `service` names the daemon asked: `dhcp4` (the default; the call is exactly what it was) or `dhcp6`, whose `status-get` carries the same
    `high-availability` block. A reply of another shape is no status (None), never an exception: the answer is read with `isinstance`, as
    `kea.ha_arguments` reads a heartbeat."""
    from jen.services import kea as __kea

    if service == "dhcp4":
        resp = __kea.kea_command("status-get", server=server)
    else:
        resp = __kea.kea_command("status-get", service=service, server=server)
    if not isinstance(resp, dict) or resp.get("result") != 0:
        return None
    arguments = resp.get("arguments")
    ha_list = arguments.get("high-availability") if isinstance(arguments, dict) else None
    if not isinstance(ha_list, list) or not ha_list or not isinstance(ha_list[0], dict):
        return None
    servers = ha_list[0].get("ha-servers", {})
    if not isinstance(servers, dict):
        return None
    local = servers.get("local", {}) or {}
    remote = servers.get("remote", {}) or {}
    if not isinstance(local, dict) or not isinstance(remote, dict):
        return None
    return {
        "local": {
            "role": local.get("role"),
            "scopes": local.get("scopes", []),
            "state": local.get("state"),
        },
        "remote": {
            "role": remote.get("role"),
            "state": remote.get("last-state"),
            "scopes": remote.get("last-scopes", []),
            "age": remote.get("age"),
            "in_touch": remote.get("in-touch"),
            "connecting_clients": remote.get("connecting-clients"),
            "unacked_clients": remote.get("unacked-clients"),
            "unacked_clients_left": remote.get("unacked-clients-left"),
            "analyzed_packets": remote.get("analyzed-packets"),
        },
    }


#: (Q269, plan R36) The two states a pair rests in: both servers answer, or one answers for both. Anything else is a state on its way somewhere.
STEADY_STATES = ("hot-standby", "load-balancing")


def partner_unreachable(ha: dict | None) -> bool:
    """(Q283, F2) THE definition of "the pair is NOT in touch": a server in a steady state whose partner's `status-get` `last-state` is `unavailable`, or whose
    `in-touch` is false, is WITHOUT its partner and its own state still reads `hot-standby`. The Servers page, Health (`kea_ha_state`, `kea6_ha_state`, `kea_pair`),
    the `ha_failover` alert, the REST list and the dashboard's widget all ask this one function, for kea-dhcp4 and kea-dhcp6; a state that is not steady is
    already said by its own name. `ha` is what `ha_status` returned (None: nothing known, so False here; a reader that must not turn green on "Kea did not
    say" asks `reading`, which then answers what the alert loop last learned).

    (Q284, GC) It does NOT say the server answers clients: a hot-standby standby without its partner answers NOBODY until Kea makes it `partner-down`
    (measured on kea-dhcp4 and kea-dhcp6 3.0.5: `scopes` `[]`, packets received and none sent). `answering` says which."""
    if not isinstance(ha, dict):
        return False
    local, remote = ha.get("local") or {}, ha.get("remote") or {}
    if local.get("state") not in STEADY_STATES:
        return False
    return remote.get("state") == "unavailable" or remote.get("in_touch") is False


#: (Q283, F2) What follows a steady state's name when the partner is not answering: the state the alert announces and Health and the Servers page say.
PARTNER_UNAVAILABLE_SUFFIX = " (partner unavailable)"


def effective_state(state: str, ha: dict | None) -> str:
    """(Q283, F2) `state` as the operator should read it: the state itself, or `<state> (partner unavailable)` when `partner_unreachable(ha)`."""
    return state + PARTNER_UNAVAILABLE_SUFFIX if state in STEADY_STATES and partner_unreachable(ha) else state


#: (Q284, D16) The states a pair that works rests in, as a reader that says "healthy" means it: the two steady states and the two of a passive-backup pair
#: (`passive-backup` on the server that answers, `backup` on the one that receives its leases). `kea_changeset.HA_RESTING_STATES` is this and `partner-down`,
#: which a change may be written in and which is not healthy. A steady state is healthy only beside a partner that answers (`healthy`).
HEALTHY_STATES = STEADY_STATES + ("passive-backup", "backup")


def healthy(state, unreachable=False) -> bool:
    """(Q284, D15, D16) Does `state` say the pair works: a state of `HEALTHY_STATES`, and not a steady state beside a partner that does not answer
    (`unreachable`: `partner_unreachable` of the server's `status-get`, or what `reading` answers)."""
    return state in HEALTHY_STATES and not (unreachable and state in STEADY_STATES)


#: (Q284, GC) Which clients a server WITHOUT its partner answers, from its own `status-get` `scopes` (the scopes it serves now) beside the partner's
#: `last-scopes`. Measured on real hot-standby and load-balancing pairs of kea-dhcp4 and kea-dhcp6 3.0.5 (`pass/q284/h/MEASURED.md`):
#:   a hot-standby standby, primary gone, still `hot-standby`:  scopes []            -> "nobody" (packets received, none sent, for as long as it lasts)
#:   a hot-standby primary, standby gone, still `hot-standby`:  scopes [its own]     -> "alone"
#:   a load-balancing server, partner gone, `load-balancing`:   scopes [its own]     -> "share"  (the partner's `last-scopes` names the half nobody answers)
#:   any of them once `partner-down`:                           scopes [every scope] (not asked here: the state's own name says it)
NOBODY, SHARE, ALONE = "nobody", "share", "alone"


def answering(ha: dict | None) -> str:
    """(Q284, GC) `NOBODY`, `SHARE` or `ALONE` for a server whose partner is unreachable, "" for one that is not or whose `scopes` is not a list (not known:
    no sentence is made from it). `SHARE` is a `load-balancing` server that serves one scope, or any server that serves a scope while the partner's
    `last-scopes` names one it does not serve."""
    if not partner_unreachable(ha):
        return ""
    scopes = (ha.get("local") or {}).get("scopes")
    if not isinstance(scopes, list):
        return ""
    if not scopes:
        return NOBODY
    if (ha.get("local") or {}).get("state") == "load-balancing" and len(scopes) < 2:
        return SHARE  # each server of a load-balancing pair has a scope of its own, and takes the partner's only as `partner-down`
    theirs = (ha.get("remote") or {}).get("scopes")
    if isinstance(theirs, list) and any(scope not in scopes for scope in theirs):
        return SHARE
    return ALONE


def answering_sentence(kind: str, subject: str = "this server") -> str:
    """(Q284, GC) The ONE wording of `answering`, for the Servers page ("this server") and Health (the server's name). "" for a kind that is not known."""
    if kind == NOBODY:
        return f"{subject} is NOT answering clients yet; Kea takes over when it sees clients going unanswered"
    if kind == SHARE:
        return f"{subject} answers its own share only"
    if kind == ALONE:
        return f"{subject} answers alone"
    return ""


def partner_sentence(kind: str, subject: str = "this server") -> str:
    """(Q284, GC) What is printed beside a steady state whose partner does not answer: `partner unavailable: <who is answered>`, or `partner unavailable`
    alone when the server's scopes are not known."""
    said = answering_sentence(kind, subject)
    return f"partner unavailable: {said}" if said else "partner unavailable"


#: (Q284, FZ) The interim state is announced when this many consecutive looks of the alert loop read it (a look is one pass, about five seconds). A partner
#: that restarts is `unavailable` from the heartbeat that failed until the next one, Kea's `heartbeat-delay` later (10 s by default): two looks five seconds
#: apart both fall inside it (measured: the looks at +4.8 s and +9.9 s read it, the one at +15.0 s did not), and four cannot. `partner-down` waits for nothing.
INTERIM_LOOKS = 4
#: (Q284, FI) This many consecutive looks with no usable `status-get` and what the loop remembered is given up: the state is then announced as Kea's
#: heartbeat names it, as it was before a look could be missed.
MISSED_LOOKS = 3

#: (Q284, FI, FZ) What the alert loop last learned of each daemon's partner: `{(server id, service): {"unreachable", "answering", "seen", "misses", "at"}}`,
#: `seen` the consecutive looks that read the partner unavailable, `misses` the consecutive looks `status-get` did not answer, `at` a `time.monotonic()`
#: stamp. Written ONLY by `look` and `forget_look`, which only the alert loop calls (`alerts.check_ha4_in_the_loop`, `alerts.check_ha6_in_the_loop`); read by
#: `reading`, which sends nothing. The suite resets it with `_reset_kea_health_cache`.
_LAST_LOOK: dict = {}
_LOOK_MAX_AGE_S = 90  # older than this is "nothing learned": a page never shows a stale reading (`kea._HA6_MAX_AGE_S`)


def _remembered(server: dict, service: str) -> dict | None:
    import time

    got = _LAST_LOOK.get((server.get("id"), service))
    if not got or (time.monotonic() - got["at"]) > _LOOK_MAX_AGE_S:
        return None
    return got


def forget_look(server: dict, service: str = "dhcp4") -> None:
    """(Q284) The alert loop did not ask this daemon this pass (it does not answer, one server, no HA state named): what it remembered is gone."""
    _LAST_LOOK.pop((server.get("id"), service), None)


def look(server: dict, state: str, service: str = "dhcp4") -> str | None:
    """(Q284, FI, FZ) ONE look of the alert loop at a daemon whose heartbeat named `state`: the state to hand to the `ha_failover` check, or None when this
    look says nothing (the check is not called, so what was last told stays told).

    - A state that is not steady is its own name, at once (`partner-down` waits for nothing), and `status-get` is not sent.
    - A steady state sends one `status-get`. No usable answer ("Kea did not say", `ha_status` None) is NOT "the partner answers": what was remembered is
      kept and nothing is said, until `MISSED_LOOKS` consecutive looks went unanswered.
    - The partner unavailable is announced, as `<state> (partner unavailable)`, from the `INTERIM_LOOKS`-th consecutive look that reads it; a look nobody
      answered neither counts nor breaks the count. Until then nothing is said. What `reading` shows is true from the first look.
    """
    import time

    key = (server.get("id"), service)
    if state not in STEADY_STATES:
        _LAST_LOOK.pop(key, None)
        return state
    was = _remembered(server, service)
    ha = ha_status(server, service)
    now = time.monotonic()
    if ha is None:
        misses = (was["misses"] if was else 0) + 1
        if misses >= MISSED_LOOKS:
            _LAST_LOOK[key] = {"unreachable": False, "answering": "", "seen": 0, "misses": misses, "at": now}
            return state
        kept = was or {"unreachable": False, "answering": "", "seen": 0}
        _LAST_LOOK[key] = {**kept, "misses": misses, "at": now}
        return None
    if not partner_unreachable(ha):
        _LAST_LOOK[key] = {"unreachable": False, "answering": "", "seen": 0, "misses": 0, "at": now}
        return state
    seen = (was["seen"] if was else 0) + 1
    _LAST_LOOK[key] = {"unreachable": True, "answering": answering(ha), "seen": seen, "misses": 0, "at": now}
    return state + PARTNER_UNAVAILABLE_SUFFIX if seen >= INTERIM_LOOKS else None


_NOT_ASKED = object()


def reading(server: dict, service: str = "dhcp4", ha=_NOT_ASKED) -> dict:
    """(Q284, FI, D15) `{"unreachable": bool, "answering": str}` for one daemon, for a reader that shows it (the Servers page, Health, the REST list, the
    dashboard). With `ha` (a `status-get` the reader has just read, `ha_status`'s answer) that answer decides; with `ha` None ("Kea did not say") or not
    given, it is what the alert loop last learned (`look`), and "nothing known" when it learned nothing in the last 90 seconds. Sends nothing."""
    if isinstance(ha, dict):
        return {"unreachable": partner_unreachable(ha), "answering": answering(ha)}
    got = _remembered(server, service)
    if not got:
        return {"unreachable": False, "answering": ""}
    return {"unreachable": bool(got["unreachable"]), "answering": got["answering"]}


#: (Q269) How far two servers' assigned counts for one subnet may differ before Health says so: the larger of this many addresses and one percent of
#: the larger count. A difference is expected for the seconds between a client's ACK and its copy reaching the partner (and Jen asks the two servers one
#: after the other), and a pair that is NOT copying shows a difference that only grows.
COUNT_TOLERANCE = 10


def lease_counts(server: dict) -> dict | None:
    """`stat-lease4-get`'s `assigned-addresses` per subnet id on one server, or None when it did not answer with a result set (the hook not loaded,
    a refusal, no answer). Measured on kea-dhcp4 3.0.5 and 3.2.1: `columns` is `[subnet-id, total-addresses, cumulative-assigned-addresses,
    assigned-addresses, declined-addresses]` and `rows` one list per subnet."""
    from jen.services import kea as __kea

    resp = __kea.kea_command("stat-lease4-get", server=server)
    if resp.get("result") != 0:
        return None
    result_set = (resp.get("arguments") or {}).get("result-set")
    if not isinstance(result_set, dict):
        return None
    columns, rows = result_set.get("columns"), result_set.get("rows")
    if (
        not isinstance(columns, list)
        or not isinstance(rows, list)
        or "subnet-id" not in columns
        or "assigned-addresses" not in columns
    ):
        return None
    at_id, at_count = columns.index("subnet-id"), columns.index("assigned-addresses")
    out: dict[int, int] = {}
    for row in rows:
        try:
            out[int(row[at_id])] = int(row[at_count])
        except (TypeError, IndexError, ValueError):
            return None
    return out


def count_differences(per_server: dict[str, dict]) -> list[tuple[int, dict]]:
    """`[(subnet_id, {server name: assigned})]` for each subnet whose counts differ by more than `COUNT_TOLERANCE` (or one percent of the larger).
    Pure: `per_server` is `{name: {subnet_id: assigned}}`, a subnet a server does not list counts as 0 there."""
    out = []
    for sid in sorted({sid for counts in per_server.values() for sid in counts}):
        row = {name: counts.get(sid, 0) for name, counts in per_server.items()}
        spread = max(row.values()) - min(row.values())
        if spread > max(COUNT_TOLERANCE, max(row.values()) // 100):
            out.append((sid, row))
    return out


def ha_config(dhcp4_cfg: dict | None) -> dict | None:
    """The `high-availability[0]` parameters of the `libdhcp_ha.so` hook
    in a `Dhcp4` config map. None when the hook isn't configured. Pure —
    `dhcp4_cfg` is the inner `Dhcp4` map, as returned by `config-get`.

    (Q282) It reads the inner map of EITHER daemon: a `Dhcp6` map carries the same hook with the same parameters, and the callers that mean kea-dhcp6
    pass that one. A map or a hook list of another shape is no configuration (None)."""
    if not dhcp4_cfg or not isinstance(dhcp4_cfg, dict):
        return None
    libraries = dhcp4_cfg.get("hooks-libraries", []) or []
    if not isinstance(libraries, list):
        return None
    for lib in libraries:
        if not isinstance(lib, dict):
            continue
        if lib.get("library", "").rsplit("/", 1)[-1] != "libdhcp_ha.so":
            continue
        ha_list = (lib.get("parameters") or {}).get("high-availability") or []
        if not ha_list:
            return None
        ha = ha_list[0]
        return {
            "this_server_name": ha.get("this-server-name"),
            "mode": ha.get("mode"),
            "heartbeat_delay": ha.get("heartbeat-delay"),
            "max_response_delay": ha.get("max-response-delay"),
            "max_ack_delay": ha.get("max-ack-delay"),
            "max_unacked_clients": ha.get("max-unacked-clients"),
            "peers": ha.get("peers", []) or [],
            # v5.38.0 (Q37) — false on either means one shared lease
            # database; the maintenance flow then has no sync to wait for.
            "send_lease_updates": ha.get("send-lease-updates", True),
            "sync_leases": ha.get("sync-leases", True),
        }
    return None


def partner_name(cfg: dict) -> str | None:
    """The one peer in `cfg["peers"]` that isn't `this_server_name`.
    None if that isn't exactly one peer (not a 2-node pair, or the
    config doesn't say who this server is) — `ha-sync` then refuses
    rather than guessing."""
    this_name = cfg.get("this_server_name")
    if not this_name:
        return None
    others = [p.get("name") for p in cfg.get("peers", []) if p.get("name") and p.get("name") != this_name]
    return others[0] if len(others) == 1 else None


def compare_assigned(servers: list[dict], subnet_filter=lambda _sid: True) -> list[dict]:
    """Side-by-side `assigned-addresses` per subnet, one row per subnet
    id reported by ANY server, counts keyed by server name. `mismatch`
    flags real disagreement between servers — expected to be zero, or a
    small transient difference is normal for a moment under
    load-balancing, never a hard failure on its own.

    Q204 (RBAC-005): a subnet's name and counts are shown only to an
    account that may see that subnet. `subnet_filter(subnet_id)` is that
    question (the route passes `current_user.can_access_subnet`); a row it
    refuses is DROPPED - never renamed, and never a part of a visible
    row's answer (a hidden object does not influence a visible one)."""
    from jen import extensions
    from jen.services import kea as __kea

    per_server: dict[str, dict[int, int]] = {}
    subnet_ids: set[int] = set()
    for server in servers:
        name = server.get("name") or f"Server {server.get('id')}"
        resp = __kea.kea_command("statistic-get-all", server=server)
        args = (resp.get("arguments") or {}) if resp.get("result") == 0 else {}
        counts: dict[int, int] = {}
        for key, samples in args.items():
            m = _SUBNET_ASSIGNED_RE.match(key)
            if not m:
                continue
            sid = int(m.group(1))
            try:
                counts[sid] = int(samples[0][0])
            except (TypeError, IndexError, ValueError):
                counts[sid] = 0
            if subnet_filter(sid):
                subnet_ids.add(sid)
        per_server[name] = counts

    rows = []
    for sid in sorted(subnet_ids):
        row_counts = {name: counts.get(sid, 0) for name, counts in per_server.items()}
        rows.append(
            {
                "subnet_id": sid,
                "name": extensions.SUBNET_MAP.get(sid, {}).get("name") or f"Subnet {sid}",
                "counts": row_counts,
                "mismatch": len(set(row_counts.values())) > 1,
            }
        )
    return rows

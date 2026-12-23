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
    `in-touch` is false, is answering ALONE and its own state still reads `hot-standby`. The Servers page, Health (`kea_ha_state`, `kea6_ha_state`, `kea_pair`)
    and the `ha_failover` alert all ask this one function, for kea-dhcp4 and kea-dhcp6; a state that is not steady is already said by its own name. `ha` is
    what `ha_status` returned (None: nothing known, so False)."""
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

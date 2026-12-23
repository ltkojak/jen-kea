"""
jen/services/config_doctor.py
──────────────────────────────
v5.40.0 (Q41) — semantic checks on the live Kea config: things
`kea-dhcp4 -t` never catches because they're valid syntax and valid
types, just contradictory or pointless (an overlapping pool, a
reservation two subnets disagree about, a client class nothing ever
attaches, a guard that can never be true). Pure — no I/O, no Flask;
the route/Health check load the config, the reservation rows and (for
one HA check) both servers' configs and hand them in.

Every finding carries its reasoning in `why` — the point of this page
is teaching, not just flagging. Does NOT re-implement expression
evaluation: `class_unreachable` and `class_unknown_member` reuse
jen/services/dhcp_explain.py's parser, so what Jen can and can't
reason about here always matches what Explain can and can't reason
about.
"""

from __future__ import annotations

import ipaddress
import json

from jen.services import ddns_writers as _writers
from jen.services import dhcp_explain as _explain
from jen.services import dhcp_options as _opts
from jen.services import kea_classes as _classes
from jen.services import kea_config_edit as _edit
from jen.services import kea_config_view as _view
from jen.services import kea_log_trace as _klt
from jen.services import kea_readiness as _readiness
from jen.services import kea_settings_names as _names
from jen.services import pools as _pools_mod
from jen.services.netutil import ip_to_int

Finding = dict  # {id, severity, title, detail, where, fix_url, why}

_SEVERITY_ORDER = {"fail": 0, "warn": 1, "info": 2}


def _finding(id_, severity, title, detail, where, fix_url="", why="") -> Finding:
    return {
        "id": id_,
        "severity": severity,
        "title": title,
        "detail": detail,
        "where": where,
        "fix_url": fix_url,
        "why": why,
    }


def _subnet_range(cidr: str) -> tuple[int, int] | None:
    try:
        net = ipaddress.IPv4Network((cidr or "").strip(), strict=False)
        return int(net.network_address), int(net.broadcast_address)
    except (ValueError, TypeError):
        return None


def _pools(subnet: dict) -> list[dict]:
    return [p for p in (subnet.get("pools") or []) if isinstance(p, dict)]


# ── pools ─────────────────────────────────────────────────────────────────────


def _check_pools_overlap(dhcp4_cfg, hosts) -> list[Finding]:
    out = []

    def _ranges(subnets):
        rows = []
        for s in subnets:
            for p in _pools(s):
                r = _pools_mod.parse_pool(p.get("pool"))
                if r:
                    rows.append((r, s.get("id"), p.get("pool")))
        return sorted(rows, key=lambda row: row[0])

    # Within each subnet, and across the subnets of each shared network —
    # two separate scopes, since a top-level subnet's pools can't collide
    # with another top-level subnet's (different broadcast domains).
    groups: list[list[dict]] = []
    top = [s for s, sn in _view.iter_subnet4(dhcp4_cfg) if sn is None]
    for s in top:
        groups.append([s])
    seen_networks: dict[str, list] = {}
    for s, sn in _view.iter_subnet4(dhcp4_cfg):
        if sn is not None:
            seen_networks.setdefault(sn, []).append(s)
    groups.extend(seen_networks.values())

    for group in groups:
        ranges = _ranges(group)
        for i in range(len(ranges) - 1):
            (start1, end1), sid1, pool1 = ranges[i]
            (start2, end2), sid2, pool2 = ranges[i + 1]
            if start2 <= end1:
                if sid1 == sid2:
                    where = f"subnet {sid1}"
                    detail = f"Pool {pool1!r} overlaps pool {pool2!r} in subnet {sid1}"
                else:
                    where = f"subnets {sid1} and {sid2}"
                    detail = f"Subnet {sid1} pool {pool1!r} overlaps subnet {sid2} pool {pool2!r}"
                out.append(
                    _finding(
                        "pools_overlap",
                        "fail",
                        "Pools overlap",
                        detail,
                        where,
                        "/subnets",
                        "Kea refuses to load a config with overlapping pools — one of these two ranges must be "
                        "narrowed or removed.",
                    )
                )
    return out


def _check_pool_outside_subnet(dhcp4_cfg, hosts) -> list[Finding]:
    out = []
    for s, _sn in _view.iter_subnet4(dhcp4_cfg):
        subnet_range = _subnet_range(s.get("subnet"))
        if subnet_range is None:
            continue
        lo, hi = subnet_range
        for p in _pools(s):
            r = _pools_mod.parse_pool(p.get("pool"))
            if r is None:
                continue
            if r[0] < lo or r[1] > hi:
                out.append(
                    _finding(
                        "pool_outside_subnet",
                        "fail",
                        "Pool outside its subnet",
                        f"Pool {p.get('pool')!r} is not entirely inside {s.get('subnet')}",
                        f"subnet {s.get('id')}",
                        "/subnets",
                        "Kea refuses to load a config where a pool's range falls outside the subnet prefix that "
                        "declares it.",
                    )
                )
    return out


def _check_contradictory_pool_guards(dhcp4_cfg, hosts) -> list[Finding]:
    out = []
    class_tests = {
        c.get("name"): c.get("test")
        for c in (dhcp4_cfg.get("client-classes") or [])
        if isinstance(c, dict) and c.get("name")
    }

    def _ast(name):
        test = class_tests.get(name)
        if not test:
            return None
        try:
            return _explain.parse_expression(test)
        except _explain.ExprError:
            return None

    for s, _sn in _view.iter_subnet4(dhcp4_cfg):
        subnet_guards = _classes.guard_classes(s)
        for p in _pools(s):
            for pool_guard in _classes.guard_classes(p):
                pool_ast = _ast(pool_guard)
                for subnet_guard in subnet_guards:
                    subnet_ast = _ast(subnet_guard)
                    negates = (pool_ast is not None and pool_ast == ("not", subnet_ast)) or (
                        subnet_ast is not None and subnet_ast == ("not", pool_ast)
                    )
                    if negates:
                        out.append(
                            _finding(
                                "contradictory_pool_guards",
                                "fail",
                                "Pool guard contradicts its subnet's guard",
                                f"Pool {p.get('pool')!r} requires class {pool_guard!r} but subnet {s.get('id')} "
                                f"requires class {subnet_guard!r}, whose test is the exact negation of "
                                f"{pool_guard!r}'s — no client can ever satisfy both",
                                f"subnet {s.get('id')}",
                                "/subnets",
                                "A pool's guard classes must be satisfiable at the same time as its subnet's — "
                                "one of them tests the exact negation of the other, so this pool can never be "
                                "reached.",
                            )
                        )
    return out


def _check_subnet_without_pools_or_reservations(dhcp4_cfg, hosts) -> list[Finding]:
    out = []
    by_subnet: dict[int, list] = {}
    for h in hosts or []:
        by_subnet.setdefault(h.get("subnet_id"), []).append(h)
    for s, _sn in _view.iter_subnet4(dhcp4_cfg):
        sid = s.get("id")
        if not _pools(s) and not by_subnet.get(sid):
            out.append(
                _finding(
                    "subnet_without_pools_or_reservations",
                    "warn",
                    "Subnet has nothing to hand out",
                    f"Subnet {sid} ({s.get('subnet')}) has no pools and no reservations",
                    f"subnet {sid}",
                    "/subnets",
                    "A subnet with neither a pool nor a reservation never gives out an address — every request "
                    "in it gets no offer.",
                )
            )
    return out


# ── reservations ────────────────────────────────────────────────────────────


def _reserved_address(host):
    """The address a reservation reserves, or None when it reserves none. (Q269, BR6) A reservation that only names a hostname, a class or
    options has no address: Kea's table holds 0 or NULL for it and a row read from Kea's configuration has no `ip-address`, and both
    arrive here as "0.0.0.0". That is no address to be outside a subnet or to be reserved twice."""
    ip = host.get("ip")
    if not ip or str(ip).strip() == "0.0.0.0":  # nosec B104 - compared, never bound: Kea's spelling of "no address"
        return None
    return ip


def _check_reservation_outside_subnet(dhcp4_cfg, hosts) -> list[Finding]:
    out = []
    for h in hosts or []:
        sid, ip = h.get("subnet_id"), _reserved_address(h)
        if not sid or not ip:
            continue
        found = _view.subnet4_by_id(dhcp4_cfg, sid)
        if found is None:
            continue
        subnet, _sn = found
        subnet_range = _subnet_range(subnet.get("subnet"))
        ip_int = ip_to_int(ip)
        if subnet_range is None or ip_int is None:
            continue
        if not (subnet_range[0] <= ip_int <= subnet_range[1]):
            out.append(
                _finding(
                    "reservation_outside_subnet",
                    "fail",
                    "Reservation address outside its subnet",
                    f"Reservation {ip} is filed under subnet {sid} ({subnet.get('subnet')}) but is not inside it",
                    f"subnet {sid}",
                    f"/reservations?search={ip}",
                    "Kea matches a reservation's subnet by the request's subnet, not the reserved address — an "
                    "address outside that subnet's prefix can never actually be assigned.",
                )
            )
    return out


def _check_reservation_inside_pool(dhcp4_cfg, hosts) -> list[Finding]:
    out = []
    for h in hosts or []:
        sid, ip = h.get("subnet_id"), h.get("ip")
        if not sid or not ip:
            continue
        found = _view.subnet4_by_id(dhcp4_cfg, sid)
        if found is None:
            continue
        subnet, _sn = found
        ip_int = ip_to_int(ip)
        if ip_int is None:
            continue
        inside_pool = any(
            (r := _pools_mod.parse_pool(p.get("pool"))) and r[0] <= ip_int <= r[1] for p in _pools(subnet)
        )
        if not inside_pool:
            continue
        out_of_pool = bool(subnet.get("reservations-out-of-pool", dhcp4_cfg.get("reservations-out-of-pool", False)))
        out.append(
            _finding(
                "reservation_inside_pool",
                "warn" if out_of_pool else "info",
                "Reservation address is inside a dynamic pool",
                f"Reservation {ip} (subnet {sid}) falls inside one of the subnet's pools",
                f"subnet {sid}",
                f"/reservations?search={ip}",
                (
                    "reservations-out-of-pool is on for this subnet, which tells Kea every reservation sits "
                    "outside the dynamic range — this one doesn't, and Kea will refuse to honor it."
                    if out_of_pool
                    else "Common and fine — Kea excludes a reserved address from dynamic allocation automatically. "
                    "Flagged only so you know it's there."
                ),
            )
        )
    return out


def _check_duplicate_reservations(dhcp4_cfg, hosts) -> list[Finding]:
    out = []
    by_identifier: dict[tuple, list] = {}
    by_address: dict[tuple, list] = {}
    for h in hosts or []:
        sid = h.get("subnet_id")
        if sid is None:
            # (Q251) a row with no IPv4 subnet id is an IPv6 reservation (Kea keeps both in one table), not an IPv4 one: one DUID reserved in two IPv6
            # subnets read here as "2 reservations in subnet None". Subnet 0, Kea's global IPv4 reservations, is compared among its own rows as before.
            continue
        ident_key = (sid, h.get("identifier_type"), (h.get("identifier") or "").lower())
        by_identifier.setdefault(ident_key, []).append(h)
        if _reserved_address(h):
            by_address.setdefault((sid, h["ip"]), []).append(h)

    for (sid, _itype, ident), rows in by_identifier.items():
        if len(rows) > 1 and ident:
            out.append(
                _finding(
                    "duplicate_reservation_identifier",
                    "fail",
                    "Same identifier reserved twice in one subnet",
                    f"{len(rows)} reservations in subnet {sid} share identifier {ident}",
                    f"subnet {sid}",
                    "/reservations",
                    "Kea's host database has a unique constraint per (subnet, identifier) — only one of these "
                    "will actually be in effect; the rest are dead entries or a failed earlier write.",
                )
            )
    # (Q270, BS20) with `ip-reservations-unique: false` Kea accepts two clients at one address (pass/q270/k/FACTS.md K5): the finding is for a
    # configuration that says anything else (true, or no word: Kea's default is true). The identifier finding above is unchanged.
    addresses_may_repeat = isinstance(dhcp4_cfg, dict) and dhcp4_cfg.get("ip-reservations-unique") is False
    for (sid, ip), rows in by_address.items():
        if len(rows) > 1 and not addresses_may_repeat:
            out.append(
                _finding(
                    "duplicate_reservation_address",
                    "fail",
                    "Same address reserved twice in one subnet",
                    f"{len(rows)} reservations in subnet {sid} share address {ip}",
                    f"subnet {sid}",
                    f"/reservations?search={ip}",
                    "Two clients can't both be handed the same fixed address — one of these reservations will "
                    "never actually get it.",
                )
            )
    return out


# ── client classes ───────────────────────────────────────────────────────────


def _collect_members(node, out: set[str]) -> None:
    kind = node[0]
    if kind == "member":
        out.add(node[1])
    elif kind in ("and", "or"):
        _collect_members(node[1], out)
        _collect_members(node[2], out)
    elif kind == "not":
        _collect_members(node[1], out)


def _check_class_unknown_member(dhcp4_cfg) -> list[Finding]:
    out = []
    names = {c.get("name") for c in (dhcp4_cfg.get("client-classes") or []) if isinstance(c, dict)}
    for c in dhcp4_cfg.get("client-classes") or []:
        if not isinstance(c, dict) or not c.get("test"):
            continue
        try:
            ast = _explain.parse_expression(c["test"])
        except _explain.ExprError:
            continue
        members: set[str] = set()
        _collect_members(ast, members)
        for m in sorted(members - names):
            out.append(
                _finding(
                    "class_unknown_member",
                    "fail",
                    "member() references an undefined class",
                    f"Class {c.get('name')!r} tests member({m!r}), but no class named {m!r} is defined",
                    f"class {c.get('name')}",
                    "/subnets/classes",
                    "Kea evaluates member() against classes assigned earlier in the config-order list; a name "
                    "that matches nothing never evaluates true, so this test can never pass through that clause.",
                )
            )
    return out


def _check_class_unreferenced(dhcp4_cfg) -> list[Finding]:
    out = []
    for c in dhcp4_cfg.get("client-classes") or []:
        if not isinstance(c, dict) or not c.get("name"):
            continue
        name = c["name"]
        if _classes.is_builtin(name):
            continue
        if _classes.references(dhcp4_cfg, name):
            continue
        out.append(
            _finding(
                "class_unreferenced",
                "info",
                "Class is never attached anywhere",
                f"Class {name!r} is defined but no subnet, pool, shared network or other class's member() uses it",
                f"class {name}",
                "/subnets/classes",
                "Kea still evaluates every defined class's test on every packet even if nothing guards on it — "
                "harmless, but it's dead configuration and a small amount of wasted work per packet.",
            )
        )
    return out


def _check_class_unreachable(dhcp4_cfg) -> list[Finding]:
    """A guard class whose test AND-chains the same accessor against two
    different literal values — no client can ever satisfy both at once.
    Only the flat AND case (no nested or/not) is checked; anything else
    is outside what this can prove constant-false without risking a
    false positive."""
    out = []
    for c in dhcp4_cfg.get("client-classes") or []:
        if not isinstance(c, dict) or not c.get("test") or not c.get("name"):
            continue
        try:
            ast = _explain.parse_expression(c["test"])
        except _explain.ExprError:
            continue
        leaves = []
        stack = [ast]
        flat_and = True
        while stack:
            node = stack.pop()
            if node[0] == "and":
                stack.append(node[1])
                stack.append(node[2])
            elif node[0] == "eq":
                leaves.append(node)
            else:
                flat_and = False
                break
        if not flat_and or len(leaves) < 2:
            continue
        seen: dict[tuple, bytes] = {}
        contradiction = False
        for _eq, operand, lit in leaves:
            key = operand
            if key in seen and seen[key] != lit[1]:
                contradiction = True
                break
            seen[key] = lit[1]
        if contradiction:
            out.append(
                _finding(
                    "class_unreachable",
                    "info",
                    "Class test can never be true",
                    f"Class {c.get('name')!r}'s test requires the same field to equal two different values at once",
                    f"class {c.get('name')}",
                    "/subnets/classes",
                    "Every clause is joined with `and`, and two of them pin the same field to different "
                    "literals — no packet can satisfy both, so this class never matches.",
                )
            )
    return out


# ── lease timers / options / shared networks ─────────────────────────────────


def _effective(scope: dict, key: str, dhcp4_cfg: dict):
    if isinstance(scope, dict) and scope.get(key) is not None:
        return scope[key]
    return dhcp4_cfg.get(key)


def _check_lease_timers(dhcp4_cfg) -> list[Finding]:
    out = []
    scopes = [(dhcp4_cfg, "global")] + [(s, f"subnet {s.get('id')}") for s, _sn in _view.iter_subnet4(dhcp4_cfg)]
    for scope, label in scopes:
        valid = _effective(scope, "valid-lifetime", dhcp4_cfg)
        renew = _effective(scope, "renew-timer", dhcp4_cfg)
        rebind = _effective(scope, "rebind-timer", dhcp4_cfg)
        if valid is not None and renew is not None and rebind is not None and (renew >= rebind or rebind >= valid):
            out.append(
                _finding(
                    "lease_timers",
                    "warn",
                    "Lease timers out of order",
                    f"{label}: renew-timer={renew} rebind-timer={rebind} valid-lifetime={valid} "
                    "(expected renew < rebind < valid)",
                    label,
                    "/subnets",
                    "Kea expects renew-timer < rebind-timer < valid-lifetime — out of order, a client can "
                    "reach rebind or even expiry before it was ever told to renew.",
                )
            )
        if valid is not None:
            if valid < 60:
                out.append(
                    _finding(
                        "lease_timers",
                        "warn",
                        "Lease time very short",
                        f"{label}: valid-lifetime={valid}s",
                        label,
                        "/subnets",
                        "Under a minute means every client is renewing almost constantly — usually a typo (seconds "
                        "vs. minutes) rather than intentional.",
                    )
                )
            elif valid > 30 * 86400:
                out.append(
                    _finding(
                        "lease_timers",
                        "info",
                        "Lease time very long",
                        f"{label}: valid-lifetime={valid}s (~{valid // 86400} days)",
                        label,
                        "/subnets",
                        "Over 30 days means a stale/offline client holds its address for a long time before Kea "
                        "reclaims it — fine if that's intentional for a small, stable network.",
                    )
                )
    return out


def _check_global_option_shadowed(dhcp4_cfg) -> list[Finding]:
    out = []
    subnets = [s for s, _sn in _view.iter_subnet4(dhcp4_cfg)]
    if not subnets:
        return out
    global_opts = _opts._opts(dhcp4_cfg)
    for o in global_opts:
        key = _opts.entry_key(o)
        if all(any(_opts.entry_key(so) == key for so in _opts._opts(s)) for s in subnets):
            code, name = _opts._display(o)
            out.append(
                _finding(
                    "global_option_shadowed_everywhere",
                    "info",
                    "Global option is never actually used",
                    f"Option {name} ({code}) is set globally, but every subnet overrides it with its own value",
                    "global",
                    "/settings/kea",
                    "Every subnet supplies its own value for this option, so the global one never wins for any "
                    "client — safe to remove if it isn't there as a documented fallback.",
                )
            )
    return out


def _check_shared_network_asymmetry(dhcp4_cfg) -> list[Finding]:
    out = []
    for sn in _view.shared_networks4_raw(dhcp4_cfg):
        name = sn.get("name")
        members = [s for s, sn_name in _view.iter_subnet4(dhcp4_cfg) if sn_name == name]
        if len(members) < 2:
            continue
        lifetimes = {_effective(s, "valid-lifetime", dhcp4_cfg) for s in members}
        lifetimes.discard(None)

        def _routers(s):
            for o in _opts._opts(s):
                if o.get("name") == "routers" or o.get("code") == 3:
                    return o.get("data")
            return None

        routers = {_routers(s) for s in members}
        routers.discard(None)
        if len(lifetimes) > 1:
            out.append(
                _finding(
                    "shared_network_asymmetry",
                    "info",
                    "Shared network members disagree on lease time",
                    f"Shared network {name!r} subnets have different valid-lifetime values: {sorted(lifetimes)}",
                    f"shared network {name}",
                    "/subnets",
                    "Members of a shared network usually share client-facing behavior — different lease times "
                    "means a client sees a different renewal cadence purely from which subnet it lands in.",
                )
            )
        if len(routers) > 1:
            out.append(
                _finding(
                    "shared_network_asymmetry",
                    "info",
                    "Shared network members disagree on gateway",
                    f"Shared network {name!r} subnets have different routers option values",
                    f"shared network {name}",
                    "/subnets",
                    "Members of a shared network are meant to be one broadcast domain — different gateways "
                    "usually means one of them is misconfigured, not that it's intentional.",
                )
            )
    return out


# ── HA ────────────────────────────────────────────────────────────────────────

_HA_SCALAR_KEYS = (
    "mode",
    "heartbeat_delay",
    "max_response_delay",
    "max_ack_delay",
    "max_unacked_clients",
    "send_lease_updates",
    "sync_leases",
)


def _check_ha_peer_semantic_diff(ha_configs) -> list[Finding]:
    out = []
    if not ha_configs:
        return out
    configs = [c for c in ha_configs.values() if c]
    if len(configs) != 2:
        return out
    a, b = configs
    diffs = [k for k in _HA_SCALAR_KEYS if a.get(k) != b.get(k)]

    def _peer_roles(cfg):
        return sorted((p.get("role"), p.get("name")) for p in cfg.get("peers", []) if isinstance(p, dict))

    if _peer_roles(a) != _peer_roles(b):
        diffs.append("peers")
    if diffs:
        out.append(
            _finding(
                "ha_peer_semantic_diff",
                "warn",
                "HA peers disagree on configuration",
                f"The two servers' high-availability settings differ: {', '.join(diffs)}",
                "global",
                "/servers",
                "Kea's HA hook expects both peers to run essentially the same high-availability configuration — "
                "a mismatch here (rather than in Kea version) usually means one server's config didn't get "
                "the same edit the other one did.",
            )
        )
    return out


# ── removed keys ─────────────────────────────────────────────────────────────


def _check_removed_keys(dhcp4_cfg) -> list[Finding]:
    out = []
    for f in _readiness.scan_removed_keys(dhcp4_cfg):
        out.append(
            _finding(
                "removed_keys",
                "warn",
                "Config key removed or renamed in a newer Kea",
                f"{f['path']} → replaced by {f['replacement']} (since Kea {f['since']})",
                f["path"],
                "/health-center",
                f["hint"],
            )
        )
    return out


# ── the kea-dhcp4 logger ─────────────────────────────────────────────────────────────────────────────────────────


LOGGER_NAME = "kea-dhcp4"
# (Q249) ONE definition, shared with the Kea logging card: `kea_config_edit.LOGGER_OUTPUT_FILE_DEFAULT` is what its "A file Jen can read" choice stores by default
LOGGER_FILE = _edit.LOGGER_OUTPUT_FILE_DEFAULT["output"]
# The block Jen asks for (v5.69.0-beta.6, Q175): a file under /var/log/kea, flushed as it is written, rotated at 10 MB with four old files kept.
LOGGER_OUTPUT_JSON = '"output-options": ' + json.dumps([_edit.LOGGER_OUTPUT_FILE_DEFAULT])
# Kea's own default line pattern: the date-time Jen's line parser needs first, then the level and the logger name and process id
LOGGER_PATTERN = "%D{%Y-%m-%d %H:%M:%S.%q} %-5p [%c/%i.%t] %m\\n"


def _check_ddns_writers(dhcp4_cfg, dhcp6_cfg=None) -> list[Finding]:
    """Two writers of one DNS name (v5.69.0-beta.7, Q176). Jen never writes DNS; D2 does when dhcp4 sends updates, and a `run_script` hook of the operator's own may. Jen cannot
    know what a hook script does, but it can see one is loaded: both on is a warning (every lease may be written twice by two writers that do not know each other), the hook
    alone is information (Jen reads its log at `[ddns] log_path`). Never a block - an operator who runs both on purpose is not stopped.
    (Q281) `dhcp6_cfg`, given only while IPv6 is on, is asked the same question; the findings keep their ids and name kea-dhcp6 in their sentences when it is the daemon."""
    daemons = [("dhcp4", dhcp4_cfg)]
    if isinstance(dhcp6_cfg, dict):
        daemons.append(("dhcp6", dhcp6_cfg))
    both = [d for d, c in daemons if _writers.hook_loaded(c) and _writers.updates_enabled(c)]
    hooks = [d for d, c in daemons if _writers.hook_loaded(c)]
    if both:
        return [
            _finding(
                "ddns-two-writers",
                "warn",
                "Two things may be writing DNS names",
                _writers.two_writers_sentence(both),
                "hooks-libraries / dhcp-ddns",
                "/ddns?tab=naming",
                "D2 (kea-dhcp-ddns) writes a lease's names when "
                + (" and ".join(both))
                + "'s enable-updates is on, and a libdhcp_run_script.so hook runs the operator's own script on the same lease "
                "events. Neither knows about the other: with both on, a lease is written twice, and a conflict between them (D2's DHCID check refuses a name the script wrote) "
                "looks like D2 failing. Turn one off - the admin guide's 'Moving from a hook script to D2' walks the order.",
            )
        ]
    if hooks:
        where = (
            "this server" if hooks == ["dhcp4"] else "kea-dhcp6" if hooks == ["dhcp6"] else "kea-dhcp4 and kea-dhcp6"
        )
        return [
            _finding(
                "ddns-hook-present",
                "info",
                "Names are written by a run_script hook",
                f"Names are written by the run_script hook loaded on {where}; D2 is off. Jen's DDNS page writes nothing: it reads the hook's log when [ddns] log_path points at it, and looks names up on the DNS provider.",
                "hooks-libraries",
                "/settings/kea#kea-ddns",
                "Jen cannot see what the hook does, only that it is loaded. If the script logs, point [ddns] log_path (Settings → Kea → DDNS) at that log to see it on the DDNS page.",
            )
        ]
    return []


def _dhcp4_logger(dhcp4_cfg) -> dict | None:
    loggers = dhcp4_cfg.get("loggers") if isinstance(dhcp4_cfg, dict) else None
    for entry in loggers if isinstance(loggers, list) else []:
        if isinstance(entry, dict) and entry.get("name") == LOGGER_NAME:
            return entry
    return None


#: (Q252) who can change where and how Kea writes its log from Jen, and where: both logger findings say it in these words (their link is to that card, and
#: `jen/routes/doctor.py` takes the link away from an account that is not a superadmin)
_SUPERADMIN_CHOOSES_A_FILE = "A superadmin can choose a file under Settings → Kea → Kea logging"


def _check_logger_output(dhcp4_cfg) -> list[Finding]:
    """The `kea-dhcp4` logger (v5.69.0-beta.6, Q175). Jen reads Kea's own log for the Problems inbox, for Trace and Explain, and the Kea host reads it to prove that an
    investigation's logging was put back: all of them need a FILE the helper may read, and a logger that writes to stdout (the journal) gives them nothing - the
    Problems inbox sat blind for 1447 sweeps on a host configured that way. And what is written has to start with the date and time Kea's default pattern prints, or
    Jen's line parser reads nothing from it. Only a config that HAS a `kea-dhcp4` logger is judged (one without any logger is Kea's own default, which this page does not
    second-guess), and every note is a warning - Kea itself is working."""
    entry = _dhcp4_logger(dhcp4_cfg)
    if entry is None:
        return []
    options = [o for o in entry.get("output-options") or [] if isinstance(o, dict)]
    # a file Jen's reader would be given: absolute, a *.log under /var/log (kea_log_trace.host_log_path - the rule the host's helper applies). A file elsewhere is as good as none
    files = [o for o in options if isinstance(o.get("output"), str) and _klt.host_log_path(o["output"])]
    if not files:
        return [
            _finding(
                "logger-no-file",
                "warn",
                "Kea's log is not written to a file Jen can read",
                "The kea-dhcp4 logger writes to "
                + (", ".join(str(o.get("output")) for o in options if o.get("output")) or "no output at all")
                + f", not to a *.log file under /var/log. {_SUPERADMIN_CHOOSES_A_FILE}; or paste this into that logger's entry under "
                + '"loggers" in kea-dhcp4.conf, then reload Kea: '
                + LOGGER_OUTPUT_JSON,
                "loggers[" + LOGGER_NAME + "]",
                "/settings/kea#kea-logging",
                "The Problems inbox, Trace and the host-side restore evidence read a file; give the logger a file output under /var/log/kea. A logger that writes to stdout "
                "keeps its lines in the system journal, which none of them can read, so the inbox stays empty - and a quiet inbox looks exactly like a quiet network.",
            )
        ]
    out = []
    for o in files:
        pattern = o.get("pattern")
        if (
            isinstance(pattern, str) and pattern and "%D" not in pattern and "%d" not in pattern
        ):  # %D is local time, %d is UTC: either prints the date and time. (Q250) An EMPTY pattern is Kea's default, the dated one: `config-get` and `config-write` spell the default out as ""
            out.append(
                _finding(
                    "logger-pattern-no-timestamp",
                    "warn",
                    "Kea's log lines carry no date and time",
                    f'The pattern {pattern!r} for {o["output"]} has no %D, so its lines start with the level and no time. Remove the "pattern" key, or use Kea\'s default: '
                    f'"pattern": "{LOGGER_PATTERN}". {_SUPERADMIN_CHOOSES_A_FILE}.',
                    f"loggers[{LOGGER_NAME}] → {o['output']}",
                    "/settings/kea#kea-logging",
                    "Jen's line parser needs the timestamp Kea's default pattern prints at the start of every line - without it the Problems inbox, Trace and Explain find no "
                    "events in the file and the Kea host cannot tell when its restore happened.",
                )
            )
    return out


def _where(name: str) -> str:
    """The configuration section an endpoint name lives in, as the Doctor shows it."""
    import re

    m = re.fullmatch(r"server_(\d+)(?:_(v6|d2))?", name)
    if m:
        return f"[kea_server_{m.group(1)}]" + {"v6": " (IPv6)", "d2": " (D2)", None: ""}[m.group(2)]
    return f"[{name}]"


def _check_config_transport6(jen_cfg, section: str) -> list[Finding]:
    """(Q282, T6) The `config_transport6` key of one server section: kea-dhcp6's own write mode, exactly `api` or absent. Anything else reads as absent (kea-dhcp6 stays on the file path, today's behavior) and is
    named. `api` asks kea-dhcp6 at ITS address (`[kea6] api_url` for the primary, `[kea_server_N] api6_url` for another; the Control Agent's own where `[kea]` is in Control Agent mode), never at kea-dhcp4's: a
    server whose kea-dhcp6 is on Live API and has none is named, as a kea-dhcp4 one is. A server that is Read-only is Read-only for both daemons, and the Doctor says that kea-dhcp6's key changes nothing there."""
    if not jen_cfg.has_option(section, "config_transport6"):
        return []
    value = jen_cfg.get(section, "config_transport6", fallback="", raw=True).strip()
    if value == "":
        return []
    if value != "api":
        return [
            _finding(
                "config-transport6-unrecognized",
                "warn",
                "kea-dhcp6's write mode is not a value Jen knows",
                f"[{section}] config_transport6 is {value!r}. Jen reads it as absent: kea-dhcp6 stays on File over SSH where the server has an SSH host. Write exactly `api` (lower case), or switch kea-dhcp6 from its block of the server's Write mode card.",
                f"[{section}] config_transport6",
                fix_url="/settings/kea",
                why="A value that is not spelled exactly never grants a write path.",
            )
        ]
    out: list[Finding] = []
    from jen.services import credentials as _cred

    name = "kea6" if section == "kea" else f"server_{section.rsplit('_', 1)[1]}_v6"
    try:
        url = _cred.resolve(jen_cfg)[name].url
    except Exception:  # an endpoint the resolver does not name is one with no address
        url = ""
    if not str(url or "").strip():
        out.append(
            _finding(
                "config-transport6-api-without-address",
                "warn",
                "kea-dhcp6 on Live API needs its own address",
                f"[{section}] config_transport6 is `api` (kea-dhcp6 on Live API), but this server has no kea-dhcp6 address, so a change to kea-dhcp6 cannot be sent: the whole change set stops with an error.",
                f"[{section}] api6_url" if section != "kea" else "[kea6] api_url",
                fix_url="/settings/kea",
                why=f"Live API asks the daemon itself; without kea-dhcp6's address there is nothing to ask. Add it ({_names.no_dhcp6_address_where(section == 'kea')}), or switch kea-dhcp6 back to File over SSH from its block of the Write mode card.",
            )
        )
    raw = jen_cfg.get(section, "config_transport", fallback="", raw=True).strip()
    ssh = jen_cfg.get(
        "kea_ssh" if section == "kea" else section, "host" if section == "kea" else "ssh_host", fallback="", raw=True
    ).strip()
    # (Q283, F1) Read-only is one reading (`kea_api_config.server_is_read_only`): an `off` or a value that reads as `off`, and equally a server with no write path for kea-dhcp4 at all
    if raw != "api" and not (raw in ("", "file") and ssh):
        how = (
            f"[{section}] config_transport is {raw!r}"
            if raw not in ("", "file")
            else f"this server has no SSH host and [{section}] config_transport is {raw or 'not set'!r}"
        )
        out.append(
            _finding(
                "config-transport6-under-read-only",
                "info",
                "kea-dhcp6's write mode changes nothing on a Read-only server",
                f"[{section}] config_transport6 is `api`, but {how}, which reads as Read-only for both daemons: nothing is written to kea-dhcp6 either.",
                f"[{section}] config_transport6",
                fix_url="/settings/kea",
                why="A server's Read-only covers kea-dhcp4 and kea-dhcp6.",
            )
        )
    return out


def _check_config_transport(jen_cfg) -> list[Finding]:
    """Q212 (BB3 a): the `config_transport` key of `[kea]` and every `[kea_server_N]` is exactly `api`, `file` or `off`. Anything else (`API`, `yes`, `ssh`) reads as `off` - a mistake never grants a
    write path - and the Doctor names it, because the server is then silently read-only. `file` on a server with no SSH host is named too: it reads as `off`."""
    if jen_cfg is None:
        return []
    import re

    out: list[Finding] = []
    for section in jen_cfg.sections():
        if section != "kea" and not re.fullmatch(r"kea_server_\d+", section):
            continue
        out += _check_config_transport6(jen_cfg, section)
        if not jen_cfg.has_option(section, "config_transport"):
            continue
        value = jen_cfg.get(section, "config_transport", fallback="", raw=True).strip()
        if value == "":
            continue  # (Q216 AA8) a blank value is ABSENT, as `declared_transport` reads it: `file` where there is SSH, `off` where there is none - not an unrecognized spelling
        if value in ("api", "file", "off"):
            if value == "api":
                url_section = "kea" if section == "kea" else section
                if not jen_cfg.get(url_section, "api_url", fallback="", raw=True).strip():
                    out.append(
                        _finding(
                            "config-transport-api-without-address",
                            "warn",
                            "Live API needs an address",
                            f"[{section}] config_transport is `api` (write mode Live API), but this server has no api_url, so a change to it cannot be sent: the whole change set stops with an error that names neither the server nor the cause.",
                            f"[{section}] api_url",
                            fix_url="/settings/kea",
                            why="Live API asks the daemon itself; without its address there is nothing to ask. Add the API URL, or switch the server to File over SSH from its Write mode card.",
                        )
                    )
            ssh_key = "host" if section == "kea" else "ssh_host"
            ssh_section = "kea_ssh" if section == "kea" else section
            if value == "file" and not jen_cfg.get(ssh_section, ssh_key, fallback="", raw=True).strip():
                out.append(
                    _finding(
                        "config-transport-file-without-ssh",
                        "warn",
                        "File over SSH needs an SSH host",
                        f"[{section}] config_transport is `file` (write mode File over SSH), but this server has no SSH host, so it reads as `off` (Read-only): changes are not written to it.",
                        f"[{section}] config_transport",
                        fix_url="/settings/kea",
                        why="File over SSH replaces the daemon's config file over SSH and restarts it. Add the SSH host, or switch the server to Live API from its Write mode card.",
                    )
                )
            continue
        out.append(
            _finding(
                "config-transport-unrecognized",
                "warn",
                "The write mode is not a value Jen knows",
                f"[{section}] config_transport is {value!r}. Jen reads it as `off` (Read-only): nothing is written to this server. Write exactly `api`, `file` or `off` (lower case), or pick the mode on the server's Write mode card.",
                f"[{section}] config_transport",
                fix_url="/settings/kea",
                why="A value that is not spelled exactly never grants a write path.",
            )
        )
    return out


def _check_duplicate_endpoint(jen_cfg) -> list[Finding]:
    """Q219 BI5 b (AD8): two server sections that name ONE Kea endpoint (`api_url`) are one daemon configured twice. Every change set to them stops - the second server's write finds the daemon already
    changed by the first - with a line that says only "changed since you started". The finding names the sections and the endpoint's host and port (never a path, never user-info). `jen_cfg` is the loaded
    parser; None or an empty file gives nothing."""
    if jen_cfg is None:
        return []
    import re

    from jen.services import kea_api_config as _api

    by_endpoint: dict[str, list[str]] = {}
    for section in jen_cfg.sections():
        if section != "kea" and not re.fullmatch(r"kea_server_\d+", section):
            continue
        key = _api.endpoint_key(jen_cfg.get(section, "api_url", fallback="", raw=True))
        if key:
            by_endpoint.setdefault(key, []).append(section)
    return [
        _finding(
            "kea_duplicate_endpoint",
            "warn",
            "Two servers name one Kea endpoint",
            f'{" and ".join(f"[{s}]" for s in sections)} both name the Kea endpoint {key}: one daemon configured twice. A change to both stops with "changed since you started", because the second server\'s write finds the daemon already changed by the first.',
            " and ".join(f"[{s}] api_url" for s in sections),
            fix_url="/settings/kea",
            why="Each server section is one Kea daemon. Point each at its own daemon, or remove the duplicate section.",
        )
        for key, sections in by_endpoint.items()
        if len(sections) > 1
    ]


def _check_credential_endpoints(jen_cfg) -> list[Finding]:
    """CRED-004 (v5.69.0-beta.11, Q180): the Doctor reads the same `credentials.resolve` every consumer uses, so what it says is what Jen does. `endpoint-has-no-credential` (warn)
    is an endpoint on a different host from the one whose password it would have inherited: it is sent NOTHING with that password, and the sentence says where to set its own.
    `credential-shared-same-host` (info) is each inheritance in force on an endpoint that is configured explicitly (a `[kea6]`, `[d2]`, `[kea6_db]` or `[kea_server_N]` section): the
    one password is used by two daemons of ONE box, which is the design. `jen_cfg` is the loaded `jen.config` parser; None or an empty file gives nothing."""
    if jen_cfg is None:
        return []
    from jen.services import credentials as _cred

    resolved = _cred.resolve(jen_cfg)
    out: list[Finding] = []
    # Q182 (X3): the marker is a VALUE - a typo is neither "converted" nor "legacy", so nothing is converted and the line says how to put it right
    if _cred.model_marker(jen_cfg) == "invalid":
        shown = jen_cfg.get(_cred.MODEL_SECTION, _cred.MODEL_KEY, fallback="", raw=True)
        out.append(
            _finding(
                "credential-model-invalid",
                "warn",
                "The credential-model marker is not a value Jen knows",
                f"[{_cred.MODEL_SECTION}] {_cred.MODEL_KEY} is {shown!r}. Write exactly `{_cred.MODEL_VALUE}` (lower case) if every password in the file is its own; remove the line to convert a legacy file.",
                f"[{_cred.MODEL_SECTION}] {_cred.MODEL_KEY}",
                fix_url="",  # (a hand edit of jen.config: no page has a control for it)
                why=(
                    "Jen cannot tell whether an additional server or the Kea6 and D2 endpoints still borrow a password from the Kea API, so it converts nothing and starts no copy until the line is one "
                    "of the two values it writes itself."
                ),
            )
        )
    # Q182 (X5c): a Kea6 database written blank on purpose is "no Kea6 database" - Jen opens no connection to the local machine for it
    if jen_cfg.has_option("kea6_db", "host") and not jen_cfg.get("kea6_db", "host", fallback="", raw=True).strip():
        out.append(
            _finding(
                "kea6-database-blank",
                "warn",
                "No Kea6 database is configured",
                "[kea6_db] host is blank on purpose, so Jen opens no connection for IPv6 lease reads. Name the Kea6 database under Settings → Kea, or remove the key to use the Kea database.",
                "[kea6_db]",
                fix_url="/settings/kea",
                why='A blank host is an explicit "none", not a request to reach the machine Jen runs on.',
            )
        )
    for name, ep in resolved.items():
        if ep.withheld:
            parent = resolved[ep.withheld]
            out.append(
                _finding(
                    "endpoint-has-no-credential",
                    "warn",
                    "An endpoint has no credential",
                    f"The {_cred.label(name)} ({_cred.host_of(ep.url)}) has no password of its own and is on a different host from the {_cred.label(ep.withheld)} "
                    f"({_cred.host_of(parent.url)}) whose password it would have inherited: nothing is sent to it with that password. Set its own under Settings → Kea.",
                    _where(name),
                    fix_url="/settings/kea",
                    why=(
                        "A saved password is used at its own endpoint, or by another daemon of the same host - Kea6 and D2 are other daemons of one Kea. A daemon on a DIFFERENT host never receives "
                        "its neighbor's password: until it has its own, Jen cannot authenticate to it."
                    ),
                )
            )
        elif ep.source.startswith("inherited:"):
            section = {"kea6": "kea6", "d2": "d2", "kea6_db": "kea6_db"}.get(name)
            explicit = (
                section
                and jen_cfg.has_section(section)
                and (jen_cfg.has_option(section, "api_url") or jen_cfg.has_option(section, "host"))
            ) or name.startswith("server_")
            if explicit:
                parent_name = ep.source.split(":", 1)[1]
                out.append(
                    _finding(
                        "credential-shared-same-host",
                        "info",
                        "A saved password is shared by two daemons of one host",
                        f"The {_cred.label(name)} uses the {_cred.label(parent_name)}'s password: both are on {_cred.host_of(ep.url)}.",
                        _where(name),
                        fix_url="/settings/kea",
                        why="Kea6 and D2 are other daemons of the same Kea host, so they use the Kea API's password unless given their own. A rotation of that password changes both.",
                    )
                )
    return out


def group_findings(findings: list[Finding]) -> list[dict]:
    """Collapse findings that are the same KIND — same check id and severity — into
    one group, in order of first appearance (diagnose() already sorts most severe
    first). 68 identical "Reservation address is inside a dynamic pool" notes become
    ONE row with a count and a list, sharing the `why` once. Pure; the API keeps
    returning the flat findings.

    Each group: {id, severity, title, why, fix_url, count, entries: [{where, detail}]}."""
    groups: dict[tuple, dict] = {}
    for f in findings:
        key = (f["id"], f["severity"])
        g = groups.get(key)
        if g is None:
            g = groups[key] = {
                "id": f["id"],
                "severity": f["severity"],
                "title": f["title"],
                "why": f.get("why", ""),
                "fix_url": f.get("fix_url", ""),
                "count": 0,
                "entries": [],
            }
        g["count"] += 1
        g["entries"].append({"where": f.get("where", ""), "detail": f.get("detail", "")})
    return list(groups.values())


# ── entry point ───────────────────────────────────────────────────────────────


def diagnose(
    dhcp4_cfg: dict | None,
    hosts: list[dict] | None = None,
    lease_history_summary=None,
    ha_configs: dict | None = None,
    jen_config=None,
    reservations_read: bool = True,
    dhcp6_cfg: dict | None = None,
) -> list[Finding]:
    """Every finding for the given config, most severe first. `hosts` is
    reservation rows from Kea's host database — {subnet_id,
    identifier_type, identifier, ip, hostname} — not the config file's
    own (rare) inline reservations. `ha_configs`, when given, is
    {server_id: kea_ha.ha_config() result} for every configured server;
    the HA-comparison finding only fires with exactly two non-null
    entries. `lease_history_summary` is accepted for forward
    compatibility but not used by any check yet. `jen_config` is Jen's own loaded configuration (the parser), for the one check that reads it
    (`endpoint-has-no-credential` and `credential-shared-same-host`, CRED-004); it does not depend on the Kea config being readable.
    (Q269, BR18) `reservations_read=False` says the reservations could not be read: the four checks that are about reservations are not run
    (a missing list would read as "a subnet with no reservation" and "nothing reserved twice"); every other check runs and shows.
    (Q281) `dhcp6_cfg` is the `Dhcp6` section, handed in only while IPv6 is on: the DDNS writers check reads it beside `dhcp4_cfg`; nothing else does."""
    out: list[Finding] = []
    out += _check_ha_peer_semantic_diff(ha_configs)
    out += _check_credential_endpoints(jen_config)
    out += _check_config_transport(jen_config)
    out += _check_duplicate_endpoint(jen_config)
    if not dhcp4_cfg:
        out.sort(key=lambda f: _SEVERITY_ORDER.get(f["severity"], 3))
        return out
    hosts = hosts or []
    out += _check_pools_overlap(dhcp4_cfg, hosts)
    out += _check_pool_outside_subnet(dhcp4_cfg, hosts)
    out += _check_contradictory_pool_guards(dhcp4_cfg, hosts)
    if reservations_read:
        out += _check_subnet_without_pools_or_reservations(dhcp4_cfg, hosts)
        out += _check_reservation_outside_subnet(dhcp4_cfg, hosts)
        out += _check_reservation_inside_pool(dhcp4_cfg, hosts)
        out += _check_duplicate_reservations(dhcp4_cfg, hosts)
    out += _check_class_unknown_member(dhcp4_cfg)
    out += _check_class_unreferenced(dhcp4_cfg)
    out += _check_class_unreachable(dhcp4_cfg)
    out += _check_lease_timers(dhcp4_cfg)
    out += _check_global_option_shadowed(dhcp4_cfg)
    out += _check_shared_network_asymmetry(dhcp4_cfg)
    out += _check_removed_keys(dhcp4_cfg)
    out += _check_logger_output(dhcp4_cfg)
    out += _check_ddns_writers(dhcp4_cfg, dhcp6_cfg)
    out.sort(key=lambda f: _SEVERITY_ORDER.get(f["severity"], 3))
    return out

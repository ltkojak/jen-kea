"""
jen/services/health.py
──────────────────────
v5.12.0 — the Health Center's check engine.

A fixed list of **read-only** checks over data Jen already has: the Kea
HTTP API, the two databases, local files, and state Jen persisted. No
SSH, ever — that's what makes the page safe to open on a phone and safe
to poll. Every check is wrapped so a failure yields a `fail` row with the
message, never a 500.

Groups and check ids are stable (tests and the JSON twin key off them):

  kea       kea_reachable · kea6_reachable · kea_version_supported · kea_ha_state · kea6_ha_state · kea_pair ·
            kea_hooks · kea_time_sync · debug_logging_left_on · problems_sweep ·
            kea_config_drift ·
            kea_subnets_declared · config_doctor · packet_health ·
            capabilities
  capacity  pool_utilization · lease_snapshot_fresh
  ddns      d2_reachable · d2_errors · dns_reconcile
  jen       cert_expiry · db_jen · db_kea · schema_current ·
            kea_identifiers · helper_installed · background_workers ·
            update_available · layout_trusted · privileged_triggers
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

import jen.models.db as __db
import jen.services.capabilities as __caps
import jen.services.capacity as __capacity
import jen.services.kea as __kea
import jen.services.kea_store as __store
from jen import extensions
from jen.services.kea_readiness import SOCKET_ON_32
from jen.services.reltime import plural as _plural
from jen.services.text import is_whole

logger = logging.getLogger(__name__)

# Q248 (V28): no page of Jen serves the docs folder, so the guide is named in words (it was printed as an address into that folder, which opens nothing)
_ADMIN_GUIDE_HOOKS = "the admin guide, section Health Center"


@dataclass
class Check:
    id: str
    title: str
    group: str
    status: str = "skip"  # ok | warn | fail | skip
    detail: str = ""
    fix_hint: str = ""
    fix_url: str = ""
    elapsed_ms: int = 0
    # Q248 (V28): a page of Jen the detail refers to, at any status (`fix_url` is drawn for a warning or a failure only). The detail no longer prints an address
    # as text (it told the reader to see a path); the Health page and the dashboard draw this pair as a link, and the JSON answers carry it as two more fields.
    link: str = ""
    link_label: str = ""
    # Q249: the subnet ids a check judged failing or warning (the Pool utilization row fills it). For the dashboard's "Needs attention" card, which leaves the row
    # out only when its own pool lines say all of it. Not part of the JSON answer.
    flagged_subnets: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "group": self.group,
            "status": self.status,
            "detail": self.detail,
            "fix_hint": self.fix_hint,
            "fix_url": self.fix_url,
            "elapsed_ms": self.elapsed_ms,
            "link": self.link,
            "link_label": self.link_label,
        }


# ── shared context ─────────────────────────────────────────────────────────


# Q204 (LEAK-001): what a viewer reads in place of the exception of a check that raised (both runners, and the drift check's own except, say it)
CHECK_ERRORED_DETAIL = "check errored — see server logs"


def _log_err(check_id: str, exc: Exception) -> None:
    """A check's real error goes to the log; the page shows a generic
    line. The Health Center is viewer-visible — a raw pymysql/requests
    error can carry a host, port, or path a viewer shouldn't see."""
    logger.warning(f"health check {check_id}: {exc}")


def _fetch_dhcp4_config(server) -> dict | None:
    try:
        r = __kea.kea_command("config-get", server=server)
        if r.get("result") == 0:
            return (r.get("arguments") or {}).get("Dhcp4", {})
    except Exception as e:
        logger.warning(f"health: config-get failed: {e}")
    return None


def _fetch_dhcp6_config(server) -> dict | None:
    """(Q281) `_fetch_dhcp4_config` for kea-dhcp6: the `Dhcp6` section of its `config-get`, None when it could not be read (never an empty map, which would read as "updates off")."""
    try:
        from jen.services import kea6 as _kea6

        r = _kea6.kea6_command("config-get", server=server)
        if r.get("result") == 0:
            section = (r.get("arguments") or {}).get("Dhcp6")
            return section if isinstance(section, dict) else None
    except Exception as e:
        logger.warning(f"health: kea-dhcp6 config-get failed: {e}")
    return None


def _ipv6_on() -> bool:
    from jen.services import kea6 as _kea6

    return _kea6.is_ipv6_enabled()


def _build_ctx(ctx: dict | None) -> dict:
    ctx = dict(ctx or {})
    ctx.setdefault("subnet_filter", lambda _sid: True)
    # False for a subnet-restricted caller: fleet-wide summaries (which cannot be
    # filtered per subnet) are then skipped rather than shown.
    ctx.setdefault("unrestricted", True)
    # Q248 (V28): False for a viewer's page - a check then names no page that only an admin may open (`Check.link`). A caller that does not say is an admin's or a key's.
    ctx.setdefault("admin", True)
    if "server_status" not in ctx:
        try:
            ctx["server_status"] = __kea.get_all_server_status()
        except Exception as e:
            logger.warning(f"health: get_all_server_status failed: {e}")
            ctx["server_status"] = []
    if "active_server" not in ctx:
        try:
            ctx["active_server"] = __kea.get_active_kea_server()
        except Exception:
            ctx["active_server"] = None
    if "dhcp4_config" not in ctx:
        ctx["dhcp4_config"] = _fetch_dhcp4_config(ctx["active_server"])
    # (Q281) while IPv6 is on, kea-dhcp6's own config is read ONCE beside dhcp4's (the active server's, as dhcp4's is); with IPv6 off nothing is read and the key is absent.
    # A caller that asks no kea-dhcp6 (`probe_kea6` False, the dashboard's Needs attention data) is not made to wait for one: the key stays absent and its checks keep their IPv4 answer.
    if "dhcp6_config" not in ctx and ctx.get("probe_kea6", True) and _ipv6_on():
        # (Q288, LS) from the server kea-dhcp6 says is serving, which need not be kea-dhcp4's
        ctx["active_server6"] = __kea.get_active_kea6_server()
        ctx["dhcp6_config"] = _fetch_dhcp6_config(ctx["active_server6"])
    return ctx


def _ha_configured() -> bool:
    return len(extensions.KEA_SERVERS) > 1 and bool(extensions.cfg.get("kea", "ha_mode", fallback=""))


def _server_name(server: dict) -> str:
    return server.get("name") or f"Kea Server {server.get('id', '?')}"


# ── kea group ──────────────────────────────────────────────────────────────


def _kea_reachable(ctx) -> Check:
    c = Check("kea_reachable", "Kea servers reachable", "kea", fix_url="/servers")
    statuses = ctx["server_status"]
    if not statuses:
        c.status, c.detail = "fail", "no server status available (Kea unreachable?)"
        return c
    down = [_server_name(s["server"]) for s in statuses if not s.get("up")]
    total = len(statuses)
    if not down:
        c.status, c.detail = "ok", f"{total}/{total} reachable"
    elif len(down) == total:
        c.status, c.detail = "fail", "no Kea server is reachable"
    else:
        c.status, c.detail = "fail", f"{', '.join(down)} not reachable"
    return c


def _kea6_reachable(ctx) -> Check:
    """(Q278) Is kea-dhcp6 answering, on every server that has an address for it. Health is on demand, so this probes (the dashboard and the
    alert loop read the same answer from `kea6.cached_kea6_health`). (Q279) While IPv6 is off there is NO row: an IPv4-only install's Health
    page is the one it had. A caller that passes `probe_kea6` False (the dashboard's Needs attention data) is answered from what the alert
    loop last learned and asks no daemon: a kea-dhcp6 that hangs costs a Health page its twenty seconds (the answer and the drift check) and the Needs attention data
    nothing (Q280: the drift check of that run leaves its IPv6 half out)."""
    from jen.services import kea6 as _kea6

    if not _kea6.is_ipv6_enabled():
        return None
    c = Check("kea6_reachable", "kea-dhcp6 reachable", "kea", fix_url="/servers")
    ask = _kea6.probe_kea6_health if ctx.get("probe_kea6", True) else _kea6.cached_kea6_health
    down, up, unknown = [], [], 0
    for server in extensions.KEA_SERVERS:
        found = ask(server)
        if (
            found["configured"] is None
        ):  # the remembered answer: nothing has probed this server yet, or its answer is too old
            unknown += 1
            continue
        if not found["configured"]:
            continue
        name = _server_name(server)
        if found["up"]:
            up.append(f"{name}: {found['version'] or 'answering'}")
        else:
            # Kea's text names the address Jen asked ("Cannot connect to Kea API at ..."): an administrator reads it, a viewer does not (Q204 LEAK-001)
            said = f" ({found['text'] or 'no answer'})" if ctx.get("admin", True) else ""
            down.append(f"{name}: not answering{said}")
    if not down and not up:
        c.status = "skip"
        c.detail = "Not checked yet." if unknown else "No Kea server has a kea-dhcp6 address (Settings, Kea)."
        return c
    c.status = "fail" if down else "ok"
    c.detail = "; ".join(down + up)
    return c


def _kea_version_supported(ctx) -> Check:
    c = Check("kea_version_supported", "Kea version supported", "kea", fix_url="/settings/kea")
    direct = extensions.KEA_CONNECTION_MODE == "direct"
    worst = "ok"
    notes = []
    seen_version = False
    for s in ctx["server_status"]:
        if not s.get("up"):
            continue
        v = __kea.parse_kea_version(s.get("version", ""))
        if v is None:
            continue
        seen_version = True
        name = _server_name(s["server"])
        if direct:
            if v < (2, 7, 2):
                worst = _worse(worst, "fail")
                notes.append(f"{name} is {_vstr(v)} — direct control sockets need Kea 2.7.2+")
        elif v >= (3, 2, 0):
            worst = _worse(worst, "fail")
            notes.append(f"{name} is {_vstr(v)} — the Control Agent is removed; switch to direct mode")
        elif v >= (3, 0, 0):
            worst = _worse(worst, "warn")
            notes.append(f"{name} is {_vstr(v)} — the Control Agent is deprecated; switch to direct mode")
        elif v < (2, 0, 0):
            worst = _worse(worst, "warn")
            notes.append(f"{name} is {_vstr(v)} — older than any supported Kea")
    if not seen_version:
        c.status, c.detail = "skip", "no reachable server reported a version"
        return c
    c.status = worst
    c.detail = "; ".join(notes) if notes else "all reachable servers on a supported Kea"
    return c


def _capabilities(ctx) -> Check:
    """v5.64.0 (Q83) — what each server can do, from jen.services.capabilities
    (built from the status rows this run already fetched: no extra Kea call).
    Informational: it never warns or fails on its own — an unreachable
    server is `kea_reachable`'s to report, a missing helper the helper
    row's. It never touches the capability cache: a run is triggered by any
    viewer (the page, its 60 s auto-refresh, the JSON twin, the API), and letting
    that drop the cache let one viewer defeat it for every page. The cache is
    invalidated from the admin Refresh button (routes/health.py) and when
    Jen's configuration is saved (config.AppConfig.apply)."""
    c = Check("capabilities", "Server capabilities", "kea", fix_url="/servers")
    statuses = ctx["server_status"]
    if not statuses:
        c.status, c.detail = "skip", "no server status available"
        return c
    active_id = (ctx.get("active_server") or {}).get("id")
    active6_id = (ctx.get("active_server6") or ctx.get("active_server") or {}).get("id")
    parts = []
    for s in statuses:
        is_active = active_id is not None and (s.get("server") or {}).get("id") == active_id
        caps = __caps.from_status(
            s,
            dhcp4_cfg=ctx.get("dhcp4_config") if is_active else None,
            **(
                {"dhcp6_cfg": ctx["dhcp6_config"]}
                if active6_id is not None
                and (s.get("server") or {}).get("id") == active6_id
                and isinstance(ctx.get("dhcp6_config"), dict)
                else {}
            ),
        )
        rows = caps.as_rows()
        on = [label for _n, label, is_on in rows if is_on]
        off = [label for _n, label, is_on in rows if not is_on]
        parts.append(f"{_server_name(s['server'])} — on: {', '.join(on) or 'none'} · off: {', '.join(off) or 'none'}")
    c.status, c.detail = "ok", "; ".join(parts)
    return c


def _ha_status_of(ctx, server):
    """(Q283, F2) `kea_ha.ha_status` of one server, asked once for a Health run: `kea_ha_state` and `kea_pair` both read it and `kea_pair`'s "one `status-get` a server" stays true."""
    from jen.services import kea_ha

    cache = ctx.setdefault("_ha_status", {})
    if server.get("id") not in cache:
        cache[server.get("id")] = kea_ha.ha_status(server)
    return cache[server.get("id")]


def _state_beside_its_partner(name, state, alone) -> str:
    """(Q284, GC) A state as a Health row says it: the state, or `<state> (partner unavailable): <who is answered>` for a steady state whose partner does
    not answer (`alone` is `kea_ha.reading`'s answer for it, None for a pair in touch). `name` is who the sentence is about."""
    from jen.services import kea_ha

    if not alone:
        return state
    said = kea_ha.answering_sentence(alone.get("answering") or "", name)
    return state + kea_ha.PARTNER_UNAVAILABLE_SUFFIX + (f": {said}" if said else "")


def _no_working_backup(states, alone, daemon) -> str:
    """(Q285; the pass on Q284, HM) "" when the pair has a working backup (`kea_ha.pair_works`), else the sentence a Health row says. Every server here
    names a state it rests in or none at all, so what is left is a pair whose resting states are `passive-backup` and `backup` with a member that named
    no state: Kea says nothing of the partner in that mode, and the member that does not answer is the one sign. `states` is `(server, state)` for every
    member; `daemon` is "" or "kea-dhcp6 on "."""
    from jen.services import kea_ha

    if kea_ha.pair_works((st, srv.get("id") in alone) for srv, st in states):
        return ""
    silent = [f"{daemon}{_server_name(srv)}" for srv, st in states if not st]
    said = ", ".join(sorted({st for _srv, st in states if st}))
    if silent:
        return f"{', '.join(silent)} named no HA state beside {said}: no server is a working backup"
    return f"{said}: no server is a working backup"


def _kea_ha_state(ctx) -> Check:
    from jen.services import kea_ha

    c = Check("kea_ha_state", "HA state healthy", "kea", fix_url="/servers")
    if not _ha_configured():
        c.status, c.detail = "skip", "not an HA deployment"
        return c
    states = [(s["server"], s.get("ha_state")) for s in ctx["server_status"]]
    reported = [st for _srv, st in states if st]
    if not reported:
        c.status, c.detail = "warn", "no server has reported an HA state yet"
        return c
    if any(st == "terminated" for st in reported):
        bad = [_server_name(srv) for srv, st in states if st == "terminated"]
        c.status, c.detail = "fail", f"{', '.join(bad)} in 'terminated' — HA has stopped"
        return c
    # (Q283, F2) a steady state beside a partner that does not answer is not healthy: `kea_ha.partner_unreachable` of the server's `status-get` (asked only for a steady state, once a run: `_ha_status_of`)
    # (Q284, FI) a `status-get` nobody answered is not "the partner answers": `kea_ha.reading` then says what the alert loop last learned
    # (Q284, GC) and the row says WHO is answered, from the server's own `scopes`: a standby without its primary answers nobody
    alone = {
        srv.get("id"): kea_ha.reading(srv, "dhcp4", _ha_status_of(ctx, srv))
        for srv, st in states
        if st in kea_ha.PARTNER_ASKED_STATES
    }
    alone = {sid: r for sid, r in alone.items() if r["unreachable"]}
    unhealthy = [
        (srv, _state_beside_its_partner(_server_name(srv), st, alone.get(srv.get("id"))))
        for srv, st in states
        if st and not kea_ha.healthy(st, srv.get("id") in alone)
    ]
    if unhealthy:
        c.status = "warn"
        c.detail = "; ".join(f"{_server_name(srv)}: {st}" for srv, st in unhealthy)
        return c
    no_backup = _no_working_backup(states, alone, "")
    if no_backup:
        c.status, c.detail = "warn", no_backup
        return c
    c.status, c.detail = "ok", f"{', '.join(sorted(set(reported)))}"
    return c


def _kea6_ha_state(ctx) -> Check | None:
    """(Q282) `kea_ha_state` for kea-dhcp6: each server's kea-dhcp6 HA state, as the status rows say it (`ha6_state`, from `ha-heartbeat` of service dhcp6,
    asked only of a server whose kea-dhcp6 answered, with IPv6 on and more than one server). While IPv6 is off there is NO row (None). Nothing here is
    asked of a daemon. A kea-dhcp6 that runs no HA hook, or that no server answered for, is not an HA member: `skip`. The kea-dhcp4 check's rules,
    with kea-dhcp6 named where a sentence names the daemon."""
    if not _ipv6_on():
        return None
    c = Check("kea6_ha_state", "kea-dhcp6 HA state healthy", "kea", fix_url="/servers")
    states = [(s["server"], s.get("ha6_state")) for s in ctx["server_status"]]
    reported = [st for _srv, st in states if st]
    if not reported:
        # (Q286, KK) with every kea-dhcp6 of a pair down nothing names a state: the stored record still says it was a member, for as long as it does
        from jen.services import alerts

        recorded = alerts.ha6_members_recorded() if len(states) > 1 else []
        was = [
            f"kea-dhcp6 on {_server_name(s['server'])}"
            for s in ctx["server_status"]
            # Kea's own word that it runs no HA hook (`ha6_member` False) ends it
            if s["server"].get("id") in recorded and s.get("ha6_member") is not False
        ]
        if was:
            c.status, c.detail = "warn", f"no server names a kea-dhcp6 HA state now; {', '.join(was)} was an HA member"
            return c
        c.status, c.detail = "skip", "kea-dhcp6 is not an HA member"
        return c
    if any(st == "terminated" for st in reported):
        bad = [f"kea-dhcp6 on {_server_name(srv)}" for srv, st in states if st == "terminated"]
        c.status, c.detail = "fail", f"{', '.join(bad)} in 'terminated' — HA has stopped"
        return c
    from jen.services import kea_ha

    # (Q283, F2) as `kea_ha_state` reads it; (Q284, GC) with who is answered, as the alert loop last learned it (`kea_ha.reading` sends nothing)
    alone = {
        s["server"].get("id"): kea_ha.reading(s["server"], "dhcp6")
        for s in ctx["server_status"]
        if s.get("ha6_partner_unreachable")
    }
    unhealthy = [
        (srv, _state_beside_its_partner(f"kea-dhcp6 on {_server_name(srv)}", st, alone.get(srv.get("id"))))
        for srv, st in states
        if st and not kea_ha.healthy(st, srv.get("id") in alone)
    ]
    if unhealthy:
        c.status = "warn"
        c.detail = "; ".join(f"kea-dhcp6 on {_server_name(srv)}: {st}" for srv, st in unhealthy)
        return c
    members = [(s["server"], s.get("ha6_state")) for s in ctx["server_status"] if s.get("ha6_member") is not False]
    no_backup = _no_working_backup(members, alone, "kea-dhcp6 on ")
    if no_backup:
        c.status, c.detail = "warn", no_backup
        return c
    c.status, c.detail = "ok", f"{', '.join(sorted(set(reported)))}"
    return c


def _kea_grouping(ctx) -> Check:
    """(Q288, LT) `kea_ha.unsupported_grouping` for Health, which said nothing while the Servers page did: asked of each server's kea-dhcp4 and, where the
    status rows say kea-dhcp6 is an HA member, of kea-dhcp6 (`config-get` of each). Skipped with one server or with no HA member."""
    from jen.services import kea_ha

    c = Check("kea_grouping", "Servers are one HA group", "kea", fix_url="/servers")
    servers = list(extensions.KEA_SERVERS)
    if len(servers) < 2:
        c.status, c.detail = "skip", "one Kea server"
        return c
    statuses = ctx.get("server_status") or []
    services = []
    if any(s.get("ha_state") for s in statuses):
        services.append("dhcp4")
    if any(s.get("ha6_member") for s in statuses):
        services.append("dhcp6")
    if not services:
        c.status, c.detail = "skip", "no server is an HA member"
        return c
    up = {s["server"].get("id") for s in statuses if s.get("up")}
    for service in services:
        maps = [kea_ha.config_map(server, service) for server in servers if server.get("id") in up]
        if kea_ha.unsupported_grouping(maps):
            c.status, c.detail = "warn", kea_ha.UNGROUPED_SENTENCE
            return c
    c.status, c.detail = "ok", "one group"
    return c


def _kea_pair(ctx) -> Check:
    """(Q269, plan R36) The pair as the servers themselves say it: each server's `status-get` `high-availability` part (one `status-get` a server; no other
    check asks it), and, where leases are read from Kea, each server's `stat-lease4-get`. Only where more than one server is configured. `warn` for
    everything it finds: a server that does not answer, a state that is not steady, both servers saying the other is down (each then answers DHCP
    from its own leases, so the list Jen shows is one server's), and assigned counts that differ by more than `kea_ha.COUNT_TOLERANCE`."""
    from jen.services import kea_ha

    c = Check("kea_pair", "Kea pair", "kea", fix_url="/servers")
    servers = list(extensions.KEA_SERVERS)
    if len(servers) < 2:
        c.status, c.detail = "skip", "one Kea server"
        return c
    up = {(s["server"].get("id")): bool(s.get("up")) for s in ctx.get("server_status") or []}
    problems: list[str] = []
    states: dict[str, str] = {}
    for server in servers:
        name = _server_name(server)
        if up and not up.get(server.get("id"), True):
            problems.append(f"{name} does not answer")
            continue
        ha = _ha_status_of(ctx, server)
        if ha is None:
            problems.append(f"{name} did not answer with an HA state (the HA hook may not be loaded)")
            continue
        states[name] = str(ha["local"].get("state") or "unknown")
        alone = kea_ha.reading(server, "dhcp4", ha)
        if alone["unreachable"]:
            # (Q284, GC) it said "is serving alone" for a standby that answers nobody: the server's own `scopes` says who is answered
            said = kea_ha.answering_sentence(alone["answering"], name)
            problems.append(f"{name}'s partner is unavailable" + (f": {said}" if said else ""))
    for name, state in states.items():
        # (Q284, D16) a passive-backup pair rests in `passive-backup` and `backup`: neither is a state on its way somewhere
        if state not in kea_ha.HEALTHY_STATES and state != "partner-down":
            problems.append(f"{name} is in {state}")
    down = [n for n, st in states.items() if st == "partner-down"]
    if len(down) > 1:
        problems.append(
            "every server that is in partner-down says the others are down and answers DHCP; the lease list Jen shows is one server's"
        )
    elif down:
        problems.append(f"{down[0]} is in partner-down: its partner is not answering the pair")
    counts_note = ""
    if __store.engine().leases == __store.API:
        per_server = {}
        for server in servers:
            name = _server_name(server)
            if name in states:
                counts = kea_ha.lease_counts(server)
                if counts is None:
                    problems.append(f"{name} did not answer stat-lease4-get")
                else:
                    per_server[name] = counts
        if len(per_server) > 1:
            for sid, row in kea_ha.count_differences(per_server)[:3]:
                shown = ", ".join(f"{n} {v}" for n, v in row.items())
                problems.append(
                    f"subnet {sid} holds different numbers of leases ({shown}); a gap of more than {kea_ha.COUNT_TOLERANCE} addresses or 1% is more than a few seconds of DHCP traffic can explain"
                )
            if not problems:
                counts_note = "; assigned counts agree"
    if problems:
        c.status, c.detail = "warn", "; ".join(problems)
        return c
    c.status = "ok"
    c.detail = ", ".join(f"{n}: {st}" for n, st in states.items()) + counts_note
    return c


# v5.67.0-beta.10 (Q122) — only what Jen actually sends. host_cmds carries reservation-add/-del (reservation
# add, edit, delete and the CSV import); no lease4-*/lease6-* command is sent anywhere in jen/ — the leases
# page reads Kea's database — so a missing libdhcp_lease_cmds.so used to FAIL this check for a dependency
# that does not exist. (Q265) That holds for an install that reads Kea's leases from Kea's database, which is every install made by the
# installer. One that is told its leases are not there (`[kea_db] leases = no`, by hand) reads them with `lease4-get*`
# (`jen/services/kea_store/api_engine.py`). (Q266) Which hooks an install needs is `kea_store.required_hooks()`: this check reads it, so
# an install that reads its leases from Kea is told when the lease commands are missing, and one that reads no reservations from a database
# is not told the reservation commands are. `_REQUIRED_HOOKS` is what that function answers on an install made on Kea's MySQL database
# (`tests/test_q266_store.py` holds the two equal there).
_REQUIRED_HOOKS = {
    "libdhcp_host_cmds.so": "reservation-add / reservation-del / reservation-get-page (reservations kept in a database: list, add, edit, delete, CSV import)",
}


def _kea_hooks(ctx) -> Check:
    c = Check("kea_hooks", "Kea hooks loaded", "kea", fix_url="/settings/kea")
    cfg = ctx["dhcp4_config"]
    if cfg is None:
        c.status, c.detail = "skip", "config-get unavailable"
        return c
    libs = cfg.get("hooks-libraries", []) or []
    loaded = {_basename(h.get("library", "")) for h in libs if isinstance(h, dict)}
    missing = []
    for lib, why in __store.required_hooks().items():
        if lib not in loaded:
            missing.append(f"{lib} ({why})")
    if _ha_configured() and "libdhcp_ha.so" not in loaded:
        missing.append("libdhcp_ha.so (HA is configured but the hook isn't loaded)")
    if missing:
        c.status = "fail"
        c.detail = "missing: " + "; ".join(missing) + f" — see {_ADMIN_GUIDE_HOOKS}"
        return c
    c.status, c.detail = "ok", f"{len(loaded)} hook librar{'y' if len(loaded) == 1 else 'ies'} loaded"
    return c


def _kea_store(ctx) -> Check:
    """(Q266) Where `jen.config` tells Jen to read Kea's leases and reservations, against what Kea itself says (`kea_store.facts`). It reads
    Kea's running configuration, which the context already holds, and changes nothing."""
    from jen.services.kea_store import facts as __facts

    c = Check("kea_store", "Where Kea keeps its data", "kea", fix_url="/settings/kea#kea-store")
    found = __facts.detect(ctx["dhcp4_config"])
    if found is None:
        c.status, c.detail = "skip", "config-get unavailable"
        return c
    info = __store.engine()
    wrong = __facts.mismatches(info, found)
    if wrong:
        c.status = "fail" if any(severity == "fail" for severity, _sentence in wrong) else "warn"
        c.detail = " ".join(sentence for _severity, sentence in wrong)
        return c
    leases = "Kea's database" if info.leases == __store.SQL else "Kea itself"
    c.status = "ok"
    c.detail = f"Leases are read from {leases}; Kea keeps them in {__facts.store_name(found.leases)}."
    return c


def _kea_time_sync(ctx) -> Check:
    c = Check("kea_time_sync", "Kea clock in sync", "kea")
    offset = None
    try:
        offset = __kea.server_clock_offset(ctx["active_server"])
    except Exception as e:
        logger.warning(f"health: clock offset failed: {e}")
    if offset is None:
        c.status, c.detail = "skip", "Kea did not send a Date header"
        return c
    secs = abs(offset)
    ahead = "ahead of" if offset > 0 else "behind"
    if secs > 300:
        c.status = "fail"
        c.detail = f"Kea clock is {secs:.0f}s {ahead} Jen — HA and lease timers assume synchronized clocks"
    elif secs > 30:
        c.status = "warn"
        c.detail = f"Kea clock is {secs:.0f}s {ahead} Jen"
    else:
        c.status, c.detail = "ok", f"within {secs:.0f}s"
    return c


def _debug_logging_left_on(ctx) -> Check:
    """v5.68.0-beta.3 (Q138) - investigation logging (DEBUG, debuglevel 55) is on for a bounded time and put back by Jen's own
    every-minute sweep. This row fails when a server's time is up and the sweep has not been able to restore it: a production DHCP
    server writing a packet dump per client until its disk fills. It reads Jen's index only (never SSH at render time); a server
    whose marker Jen has not seen is found by the sweep's ten-minute full scan and then shows here."""
    c = Check(
        "debug_logging_left_on",
        "No DEBUG logging left on",
        "kea",
        fix_url="/tools/trace",
        fix_hint="Turn investigation logging off from Trace or Servers.",
    )
    from jen.services import investigation_logging as __inv

    record = __inv._record()
    if record.get("unavailable"):
        # v5.68.0-beta.28 (Q164, item 4): the settings table could not be read at all - not an empty record, not a damaged one: unknown
        c.status = "fail"
        c.detail = (
            "Jen's settings could not be read (its database is unavailable); investigation logging and every change to a Kea's connection are refused "
            "until they can be - Jen cannot tell whether any Kea is at investigation DEBUG."
        )
        c.fix_hint = (
            "Restore Jen's own database (Health → Jen database); the next minute's scan reads the record again."
        )
        return c
    if record.get("damaged"):
        # v5.68.0-beta.24 (Q159, item 3): an unreadable index used to read as an empty one - "no server is at investigation logging" - while a Kea
        # might be running DEBUG 55. Fail closed. v5.68.0-beta.25 (Q160): and it says what the last rebuild attempt could not examine.
        status = __inv.recovery_status()
        if status["problems"]:
            tried = f"the last rebuild attempt at {status['at']} could not examine: " + "; ".join(status["problems"])
        elif status["at"]:
            tried = f"the last rebuild attempt at {status['at']} examined every server"
        else:
            tried = "the rebuild has not run yet"
        which = f" (the entry for server {', '.join(record['bad'])} is malformed)" if record.get("bad") else ""
        c.status = "fail"
        c.detail = (
            f"Jen's record of investigation logging (the `investigation_logging` setting) is unreadable{which}; {tried}. The scan reads every server's config "
            "and running Kea every minute until it can examine all of them, then rebuilds the record; the old value is kept in "
            "`investigation_logging.damaged`. Turning logging on or off is refused until then."
        )
        c.fix_hint = (
            "Fix whatever stops Jen reading the server named (SSH, or the Kea Control Agent); the next minute's scan retries. If no server can be examined "
            "(none has SSH), an admin with access to every subnet who has checked each Kea by hand presses the button on the Servers page. The old value is in "
            "the settings table."
        )
        return c
    entries = __inv.active()
    if not entries:
        c.status, c.detail = "ok", "no server is at investigation logging"
        return c
    orphaned = [e for e in entries if e["removed"]]
    damaged = [e for e in entries if e["marker_invalid"] and not e["removed"]]
    # (Q286, KD) a daemon running outside its unit is said in amber: Jen restarted nothing, and only a person can finish it
    outside = [e for e in entries if e["outside_unit"] and not e["removed"] and not e["marker_invalid"]]
    stuck = [
        e for e in entries if e["stuck"] and not e["removed"] and not e["marker_invalid"] and not e["outside_unit"]
    ]
    overdue = [
        e
        for e in entries
        if not e["removed"]
        and not e["marker_invalid"]
        and not e["outside_unit"]
        and (e["overdue"] or (e["error"] and e["remaining_s"] == 0))
    ]
    # v5.68.0-beta.30 (Q167): what the Kea HOST reports - an unresolved session Jen does not recognize (never overwritten), a restore it could not confirm from Kea's own log after
    # ten attempts, and a restoration timer that has stayed down for three sweeps (the first two only warn: Jen asks the helper to start it again every sweep)
    conflicted = [e for e in entries if e["host_conflict"] and not e["removed"]]
    needs_hand = [e for e in entries if e["host_needs_hand"] and not e["removed"]]
    timer_dead = [e for e in entries if e["timer_down"] >= 3 and not e["removed"]]
    if orphaned or damaged or stuck or overdue or conflicted or needs_hand or timer_dead:
        c.status = "fail"
        parts = [
            # v5.68.0-beta.13 (Q148): the marker lost its restore object; Jen changed nothing and will not guess
            f"the investigation-logging marker on {e['name']} is damaged — {__inv.by_hand_damaged(e)}"
            for e in damaged
        ]
        parts += [
            # v5.68.0-beta.9 (Q144): a server that was removed from Jen with its log level not restored - Jen cannot reach it, so a
            # person has to, and the row says how
            f"investigation logging may still be on on {e['name']} (removed from Jen) - restore it by hand: {__inv.by_hand(e)}"
            for e in orphaned
        ]
        parts += [__inv.hand_text(e) + (f" ({e['error'][:160]})" if e["error"] else "") for e in stuck + outside]
        parts += [
            f"{e['name']}: DEBUG logging should have ended at {e['until']} and has not been put back"
            + (f" ({e['error'][:160]})" if e["error"] else "")
            for e in overdue
            if e not in stuck
        ]
        parts += [f"{e['name']}: {__inv.conflict_sentence(e['host_conflict'])}" for e in conflicted]
        parts += [
            f"{e['name']}: the Kea host could not confirm its restore from Kea's own log after repeated attempts ({(e['host_error'] or 'see the host state file')[:160]}) - "
            f"on that host run `{__inv.HOST_COMMAND}` once the cause is fixed"
            for e in needs_hand
        ]
        parts += [
            f"{e['name']}: the Kea host's restoration timer has not been running for {e['timer_down']} sweeps and Jen could not start it again - "
            "`sudo systemctl enable --now jen-kea-investigation.timer` on that host"
            for e in timer_dead
        ]
        c.detail = "; ".join(parts)
        # (Q283) the row is one per Jen and an entry one per daemon: the hint names the logger of every daemon that has a failing entry (kea-dhcp4's alone, as ever,
        # when no kea-dhcp6 entry fails)
        failing = orphaned + damaged + stuck + overdue + conflicted + needs_hand + timer_dead
        units = " and ".join(
            unit
            for unit, service in (("kea-dhcp4", "dhcp4"), ("kea-dhcp6", "dhcp6"))
            if any(e.get("service", "dhcp4") == service for e in failing)
        )
        c.fix_hint = (
            f"The sweep retries every minute. If it keeps failing, turn logging off from Trace or Servers, or set the {units} logger's "
            "severity back by hand and remove its jen-investigation user-context."
        )
        return c
    unconfirmed = [e for e in entries if e["daemon"] in ("unknown", "other") and not e["not_loaded"]]
    not_loaded = [e for e in entries if e["not_loaded"]]
    c.status = "warn" if (unconfirmed or not_loaded or outside) else "ok"
    hosted = [e for e in entries if (e["host_error"] or e["timer_down"]) and not e["removed"]]
    if hosted:
        c.status = "warn"
    c.detail = "; ".join(
        __inv.hand_text(e)
        if e["outside_unit"]
        else f"{e['name']}: on until {e['until']}"
        # v5.68.0-beta.29 (Q165): the guarantee is the host's, and what the host last said went wrong is shown beside the entry
        + (
            " - the Kea host puts the logger back by itself then (within two minutes), whatever happens to Jen"
            if e["armed"]
            else ""
        )
        + (f" - {e['host_error'][:200]}" if e["host_error"] else "")
        + (
            f" - the Kea host's restoration timer is not running (sweep {e['timer_down']} of 3); Jen asks the helper to start it again every minute"
            if e["timer_down"]
            else ""
        )
        + (" (its marker's deadline was unreadable, so it was treated as due)" if e.get("deadline_malformed") else "")
        + (
            f" (Kea's running log level is unconfirmed since {e['observed_at'] or 'it was turned on'} - Jen looks again every minute)"
            if e in unconfirmed
            else ""
        )
        + (
            # fixup 4 (F6): the file carries investigation DEBUG and Kea was SEEN not running it - "on" would be a false report
            " (the config file carries investigation DEBUG but Kea is not running it - it has not been reloaded)"
            if e in not_loaded
            else ""
        )
        for e in entries
    )
    return c


_SWEEP_SSH_HINT = "Check that Jen can still reach the server over SSH (Settings → Kea → SSH) and that the Kea log path is set; the sweep retries every five minutes."
_SWEEP_ERROR_HINT = "The error above is what the sweep last got back from the Kea server; the connection and the log path are under Settings → Kea, and the sweep retries every five minutes."
# (Q250) the Kea logging card is drawn for a superadmin only, and the "Kea log path" field is on the SSH card: the sentence says who can choose a file and names
# the card each of the two is on, and the Fix link to the card is a superadmin's alone (`_problems_sweep`)
_SWEEP_MISSING_HINT = "A superadmin can choose a file under Settings → Kea → Kea logging, or set the Kea log path under Settings → Kea → SSH if Kea already writes one; the sweep retries every five minutes."
_SWEEP_MISSING_URL = "/settings/kea#kea-logging"  # (Q249) the card that changes where Kea writes its log


def _problems_sweep(ctx) -> Check:
    """v5.68.0-beta.17 (Q152) - the Problems inbox is only as good as the sweep that fills it, and that sweep's failures were a log
    line: a server whose log could not be read left the inbox quiet because it was blind, which looks exactly like a quiet network.
    The sweep now records, per SSH-configured server, its last successful read, its last error and how many reads in a row have
    failed (settings table, beside the watermark). This row fails when any server has missed six in a row (thirty minutes), and
    when the sweep itself has not run for that long; the next successful read turns it green. It reads Jen's own records, never SSH."""
    c = Check(
        "problems_sweep",
        "Problems inbox sweep",
        "kea",
        fix_url="/settings/kea",
        fix_hint=_SWEEP_SSH_HINT,
    )
    from jen.services import client_problems as __cp

    servers = [s for s in extensions.KEA_SERVERS or [] if s.get("ssh_host")]
    if not servers:
        c.status, c.detail = "skip", "no Kea server has SSH configured, so there is no log for the sweep to read"
        return c
    st = __cp.read_status(servers)
    now = __cp._now()
    swept = st["swept_at"]

    def fmt(t):
        return t.strftime("%Y-%m-%d %H:%M UTC") if t else "never"

    stale = swept is not None and (now - swept).total_seconds() > __cp.MISS_LIMIT * __cp.SWEEP_INTERVAL_S
    blind = [s for s in st["servers"] if s["misses"] >= __cp.MISS_LIMIT]
    if blind or stale:
        c.status = "fail"
        parts = []
        hints = []
        for s in blind:
            # v5.69.0-beta.6 (Q175): what the last error MEANS decides the sentence and the hint. "missing" is the host answering that the file is not there - the SSH sentence
            # sent an admin to check a connection that had just worked (a host whose logger writes to stdout was blind for 1447 sweeps under it)
            if s["last_error"] == "missing":
                # "-" is a sweep that had no file to try; "" is a row written before the path was recorded (the next sweep records it)
                tried = s.get("last_path") or ""
                if tried == "-":
                    lead = f"{s['name']}: Jen has no log file it may read (the configured path is not a *.log under /var/log)"
                elif tried:
                    lead = f"{s['name']}: {tried} is not on {s['name']} - kea-dhcp4 logs to stdout, the system journal or a file Jen may not read"
                else:
                    lead = f"{s['name']}: its log file is not on {s['name']} - kea-dhcp4 logs to stdout, the system journal or a file Jen may not read"
                parts.append(
                    lead
                    + f"; a superadmin can choose a file under Settings → Kea → Kea logging, or set the Kea log path under Settings → Kea → SSH if Kea already writes one ({s['misses']} sweeps without a read, last read {fmt(s['last_read'])})"
                )
                hints.append(_SWEEP_MISSING_HINT)
                # (Q250) the card is a superadmin's: an admin and a viewer keep the sentence and the hint and get no Fix link to a page without the card
                c.fix_url = _SWEEP_MISSING_URL if _caller_role(ctx) == "superadmin" else ""
            else:
                parts.append(
                    f"{s['name']}: its log has not been read for {s['misses']} sweeps (last read {fmt(s['last_read'])}"
                    + (f"; last error: {s['last_error']}" if s["last_error"] else "")
                    + ")"
                )
                # an SSH failure or a host with no helper keeps today's sentence; any other error shows its own text and no guess about the connection
                hints.append(
                    _SWEEP_SSH_HINT
                    if s["last_error"] in ("", "no-helper", "transport", "no-ssh")
                    else _SWEEP_ERROR_HINT
                )
        if stale:
            parts.append(f"the sweep itself last ran at {fmt(swept)} and should run every five minutes")
        c.detail = "; ".join(parts)
        c.fix_hint = " ".join(dict.fromkeys(h for h in hints if h)) or c.fix_hint
        return c
    if swept is None:
        # v5.68.0-beta.19 (Q154): "has not run yet" was a skip with no age limit - a scheduler that never started left it skipped forever.
        # It is a grace period of MISS_LIMIT sweeps after the workers started, then a failure.
        from datetime import timedelta as _td

        from jen.services import background as _bg

        started = _bg.STARTED_AT
        if started is not None:
            started_naive = started.astimezone(timezone.utc).replace(tzinfo=None) if started.tzinfo else started
            if now - started_naive > _td(seconds=__cp.MISS_LIMIT * __cp.SWEEP_INTERVAL_S):
                c.status = "fail"
                c.detail = (
                    f"the sweep has never run, {int((now - started_naive).total_seconds() // 60)} minutes after Jen started "
                    "(it runs every five minutes) - the scheduler is not running it"
                )
                return c
        c.status, c.detail = "skip", "the sweep has not run yet (it runs every five minutes)"
        return c
    if st.get("dropped"):
        # v5.68.0-beta.21 (Q156): the inbox records at most MAX_NEW_KEYS_PER_SWEEP new keys per server per sweep; the rest were counted, not kept
        c.status = "warn"
        c.detail = (
            f"{st['dropped']} problem keys dropped last sweep (the cap is {__cp.MAX_NEW_KEYS_PER_SWEEP} new keys per server per sweep) - "
            "a NAK storm? Existing keys kept updating; last ran " + fmt(swept)
        )
        return c
    assumed6 = [s for s in st["servers"] if s.get("clock6_assumed")]
    if assumed6 and __cp._ipv6_on():
        # (Q284, T4) a DHCPv6 problem was dated with no measured clock offset: on a host west of UTC it reads hours old and its alert is never sent,
        # and the hover on the Problems page was the only place that said "assumed UTC"
        c.status = "warn"
        c.detail = "; ".join(f"{s['name']}: {__cp.CLOCK6_ASSUMED}" for s in assumed6) + "; last ran " + fmt(swept)
        c.fix_url = "/problems"
        c.fix_hint = "Nothing to change in Jen: the offset is measured at the first sweep after kea-dhcp6 logs a lease it gives. A Kea host on UTC is read right meanwhile."
        return c
    c.status = "ok"
    c.detail = f"last ran {fmt(swept)}; " + "; ".join(
        f"{s['name']}: last read {fmt(s['last_read'])}" + (f" ({s['misses']} missed)" if s["misses"] else "")
        for s in st["servers"]
    )
    return c


def _kea_config_drift(ctx) -> Check:
    c = Check("kea_config_drift", "Subnet map matches Kea", "kea", fix_url="/servers")
    if not ctx.get(
        "unrestricted", True
    ):  # Q204 (RBAC-005): the subnets themselves are scoped; this check names them over the whole config
        c.status, c.detail = "skip", "fleet-wide summary is for unrestricted accounts"
        return c
    try:
        from jen.services.config_drift import check_config_drift

        issues = check_config_drift(include_v6=ctx.get("probe_kea6", True))
    except Exception as e:
        _log_err("kea_config_drift", e)
        c.status, c.detail = "fail", CHECK_ERRORED_DETAIL
        return c
    if not issues:
        c.status, c.detail = "ok", "Jen's subnet map agrees with Kea's live config"
        return c
    c.status = "warn"
    first = issues[0].get("message", "")
    c.detail = f"{_plural(len(issues), 'issue')}: {first}" if len(issues) > 1 else first
    return c


def _kea_write_gate(ctx) -> Check:
    """Q219 BI5 b (AD-Q1): is any Live API server's write gate closed? A change to it will stop, and nothing on this page said so: the card, the Servers badge and the bundle read the gate, and Health did not.
    `warn` names each server and the gate's sentence BY THE READER'S ROLE (`transport_why_for`: a superadmin reads the gate's own words, an admin or a viewer reads the mode's sentence and that a superadmin
    has to read the card); `ok` only when every Live API server's gate is open (or none is on Live API)."""
    from flask import has_request_context
    from flask_login import current_user

    from jen.services import capabilities as _caps
    from jen.services import kea_changeset as _cs

    c = Check("kea_write_gate", "Live API changes are open", "kea", fix_url="/settings/kea")
    if not ctx.get("unrestricted", True):
        c.status, c.detail = "skip", "fleet-wide summary is for unrestricted accounts"
        return c
    superadmin = bool(has_request_context() and getattr(current_user, "is_superadmin", False))
    on_api, held = 0, []
    for s in extensions.KEA_SERVERS or []:
        if _cs._transport(s, "dhcp4") != "api":
            continue
        on_api += 1
        caps = _caps.write_gate_for(s)
        if caps.transport_blocked:
            held.append(f"{_server_name(s)}: {caps.transport_why_for(superadmin)}")
    if not on_api:
        c.status, c.detail = "skip", "no server is on Live API"
    elif held:
        c.status, c.detail = "warn", "; ".join(held)
    else:
        c.status, c.detail = (
            "ok",
            f"{_plural(on_api, 'Live API server')}: every gate was open at each server's last check; the file on the host is proved again before every change",
        )
    return c


def _kea6_write_gate(ctx) -> Check | None:
    """(Q282, T6) `kea_write_gate` for kea-dhcp6, which has its own write mode and its own gate: is the gate closed on any server whose kea-dhcp6 is on Live API? While IPv6 is off there is NO row (an IPv4-only
    install's Health page is the one it had), and a server with no kea-dhcp6 address is not asked. `warn` names each such server and the gate's sentence by the reader's role, as the kea-dhcp4 row does; `skip` when no
    kea-dhcp6 is on Live API (a server whose kea-dhcp6 is on the file path has no gate)."""
    from flask import has_request_context
    from flask_login import current_user

    from jen.services import capabilities as _caps
    from jen.services import kea6 as _kea6

    if not _kea6.is_ipv6_enabled():
        return None
    c = Check("kea6_write_gate", "kea-dhcp6 Live API changes are open", "kea", fix_url="/settings/kea")
    if not ctx.get("unrestricted", True):
        c.status, c.detail = "skip", "fleet-wide summary is for unrestricted accounts"
        return c
    superadmin = bool(has_request_context() and getattr(current_user, "is_superadmin", False))
    on_api, held = 0, []
    for s in extensions.KEA_SERVERS or []:
        caps = _caps.write_gate_for6(s)
        if caps is None or caps.config_transport != "api":
            continue
        on_api += 1
        if caps.transport_blocked:
            held.append(f"{_server_name(s)}: {caps.transport_why_for(superadmin, 'dhcp6')}")
    if not on_api:
        c.status, c.detail = "skip", "no server has kea-dhcp6 on Live API"
    elif held:
        c.status, c.detail = "warn", "; ".join(held)
    else:
        c.status, c.detail = (
            "ok",
            f"{_plural(on_api, 'kea-dhcp6 on Live API')}: every gate was open at each server's last check; the file on the host is proved again before every change",
        )
    return c


def _kea_subnets_declared(ctx) -> Check:
    # v5.15.0 — via kea_config_view so a subnet nested in a shared-network
    # is seen too (before, it was flagged as orphaned).
    from jen.services.kea_config_view import iter_subnet4

    c = Check("kea_subnets_declared", "Every Kea subnet is named", "kea", fix_url="/settings/kea")
    if not ctx.get(
        "unrestricted", True
    ):  # Q204 (RBAC-005): the subnets themselves are scoped; this check names them over the whole config
        c.status, c.detail = "skip", "fleet-wide summary is for unrestricted accounts"
        return c
    cfg = ctx["dhcp4_config"]
    if cfg is None:
        c.status, c.detail = "skip", "config-get unavailable"
        return c
    kea_ids = {s.get("id") for s, _sn in iter_subnet4(cfg) if s.get("id") is not None}
    jen_ids = set(extensions.SUBNET_MAP.keys())
    undeclared = sorted(kea_ids - jen_ids)
    orphaned = sorted(jen_ids - kea_ids)
    parts = []
    if undeclared:
        parts.append(
            f"Kea subnet {'id' if len(undeclared) == 1 else 'ids'} {', '.join(map(str, undeclared))} {'has' if len(undeclared) == 1 else 'have'} no name in Jen — declare {'it' if len(undeclared) == 1 else 'them'} in Settings → Kea"
        )
    if orphaned:
        parts.append(
            f"Jen names subnet {'id' if len(orphaned) == 1 else 'ids'} {', '.join(map(str, orphaned))} that Kea's live config no longer has"
        )
    if parts:
        c.status, c.detail = "warn", "; ".join(parts)
    else:
        c.status, c.detail = "ok", f"{_plural(len(kea_ids), 'subnet')}, all named"
    return c


#: (Q269, BR18) what Health and the Doctor page say when the reservation checks did not run
DOCTOR_RESERVATIONS_UNREAD = "reservations could not be read, so the reservation checks did not run"


def _doctor_hosts() -> list[dict] | None:
    """Every reservation row config_doctor's checks need — id/identifier/
    address only, one SELECT, no per-subnet filtering (the pure checks
    just ignore a subnet_id that isn't in the config). (Q269, BR18) None
    when they could not be read: "could not be read" is not "none", and the
    caller says so and runs the checks that need no reservation."""
    try:
        __store.require_config_rows()
        with __store.statements(beside_leases=True) as db, db.cursor() as cur:
            cur.health_doctor_hosts_1()
            return cur.fetchall()
    except Exception as e:
        _log_err("config_doctor", e)
        return None


def _doctor_ha_configs() -> dict | None:
    """{server_id: kea_ha.ha_config() result} for every configured
    server, only when HA is actually set up — same shape and same
    per-server config-get servers.py's own _ha_configs_for_all() does,
    kept separate since routes shouldn't be imported from here."""
    if not _ha_configured():
        return None
    from jen.services import kea_ha

    out = {}
    for s in extensions.KEA_SERVERS:
        try:
            r = __kea.kea_command("config-get", server=s)
            dhcp4 = (r.get("arguments") or {}).get("Dhcp4", {}) if r.get("result") == 0 else None
            out[s["id"]] = kea_ha.ha_config(dhcp4) if dhcp4 is not None else None
        except Exception as e:
            _log_err("config_doctor", e)
            out[s["id"]] = None
    return out


def _config_doctor(ctx) -> Check:
    from jen.services import config_doctor

    c = Check("config_doctor", "Configuration Doctor", "kea", fix_url="/tools/doctor")
    if not ctx.get(
        "unrestricted", True
    ):  # Q204 (RBAC-005): the subnets themselves are scoped; this check names them over the whole config
        c.status, c.detail = "skip", "fleet-wide summary is for unrestricted accounts"
        return c
    cfg = ctx["dhcp4_config"]
    if cfg is None:
        c.status, c.detail = "skip", "config-get unavailable"
        return c

    hosts = _doctor_hosts()
    extra6 = (
        {"dhcp6_cfg": ctx["dhcp6_config"]} if isinstance(ctx.get("dhcp6_config"), dict) else {}
    )  # (Q281) only while IPv6 is on and read
    findings = config_doctor.diagnose(
        cfg, hosts, ha_configs=_doctor_ha_configs(), reservations_read=hosts is not None, **extra6
    )
    if hosts is None:
        # (Q269, BR18) the findings that need no reservation still show; the result is never better than a warning
        if not findings:
            c.status, c.detail = "warn", DOCTOR_RESERVATIONS_UNREAD
            return c
        fails = [f for f in findings if f["severity"] == "fail"]
        first = fails[0] if fails else findings[0]
        c.status = "fail" if fails else "warn"
        c.detail = (
            f"{DOCTOR_RESERVATIONS_UNREAD}. {first['title']}: {first['detail']} — {_plural(len(findings), 'finding')}"
        )
        if ctx.get("admin", True):
            c.link, c.link_label = "/tools/doctor", "Open Doctor"
        return c
    if not findings:
        c.status, c.detail = "ok", "no findings"
        return c

    fails = [f for f in findings if f["severity"] == "fail"]
    warns = [f for f in findings if f["severity"] == "warn"]
    infos = [f for f in findings if f["severity"] == "info"]
    if fails:
        c.status = "fail"
    elif warns:
        c.status = "warn"
    else:
        c.status = "ok"

    from jen.services.config_doctor import group_findings

    if c.status == "ok":
        kinds = len(group_findings(infos))
        c.detail = f"{_plural(len(infos), 'note')} of {_plural(kinds, 'kind')}"
    else:
        first = fails[0] if fails else warns[0]
        c.detail = f"{first['title']}: {first['detail']} — {_plural(len(findings), 'finding')}"
    if ctx.get("admin", True):  # Doctor is an admin's page: a viewer is not sent to a page that refuses them
        c.link, c.link_label = "/tools/doctor", "Open Doctor"
    return c


# (Q288, MU 7) a recovery note's category in words, for the row below: the code a note is stored under says nothing to the person reading Health
_RECOVERY_WORDS = {
    "remote-unknown": "Jen could not read the daemon's control sockets and could not put them back",
    "restored-restart-unverified": "the config file was put back and the daemon was not restarted on it",
    "restart-failed": "the previous config is back and the daemon did not restart on it",
    "tls-not-restored": "the control socket's certificate could not be put back",
    "tls-local-stale": "Jen's copy of the certificate may not be the one on the host",
    "restored-endpoint-unreachable": "after the put-back the endpoint did not answer as the right daemon",
    "probe-pending": "the new control socket has not answered yet",
    "aborted": "the recovery could not be applied",
    "tls-superseded": "it may still run a certificate from a CA Jen has replaced",
    "record-forgotten": "Jen's record of its certificate was forgotten",
    "config-api-unverified": "a configuration written over its API was not confirmed",
    "config-restart-failed": "Kea did not restart on a configuration Jen wrote, so it may be stopped",
    "rotation-pending": "a CA rotation has not finished recording it",
}


def _direct_socket_recovery(ctx) -> Check:
    """v5.69.0-beta.18 (Q187, AC3): a direct-socket operation that failed and whose recovery Jen could not PROVE (REMOTE-001) stays here, as it does on the Servers page, until a later
    operation on that server probes the endpoint or a superadmin acknowledges it. Read from Jen's own settings; the Kea host is not asked.

    (Q290, PZ) A change that still waits to be settled is read from `config_revisions.waiting_changes`, as the Updates line reads it: a dismissed notice does not settle anything, and a record that
    cannot be read is never "nothing waits"."""
    from jen.services import config_revisions, kea_changeset

    c = Check(
        "direct_socket_recovery",
        "Direct-socket changes are proved",
        "kea",
        fix_url="/servers",
        fix_hint="Check the daemon, then acknowledge on Servers.",
    )
    waits = config_revisions.waiting_changes()
    try:
        incidents = kea_changeset.recovery_incidents(strict=True)
        unsettled = kea_changeset.unsettled_changes(strict=True)  # (Q286, KV) what the Servers banner shows too
    except ValueError:
        unread = (
            "the note of unproved direct-socket recoveries could not be read, so Jen cannot say whether one is waiting"
        )
        if not waits:
            c.status, c.detail = "skip", unread
            return c
        if all(w["state"] == "unreadable" for w in waits):
            # neither the notes nor the record can be read, which is the database itself: unknown, as before (Q188), and never "nothing waits"
            c.status, c.detail = "skip", " ".join(config_revisions.waiting_sentences(waits)) + f" And {unread}."
            return c
        c.status, c.detail = "fail", " ".join(config_revisions.waiting_sentences(waits)) + f" And {unread}."
        return _on_the_card(ctx, c, waits)
    if unsettled:
        c.status = "fail"
        c.detail = "; ".join(
            f"a configuration change ({i.get('service')}) could not be proved or put back on {', '.join(i.get('needs_hands') or []) or 'a server'}"
            for i in unsettled[:4]
        )
        c.fix_hint = "See the banner on Servers."
        # what waits and no notice above says: a change whose notice was dismissed, a record that cannot be read, a server that is gone
        told = {
            (str(sid), "dhcp6" if i.get("service") == "dhcp6" else "dhcp4")
            for i in unsettled
            for sid in i.get("unproved_ids") or []
        }
        more = config_revisions.waiting_sentences(
            [w for w in waits if w["state"] != "waiting" or (str(w["server_id"]), w["service"]) not in told]
        )
        if more:
            c.detail += ". " + " ".join(more)
        return c
    if waits:
        c.status, c.detail = "fail", " ".join(config_revisions.waiting_sentences(waits))
    if not incidents:
        if waits:
            return _on_the_card(ctx, c, waits)
        c.status, c.detail = "ok", "no direct-socket change is waiting to be proved"
        return c
    stopped = {
        "remote-unknown",
        "restart-failed",
        "config-restart-failed",
        "tls-not-restored",
        "aborted",
        "restored-endpoint-unreachable",
    }  # the daemon may be stopped, or still carry the failed change
    words = "; ".join(
        f"{i.get('server_name') or 'server ' + str(i.get('server_id'))} ({i.get('service')}): "
        f"{_RECOVERY_WORDS.get(i.get('category'), 'a change to it could not be proved')}"
        for i in incidents[:4]
    ) + (f" - and {len(incidents) - 4} more" if len(incidents) > 4 else "")
    if waits:
        c.detail = f"{c.detail} {words}"
        return c
    c.status = "fail" if any(i.get("category") in stopped for i in incidents) else "warn"
    c.detail = words
    return c


def _on_the_card(ctx, c: Check, waits: list) -> Check:
    """(Q290, PZ) The way out for a change that waits and that no notice on Servers offers: its Write mode card, for a superadmin and a daemon that has one. Anyone else is told who settles it."""
    from jen.services import config_revisions

    superadmin = _caller_role(ctx) == "superadmin"
    waiting = [w for w in waits if w["state"] == "waiting"]
    if any(w["service"] == "dhcp6" and not w["card"] for w in waiting):
        c.detail += " " + config_revisions.NO_DHCP6_CARD
    if superadmin and any(w["card"] for w in waiting):
        c.fix_url, c.fix_hint = "/settings/kea", "Settle it on the server's Write mode card."
        return c
    c.fix_url, c.fix_hint = "", ""  # there is nothing to press on Servers for a record that waits
    if waiting and not superadmin:
        c.detail += " " + config_revisions.A_SUPERADMIN_SETTLES
    return c


def _endpoint_credentials(ctx) -> Check:
    """CRED-004 (v5.69.0-beta.11, Q180): does every endpoint Jen talks to have a credential it may use? The same `credentials.resolve` every consumer uses, read from Jen's own
    file (so it answers while Kea is down): an endpoint on a different host from the one whose password it would have inherited is sent nothing with that password, and
    the row says which and where to set its own."""
    from jen.services import config_doctor

    c = Check("endpoint_credentials", "Every endpoint has a credential", "kea", fix_url="/settings/kea")
    # Q182: the same row also carries the two states the resolver cannot act on - a credential-model marker with a value Jen does not know, and a Kea6 database written blank
    missing = [
        f
        for f in config_doctor.diagnose(None, jen_config=extensions.cfg)
        if f["id"] in ("endpoint-has-no-credential", "credential-model-invalid", "kea6-database-blank")
    ]
    # Q190 (AF2, CRED-005): a URL that carries a user name or password is legacy input - the row says where and what to do (names only, never the value)
    from jen.services.auth import urls_with_userinfo

    legacy = []
    for section, key in urls_with_userinfo(extensions.cfg) if extensions.cfg is not None else []:
        who = section
        if section == "ddns":
            legacy.append(
                f"the DNS provider's URL ({section} {key}) carries a user name or password; move them to the provider's user and token fields"
            )
            continue
        if section == "oidc":
            # (Q229, AO2) the issuer is an address too, and it has no user or password field to move anything to
            legacy.append(
                f"the single sign-on {'issuer' if key == 'issuer' else 'redirect URI'} ({section} {key}) carries a user name or password; "
                "save the single sign-on settings again without it"
            )
            continue
        if section.startswith("kea_server_") and is_whole(section[len("kea_server_") :]):
            who = next(
                (_server_name(s) for s in extensions.KEA_SERVERS if str(s.get("id")) == section[len("kea_server_") :]),
                section,
            )
        elif section == "kea":
            who = _server_name(extensions.KEA_SERVERS[0]) if extensions.KEA_SERVERS else "the primary Kea server"
        legacy.append(
            f"the API URL for {who} ({section} {key}) carries a user name; move it to the user and password fields"
        )
    if not missing and not legacy:
        c.status, c.detail = (
            "ok",
            "no endpoint has been refused a password: each uses its own, one shared with a daemon of its own host, or none on purpose",
        )
        return c
    c.status = "warn"
    notes = [f["detail"] for f in missing] + legacy
    c.detail = "; ".join(notes[:3]) + (f" - and {len(notes) - 3} more" if len(notes) > 3 else "")
    return c


def _packet_health(ctx) -> Check:
    """Q42 — is Kea processing DHCPv4 traffic cleanly? Reads recent
    `server_stats` snapshots (written by
    alerts.take_server_stats_snapshot alongside lease_history) and runs
    them through packet_health.deltas/rates/assess per server, taking the
    worst verdict across servers. Skips until at least one server has two
    snapshots — assess() needs a delta, not just a raw counter."""
    import json as _json

    from jen.services import packet_health

    c = Check("packet_health", "Packet health", "kea", fix_url="/servers")
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            cur.execute(
                "SELECT server_id, snapshot_time, stats FROM server_stats "
                "WHERE snapshot_time > DATE_SUB(NOW(), INTERVAL 90 MINUTE) "
                "ORDER BY server_id, snapshot_time"
            )
            rows = cur.fetchall()
    except Exception as e:
        _log_err("packet_health", e)
        c.status, c.detail = "fail", "could not read packet statistics — see server logs"
        return c

    by_server: dict[int, list[dict]] = {}
    for r in rows:
        stats = r["stats"]
        if isinstance(stats, str):
            stats = _json.loads(stats)
        by_server.setdefault(r["server_id"], []).append({"snapshot_time": r["snapshot_time"], "stats": stats})

    if not any(len(v) >= 2 for v in by_server.values()):
        c.status, c.detail = "skip", "fewer than two snapshots yet"
        return c

    server_names = {s["id"]: s["name"] for s in extensions.KEA_SERVERS}
    rank = {"fail": 3, "warn": 2, "ok": 1, "no_traffic": 0}
    worst = None
    notes = []
    for server_id, srv_rows in by_server.items():
        if len(srv_rows) < 2:
            continue
        a = packet_health.assess(packet_health.rates(packet_health.deltas(srv_rows), window_minutes=60))
        name = server_names.get(server_id, f"server {server_id}")
        if a["status"] in ("warn", "fail"):
            notes.append(f"{name}: {'; '.join(a['notes'])}")
        if worst is None or rank[a["status"]] > rank[worst]:
            worst = a["status"]

    if worst is None:
        c.status, c.detail = "skip", "fewer than two snapshots yet"
    elif worst == "no_traffic":
        c.status, c.detail = "ok", "no traffic on any server in the window (idle, or a hot-standby peer)"
    else:
        c.status = worst
        c.detail = "; ".join(notes) if notes else "clean — no drops, parse failures, NAKs, or allocation failures"
    return c


# ── capacity group ─────────────────────────────────────────────────────────


def _latest_lease_history() -> list[dict]:
    """One row per subnet — the newest snapshot for each. lease_history
    lives in jen_db (take_lease_snapshot writes it there)."""
    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute(
            """
            SELECT lh.subnet_id, lh.active_leases, lh.pool_used, lh.pool_size, lh.snapshot_time
            FROM lease_history lh
            INNER JOIN (
                SELECT subnet_id, MAX(snapshot_time) AS mx
                FROM lease_history GROUP BY subnet_id
            ) m ON m.subnet_id = lh.subnet_id AND m.mx = lh.snapshot_time
            """
        )
        return list(cur.fetchall())


def _pool_reading(row, threshold, exhaustion) -> tuple[float, int, str] | None:
    """One latest-snapshot row as `(percent used, addresses free, level)`, level "crit", "warn" or "" - or None when the row is not a reading. The one place the
    Health row and the dashboard's "Needs attention" card (Q248) judge a pool, so they cannot disagree."""
    size = row["pool_size"] or 0
    # v5.68.0-beta.19 (Q154): the leases INSIDE the pools. A snapshot with no pool_used (taken before migration 34, or while Kea's
    # config was unreadable) is not a reading - it used to be the whole subnet's active count, so a reservation outside the pool read as 110 %.
    if size <= 0 or row.get("pool_used") is None:
        return None
    used = row["pool_used"] or 0
    pct = 100.0 * used / size
    # v5.69.0-beta.3 (Q172): "near exhaustion" is the alert's own definition (DEF-002) - `pool_exhaustion_free` addresses or fewer left - not a third one (a flat 95 %,
    # which on a /24 pool of 20 addresses was "near" at one free address and on a /16 pool of 60,000 at three thousand)
    if size - used <= exhaustion:
        return pct, size - used, "crit"
    if pct >= threshold:
        return pct, size - used, "warn"
    return pct, size - used, ""


def pools_needing_attention(subnet_ids) -> list[dict]:
    """The pools of `subnet_ids` (the caller's own subnets - nothing is read out for any other id) that are near exhaustion or over the alert threshold, from the same
    latest snapshot and by the same rule as the Pool utilization check: `[{"subnet_id", "pct", "free", "level", "threshold"}]`, the exhausted ones first. Raises what
    the read raises; the caller decides what a failed read shows (Q248, the dashboard's "Needs attention" card)."""
    from jen.services.setting_bounds import bounded_setting

    threshold = bounded_setting("alert_threshold_pct")
    exhaustion = bounded_setting("pool_exhaustion_free")
    wanted = set(subnet_ids)
    out = []
    for r in _latest_lease_history():
        if r["subnet_id"] not in wanted:
            continue
        reading = _pool_reading(r, threshold, exhaustion)
        if reading is None or not reading[2]:
            continue
        pct, free, level = reading
        out.append({"subnet_id": r["subnet_id"], "pct": pct, "free": free, "level": level, "threshold": threshold})
    out.sort(key=lambda p: (p["level"] != "crit", -p["pct"], p["subnet_id"]))
    return out


def _pool_utilization(ctx) -> Check:
    c = Check("pool_utilization", "Pool utilization", "capacity", fix_url="/subnets")
    from jen.services.setting_bounds import bounded_setting

    threshold = bounded_setting("alert_threshold_pct")  # (Q226, AL9) the one bounded reader, as the alert loop's
    exhaustion = bounded_setting("pool_exhaustion_free")
    try:
        rows = _latest_lease_history()
    except Exception as e:
        _log_err("pool_utilization", e)
        c.status, c.detail = "fail", "could not read lease history — see server logs"
        return c
    rows = [r for r in rows if ctx["subnet_filter"](r["subnet_id"])]
    if not rows:
        c.status, c.detail = "skip", "first snapshot pending"
        return c
    warn, crit = [], []
    measured = 0
    for r in rows:
        reading = _pool_reading(r, threshold, exhaustion)
        if reading is None:
            continue
        measured += 1
        pct, _free, level = reading
        label = f"{_subnet_label(r['subnet_id'])} {pct:.0f}%"
        if level == "crit":
            crit.append(label)
        elif level == "warn":
            warn.append(label)
        if level:
            c.flagged_subnets.append(r["subnet_id"])
    if crit:
        c.status, c.detail = "fail", "near exhaustion: " + ", ".join(crit)
    elif warn:
        c.status, c.detail = "warn", f"over {threshold}%: " + ", ".join(warn)
    elif not measured:
        c.status, c.detail = "skip", "waiting for the first snapshot that records pool use (5.68.0-beta.19)"
    else:
        c.status, c.detail = "ok", f"{_plural(measured, 'subnet')} below {threshold}%"
    return c


def lease_history_window(days: int = __capacity.WINDOW_DAYS + 1) -> dict[int, list[dict]]:
    """subnet_id → rows (snapshot_time, active_leases, pool_used, pool_size) for the
    last `days` days, oldest first. One query for every subnet; the
    forecast (v5.36.0) wants a month of snapshots per subnet, which the
    newest-row reader above cannot give it. Shared with the API and the
    Reports page."""
    out: dict[int, list[dict]] = {}
    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute(
            """
            SELECT subnet_id, snapshot_time, active_leases, pool_used, pool_size
            FROM lease_history
            WHERE snapshot_time >= DATE_SUB(NOW(), INTERVAL %s DAY)
            ORDER BY snapshot_time ASC
            """,
            (int(days),),
        )
        for r in cur.fetchall():
            out.setdefault(int(r["subnet_id"]), []).append(r)
    return out


def _pool_exhaustion_forecast(ctx) -> Check:
    """v5.36.0 (Q35): where is each pool heading? Least squares on the
    last 30 days of daily peaks (jen/services/capacity.py). warn when a
    subnet reaches 90 % of its pool within 30 days, fail within 7; skip
    until any subnet has 7 days of snapshots."""
    c = Check("pool_exhaustion_forecast", "Pool exhaustion forecast", "capacity", fix_url="/reports")
    try:
        history = lease_history_window()
    except Exception as e:
        _log_err("pool_exhaustion_forecast", e)
        c.status, c.detail = "fail", "could not read lease history — see server logs"
        return c
    history = {sid: rows for sid, rows in history.items() if ctx["subnet_filter"](sid)}
    if not history:
        c.status, c.detail = "skip", "first snapshot pending"
        return c
    fits = {sid: __capacity.forecast(rows) for sid, rows in history.items()}
    fitted = {sid: f for sid, f in fits.items() if f["trend"] not in ("insufficient", "no-pool")}
    if not fitted:
        have = max((f["days"] for f in fits.values()), default=0)
        c.status, c.detail = "skip", f"needs {__capacity.MIN_DAYS} days of snapshots ({have} so far)"
        return c
    crit, warn = [], []
    for sid, f in fitted.items():
        d = f["days_to_90pct"]
        if d is None:
            continue
        label = f"{_subnet_label(sid)} 90% in ~{d}d ({f['date_90']})"
        if d <= __capacity.FAIL_DAYS:
            crit.append(label)
        elif d <= __capacity.WARN_DAYS:
            warn.append(label)
    if crit:
        c.status, c.detail = "fail", "exhaustion imminent: " + ", ".join(crit)
    elif warn:
        c.status, c.detail = "warn", "trending toward exhaustion: " + ", ".join(warn)
    else:
        rising = sum(1 for f in fitted.values() if f["trend"] == "rising")
        c.status = "ok"
        c.detail = f"{_plural(len(fitted), 'subnet')} forecast, none reach 90% within {__capacity.WARN_DAYS} days"
        if rising:
            c.detail += f" ({rising} rising)"
    return c


def _lease_snapshot_fresh(ctx) -> Check:
    c = Check("lease_snapshot_fresh", "Lease snapshots current", "capacity", fix_url="/settings/system")
    from jen.services.setting_bounds import bounded_setting

    interval = bounded_setting("snapshot_interval_minutes") * 60  # (Q226, AL9)
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            # (Q224, AJ10) `snapshot_time` is the database host's stamp (its DEFAULT): its age is measured by that same clock, in the query, never against Jen's
            cur.execute(
                "SELECT MAX(snapshot_time) AS mx, TIMESTAMPDIFF(SECOND, MAX(snapshot_time), NOW()) AS age_seconds FROM lease_history"
            )
            row = cur.fetchone()
    except Exception as e:
        _log_err("lease_snapshot_fresh", e)
        c.status, c.detail = "fail", "could not read lease history — see server logs"
        return c
    mx = row["mx"] if row else None
    if mx is None:
        c.status, c.detail = "skip", "no snapshot recorded yet"
        return c
    age = row.get("age_seconds")
    if not isinstance(age, (int, float)) or isinstance(age, bool) or age < 0:
        c.status, c.detail = (
            "warn",
            "the newest snapshot's age could not be measured (the database's clock stepped back?)",
        )
        return c
    age = float(age)
    if age > 2 * interval:
        c.status = "warn"
        c.detail = f"newest snapshot is {age / 60:.0f} min old (interval {interval // 60} min) — background worker not running?"
    else:
        c.status, c.detail = "ok", f"newest snapshot {age / 60:.0f} min ago"
    return c


# ── ddns group ─────────────────────────────────────────────────────────────


def _ddns_senders(ctx) -> list[str]:
    """(Q281) The daemons whose `dhcp-ddns.enable-updates` is on, as the page names them: `kea-dhcp4`, and `kea-dhcp6` when the context carries its config (IPv6 on and the
    read answered). A kea-dhcp6 whose config could not be read is no sender here: the three checks keep their IPv4 answer."""
    out = []
    if ((ctx["dhcp4_config"] or {}).get("dhcp-ddns") or {}).get("enable-updates"):
        out.append("kea-dhcp4")
    cfg6 = ctx.get("dhcp6_config")
    if isinstance(cfg6, dict) and (cfg6.get("dhcp-ddns") or {}).get("enable-updates"):
        out.append("kea-dhcp6")
    return out


def _ddns_updates_enabled(ctx) -> bool:
    return bool(_ddns_senders(ctx))


def _ddns_off_phrase(ctx) -> str:
    """(Q281) "dhcp4", or "dhcp4 and dhcp6" while the context carries kea-dhcp6's config: the daemons the "updates disabled" details speak of."""
    return "dhcp4 and dhcp6" if isinstance(ctx.get("dhcp6_config"), dict) else "dhcp4"


#: (Q282, EG) what the two D2 checks add to their detail when IPv6 is on and kea-dhcp6 could not be read: it may be the daemon that sends, and the check cannot say
DHCP6_UNREAD_TAIL = " kea-dhcp6 could not be read."


def _say_dhcp6_unread(ctx, c: Check) -> Check:
    """(Q282, EG) `c` with `DHCP6_UNREAD_TAIL` at the end of its detail when the context asked kea-dhcp6 (`dhcp6_config` is a key) and got no answer (None), and kea-dhcp4's
    own configuration was read. A context that never asked (IPv6 off, the dashboard's) says nothing."""
    if "dhcp6_config" in ctx and ctx["dhcp6_config"] is None and ctx.get("dhcp4_config") is not None:
        c.detail = c.detail.rstrip(".") + "." + DHCP6_UNREAD_TAIL
    return c


def _d2_reachable(ctx) -> Check:
    return _say_dhcp6_unread(ctx, _d2_reachable_core(ctx))


def _d2_reachable_core(ctx) -> Check:
    c = Check("d2_reachable", "kea-dhcp-ddns reachable", "ddns", fix_url="/ddns")
    if ctx["dhcp4_config"] is None:
        c.status, c.detail = "skip", "config-get unavailable"
        return c
    if not _ddns_updates_enabled(ctx):
        c.status, c.detail = "skip", f"DDNS updates disabled in {_ddns_off_phrase(ctx)}"
        return c
    if extensions.KEA_CONNECTION_MODE == "direct":
        c.status, c.detail = "skip", "direct mode needs a D2 control-socket URL ([d2] api_url — 5.22.0)"
        return c
    r = __kea.kea_command("version-get", service="d2", server=ctx["active_server"])
    if r.get("result") == 0:
        ver = __kea.parse_kea_version((r.get("arguments") or {}).get("extended", "") or r.get("text", ""))
        c.status, c.detail = "ok", f"D2 answered{' v' + _vstr(ver) if ver else ''}"
        if isinstance(ctx.get("dhcp6_config"), dict):  # (Q281) the detail names who sends
            c.detail += (
                f" ({' and '.join(_ddns_senders(ctx))} send{'s' if len(_ddns_senders(ctx)) == 1 else ''} updates)"
            )
    else:
        logger.warning(f"health check d2_reachable: {r.get('text', '')}")
        c.status, c.detail = "warn", "D2 did not answer version-get"
    return c


def _d2_errors(ctx) -> Check:
    return _say_dhcp6_unread(ctx, _d2_errors_core(ctx))


def _d2_errors_core(ctx) -> Check:
    c = Check("d2_errors", "kea-dhcp-ddns error counters", "ddns", fix_url="/ddns")
    if ctx["dhcp4_config"] is None or not _ddns_updates_enabled(ctx):
        c.status, c.detail = "skip", "DDNS updates disabled"
        return c
    if extensions.KEA_CONNECTION_MODE == "direct":
        c.status, c.detail = "skip", "direct mode needs a D2 control-socket URL ([d2] api_url — 5.22.0)"
        return c
    r = __kea.kea_command("statistic-get-all", service="d2", server=ctx["active_server"])
    if r.get("result") != 0:
        logger.warning(f"health check d2_errors: {r.get('text', '')}")
        c.status, c.detail = "skip", "D2 statistics unavailable"
        return c
    args = r.get("arguments") or {}
    ncr = _stat_value(args, "ncr-error")
    upd = _stat_value(args, "update-error")
    if ncr + upd > 0:
        c.status = "warn"
        c.detail = f"ncr-error={ncr}, update-error={upd} — DNS updates are failing"
    else:
        c.status, c.detail = "ok", "no NCR or update errors"
    if isinstance(
        ctx.get("dhcp6_config"), dict
    ):  # (Q281) D2's counters are one set for both daemons: the detail says who sends
        c.detail += f" ({' and '.join(_ddns_senders(ctx))} send{'s' if len(_ddns_senders(ctx)) == 1 else ''} updates)"
    return c


def _dns_reconcile(ctx) -> Check:
    """v5.47.0 (Q48) — never resolves anything itself (Health must stay
    cheap): reads the summary jen/routes/ddns.py::ddns_reconcile()
    cached in the dns_reconcile_last setting the last time someone ran
    the real reconcile page, same as pool_exhaustion_forecast reads a
    snapshot rather than recomputing live."""
    import json

    c = Check("dns_reconcile", "DNS/DHCP names match", "ddns", fix_url="/ddns/reconcile")
    if not ctx.get("unrestricted", True):
        c.status, c.detail = "skip", "fleet-wide summary is for unrestricted accounts"
        return c
    if ctx["dhcp4_config"] is None or not _ddns_updates_enabled(ctx):
        c.status, c.detail = "skip", "DDNS updates disabled"
        return c

    raw = __get_setting("dns_reconcile_last", "")
    if not raw:
        c.status, c.detail = "skip", "no reconcile run yet — see Network → DDNS → Reconcile"
        return c
    try:
        summary = json.loads(raw)
        total = int(summary.get("total", 0))
        verdicts = summary.get("verdicts") or {}
        ok = int(verdicts.get("ok", 0))
    except Exception as e:
        logger.warning(f"health check dns_reconcile: could not parse dns_reconcile_last: {e}")
        c.status, c.detail = "skip", "last reconcile summary unreadable"
        return c

    age_note = ""
    try:
        ts = datetime.fromisoformat(summary["ts"])
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        age_hours = (datetime.now(timezone.utc) - ts).total_seconds() / 3600
        age_note = f", last run {age_hours:.0f}h ago"
    except Exception:
        pass

    if total == 0:
        c.status, c.detail = "skip", f"last reconcile run had nothing to check{age_note}"
        return c
    # multiple-a is informational (several A records can be by design) and
    # lookup-failed is a resolver problem, not a mismatch — count neither.
    multiple = int(verdicts.get("multiple-a", 0))
    failed = int(verdicts.get("lookup-failed", 0))
    problems = total - ok - multiple - failed
    notes = ""
    if multiple:
        notes += f"; {multiple} with several A records — review"
    if failed:
        notes += f"; {_plural(failed, 'lookup')} could not be answered — check the resolver"
    if problems > 0:
        c.status, c.detail = "warn", f"{problems}/{_plural(total, 'name')} mismatched{notes}{age_note}"
    elif failed:
        c.status, c.detail = "warn", f"{_plural(total, 'name')} checked{notes}{age_note}"
    else:
        c.status, c.detail = "ok", f"{_plural(total, 'name')} checked, none mismatched{notes}{age_note}"
    return c


# ── jen group ──────────────────────────────────────────────────────────────


def cert_days_left() -> int | None:
    """Days until the installed SSL cert expires (negative = already
    expired), or None when HTTPS isn't configured or the cert can't be
    read. Shared by the cert_expiry check and the cert-expiring alert."""
    import jen.config as _config

    if not _config.ssl_configured():
        return None
    from jen.services import certs

    return certs.cert_info(certs.installed_cert_path()).get("days_left")


def _cert_expiry(ctx) -> Check:
    c = Check("cert_expiry", "TLS certificate expiry", "jen", fix_url="/settings/security")
    days = cert_days_left()
    if days is None:
        c.status, c.detail = "skip", "HTTPS not configured or certificate unreadable"
        return c
    if days < 0:
        c.status, c.detail = "fail", f"the TLS certificate expired {_plural(abs(days), 'day')} ago"
    elif days <= 7:
        c.status, c.detail = "fail", f"the TLS certificate expires in {_plural(days, 'day')}"
    elif days <= 30:
        c.status, c.detail = "warn", f"the TLS certificate expires in {_plural(days, 'day')}"
    else:
        c.status, c.detail = "ok", f"valid for {_plural(days, 'more day')}"
    return c


def _kea_tls_expiry(ctx) -> Check:
    """v5.29.0 (Q29, C4) — the Jen-managed Kea CA, Jen's client cert,
    and every server cert Jen issued (it keeps a copy per server/daemon
    under the config dir's ssl/kea-servers/ exactly so this never has to SSH).
    Leaves are 5-year and the CA 10-year, so the bands are wider than
    the web-UI certificate's: warn at 90 days, fail at 14 or expired.
    Skips entirely when no CA has ever been created — a Control Agent
    or http-only install has nothing to watch."""
    c = Check("kea_tls_expiry", "Kea mTLS certificates", "jen", fix_url="/settings/kea")
    from jen.services import kea_tls

    ca_state, ca_why = (
        kea_tls.ca_state()
    )  # Q192 (AH2): none / ok / damaged - an absent CA beside evidence one existed is `damaged` (Q192, second pass)
    if ca_state == "none":
        c.status, c.detail = "skip", "no Jen-managed Kea CA (Control Agent or http sockets)"
        return c
    if ca_state == "damaged":
        c.status, c.detail = (
            "fail",
            f"Jen's CA is damaged ({ca_why}) - {kea_tls.DAMAGED_CA_ADVICE}; an https setup is refused until then",
        )
        second_opinion = kea_tls.openssl_second_opinion()  # Q196 (second pass): the opinion runs in BOTH directions - "openssl accepts what Jen's verifier rejects" is the operator's evidence
        if second_opinion:
            c.detail += f" — {second_opinion}"
        return c
    items = [("the Kea CA", kea_tls.days_left(kea_tls.ca_paths()[0]))]
    client_pem = kea_tls.client_paths()[0]
    items.append(("Jen's client certificate", kea_tls.days_left(client_pem)))
    client_state, client_why = kea_tls.client_state()
    if client_state in ("none", "damaged"):
        c.status = "fail"
        c.detail = (
            f"Jen's client certificate is {'missing' if client_state == 'none' else 'damaged'}"
            + (f" ({client_why})" if client_why else "")
            + " — Rotate the Kea CA (it makes a new pair), or set up an https socket again (it re-issues the pair from the same CA; "
            + "it cannot for a socket whose user is in a file on the Kea host)"
        )
        return c
    unlisted = ""
    try:
        copies = kea_tls.issued_server_copies(strict=True)
    except OSError as e:
        # Q189 (AE1): a directory that cannot be listed is UNKNOWN, not "none issued" - the expiry of every server certificate in it cannot be watched
        copies = []
        unlisted = f"Jen could not read its certificate directory ({type(e).__name__}), so the expiry of the server certificates it issued is unknown"
    # Q197 (AM4): a copy whose endpoint is not an https endpoint now (the inventory's `stale`) is not a valid certificate and not an expiring one - Rotate ignores it, so does the count, and the row says so
    inventory = kea_tls.rotation_inventory(extensions.KEA_SERVERS, prove_storage=False)
    stale_ids = set(inventory.stale)
    parked_ids = set(inventory.parked)
    orphan_ids = set(inventory.orphans)
    stale_records, parked_records = [], []
    for copy in copies:
        ident = f"{copy['server_id']}-{copy['service']}"
        label = f"{_server_name_by_id(copy['server_id'])} kea-{copy['service']}"
        if ident in stale_ids:
            stale_records.append(label)
            continue
        if ident in parked_ids:
            # Q198 (AN2): a record for a CONFIGURED server whose endpoint is not https now - the daemon may still present this certificate, so its expiry is still watched
            state, why = kea_tls.record_state(copy["server_id"], copy["service"])
            parked_records.append(
                label + (" (issued by an earlier CA)" if state == "refuse" and "earlier Jen CA" in why else "")
            )
        items.append((label, copy["days_left"]))

    expired = [(n, d) for n, d in items if d is not None and d < 0]
    failing = [(n, d) for n, d in items if d is not None and 0 <= d <= 14]
    warning = [(n, d) for n, d in items if d is not None and 14 < d <= 90]
    stale = _tls_local_stale_labels()

    # (Q198 second pass, F4) Rotate does not touch a parked record, so "Rotate" is the remedy only when something Rotate DOES rotate is what is wrong
    def parked_only(rows):
        return bool(rows) and all(n in parked_records for n, _d in rows)

    if expired or failing:
        parts = [f"{n} expired {_plural(abs(d), 'day')} ago" for n, d in expired] + [
            f"{n} expires in {_plural(d, 'day')}" for n, d in failing
        ]
        remedy = (
            "remove the socket under Settings → Kea, or forget the parked record there"
            if parked_only(expired + failing)
            else "Rotate the Kea CA (Settings → Kea)"
        )
        c.status, c.detail = "fail", "; ".join(parts) + f" — {remedy}"
    elif warning:
        c.status = "warn"
        remedy = (
            "the daemon is not on an https endpoint now: switch it back and give its socket a new certificate (remove the direct socket and set it up again "
            f"{SOCKET_ON_32}), or remove the socket"
            if parked_only(warning)
            else "plan a Rotate (Settings → Kea)"
        )
        c.detail = "; ".join(f"{n} expires in {_plural(d, 'day')}" for n, d in warning) + f" — {remedy}"
    else:
        soonest = min((d for _n, d in items if d is not None), default=None)
        n_servers = len(items) - 2
        c.status = "ok"
        c.detail = f"CA, client and {_plural(n_servers, 'server certificate')} valid — soonest expiry in {_plural(soonest, 'day')}"
    if unlisted:
        c.status = "fail" if c.status == "fail" else "warn"
        c.detail += f" — but {unlisted}"
    unreadable = [n for n, d in items if d is None]
    if unreadable:
        # (Q189, second pass, finding 8) a certificate that cannot be read has no expiry to watch - it is not counted as valid
        c.status = "fail" if c.status == "fail" else "warn"
        c.detail += f" — the certificate for {', '.join(unreadable)} cannot be read, so its expiry is unknown"
    refused = inventory.refusals  # (Q194: Health only reads - it creates no directory)
    if parked_records:
        c.detail += (
            f" — parked record for {', '.join(parked_records)} (not an https endpoint now; its daemon may still present the certificate, so Jen keeps watching its expiry): "
            "Rotate leaves it alone; remove the socket under Settings → Kea to drop it"
        )
    if stale_records:
        c.detail += (
            f" — stale record for {', '.join(stale_records)} (its server is no longer configured): Rotate ignores it; "
            "forget it under Settings → Kea to clear this"
        )
    # Q199 (AO6): files Jen holds for a server and service with NO certificate record (a key whose certificate is gone, a `.prev` left by an interrupted cleanup) - invisible while records were found by `.crt`
    orphans = [f"{_server_name_by_id(i.partition('-')[0])} kea-{i.partition('-')[2]}" for i in sorted(orphan_ids)]
    if orphans:
        c.status = "fail" if c.status == "fail" else "warn"
        c.detail += (
            f" — Jen holds files but no certificate record for {', '.join(orphans)} (an interrupted cleanup or a partial restore): "
            f"forget them under Settings → Kea, or set the socket up again {SOCKET_ON_32}"
        )
    # Q199 (AO1): a parked daemon a rotation left on a replaced CA, and a record forgotten on the operator's word, are facts Servers shows; the row names them too
    # Q201 (AQ3): a rotation whose bookkeeping did not finish is NAMED here. Health only reads (second pass F1: a read path that reconciled erased the notes of a rotation that was RUNNING, and made every
    # viewer's page load a writer); the note is finished from Jen's files by the next Rotate or Forget stale records, both under the identity lock
    unfinished = _attention_labels("rotation-pending")
    left_behind = _attention_labels("tls-superseded")
    forgotten, forget_pending, forget_live = _forgotten_labels()
    if unfinished:
        c.status = "fail" if c.status == "fail" else "warn"
        c.detail += f" — a rotation's bookkeeping for {', '.join(unfinished)} is unfinished: Jen keeps its note pending (see Servers); the next Rotate, or Forget stale records, finishes it from Jen's files"
    if left_behind:
        c.status = "fail" if c.status == "fail" else "warn"
        twinned = set(_twinned_labels("tls-superseded"))
        plain = [label for label in left_behind if label not in twinned]
        if plain:
            c.detail += (
                f" — {', '.join(plain)} is parked and its daemon still runs a certificate from the CA Jen replaced: when it is dialed over https again, "
                f"remove the direct socket and set it up again {SOCKET_ON_32}; see Servers"
            )
        if twinned:
            # Q202 (AR4, A-2; second pass: ONE remedy, the one that works): the setup is REFUSED while another record manages the same daemon, so "set it up again" would meet a refusal
            c.detail += (
                f" — {', '.join(sorted(twinned))} is parked, its daemon still runs a certificate from the CA Jen replaced, and it shares that daemon with another record, which the setup refuses: "
                "remove one of the two records, or re-point it at its own host, first (see Servers)"
            )
    if forget_pending:
        # Q200 (AP2): the fact was stored first, so a forget that stopped between the write and the deletion (a crash, a file that would not go) is visible: the files are still here
        c.status = "fail" if c.status == "fail" else "warn"
        c.detail += (
            f" — a forget of {', '.join(forget_pending)} was started and did not finish: Jen still holds files for it; "
            "press Forget stale records again (with the box) under Settings → Kea"
        )
    if forget_live:
        c.status = "fail" if c.status == "fail" else "warn"
        c.detail += (
            f" — a forget of {', '.join(forget_live)} was started and did not finish, and the record is live again (the server is an https endpoint): "
            f"remove the direct socket and set it up again {SOCKET_ON_32}, or acknowledge the note on Servers"
        )
    if forgotten:
        c.status = "fail" if c.status == "fail" else "warn"
        c.detail += f" — Jen's record for {', '.join(forgotten)} was forgotten on the operator's word while the daemon may still present the certificate; its expiry is not watched (see Servers)"
    if refused:
        # an https endpoint Jen has no complete record of: the Settings page says Rotate would be refused, and so does this row
        c.status = "fail" if c.status == "fail" else "warn"
        c.detail += f" — Rotate Kea CA would be refused: {refused[0]}" + (
            f" (and {len(refused) - 1} more)" if len(refused) > 1 else ""
        )
    second_opinion = kea_tls.openssl_second_opinion()  # Q196 (AL1): where the CLI exists, `openssl verify` judges the same throwaway leaves; a disagreement is a warning
    if second_opinion:
        c.status = "fail" if c.status == "fail" else "warn"
        c.detail += f" — {second_opinion}"
    if stale:
        # Q188 (AD3): while a `tls-local-stale` incident stands, the copy these dates are read from may not be the certificate on the host
        c.status = "fail" if c.status == "fail" else "warn"
        c.detail += (
            f" — but Jen's own copy for {', '.join(stale)} may not match the certificate on the host (see Servers)"
        )
    return c


def _forgotten_labels() -> tuple[list[str], list[str], list[str]]:
    """(forgotten, pending, live): the `record-forgotten` incidents whose files are gone, those whose files Jen still holds (Q200, AP2: the fact is written BEFORE the deletion), and those whose files
    Jen still holds while the server is dialed over https again - a LIVE record (Q201 AQ6 g; Q202 AR9 h: three lists, not two)."""
    from jen.services import kea as _kea
    from jen.services import kea_changeset, kea_tls

    done, pending, live = [], [], []
    for i in kea_changeset.recovery_incidents():
        if i.get("category") != "record-forgotten":
            continue
        label = f"{i.get('server_name') or 'server ' + str(i.get('server_id'))} kea-{i.get('service')}"
        still = any(os.path.lexists(p) for p in kea_tls._record_paths(i.get("server_id"), str(i.get("service") or "")))
        if not still:
            done.append(label)
            continue
        # classified by the incident's OWN state (Q201 AQ6 g): files still here and the server dialed over https again is a LIVE record - "press Forget" would never touch it
        server = next((s for s in extensions.KEA_SERVERS if str(s.get("id")) == str(i.get("server_id"))), None)
        try:
            https_now = bool(server) and (_kea.configured_url(server, str(i.get("service"))) or "").lower().startswith(
                "https://"
            )
        except Exception:
            https_now = False
        (live if https_now else pending).append(label)
    return sorted(set(done)), sorted(set(pending)), sorted(set(live))


def _twinned_labels(category: str) -> list[str]:
    """The `<server> kea-<service>` of every unresolved incident of one category whose server shares its daemon with ANOTHER record (Q202 AR4): the setup refuses to run on it while the twin exists."""
    from jen.services import kea_changeset, kea_tls

    labels = []
    for i in kea_changeset.recovery_incidents():
        if i.get("category") != category:
            continue
        server = next((s for s in extensions.KEA_SERVERS if str(s.get("id")) == str(i.get("server_id"))), None)
        if server is not None and kea_tls.other_record_on_same_daemon(
            server, str(i.get("service") or ""), extensions.KEA_SERVERS
        ):
            labels.append(f"{i.get('server_name') or 'server ' + str(i.get('server_id'))} kea-{i.get('service')}")
    return sorted(set(labels))


def _attention_labels(category: str) -> list[str]:
    """The `<server> kea-<service>` of every unresolved recovery incident of one category (Q199)."""
    from jen.services import kea_changeset

    labels = []
    for i in kea_changeset.recovery_incidents():
        if i.get("category") == category:
            labels.append(f"{i.get('server_name') or 'server ' + str(i.get('server_id'))} kea-{i.get('service')}")
    return sorted(set(labels))


def _tls_local_stale_labels() -> list[str]:
    from jen.services import kea_changeset

    labels = []
    for i in kea_changeset.recovery_incidents():
        if i.get("category") == "tls-local-stale":
            labels.append(f"{i.get('server_name') or 'server ' + str(i.get('server_id'))} kea-{i.get('service')}")
    return labels


def _server_name_by_id(server_id) -> str:
    for s in extensions.KEA_SERVERS:
        if str(s.get("id")) == str(server_id):
            return _server_name(s)
    return f"server {server_id}"


def _db_roundtrip(cm, cid: str, title: str) -> Check:
    c = Check(cid, title, "jen")
    try:
        t0 = time.monotonic()
        with cm() as db, db.cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
        c.status, c.detail = "ok", f"responded in {(time.monotonic() - t0) * 1000:.0f} ms"
    except Exception as e:
        _log_err(cid, e)
        c.status, c.detail = "fail", "unreachable — see server logs"
    return c


def _db_jen(ctx) -> Check:
    return _db_roundtrip(__db.jen_db, "db_jen", "Jen database")


def _db_kea(ctx) -> Check | None:
    # (Q267, BP2) an install with no Kea database has none to reach: 7.3.0-beta.2 made that a supported install and this check still said FAIL.
    # (Q269, R39) and a check that cannot apply has no row at all: `run_checks` leaves out a check that answers None
    if not __store.supports("database_ping")[0]:
        return None
    return _db_roundtrip(__db.kea_db, "db_kea", "Kea database")


def _leases_kea_stops_on(ctx) -> Check:
    """(Q268, BQ5) Whether the lease table in `[kea_db]` holds a row with no hardware address. kea-dhcp4 3.0 and 3.2 stop when they are asked for such a
    lease, so Jen does not ask while one is there (`api_engine.refuse_a_lease_kea_stops_on`); until now nothing on Health named the row and Kea's own
    reclamation keeps it. FAIL with the count and the SELECT that finds them (the refusal's own sentence); a count that could not be made is a warning."""
    from jen.services.kea_store import api_engine as __api_engine
    from jen.services.kea_store import sql_engine as __sql_engine

    c = Check("leases_kea_stops_on", "Leases Kea stops on", "jen")
    if not (extensions.KEA_DB_HOST or "").strip():
        c.status, c.detail = (
            "skip",
            "no Kea database is configured ([kea_db] host is blank): there is no lease table to count in",
        )
        return c
    try:
        count = __sql_engine.lease_rows_without_hwaddr()
    except Exception as e:
        _log_err("leases_kea_stops_on", e)
        c.status, c.detail = (
            "warn",
            "the lease table could not be asked for rows with no hardware address — see server logs",
        )
        return c
    if count:
        c.status = "fail"
        c.detail = __api_engine.NO_HWADDR.format(
            count="1 lease" if count == 1 else f"{count} leases",
            have="has" if count == 1 else "have",
            them="it" if count == 1 else "them",
        )
        return c
    c.status, c.detail = "ok", "no lease in Kea's database is without a hardware address"
    return c


NOTES_ON_THEIR_RESERVATIONS = "every note is on its reservation"
NOTES_WAITING = (
    "{count} could not be matched to {their} yet: Kea's database is not read on this install or did not answer. "
    "{They} not shown until it is."
)
NOTES_GONE = "{count} to {a_reservation} that {is_} no longer in Kea's database; {they} kept and shown on no page"
NOTES_WITHOUT_RESERVATION = (
    "{count} {is_held} by {a_key} that no reservation in Kea has; {they} kept and shown on no page until one does"
)
NOTES_REMATCHED = "{count} matched again to {their} in the database [kea_db] names now"


def _reservation_notes(ctx) -> Check:
    """(Q267) Whether every note Jen keeps for a reservation is held by its reservation's key. It runs the move itself
    (`reservation_notes.follow_hosts`, which also looks again for the notes it once found no reservation for), so opening Health is the
    retry. A note whose reservation is gone is said, not warned about: nothing is wrong and nothing is to be done."""
    import jen.services.reservation_notes as __notes

    c = Check("reservation_notes", "Reservation notes", "jen")
    rematched = (
        __notes.rematch()
    )  # first: it also takes the notes marked gone in a database other than the one named now
    __notes.follow_hosts(include_gone=True)
    with __db.jen_db() as jdb:
        waiting, gone = __notes.counts(jdb)
    if waiting:
        c.status = "warn"
        c.detail = NOTES_WAITING.format(
            count=_plural(waiting, "note"),
            their="its reservation" if waiting == 1 else "their reservations",
            They="It is" if waiting == 1 else "They are",
        )
        return c
    c.status = "ok"
    parts = []
    if gone:
        parts.append(
            NOTES_GONE.format(
                count=f"{_plural(gone, 'note')} belong{'s' if gone == 1 else ''}",
                a_reservation="a reservation" if gone == 1 else "reservations",
                is_="is" if gone == 1 else "are",
                they="it is" if gone == 1 else "they are",
            )
        )
    # (Q268, BQ10) a note held by a key no reservation has: said, not warned about (the reservation may be made again). Asked of Kea's reservations
    # through the door; not readable, nothing is said.
    asked = __notes.without_a_reservation()
    if asked and asked[0]:
        missing, at_least = asked
        exact = missing == 1 and not at_least
        parts.append(
            NOTES_WITHOUT_RESERVATION.format(
                count=("at least " if at_least else "") + _plural(missing, "note"),
                is_held="is held" if exact else "are held",
                a_key="a key" if exact else "keys",
                they="it is" if exact else "they are",
            )
        )
    c.detail = "; ".join(parts) if parts else NOTES_ON_THEIR_RESERVATIONS
    if rematched:
        c.detail += "; " + NOTES_REMATCHED.format(
            count=f"{_plural(rematched, 'note')} {'was' if rematched == 1 else 'were'}",
            their="its reservation" if rematched == 1 else "their reservations",
        )
    return c


def _kea_identifiers(ctx) -> Check | None:
    """v5.67.0-beta.11 (Q123) — a one-shot look for the damage the binary-column bug already did: `hosts` rows
    whose identifier is the ASCII text of its own hex (a restore or migration through Jen before this
    release stored a MAC as the twelve characters of "341343e60e2a"). Read-only, one indexed table, cheap
    enough for the page. A subnet-restricted caller skips it: the count is fleet-wide."""
    from jen.services import kea_identifiers as __ident

    # (Q269, R39) the repair is of Kea's MySQL table: where Jen has no account on it there is no row
    if not __store.supports("identifier_repair")[0]:
        return None
    c = Check(
        "kea_identifiers",
        "Kea reservations have plausible identifiers",
        "jen",
        fix_url="/database/kea-identifiers",
    )
    if not ctx.get("unrestricted", True):
        c.status, c.detail = "skip", "fleet-wide summary is for unrestricted accounts"
        return c
    try:
        with __db.kea_db() as db:
            total = __ident.count_checked(db)
            found = __ident.find_damaged(db)
    except Exception as e:
        _log_err("kea_identifiers", e)
        c.status, c.detail = "skip", "Kea database unreachable — see the Kea database check"
        return c
    # only a row certain enough to be offered ticked fails the check; an ambiguous client-id is for a human to
    # review on the page, and one a lease proves legitimate is nothing at all (v5.67.0-beta.15, Q129)
    damaged = [d for d in found if d["confidence"] == "damaged"]
    ambiguous = [d for d in found if d["confidence"] == "ambiguous"]
    if damaged:
        c.status = "fail"
        c.detail = (
            f"{len(damaged)} of {_plural(total, 'reservation identifier')} {'is' if len(damaged) == 1 else 'are'} the text of their own hex — a restore or "
            f"migration made before 5.67.0-beta.11 wrote them that way, and those clients no longer match "
            f"their reservation."
        )
        c.fix_hint = "A superadmin can preview and repair exactly those rows: Settings → Databases → the repair page."
    else:
        c.status, c.detail = "ok", f"{_plural(total, 'reservation')} checked, none look like the hex text of themselves"
        if ambiguous:
            c.detail += (
                f" ({_plural(len(ambiguous), 'client-id')} {'is' if len(ambiguous) == 1 else 'are'} hex text with no lease to say which way — review {'it' if len(ambiguous) == 1 else 'them'} on the "
                f"repair page)"
            )
    return c


def _schema_current(ctx) -> Check:
    c = Check("schema_current", "Database schema current", "jen")
    try:
        from jen.models.migrations import applied_versions, latest_version

        latest = latest_version()
        applied = applied_versions()
    except Exception as e:
        _log_err("schema_current", e)
        c.status, c.detail = "fail", "could not read schema_migrations — see server logs"
        return c
    if latest in applied:
        c.status, c.detail = "ok", f"at migration {latest}"
    else:
        pending = sorted(v for v in range(1, latest + 1) if v not in applied)
        c.status = "fail"
        c.detail = f"{'migration' if len(pending) == 1 else 'migrations'} {', '.join(map(str, pending))} not applied — restart Jen to migrate"
    return c


def _helper_installed(ctx) -> Check:
    """v5.19.1 — three buckets, not two: no helper at all (legacy root
    path), a helper below JEN_HELPER_WANT_VERSION (installed but missing
    the atomic-concurrency guard / external-change capture that shipped
    in v2), and fully current. The old two-bucket version compared
    against JEN_HELPER_MIN_VERSION, so a v1 host — which is exactly the
    case the "no atomic guard" warning exists for — showed as ok.

    v5.20.0 — a fourth, independent condition: the helper is installed
    (any version >= MIN) but the old NOPASSWD: python3 grant is STILL
    present on the host. That grant is root, full stop (ARCHITECTURE
    §3.1) — an admin who sees the helper recorded may assume the host is
    hardened when the wide-open fallback path is still live. This is
    checked from the last-recorded status (kea_host.check_helper sets it
    at check/install time), never by SSHing here."""
    c = Check("helper_installed", "Kea host helper installed", "jen", fix_url="/settings/kea")
    ssh_servers = [s for s in extensions.KEA_SERVERS if s.get("ssh_host")]
    if not ssh_servers:
        c.status, c.detail = "skip", "no Kea host has SSH configured"
        return c
    from jen.services import kea_host

    status = kea_host.helper_status()
    legacy = []
    behind = []  # (name, version)
    has_legacy_grant = []  # below v6: one more hop legitimately needs the grant
    has_legacy_grant_signed = []  # v6+: signed updates need no grant at all any more
    isc_old_build = []  # v5.68.0-beta.6 (Q141): a build below 10 cannot run an ISC package's daemon binary
    versions_by_server = {
        (st.get("server") or {}).get("id"): str(st.get("version") or "") for st in (ctx.get("server_status") or [])
    }
    for s in ssh_servers:
        entry = status.get(str(s.get("id")), {})
        v = entry.get("version")
        build = entry.get("build")
        if (
            isinstance(build, int)
            and build < kea_host.MISSINGBINARY_REASON_BUILD
            and "isc" in versions_by_server.get(s.get("id"), "").lower()
        ):
            isc_old_build.append(_server_name(s))
        if not isinstance(v, int) or v < kea_host.JEN_HELPER_MIN_VERSION:
            legacy.append(_server_name(s))
        else:
            if v < kea_host.JEN_HELPER_WANT_VERSION:
                behind.append((_server_name(s), v))
            if entry.get("legacy_grant") is True:
                # v5.66.0 (Q103) — the wording now says whether this host still legitimately
                # needs the grant once more (the v5→v6 hop) or not at all (already on v6+).
                if v >= kea_host.SIGNED_UPDATE_HELPER_MIN_VERSION:
                    has_legacy_grant_signed.append(_server_name(s))
                else:
                    has_legacy_grant.append(_server_name(s))

    sentences = []
    if legacy:
        sentences.append(
            f"{', '.join(legacy)} still on the legacy root path — install the helper from Settings → Kea → SSH"
        )
    if behind:
        names = ", ".join(n for n, _v in behind)
        versions = sorted({v for _n, v in behind})
        vtext = "/".join(f"v{v}" for v in versions)
        sentences.append(
            f"{names} on helper {vtext} — no atomic concurrency guard and no external-change capture; "
            "upgrade from Settings → Kea → SSH"
        )
    if isc_old_build:
        sentences.append(
            f"{', '.join(isc_old_build)}: helper build < {kea_host.MISSINGBINARY_REASON_BUILD} on an ISC-packaged Kea "
            "cannot validate configs (the daemon binary is owned by the Kea service account, which that helper refuses, "
            'and reports as "not installed") — Settings → Kea → SSH → Update helper'
        )
    if has_legacy_grant:
        sentences.append(
            f"{', '.join(has_legacy_grant)}: helper installed but the legacy python3 root grant is still "
            "present — needed once more to reach helper v6, then never again; Settings → Kea → SSH → "
            "Remove legacy grant (or remove /etc/sudoers.d/jen-kea by hand)"
        )
    if has_legacy_grant_signed:
        sentences.append(
            f"{', '.join(has_legacy_grant_signed)}: on helper v6+ (updates are signed and need no grant) but "
            "the legacy python3 root grant is still present — Settings → Kea → SSH → Remove legacy grant "
            "(or remove /etc/sudoers.d/jen-kea by hand)"
        )

    if sentences:
        c.status, c.detail = "warn", "; ".join(sentences)
    else:
        recorded = [status.get(str(s.get("id")), {}).get("version") for s in ssh_servers]
        c.status, c.detail = "ok", kea_host.helper_version_phrase(recorded)
    return c


def _background_workers(ctx) -> Check:
    c = Check("background_workers", "Background workers running", "jen")
    from jen.services import background

    if background.STARTED_AT is None:
        c.status, c.detail = "skip", "workers start with gunicorn, not the test server"
        return c
    started = background.STARTED_AT
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    up = (datetime.now(timezone.utc) - started).total_seconds()
    # v5.68.0-beta.19 (Q154): proof, not a timestamp. It used to read "scheduler + alert loop running" from `STARTED_AT is not None` alone, and
    # `start_scheduler` catches its own failure and logs it - so a scheduler that never started (APScheduler missing, `.start()` raising) was
    # green forever. Now: the scheduler object exists and `.running`, every core job is registered, and the alert loop and the plugin periodic
    # loop are alive threads.
    from jen.services import scheduler as _scheduler_mod

    live = background.liveness()
    sched = live["scheduler"]
    problems = []
    if not sched["exists"] or not sched["running"]:
        problems.append("the scheduler is not running" + (f" - {sched['error']}" if sched["error"] else ""))
    else:
        missing = [j for j in _scheduler_mod.CORE_JOB_IDS if j not in sched["jobs"]]
        if missing:
            problems.append("scheduler jobs not registered: " + ", ".join(missing))
    if not live["alert_thread"]:
        problems.append("the alert loop thread is not alive")
    if not live["periodic_thread"]:
        problems.append("the plugin periodic-job thread is not alive")
    # v5.68.0-beta.21 (Q156): a plugin job still `running` after twice its interval is wedged (a running job is skipped for ever), and a job whose last
    # three runs all failed is a warning - `periodic_jobs()` carried last_error / running / last_started and nothing read it.
    now_utc = datetime.now(timezone.utc)
    job_warnings = []
    for job in live.get("periodic_jobs", []):
        started_at = job.get("last_started")
        if started_at is not None and started_at.tzinfo is None:
            started_at = started_at.replace(tzinfo=timezone.utc)
        label = f"{job['plugin_id']}/{job['name']}"
        if job.get("running") and started_at is not None:
            running_min = (now_utc - started_at).total_seconds() / 60
            if running_min > 2 * job["every_minutes"]:
                problems.append(
                    f"plugin job {label} has been running for {running_min:.0f} min (it should finish within its {job['every_minutes']} min interval) - it is wedged and will not run again"
                )
        history = job.get("history") or []
        if len(history) >= 3 and not any(history[-3:]):
            job_warnings.append(f"plugin job {label} failed its last three runs: {job.get('last_error') or 'error'}")
    if problems:
        if not live["dispatcher"]:
            problems.append("the event dispatcher is not running")
        c.status, c.detail = "fail", "; ".join(problems)
        c.fix_hint = "Restart Jen (the service); the log says why the background work stopped."
        return c
    # v5.68.0-beta.20 (Q155): the event dispatcher is the fourth worker. With it down `events.emit()` does not fail - it runs every subscriber INLINE on
    # the thread that emitted (a request, the alert loop), so a slow subscriber slows that thread - and Health used to stay green. Down with the
    # three others up is a warning; down with another also down is part of the failure above.
    depth = live.get("queue_depth", 0)
    ds = live.get("dispatcher_status") or {}
    if not live["dispatcher"]:
        # v5.68.0-beta.21 (Q156): a dead dispatcher thread is a FAILURE (it was a warning in beta.20): events still reach subscribers, inline, but on
        # whatever thread emitted them - a request, the alert loop - so one slow subscriber now slows that thread, silently
        c.status = "fail"
        c.detail = "event dispatcher not running - subscribers run inline on the thread that emits"
        c.fix_hint = "Restart Jen (the service); the log says why the dispatcher stopped."
        return c
    warnings = list(job_warnings)
    # v5.68.0-beta.22 (Q157): judged by what is waiting NOW - the event the dispatcher is on and the oldest one still queued - not by when the last
    # event happened to finish (an idle hour then a burst read as "stuck"), and by RECENT drops, not the lifetime total (one old overflow warned for ever)
    current, oldest = ds.get("current_age_s"), ds.get("oldest_queued_age_s")
    if current is not None and current > 60:
        warnings.append(
            f"event dispatcher is stuck: one subscriber has been running for {current:.0f} s ({_plural(depth, 'event')} queued behind it)"
        )
    elif oldest is not None and oldest > 60:
        warnings.append(
            f"event dispatcher is behind: the oldest of {_plural(depth, 'queued event')} has waited {oldest:.0f} s"
        )
    if ds.get("dropped_recent"):
        warnings.append(
            f"{ds['dropped_recent']} event deliveries were dropped in the last 10 minutes because the dispatcher's queue was full "
            f"({ds.get('dropped_total', ds['dropped_recent'])} since Jen started)"
        )
    if warnings:
        c.status, c.detail = "warn", "; ".join(warnings)
        c.fix_hint = "A plugin's subscriber or periodic job is misbehaving: check its log lines, then restart Jen if it is wedged."
        return c
    c.status = "ok"
    c.detail = (
        f"scheduler ({len(sched['jobs'])} jobs), alert loop, periodic loop and event dispatcher "
        f"({depth} queued) alive for {up / 3600:.1f} h"
    )
    return c


def _update_available(ctx) -> Check:
    c = Check("update_available", "Jen up to date", "jen", fix_url="/settings/system")
    c.status = "skip"
    c.detail = "not checked here — run the check from Settings → System · Updates"
    return c


def _layout_trusted(ctx) -> Check:
    """v5.67.0-beta.7 (Q119, item d) — jen-update-root.py is root:root
    mode 0700, so Jen's own www-data process cannot exec it to run
    --check-layout itself; this reads the cached result the root script
    leaves behind (world-readable, written on every real --check-layout
    run — install.sh's own upgrade/uninstall calls and every self-update
    or plugin-install trigger) rather than duplicating its validation
    logic here. Advisory only: the file lives under CONTENT_DIR, which
    the service account owns, so this can never be more trustworthy than
    "what root last reported" — the REAL enforcement is check_layout()
    itself, run by root, on every privileged entry point."""
    c = Check("layout_trusted", "Install path is trusted", "jen")
    cache_path = os.path.join(extensions.CONTENT_DIR, ".layout-check-result")
    try:
        with open(cache_path, encoding="utf-8") as f:
            line = f.readline().strip()
    except OSError:
        c.status = "skip"
        c.detail = "not checked yet — runs automatically on the next update or plugin install"
        return c
    if line == "ok":
        c.status, c.detail = "ok", "app/config/data directories pass every layout check"
    else:
        c.status = "fail"
        c.detail = line[len("error: ") :] if line.startswith("error: ") else line
    return c


def _privileged_triggers(ctx) -> Check:
    """v7.1.0-beta.3 (Q213) - Update Now and a plugin install are each a request file a systemd path unit watches for. A unit that is not watching means the button does
    nothing new: Jen then uses the sudoers entry of an earlier release if the box still has it. A read-only question to systemd, no privilege."""
    from jen.services import privileged, runtime

    c = Check("privileged_triggers", "Update and plugin triggers", "jen", fix_url="/settings/system")
    if runtime.deployment() != "systemd":
        c.status, c.detail = "skip", "not a systemd install - updates and plugins are not Jen's to install here"
        return c
    idle = [privileged.TRIGGERS[kind][1] for kind in ("update", "plugins") if not privileged.path_unit_active(kind)]
    if idle:
        c.status = "warn"
        c.detail = f"{' and '.join(idle)} not active - {privileged.REPAIR}"
    else:
        c.status, c.detail = "ok", "both path units are watching; Jen's own box needs no sudoers entry"
    return c


def _plugin_stores(ctx) -> Check:
    """v7.3.0-beta.7 (Q271, R43) - an enabled plugin that reads Kea's MySQL tables itself, on an install that reads Kea's leases or its
    reservations from Kea: what it shows of them is empty or out of date. `skip` where both are read from Kea's database (every install
    before 7.3.0): no plugin can be wrong there."""
    from jen.services import kea_store
    from jen.services import plugins as _plugins

    info = kea_store.engine()
    c = Check("plugin_stores", "Plugins read Kea's data through Jen", "jen", fix_url="/settings/plugins")
    if info.leases == kea_store.SQL and info.hosts == kea_store.SQL:
        c.status, c.detail = "skip", "Jen reads Kea's leases and reservations from Kea's database"
        return c
    behind = sorted(
        str(p.get("name") or p["id"])
        for p in _plugins.discover_plugins()
        if p.get("enabled") and not p.get("store_ok", True)
    )
    if behind:
        c.status = "warn"
        c.detail = f"{', '.join(behind)}: {_plugins.KEA_STORE_WHY}"
        c.fix_hint = "Update the plugin on the Plugins page, or disable it."
    else:
        c.status, c.detail = "ok", "every enabled plugin reads Kea's leases and reservations through Jen"
    return c


# ── helpers ────────────────────────────────────────────────────────────────

_STATUS_RANK = {"ok": 0, "skip": 1, "warn": 2, "fail": 3}


def _worse(a: str, b: str) -> str:
    return a if _STATUS_RANK.get(a, 0) >= _STATUS_RANK.get(b, 0) else b


def _vstr(v) -> str:
    return ".".join(map(str, v)) if v else ""


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1] if path else ""


def _stat_value(args: dict, key: str) -> int:
    """Kea statistic-get-all shape: {key: [[value, timestamp], ...]} newest
    first. Missing key or malformed sample → 0."""
    samples = args.get(key)
    try:
        return int(samples[0][0])
    except (TypeError, IndexError, ValueError):
        return 0


def __get_setting(key: str, default: str) -> str:
    from jen.models.user import get_global_setting

    return get_global_setting(key, default)


def _subnet_label(subnet_id) -> str:
    info = extensions.SUBNET_MAP.get(subnet_id, {})
    return info.get("name") or f"Subnet {subnet_id}"


# ── readiness group (v5.38.0, Q37) ─────────────────────────────────────────
#
# Kea 3.2 removes the Control Agent. These checks only *report* what has
# to happen before an upgrade — the "Kea version supported" check above
# keeps the status of what is running now. Every one `skip`s (never
# fails) on an install where it has nothing to look at: a single
# CA-less Docker box with no helper, no HA, no DDNS.


def _reachable_versions(ctx) -> list[tuple[str, tuple]]:
    out = []
    for s in ctx["server_status"]:
        if not s.get("up"):
            continue
        v = __kea.parse_kea_version(s.get("version", ""))
        if v is not None:
            out.append((_server_name(s["server"]), v))
    return out


def _kea32_control_transport(ctx) -> Check:
    from jen.services import kea_readiness

    c = Check("kea32_control_transport", "Control transport ready for 3.2", "readiness", fix_url="/settings/kea")
    # (Q252) a hint is a sentence that says what to do there: since Q251 the row prints it as a line of its own and the link reads "Fix"
    c.fix_hint = "Set up a direct socket for each server and daemon under Settings → Kea."
    versions = _reachable_versions(ctx)
    # (Q291, C2-G6) Kea 3.2 takes no socket from that form
    by_hand = [n for n, v in versions if kea_readiness.refuses_clear_credentials(v)]
    if by_hand:
        c.fix_hint += f' On {", ".join(by_hand)} (Kea 3.2 or later) the form cannot add one: by hand, with the steps of "{kea_readiness.CREDENTIAL_GUIDE_TITLE}" in the admin guide.'
    if extensions.KEA_CONNECTION_MODE != "direct":
        if any(v >= (3, 0, 0) for _n, v in versions):
            c.status = "fail"
            c.detail = (
                "Jen still talks to Kea through the Control Agent, which 3.2 removes — "
                'switch now: Settings → Kea → "Set up direct socket" for each server and daemon'
            )
        else:
            c.status = "warn"
            c.detail = (
                'before you upgrade: Settings → Kea → "Set up direct socket" gives each daemon its own '
                "control socket (Kea 2.7.2+), so the Control Agent can go"
            )
        return c
    missing = []
    ipv6 = False
    try:
        from jen.services import kea6 as _kea6

        ipv6 = _kea6.is_ipv6_enabled()
    except Exception:
        ipv6 = False
    ddns = _ddns_updates_enabled(ctx) if ctx.get("dhcp4_config") is not None else False
    for i, s in enumerate(extensions.KEA_SERVERS):
        name = _server_name(s)
        if not s.get("api_url"):
            missing.append(f"{name}: kea-dhcp4")
        if ipv6 and not (s.get("api6_url") or (i == 0 and extensions.KEA6_API_URL)):
            missing.append(f"{name}: kea-dhcp6")
        if ddns and not (s.get("api_d2_url") or (i == 0 and extensions.D2_API_URL)):
            missing.append(f"{name}: kea-dhcp-ddns")
    if missing:
        c.status = "warn"
        c.detail = "direct mode, but no control-socket URL for " + "; ".join(missing)
        return c
    daemons = 1 + (1 if ipv6 else 0) + (1 if ddns else 0)
    c.status = "ok"
    c.detail = f"direct mode — {_plural(len(extensions.KEA_SERVERS), 'server')} × {_plural(daemons, 'daemon')} on their own control sockets"
    return c


def _kea32_helper_version(ctx) -> Check:
    c = Check("kea32_helper_version", "Kea host helper current for 3.2", "readiness", fix_url="/settings/kea")
    c.fix_hint = "Update the Kea host helper under Settings → Kea → SSH."
    ssh_servers = [s for s in extensions.KEA_SERVERS if s.get("ssh_host")]
    if not ssh_servers:
        c.status, c.detail = "skip", "no Kea host has SSH configured — nothing for the helper to do"
        return c
    from jen.services import kea_host

    status = kea_host.helper_status()
    want = kea_host.JEN_HELPER_SHIPPED_VERSION
    behind = []
    unknown = []
    for s in ssh_servers:
        v = status.get(str(s.get("id")), {}).get("version")
        if not isinstance(v, int):
            unknown.append(_server_name(s))
        elif v < want:
            behind.append(f"{_server_name(s)} (v{v})")
    if behind or unknown:
        parts = []
        if behind:
            parts.append(f"{', '.join(behind)} below helper v{want}")
        if unknown:
            parts.append(f"{', '.join(unknown)} never recorded a helper")
        parts.append(
            kea_host.helper_version_phrase([status.get(str(s.get("id")), {}).get("version") for s in ssh_servers])
        )
        c.status = "warn"
        c.detail = (
            "; ".join(parts) + f" — helper v{want} carries the direct-socket and TLS ops the 3.2 move uses; "
            "update from Settings → Kea → SSH"
        )
        return c
    recorded = [status.get(str(s.get("id")), {}).get("version") for s in ssh_servers]
    c.status, c.detail = "ok", kea_host.helper_version_phrase(recorded)
    return c


def _kea32_removed_keys(ctx) -> Check:
    from jen.services import kea_readiness

    c = Check("kea32_removed_keys", "No removed config keys", "readiness", fix_url="/subnets/classes")
    c.fix_hint = "Edit and save each class named above under Client Classes; Jen writes the spelling Kea uses now."
    if not ctx.get(
        "unrestricted", True
    ):  # Q204 second pass H1 (RBAC-005): the path of a finding names a subnet by id, a shared network and a class by name, over the whole config
        c.status, c.detail = "skip", "fleet-wide summary is for unrestricted accounts"
        return c
    cfg = ctx.get("dhcp4_config")
    if cfg is None:
        c.status, c.detail = "skip", "config-get unavailable"
        return c
    found = kea_readiness.scan_removed_keys(cfg)
    if not found:
        c.status, c.detail = "ok", f"none of the {len(kea_readiness.REMOVED_KEYS)} keys Kea has removed or renamed"
        return c
    shown = [f"{f['path']} → {f['replacement']} (since {f['since']})" for f in found[:3]]
    more = f" … and {len(found) - 3} more" if len(found) > 3 else ""
    c.status = "warn"
    c.detail = f"{_plural(len(found), 'key')} Kea has removed or renamed: " + "; ".join(shown) + more
    if any(f["key"] == "reservation-mode" for f in found):
        c.fix_url = "/servers"
        c.fix_hint = "Edit kea-dhcp4.conf by hand; Servers → Config history shows what Jen has pushed."
    return c


def _kea32_ha_versions_match(ctx) -> Check:
    from jen.services import kea_readiness

    c = Check("kea32_ha_versions_match", "HA peers on the same Kea", "readiness", fix_url="/servers")
    c.fix_hint = "Finish the upgrade so both peers run the same Kea version; planned maintenance is on Servers."
    if not _ha_configured():
        c.status, c.detail = "skip", "not an HA deployment"
        return c
    versions = _reachable_versions(ctx)
    if len(versions) < 2:
        c.status, c.detail = "skip", "fewer than two reachable servers reported a version"
        return c
    minors = {kea_readiness.minor_of(v) for _n, v in versions}
    if len(minors) > 1:
        c.status = "warn"
        c.detail = (
            ", ".join(f"{n} {_vstr(v)}" for n, v in versions)
            + " — upgrade the pair one node at a time (Servers → HA → Planned maintenance) but finish both; "
            "Kea's HA hook expects matching versions"
        )
        return c
    c.status, c.detail = "ok", f"both on Kea {minors.pop()}"
    return c


def _kea32_d2_socket(ctx) -> Check:
    c = Check("kea32_d2_socket", "kea-dhcp-ddns on its own socket", "readiness", fix_url="/settings/kea")
    c.fix_hint = "Set kea-dhcp-ddns's own control socket under Settings → Kea → D2 Control Socket."
    if ctx.get("dhcp4_config") is None:
        c.status, c.detail = "skip", "config-get unavailable"
        return c
    if not _ddns_updates_enabled(ctx):
        c.status, c.detail = "skip", f"DDNS updates disabled in {_ddns_off_phrase(ctx)}"
        return c
    if extensions.KEA_CONNECTION_MODE != "direct":
        c.status = "warn"
        c.detail = (
            "D2 commands ride the Control Agent today; Kea 3.2 needs kea-dhcp-ddns's own http control socket — "
            "Settings → Kea → D2 Control Socket once you are on direct mode"
        )
        return c
    primary = extensions.KEA_SERVERS[0] if extensions.KEA_SERVERS else {}
    url = primary.get("api_d2_url") or extensions.D2_API_URL
    if not url:
        c.status, c.detail = "warn", "direct mode, but no [d2] api_url — Settings → Kea → D2 Control Socket"
        return c
    r = __kea.kea_command("version-get", service="d2", server=ctx["active_server"])
    if r.get("result") == 0:
        c.status, c.detail = "ok", "D2 answers on its own control socket"
    else:
        logger.warning(f"health check kea32_d2_socket: {r.get('text', '')}")
        c.status, c.detail = "warn", "D2 did not answer on its own control socket — Settings → Kea → D2"
    return c


def _kea32_clear_credentials(ctx) -> Check:
    """(Q291) Kea 3.2 does not start on a configuration that has a control-socket password, a user name or a TSIG secret written in it, or an http socket without authentication, and Jen's own forms
    write that on Kea 3.0. Fails for each daemon that holds one and warns for each Jen could not read. `ok` names the daemons that were READ, and (C2-G5) a kea-dhcp-ddns Jen was never told about
    is said to be not looked at, or to have no file on that host: nothing is claimed of it. It does not hold `ready` back, or no site without DDNS would ever be ready between two presses of Refresh.
    The Control Agent is not judged: 3.2 has none to start.

    Health opens no SSH connection on a render: Kea's file is read when an admin presses Refresh (`ctx["read_files"]`). A run with no configuration at all (Settings -> Kea's one line) skips."""
    from jen.services import kea_credentials as creds
    from jen.services import kea_readiness

    c = Check("kea32_clear_credentials", "No credentials in clear text", "readiness")
    if ctx.get("light"):
        c.status, c.detail = "skip", "Kea's configuration is not read on this page"
        return c
    if not extensions.KEA_SERVERS:
        c.status, c.detail = "skip", "no Kea server is configured"
        return c
    ipv6 = _ipv6_on()
    services = ["dhcp4", *(["dhcp6"] if ipv6 else []), "d2"]
    ddns = ctx.get("dhcp4_config") is not None and _ddns_updates_enabled(ctx)
    if ctx.get("read_files"):
        creds.read_files(extensions.KEA_SERVERS, services)
    up = {str(s["server"].get("id")): s for s in ctx["server_status"] if s.get("up")}
    have = {
        "dhcp4": (ctx.get("active_server"), ctx.get("dhcp4_config")),
        "dhcp6": (ctx.get("active_server6"), ctx.get("dhcp6_config")),
    }
    held, unread, refuses, clean, no_file, not_looked, closed = [], [], [], [], [], [], []
    for i, server in enumerate(extensions.KEA_SERVERS):
        name, sid = _server_name(server), str(server.get("id"))
        version = __kea.parse_kea_version((up.get(sid) or {}).get("version") or "")
        said = []
        for service in services:
            asked = True
            if service == "dhcp4":
                asked = sid in up
            elif service == "dhcp6":
                from jen.services import kea6 as _kea6

                # (Q279) the dashboard waits for no kea-dhcp6: it asks one the alert loop heard from
                asked = bool(ctx.get("probe_kea6", True)) or bool(_kea6.cached_kea6_health(server)["up"])
            else:
                # D2 is asked where Jen has an address for it or DDNS sends to it; else its file is the only witness
                known = bool(server.get("api_d2_url") or (i == 0 and extensions.D2_API_URL))
                asked = ddns or known
            active, section = have.get(service, (None, None))
            mine = isinstance(section, dict) and bool(section) and str((active or {}).get("id")) == sid
            seen = creds.look(server, service, ask=asked, section=section if mine else None)
            daemon = creds.DAEMON_NAMES[service]
            if seen["found"]:
                said.append(f"{daemon} has {', '.join(seen['found'])}")
            elif seen["read"]:
                clean.append(f"{daemon} on {name}")
            elif seen["absent"] and service != "dhcp4" and not (service == "d2" and known):
                no_file.append(f"{daemon} on {name}")
            elif service == "d2" and not asked and not seen["tried"]:
                not_looked.append(name)
            else:  # kea-dhcp4, and a kea-dhcp-ddns Jen has an address for, run somewhere: a file that is not at its place is no reading of them
                (closed if seen["unreadable"] else unread).append(f"{daemon} on {name}")
        if said:
            held.append(f"{name}: {'; '.join(said)}")
            if kea_readiness.refuses_clear_credentials(version):
                refuses.append(f"{name} ({_vstr(version)})")
    c.status = "fail" if held else "warn" if closed or unread else "ok"
    parts = []
    if held:
        parts.append(
            ". ".join(held)
            + ". Kea 3.2 does not start on this: after the upgrade the daemon stays down until these are in files on the Kea host."
        )
        if refuses:
            parts.append(
                f"{', '.join(refuses)} is on such a Kea already: the daemon runs on it only when started with -X, and Kea's own check refuses each change Jen makes to that file."
            )
        c.link, c.link_label = kea_readiness.CREDENTIAL_GUIDE_URL, "The steps"
    if closed:
        parts.append(
            f"Not checked: {', '.join(closed)}. The file is on the Kea host and Jen could not read it (Kea takes a file with comments, Jen does not). Look in it there for a password, a user or a secret."
        )
    if unread:
        parts.append(
            f"Not checked: {', '.join(unread)}. It gave Jen no configuration to read. Where the server has an SSH host, Refresh on this page (an admin's) reads the file on the Kea host."
        )
    if c.status == "ok":
        parts.append(f"Read, and nothing in clear text that Kea 3.2 refuses: {', '.join(clean)}.")
    if no_file:
        parts.append(f"No configuration file on the host: {', '.join(no_file)}.")
    if not_looked:
        parts.append(
            f"Not looked at: kea-dhcp-ddns on {', '.join(not_looked)}. Jen has no address for it and knows of no DDNS there. "
            "If that host runs one, Refresh on this page (an admin's) reads its file where the server has an SSH host."
        )
    c.detail = " ".join(parts)
    return c


_READINESS_CHECKS = None  # filled after _CHECKS is defined below


def readiness_checks(ctx: dict | None = None, unrestricted: bool = True) -> list[Check]:
    """Just the readiness group. With `ctx` given (the Settings → Kea
    page passes what it already fetched: one server status row, no
    config and `light`), only those functions run and NO extra Kea round trip
    is made — checks that need what the ctx lacks `skip`. With no ctx,
    the shared reads are built as for the full run. `unrestricted=False` (Q204 second pass H1) is the caller who may not see every subnet: a check that names subnets skips."""
    if ctx is None:
        ctx = _build_ctx(None)
    else:
        ctx = dict(ctx)
        ctx.setdefault("subnet_filter", lambda _sid: True)
        ctx.setdefault("server_status", [])
        ctx.setdefault("active_server", None)
        ctx.setdefault("dhcp4_config", None)
    ctx["unrestricted"] = bool(ctx.get("unrestricted", True)) and unrestricted
    out: list[Check] = []
    for fn in _READINESS_CHECKS or []:
        cid = fn.__name__.lstrip("_")
        try:
            out.append(fn(ctx))
        except Exception as e:
            title, group = _CHECK_META[cid]
            # Q204 (LEAK-001): the exception goes to the log; the row, which a viewer reads as JSON, carries a fixed sentence
            _log_err(cid, e)
            out.append(Check(cid, title, group, "fail", CHECK_ERRORED_DETAIL))
    return out


# ── runner ─────────────────────────────────────────────────────────────────

_CHECKS = [
    _kea_reachable,
    _kea6_reachable,
    _kea_version_supported,
    _kea_ha_state,
    _kea_pair,
    _kea6_ha_state,
    _kea_grouping,
    _kea_hooks,
    _kea_store,
    _kea_time_sync,
    _debug_logging_left_on,
    _problems_sweep,
    _kea_config_drift,
    _kea_write_gate,
    _kea6_write_gate,
    _kea_subnets_declared,
    _config_doctor,
    _endpoint_credentials,
    _direct_socket_recovery,
    _packet_health,
    _capabilities,
    _pool_utilization,
    _pool_exhaustion_forecast,
    _lease_snapshot_fresh,
    _d2_reachable,
    _d2_errors,
    _dns_reconcile,
    _cert_expiry,
    _kea_tls_expiry,
    _db_jen,
    _db_kea,
    _leases_kea_stops_on,
    _kea_identifiers,
    _reservation_notes,
    _schema_current,
    _helper_installed,
    _background_workers,
    _update_available,
    _layout_trusted,
    _privileged_triggers,
    _plugin_stores,
    _kea32_control_transport,
    _kea32_helper_version,
    _kea32_removed_keys,
    _kea32_ha_versions_match,
    _kea32_d2_socket,
    _kea32_clear_credentials,
]

# id → (title, group), for the try/except fallback and the tests.
_CHECK_META = {
    "kea_reachable": ("Kea servers reachable", "kea"),
    "kea6_reachable": ("kea-dhcp6 reachable", "kea"),
    "kea_version_supported": ("Kea version supported", "kea"),
    "kea_ha_state": ("HA state healthy", "kea"),
    "kea_pair": ("Kea pair", "kea"),
    "kea6_ha_state": ("kea-dhcp6 HA state healthy", "kea"),
    "kea_grouping": ("Servers are one HA group", "kea"),
    "kea_hooks": ("Kea hooks loaded", "kea"),
    "kea_store": ("Where Kea keeps its data", "kea"),
    "kea_time_sync": ("Kea clock in sync", "kea"),
    "debug_logging_left_on": ("No DEBUG logging left on", "kea"),
    "problems_sweep": ("Problems inbox sweep", "kea"),
    "kea_config_drift": ("Subnet map matches Kea", "kea"),
    "kea_write_gate": ("Live API changes are open", "kea"),
    "kea6_write_gate": ("kea-dhcp6 Live API changes are open", "kea"),
    "kea_subnets_declared": ("Every Kea subnet is named", "kea"),
    "config_doctor": ("Configuration Doctor", "kea"),
    "endpoint_credentials": ("Every endpoint has a credential", "kea"),
    "direct_socket_recovery": ("Direct-socket changes are proved", "kea"),
    "packet_health": ("Packet health", "kea"),
    "capabilities": ("Server capabilities", "kea"),
    "pool_utilization": ("Pool utilization", "capacity"),
    "pool_exhaustion_forecast": ("Pool exhaustion forecast", "capacity"),
    "lease_snapshot_fresh": ("Lease snapshots current", "capacity"),
    "d2_reachable": ("kea-dhcp-ddns reachable", "ddns"),
    "d2_errors": ("kea-dhcp-ddns error counters", "ddns"),
    "dns_reconcile": ("DNS/DHCP names match", "ddns"),
    "cert_expiry": ("TLS certificate expiry", "jen"),
    "kea_tls_expiry": ("Kea mTLS certificates", "jen"),
    "db_jen": ("Jen database", "jen"),
    "db_kea": ("Kea database", "jen"),
    "leases_kea_stops_on": ("Leases Kea stops on", "jen"),
    "kea_identifiers": ("Kea reservations have plausible identifiers", "jen"),
    "reservation_notes": ("Reservation notes", "jen"),
    "schema_current": ("Database schema current", "jen"),
    "helper_installed": ("Kea host helper installed", "jen"),
    "background_workers": ("Background workers running", "jen"),
    "update_available": ("Jen up to date", "jen"),
    "layout_trusted": ("Install path is trusted", "jen"),
    "privileged_triggers": ("Update and plugin triggers", "jen"),
    "plugin_stores": ("Plugins read Kea's data through Jen", "jen"),
    "kea32_control_transport": ("Control transport ready for 3.2", "readiness"),
    "kea32_helper_version": ("Kea host helper current for 3.2", "readiness"),
    "kea32_removed_keys": ("No removed config keys", "readiness"),
    "kea32_ha_versions_match": ("HA peers on the same Kea", "readiness"),
    "kea32_d2_socket": ("kea-dhcp-ddns on its own socket", "readiness"),
    "kea32_clear_credentials": ("No credentials in clear text", "readiness"),
}

CHECK_IDS = list(_CHECK_META.keys())
_READINESS_CHECKS = [fn for fn, cid in zip(_CHECKS, CHECK_IDS, strict=True) if _CHECK_META[cid][1] == "readiness"]
GROUP_ORDER = ["kea", "capacity", "ddns", "jen", "readiness"]
GROUP_LABELS = {"kea": "Kea", "capacity": "Capacity", "ddns": "DDNS", "jen": "Jen", "readiness": "Kea 3.2 readiness"}
# v5.38.0 (Q37) — one line above a group, when it needs framing.
GROUP_BANNERS = {
    "readiness": "Kea 3.2 removes the Control Agent and refuses credentials written in its configuration — Jen checks the parts it can see."
}


def run_checks(ctx: dict | None = None) -> list[Check]:
    """Run every check in a fixed order. Each is wrapped: a check that
    raises becomes a `fail` row with the message, and the rest still run.
    `ctx` carries the shared reads (server status, config-get) so the page
    hits Kea once, not once per check; pass `subnet_filter` to scope the
    capacity group for a subnet-restricted viewer."""
    ctx = _build_ctx(ctx)
    out: list[Check] = []
    for fn, cid in zip(_CHECKS, CHECK_IDS, strict=True):
        t0 = time.monotonic()
        try:
            c = fn(ctx)
        except Exception as e:
            title, group = _CHECK_META[cid]
            _log_err(
                cid, e
            )  # Q204 (LEAK-001): see readiness_checks - the log has the exception, the row has the sentence
            c = Check(cid, title, group, "fail", CHECK_ERRORED_DETAIL)
        if c is None:  # (Q269, R39) a check that cannot apply on this install has no row
            continue
        c.elapsed_ms = int((time.monotonic() - t0) * 1000)
        out.append(c)
    return _links_for_caller(out, ctx)


def _caller_role(ctx) -> str:
    """The role the rows are finished for. `ctx["role"]` when the caller names it; a viewer when the caller said `admin` is False (Q248, V28); else the signed-in
    account's own role, and "superadmin" - every link stays - for a caller that is not a signed-in session (an API key, a background run)."""
    role = ctx.get("role")
    if role:
        return str(role)
    if not ctx.get("admin", True):
        return "viewer"
    from flask import has_request_context
    from flask_login import current_user

    if has_request_context() and getattr(current_user, "is_authenticated", False):
        return str(getattr(current_user, "role", "") or "viewer")
    return "superadmin"


def _caller_sees_every_subnet(ctx) -> bool:
    """Q250 - the scope the rows' links are finished for, in the shape of `_caller_role`: `ctx["all_subnets"]` when the caller names it; else the signed-in
    account's own `all_subnets`; and True - every link stays - for a caller that is not a signed-in session (an API key, a background run)."""
    named = ctx.get("all_subnets")
    if named is not None:
        return bool(named)
    from flask import has_request_context
    from flask_login import current_user

    if has_request_context() and getattr(current_user, "is_authenticated", False):
        return bool(getattr(current_user, "all_subnets", False))
    return True


def _links_for_caller(checks: list[Check], ctx) -> list[Check]:
    """Q249 - the one place a row's links are held to the caller: `fix_url` and `link` are emptied when the page they name refuses the caller
    (`access.account_may_open`). A viewer's failing row drew "Fix" to Settings -> Kea and to Doctor, which sent them back to the dashboard with a refusal. The
    template and the dashboard draw what is left and carry no rule of their own. Outside an application (a script that imports this module) there is no route
    table to ask and the rows are returned as they are.

    Q250: the question is the account's, not only the role's. Trace, Doctor and Client classes turn away an admin who does not see every subnet, inside the view
    (a 403, or a redirect to another page), and that admin's rows kept the links to them."""
    from flask import has_app_context

    if not has_app_context():
        return checks
    from jen.services.access import account_may_open

    role = _caller_role(ctx)
    every = _caller_sees_every_subnet(ctx)
    for c in checks:
        if c.fix_url and not account_may_open(c.fix_url, role, every):
            c.fix_url, c.fix_hint = "", ""
        # (Q291) an address outside Jen (the guide's steps) is no page of Jen's to refuse
        if c.link and not c.link.startswith("https://") and not account_may_open(c.link, role, every):
            c.link, c.link_label = "", ""
    return checks


def summarize(checks: list[Check]) -> dict:
    out = {"ok": 0, "warn": 0, "fail": 0, "skip": 0}
    for c in checks:
        out[c.status] = out.get(c.status, 0) + 1
    return out


def group_checks(checks: list[Check]) -> list[tuple[str, str, list[Check]]]:
    """`[(group_id, group_label, [checks]), ...]` in GROUP_ORDER, for the
    page and its partial."""
    by_group: dict[str, list[Check]] = {}
    for c in checks:
        by_group.setdefault(c.group, []).append(c)
    return [(g, GROUP_LABELS.get(g, g.title()), by_group[g]) for g in GROUP_ORDER if g in by_group]


def group_banner(group_id: str) -> str:
    return GROUP_BANNERS.get(group_id, "")

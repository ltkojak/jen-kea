"""
jen/services/explain_context.py
────────────────────────────────
v5.68.0-beta.2 (Q135) — the read-only lookups Explain's pure engine is handed, and the one place that wires them up.

`jen.services.dhcp_explain.explain()` is pure; it asks three questions through callables so it can say WHY NOT:

* `pool_used(subnet_id, pool_text)` — how many active leases sit inside a pool (so a full pool is a verdict);
* `holder_of(ip, mac)` — who holds an address a reservation names (a lease on it, unexpired, for a DIFFERENT hardware address);
* what Kea's own log says about the client (`read_log`) — only for a caller who may read the log at all.

Every query here is one fixed statement with bound parameters, over the lease table Jen already reads. Scope: Explain only
runs for a subnet the caller may see, so a holder found inside it is theirs to see; a lease row whose subnet the caller may NOT
see is never reported (the holder is dropped, not blanked), whatever address it holds.

The Kea log is the same tail Trace reads (helper op `tail-log`, 1000 lines, helper only) and carries the same restriction:
a log line has no subnet boundary Jen can trust, so only a caller with access to EVERY subnet gets log-derived inputs
(docs/ARCHITECTURE.md §2). Results are cached for `LOG_TTL_S` seconds per MAC: the Explain tab, the Config tab and the
Overview all ask, and an SSH round trip per request would be a cost nobody asked for.

v5.68.0-beta.10 (Q145). WHICH exchange and WHICH server the evidence comes from are decided here, and named on the tab:

* the inputs come from ONE transaction (`kea_log_inputs.latest_transaction`: the newest exchange that has a class list or a packet dump),
  never stitched from the newest of each kind;
* the log is read from the server that handled the client, not from "server 0": `_evidence_servers()` puts the HA-ACTIVE server
  first (the one whose HA state serves scopes, as the Servers page shows it), then every other configured server in order, and the
  first one whose log holds an exchange for the MAC supplies it - an unreachable or helper-less server is skipped, with its reason
  kept for the case where none can be read;
* a class list observed BEFORE the live config's newest revision is labeled so - it is what Kea decided under an older config.
"""

from __future__ import annotations

import concurrent.futures
import logging
import threading
import time

from jen import extensions
from jen.services import dhcp_explain as _explain
from jen.services import explain_inputs as _inputs
from jen.services import kea_log_inputs as _li
from jen.services import kea_store as _store
from jen.services import log_tail as _log_tail
from jen.services import pools as _pools
from jen.services.reltime import plural as _plural

logger = logging.getLogger(__name__)

LOG_TTL_S = 30
TAIL_LINES = 1000
TAIL_TIMEOUT_S = 15
#: v5.68.0-beta.23 (Q158, item 4): ONE shared deadline for reading every server's log. beta.22 read each server in turn, each with its own 15 s timeout:
#: one good server and three unreachable ones cost ~45 s on top of the HA probes. The servers are read concurrently and the answers that arrived inside
#: this budget are the evidence; a server that did not answer in time is named ("could not be checked in time"), never silently dropped.
EVIDENCE_BUDGET_S = 20
EVIDENCE_WORKERS = 4
#: v5.68.0-beta.24 (Q159): the pool follows the server count up to this cap, and never shrinks below what it has.
EVIDENCE_WORKERS_MAX = 16
#: v5.68.0-beta.24 (Q159, item 5): the HA probes that order the servers run INSIDE the budget, on the same pool, with their own slice of it. A server whose
#: probe did not answer in time is ordered after the ones that did.
HA_PROBE_BUDGET_S = 5
_evidence_pool: concurrent.futures.ThreadPoolExecutor | None = None
_evidence_pool_lock = threading.Lock()
_log_cache: dict[tuple, tuple[float, dict, float]] = {}  # key -> (monotonic time, view, how long it is kept)


def _pool(ssh_servers: int = 0) -> concurrent.futures.ThreadPoolExecutor:
    """The module-level executor the per-server tails and HA probes run on - created on first use, not at import (the factory and the test suite import
    freely). It needs `max(EVIDENCE_WORKERS, 2 x the SSH servers)` workers (a probe and a tail per server), capped at EVIDENCE_WORKERS_MAX.

    v5.68.0-beta.24 (Q159, item 4): it used to be sized ONCE, at first use: one server at start and eight configured later was still four workers, and
    the later servers queued past the budget. A pool that is too small for the servers now is REPLACED by a larger one; the old one is shut down without
    waiting - its running reads finish on their own threads and their futures were already handed out. It never shrinks."""
    global _evidence_pool
    wanted = min(EVIDENCE_WORKERS_MAX, max(EVIDENCE_WORKERS, 2 * ssh_servers))
    with _evidence_pool_lock:
        if _evidence_pool is None or _evidence_pool._max_workers < wanted:
            old = _evidence_pool
            _evidence_pool = concurrent.futures.ThreadPoolExecutor(
                max_workers=wanted, thread_name_prefix="jen-evidence-tail"
            )
            if old is not None:
                old.shutdown(wait=False)
        return _evidence_pool


#: A FIXED phrase per failure code - never the exception text, which can carry a host, a path or a library message (v5.68.0-beta.24, Q159, item 2).
READ_FAILURE_PHRASES = {
    "transport": "SSH failed",
    "no-helper": "the helper is missing",
    "missing": "the log is missing",
    "error": "the read failed",
    "no-ssh": "no SSH host is configured",
}


def _tail_one(server: dict) -> dict:
    path = _log_tail.path_for(
        server
    )  # v5.69.0-beta.6 (Q175): the server's own logger file, else [kea] dhcp4_log_path - the one definition Trace and the sweep share
    if not path:
        return {"ok": False, "code": "missing"}
    # v5.68.0-beta.17 (Q152): the layer below this function's own 30 s per-MAC cache - one read per server and path is shared
    # with Trace's live watch (jen.services.log_tail), so a watcher and an Investigation page do not each tail the log
    return _log_tail.tail(server, path, TAIL_LINES, timeout=TAIL_TIMEOUT_S)


def log_path6(server: dict, read: bool = True) -> str:
    """(Q283, D14) Where `server`'s kea-dhcp6 writes the log Jen reads: `log_tail.path_for(server, service="dhcp6")`; never the
    kea-dhcp4 file."""
    return _log_tail.path_for(server, read, service="dhcp6")


def _tail_one6(server: dict) -> dict:
    path = log_path6(server)
    if not path:
        return {"ok": False, "code": "missing"}
    return _log_tail.tail(server, path, TAIL_LINES, timeout=TAIL_TIMEOUT_S)


def pool_used(subnet_id, pool_text) -> int | None:
    """Active (state 0, unexpired) leases of `subnet_id` whose address lies inside the pool, or None when the pool cannot be
    read or the lease table cannot be reached."""
    bounds = _pools.parse_pool(pool_text)
    if bounds is None:
        return None
    try:
        # every subnet: a count of one subnet's pool, asked for a subject `authorize()` has already let through
        return _store.active_count_in_range(int(subnet_id), bounds[0], bounds[1], scope=_store.Scope.ALL)
    except Exception as e:
        logger.warning(f"explain_context: pool occupancy for subnet {subnet_id} {pool_text!r} failed: {e}")
        return None


def holder_of(ip, mac, accessible_ids=None) -> dict | None:
    """The active lease on `ip` held by a hardware address other than `mac`: {"mac", "expire", "linkable": True} or None.
    `accessible_ids` is None for a caller who may see every subnet, else the set of subnet ids they may see; a lease in any
    other subnet is reported as nothing."""
    try:
        # every subnet: `accessible_ids` below judges the row's subnet in Python, as it did
        row = _store.active_lease_at(str(ip), scope=_store.Scope.ALL)
    except Exception as e:
        logger.warning(f"explain_context: holder lookup for {ip!r} failed: {e}")
        return None
    if not row or not row.get("mac_hex"):
        return None
    holder_mac = ":".join(row["mac_hex"][i : i + 2] for i in range(0, len(row["mac_hex"]), 2)).lower()
    if holder_mac == (mac or "").lower():
        return None
    if accessible_ids is not None and int(row["subnet_id"] or 0) not in {int(i) for i in accessible_ids}:
        return None
    expire = row.get("expire")
    return {"mac": holder_mac, "expire": expire.strftime("%Y-%m-%d %H:%M UTC") if expire else "", "linkable": True}


HA_ACTIVE_STATES = ("hot-standby", "load-balancing", "partner-down")


def _name(server: dict) -> str:
    return server.get("name") or server.get("ssh_host") or f"Server {server.get('id')}"


def _serves_clients(server: dict) -> bool:
    """Does `server`'s HA state say it is answering clients right now (the Servers page's own reading, `kea_ha.ha_status`): it has a
    local state that serves and holds scopes. A standby in hot-standby holds none until its partner is down."""
    from jen.services import kea_ha as _ha

    try:
        status = _ha.ha_status(server)
    except Exception as e:
        logger.warning(f"explain_context: HA status for {_name(server)} failed: {type(e).__name__}")
        return False
    local = (status or {}).get("local") or {}
    return bool(local.get("scopes")) and local.get("state") in HA_ACTIVE_STATES


#: v5.68.0-beta.22 (Q157): two exchanges whose corrected times are this close are "at about the same time" - the first server in order wins and the
#: other is named as also having logged the client.
CLOCK_TIE_S = 5

_evidence_memo: tuple | None = (
    None  # (monotonic time, signature of the configured servers, ordered server KEYS, ha_order)
)


def _server_key(server: dict) -> str:
    """A server's identity across config reloads: its id as text. Never the dict object - a reload that rebuilds `KEA_SERVERS` makes new dicts for the same
    servers, and object identity then names nothing (v5.68.0-beta.25, Q160, item 3)."""
    return str(server.get("id"))


def _signature(servers: list[dict]) -> tuple:
    """What the memoised order is a function of: each server's id, API URL and SSH host. A changed address under the same id invalidates the memo."""
    return tuple((_server_key(s), s.get("api_url"), s.get("ssh_host")) for s in servers)


def _evidence_plan(deadline: float, servers: list[dict]) -> tuple[list[dict], str | None]:
    """(servers in the order to read them, ha_order): the HA-ACTIVE server(s) first, then every other configured server in order. With one server (the
    usual case) that is the server and no HA question is asked. `ha_order` is None when the order is known, "partial" when some servers' HA probes did
    not answer in time (those are ordered after the ones that did, in configured order) and "unknown" when none did.

    v5.68.0-beta.21 (Q156): the answer is MEMOISED for `LOG_TTL_S`, so across every caller - the Overview, Explain, Config and Changes of one
    `/client` render, `/tools/explain`, a second person - there is at most one `status-get` per server per 30 seconds. A server whose Control Agent
    is down costs its 10 s timeout once in that window, not once per call. The memo is keyed by the configured server ids, so adding or removing a
    server is seen at once - and (Q159) it stores whatever was LEARNED, partial or not.

    v5.68.0-beta.24 (Q159, item 5): the probes ran sequentially BEFORE the log budget started - N unreachable Control Agents cost 10 s each on top of
    the 20 s. They now run on the evidence pool concurrently, against the SAME `deadline` the log reads use, capped at HA_PROBE_BUDGET_S.

    v5.68.0-beta.26 (Q161, item 4): `servers` is the SNAPSHOT of the configuration that `read_log` took for this request, and this function never reads
    the server configuration itself. It used to read it again after `read_log` had read it: a configuration reload between the two, with the same ids,
    mapped the future that was read from the OLD host onto the NEW server's name and clock offset - wrong provenance, and no exception to say so."""
    global _evidence_memo
    servers = list(servers)
    if len(servers) < 2:
        return servers, None
    signature = _signature(servers)
    now = time.monotonic()
    if _evidence_memo is not None and _evidence_memo[1] == signature and now - _evidence_memo[0] < LOG_TTL_S:
        # v5.68.0-beta.25 (Q160, item 3): the memo holds KEYS, and the list is rebuilt from the servers as configured NOW - it used to hold the dict
        # objects of 30 s ago, which `read_log` then looked up in a table built from the current ones (a KeyError after any reload that rebuilt them)
        by_key = {_server_key(s): s for s in servers}
        keys = _evidence_memo[2]
        return [by_key[k] for k in keys if k in by_key] + [
            s for s in servers if _server_key(s) not in keys
        ], _evidence_memo[3]
    probe_deadline = min(deadline, now + HA_PROBE_BUDGET_S)
    pool = _pool(len(servers))
    probes = {_server_key(s): pool.submit(_serves_clients, s) for s in servers}
    active, unanswered = [], []
    for s in servers:
        key = _server_key(s)
        try:
            if probes[key].result(timeout=max(0.0, probe_deadline - time.monotonic())):
                active.append(key)
        except concurrent.futures.TimeoutError:
            probes[key].cancel()
            unanswered.append(key)
        except Exception as e:  # `_serves_clients` catches its own; a pool fault is "did not answer"
            logger.warning(f"explain_context: HA probe for {_name(s)} raised {type(e).__name__}")
            unanswered.append(key)
    answered_rest = [
        _server_key(s) for s in servers if _server_key(s) not in active and _server_key(s) not in unanswered
    ]
    keys = active + answered_rest + unanswered
    ha_order = None if not unanswered else ("unknown" if len(unanswered) == len(servers) else "partial")
    if ha_order == "unknown":
        keys = [_server_key(s) for s in servers]  # nothing was learned: configured order
    _evidence_memo = (time.monotonic(), signature, keys, ha_order)
    by_key = {_server_key(s): s for s in servers}
    return [by_key[k] for k in keys], ha_order


def _clock_offset_s(server: dict) -> float | None:
    """The Kea host's log-clock offset from UTC, in seconds, when the Problems sweep has measured it (Q144); else None."""
    try:
        from jen.services import client_problems as _cp

        return _cp._clock_get(server.get("id"))
    except Exception:
        return None


def _utc_of(server: dict, tx: dict):
    """The exchange's last line as a naive UTC time, or None when the host's log-clock offset is unknown (the comparison across servers is then
    not made - never a guess)."""
    offset = _clock_offset_s(server)
    when = _li._when(tx["last"])
    if offset is None or when is None:
        return None
    from datetime import timedelta

    return when - timedelta(seconds=offset)


def _before_config_change(server: dict, at_text: str, service: str = "dhcp4") -> bool:
    """Was an exchange logged at `at_text` (the Kea host's own clock) BEFORE the newest config revision Jen holds for `server`? Only
    answered when the host's clock offset is known (it is a comparison across two clocks); otherwise False - never a guess."""
    offset = _clock_offset_s(server)
    if offset is None:
        return False
    when = _li._when(at_text)
    if when is None:
        return False
    try:
        from datetime import datetime, timedelta, timezone

        from jen.services import config_revisions as _rev

        latest = _rev.latest(server.get("id"), service)
        # (Q224, AJ10) `created_at` is the DATABASE host's stamp and `when` the Kea host's, corrected by the Kea host's offset into Jen's clock: the revision is placed in Jen's clock the same
        # way, by the age the database measured with its own clock (`age_seconds`), never by its stamp. A row with no measured age (an older store) answers False, as an absent row does
        age = (latest or {}).get("age_seconds")
        if not isinstance(age, (int, float)) or isinstance(age, bool) or age < 0:
            return False
        created = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(
            seconds=float(age)
        )  # naive UTC, as `when` is
        return bool(created > when - timedelta(seconds=offset) + timedelta(seconds=5))
    except Exception as e:
        logger.warning(f"explain_context: config revision lookup failed: {type(e).__name__}")
        return False


def _view_from(server: dict, tx: dict | None, family: str = "v4") -> dict:
    """The log view for one server's tail: the inputs of the ONE exchange chosen, and where they came from."""
    view = {"classes": None, "query": None, "cid": None, "state": "ok", "message": "", "transaction": None}
    if family == "v6":
        view.update(subnet=None, interface="", hwaddr="")
    view["server"] = {"id": server.get("id"), "name": _name(server)}
    if tx is None:
        return view
    old = _before_config_change(server, tx["last"], "dhcp6" if family == "v6" else "dhcp4")
    if family == "v6":
        view.update(subnet=tx["subnet"], interface=tx["interface"], hwaddr=tx["hwaddr"])
    classes = dict(tx["classes"], before_config_change=True) if tx["classes"] and old else tx["classes"]
    view.update(
        classes=classes,
        query=tx["query"],
        cid=tx.get("cid"),
        transaction={
            "tid": tx["tid"],
            "first": tx["first"],
            "at": tx["last"],
            "complete": tx["complete"],
            "before_config_change": old,
        },
    )
    return view


def read_log6(duid: str, *, allowed: bool, fetch: bool = True) -> dict:
    """(Q283) What kea-dhcp6's log says about the client with this DUID: `read_log`'s view, with `subnet` ({"subnet_id", "at"},
    {"failed": True, "at"} or None), `interface` and `hwaddr` beside `classes` and `query`, all from the ONE exchange `transaction`
    names. The client is found by its DUID and the exchange by DUID and transaction id; a MAC is never the key (D21). Same states,
    same restriction (only a caller with every subnet), same servers, budget and cache as `read_log`."""
    return _read_evidence(_li.norm_duid(duid), "v6", allowed=allowed, fetch=fetch)


def read_log(mac: str, *, allowed: bool, fetch: bool = True) -> dict:
    """What Kea's log says about `mac`: {"classes", "query", "cid", "transaction", "server", "state", "message"}. The three inputs all
    come from the ONE exchange `transaction` names ({"tid", "first", "at", "complete", "before_config_change"}), read from the
    `server` ({"id", "name"}) that supplied it. `state` is "ok", "not-allowed" (the caller may not read the log), "no-server",
    "no-helper", "missing" (no log file), "error", or "not-fetched" (`fetch=False` and nothing cached: the Overview asks without
    paying for the round trip)."""
    return _read_evidence(mac, "v4", allowed=allowed, fetch=fetch)


def _read_evidence(mac: str, family: str, *, allowed: bool, fetch: bool) -> dict:
    """`read_log` (family "v4": `mac` is the MAC, kea-dhcp4's log) and `read_log6` ("v6": `mac` is the DUID as bare hex, kea-dhcp6's
    log). One body: the servers, the order, the budget, the failures and the cache are the same for both."""
    v6 = family == "v6"
    daemon = "kea-dhcp6" if v6 else "kea-dhcp4"
    path_of = log_path6 if v6 else _log_tail.path_for
    empty = {"classes": None, "query": None, "cid": None, "transaction": None, "server": None}
    if v6:
        empty.update(subnet=None, interface="", hwaddr="")
    if not allowed:
        return {**empty, "state": "not-allowed", "message": ""}
    # v5.68.0-beta.21 (Q156): `allowed`, the cache and `fetch` are decided BEFORE anything asks a server a question. The order of the servers
    # (`_evidence_plan`) needs an HA `status-get` per server - a 10 s timeout for one whose Control Agent is down - and it used to be computed
    # first, so the Overview's "never a fresh round trip" read (`fetch=False`) and every cached read paid for it. The two states that only need the
    # CONFIGURED servers, not their order, are still answered from the configuration alone.
    # v5.68.0-beta.26 (Q161, item 4): the configuration is read ONCE per request, here, as a snapshot of copies. Everything below - the tails that are
    # submitted, the order the probes give, the names and clock offsets the view reports - is taken from THIS list, so a configuration reload in the middle
    # of a request cannot attach a result that was read from one host to a server that is now another. The next request takes a later snapshot.
    configured = [dict(s) for s in (extensions.KEA_SERVERS or [])]
    if not configured:
        return {**empty, "state": "no-server", "message": "No Kea server is configured."}
    if not any(s.get("ssh_host") for s in configured):
        return {**empty, "state": "no-helper", "message": "Reading Kea's log needs SSH access to the Kea host."}
    key = ("log6" if v6 else "log", (mac or "").lower())
    cached = _log_cache.get(key)
    if cached and time.monotonic() - cached[0] < cached[2]:
        return cached[1]
    if not fetch:
        return {**empty, "state": "not-fetched", "message": ""}
    # The ONE deadline is taken first (v5.68.0-beta.24, Q159, item 5): it covers the HA probes that order the servers as well as the log reads, which
    # are submitted at once with them - a probe that never answers cannot start the clock late. Every SSH server is asked AT ONCE (v5.68.0-beta.23,
    # Q158); the loop below reads the answers in the order the probes gave, each against the same deadline.
    deadline = time.monotonic() + EVIDENCE_BUDGET_S
    ssh_servers = [server for server in configured if server.get("ssh_host")]
    pending = {
        _server_key(server): _pool(len(configured)).submit(_tail_one6 if v6 else _tail_one, server)
        for server in ssh_servers
    }
    servers, ha_order = _evidence_plan(deadline, configured)
    complete = []  # (server, tx, utc time or None) for every reachable server whose log holds a COMPLETE exchange of the client
    first_ok = None  # a server whose log was read but never named the client
    fallback = None  # an exchange that has no class list or packet dump (the client id only)
    problem = None  # why the first server that could not be read could not be
    not_checked = []  # servers whose answer did not arrive inside EVIDENCE_BUDGET_S
    read_failures = []  # servers whose read FAILED (v5.68.0-beta.24, Q159, item 2), whether or not another server's exchange was found
    for server in servers:
        if not server.get("ssh_host"):
            problem = problem or {
                **empty,
                "state": "no-helper",
                "message": "Reading Kea's log needs SSH access to the Kea host.",
            }
            read_failures.append({"server": _name(server), "reason": READ_FAILURE_PHRASES["no-ssh"]})
            continue
        future = pending.get(_server_key(server))
        if future is None:
            # a server in the plan that was not among the ones submitted (the configuration changed between the two reads): not checked, never an exception
            not_checked.append(_name(server))
            logger.warning(
                f"explain_context: {_name(server)} was not in the set of logs submitted; reported as not checked"
            )
            continue
        try:
            res = future.result(timeout=max(0.0, deadline - time.monotonic()))
        except concurrent.futures.TimeoutError:
            future.cancel()  # a read that has not started never will; one that has runs out its own timeout and its result is dropped
            not_checked.append(_name(server))
            logger.warning(f"explain_context: {_name(server)}'s log was not read inside {EVIDENCE_BUDGET_S} s")
            continue
        except Exception as e:
            # the tail never raises by contract; a pool or thread fault must not take the page with it
            logger.error(f"explain_context: reading {_name(server)}'s log raised {type(e).__name__}: {e}")
            problem = problem or {**empty, "state": "error", "message": "Could not read Kea's log."}
            read_failures.append({"server": _name(server), "reason": READ_FAILURE_PHRASES["error"]})
            continue
        if res.get("code") == "no-helper":
            problem = problem or {
                **empty,
                "state": "no-helper",
                "message": "Reading Kea's log needs the Kea host helper.",
            }
            read_failures.append({"server": _name(server), "reason": READ_FAILURE_PHRASES["no-helper"]})
            continue
        if res.get("code") == "missing":
            problem = problem or {
                **empty,
                "state": "missing",
                "message": (
                    (
                        # (D14) a packaged kea-dhcp6 logs to stdout, with no timestamp: there is then no file to read
                        f"kea-dhcp6's log is not a readable file at {path_of(server)}. A packaged kea-dhcp6 logs to its standard "
                        "output; give its logger a file output under /var/log/kea to have Explain read it."
                        if v6
                        else f"Kea's log was not found at {path_of(server)}."
                    )
                    if path_of(server)
                    else f"Jen has no log file it may read for this server (give {daemon}'s logger a file output under /var/log/kea, or set the log path under Settings → Kea → SSH)."
                ),
            }
            read_failures.append({"server": _name(server), "reason": READ_FAILURE_PHRASES["missing"]})
            continue
        if not res.get("ok"):
            logger.error(f"explain_context: tail_log failed on {_name(server)}: {res.get('detail')}")
            problem = problem or {**empty, "state": "error", "message": "Could not read Kea's log."}
            read_failures.append(
                {
                    "server": _name(server),
                    "reason": READ_FAILURE_PHRASES["transport" if res.get("transport") else "error"],
                }
            )
            continue
        tx = (_li.latest_transaction6 if v6 else _li.latest_transaction)(res.get("lines", []), mac)
        if tx is None:
            first_ok = first_ok or _view_from(server, None, family)
            continue
        if tx["complete"]:
            complete.append((server, tx, _utc_of(server, tx)))
            continue
        fallback = fallback or _view_from(server, tx, family)
    view = None
    if complete:
        # v5.68.0-beta.22 (Q157): the NEWEST complete exchange across the reachable servers, not the first one in server order - after a failover the
        # old active's older exchange used to beat the standby's newer one. Two exchanges are ordered only when both servers' log-clock offsets are
        # known (the Problems sweep measures them); within CLOCK_TIE_S, or with an offset unknown, the first in `_evidence_servers` order (the
        # HA-active server) wins. Fields are never mixed across transactions: the view is built from the ONE exchange chosen.
        best = complete[0]
        for candidate in complete[1:]:
            if (
                best[2] is not None
                and candidate[2] is not None
                and (candidate[2] - best[2]).total_seconds() > CLOCK_TIE_S
            ):
                best = candidate
        view = _view_from(best[0], best[1], family)
        # v5.68.0-beta.23 (Q158): every OTHER server that logged a complete exchange is named, and whether the two can be COMPARED. beta.22 named
        # a server only when both log-clock offsets were known and the times were within CLOCK_TIE_S, so with an offset unknown the second exchange
        # was silently not mentioned although the docstring said it was: "comparable" True = both offsets known and within the tie window ("at about
        # the same time"); False = a clock could not be compared, so the first in order was chosen by position. Two comparable exchanges more than
        # CLOCK_TIE_S apart are not "also" - the newer one won, and the older one is simply older.
        others = []
        for server, _tx, utc in complete:
            if server is best[0]:
                continue
            if best[2] is None or utc is None:
                others.append({"server": _name(server), "comparable": False})
            elif abs((utc - best[2]).total_seconds()) <= CLOCK_TIE_S:
                others.append({"server": _name(server), "comparable": True})
        if others:
            view["other_complete"] = others
    if view is None:
        view = fallback or first_ok or problem or {**empty, "state": "error", "message": "Could not read Kea's log."}
    if read_failures:
        view["read_failures"] = (
            read_failures  # (item 2) disclosed whenever a server failed, an exchange from another one or not
        )
    if ha_order:
        view["ha_order"] = (
            ha_order  # (item 5) "partial" | "unknown": the tab says the servers were read in configured order
        )
    if not_checked:
        view["not_checked"] = not_checked
        if view.get("state") == "error" and not view.get("transaction"):
            view["message"] = f"{_plural(len(not_checked), 'server')} could not be checked in time. " + (
                view.get("message") or ""
            )
    if len(_log_cache) > 256:
        _log_cache.clear()
    # a view built from a failure or from servers that did not answer in time is kept for the short window the shared tail cache keeps a failed read
    # (fixup 4, F7a): 30 s would hide a late answer, and a server that was only slow, for half a minute
    keep = _log_tail.TTL_S if (not_checked or read_failures or view.get("state") == "error") else LOG_TTL_S
    _log_cache[key] = (time.monotonic(), view, keep)
    return view


def clear_log_cache() -> None:
    global _evidence_memo
    _evidence_memo = None
    _log_cache.clear()
    _log_tail.clear()  # the shared 3 s read below this per-MAC cache (v5.68.0-beta.17, Q152)


def run(cfg, built: dict, *, subnet_id, lease, reservations, accessible_ids=None, lease_subnet_name=None) -> dict:
    """explain() with the lookups wired: the client and class list from `explain_inputs.build()`, the pool and holder
    lookups bound to this caller's scope. `lease_subnet_name` (Q248, V20): the name of the lease's subnet, passed only for a
    subnet the caller may see."""
    return _explain.explain(
        cfg,
        built["client"],
        subnet_id=subnet_id,
        reservations=reservations,
        lease=lease,
        assigned_classes=built["assigned"],
        pool_used=pool_used,
        holder_of=lambda ip, mac: holder_of(ip, mac, accessible_ids),
        lease_subnet_name=lease_subnet_name,
        # (Q286, KQ) `accessible_ids` is None for a caller with every subnet: the engine reads no sibling outside it
        visible=accessible_ids,
    )


def hint_for(result: dict, log_view: dict) -> str:
    """The sentence under the 'supply what is missing' form: what is still missing, and — when the cause is the log level —
    the setting that would let Jen read it. '' when nothing is missing."""
    missing = list((result or {}).get("missing_inputs") or [])
    if not missing:
        return ""
    state = (log_view or {}).get("state")
    if state == "not-allowed":
        return "Reading Kea's log for these needs an admin with access to every subnet; type them below."
    if state in ("no-helper", "no-server", "missing", "error"):
        return (log_view.get("message") or "Kea's log is not available.") + " Type what is missing below."
    return _li.level_hint(missing)


# re-exported so callers import one module for the whole Explain input story
build_inputs = _inputs.build
provenance = _inputs.provenance


# ── a DHCPv6 client (Q283) ───────────────────────────────────────────────────────────────────────────────────────────────────────


def pool_used6(subnet_id, kind: str, pool, visible) -> dict | None:
    """What stands in one pool of IPv6 subnet `subnet_id`: `kind` "na" an entry of `pools`, "pd" an entry of `pd-pools`. Read through
    the store's IPv6 lease reader and counted by `dhcp_explain6.count_pool`: {"leased": current leases, "declined": declined
    addresses, "addresses": each one's text}. None when the pool or the leases cannot be read.
    (Q284, E1) `visible`: None for a caller who may see every subnet, else the ids of the IPv6 subnets it may see. A pool of a subnet
    outside it is not counted at all: None, with nothing read."""
    from jen.services import dhcp_explain6 as _explain6

    try:
        subnet_id = int(subnet_id)
        if visible is not None and subnet_id not in visible:
            return None
        # every subnet of the store: one subnet's pool, and that subnet is one the caller may see (checked above)
        page = _store.lease6_page(_store.Lease6Query(subnet_id=subnet_id, show_expired=True), scope=_store.Scope.ALL)
        return _explain6.count_pool(page.rows, subnet_id, kind, pool)
    except Exception as e:
        logger.warning(f"explain_context: IPv6 pool occupancy for subnet {subnet_id} failed: {type(e).__name__}: {e}")
        return None


class NotRead(RuntimeError):
    """(Q284, E6) A lookup the evaluation asked for could not be read. It is raised, never turned into "there is none"."""


def reservations6_of(visible) -> tuple[list[dict] | None, str]:
    """(Q284, E3, E8) (every IPv6 reservation of the subnets in `visible` and the global ones, "") as the store's rows, or (None,
    why they could not be read). `visible` as `pool_used6` takes it: a reservation of a subnet outside it is dropped here, before
    anything reads it. Rows a file's reservation shadows are left out. The rows are COUNTED (an address reserved for another client
    is not free), so the reading is the complete one: one without the configuration file's part is "could not be read"."""
    try:
        found = _store.reservations6(scope=_store.Scope.ALL, complete=True)
    except Exception as e:
        logger.warning(f"explain_context: IPv6 reservations could not be read: {type(e).__name__}: {e}")
        return None, "IPv6 reservations could not be read"
    rows = [
        dict(row)
        for row in found.rows
        # (Q285, IE) a global reservation (no subnet id) is for a caller with every subnet only: RBAC-008
        if not row["shadowed"] and (visible is None or (row["subnet_id"] and row["subnet_id"] in visible))
    ]
    return rows, ""


def holder_of6(value, kind: str, duid: str, accessible_ids=None) -> dict | None:
    """The current lease on an address (or a delegated prefix, by its own address) held by a DUID other than `duid`:
    {"duid", "expire", "linkable": True, "who"} or None; `{"declined": True, ...}` for an address a client declined (Q285). `accessible_ids` is None for a caller who may see every subnet, else the
    caller's subnets (`access.session_subnets()`); a lease in an IPv6 subnet the caller may not see is reported as nothing."""
    from jen.services import access as _access

    def _seen(subnet_id) -> bool:
        return _access.subnet6_visible(
            subnet_id, accessible_ids if accessible_ids is not None else (), all_subnets=accessible_ids is None
        )

    try:
        # (Q285, IF e) a DECLINED address is held by nobody and is not handed out, to the client it is reserved for either: Kea gives
        # that client an address from a pool (measured on real kea-dhcp6 and on this page over a `lease6` row in state 1). The lookup
        # below reads current leases only, and a declined row carries no DUID, so it read "nobody holds it".
        page = _store.lease6_page(
            _store.Lease6Query(address=str(value).split("/")[0], show_expired=True), scope=_store.Scope.ALL
        )
        for lease in page.rows:
            if lease.get("state") == 1 and not lease.get("expired") and _seen(lease.get("subnet_id")):
                return {"declined": True, "duid": "", "expire": "", "linkable": False, "who": ""}
        row = _store.lease6_to_release(str(value).split("/")[0], scope=_store.Scope.ALL)
    except Exception as e:
        # (Q284, E6) not read is not "nobody holds it": the engine says it cannot tell
        logger.warning(f"explain_context: IPv6 holder lookup failed: {type(e).__name__}: {e}")
        raise NotRead("the leases could not be read") from e
    if not row or not row.get("duid_hex"):
        return None
    holder = _li.norm_duid(row["duid_hex"])
    if not holder or holder == _li.norm_duid(duid):
        return None
    if not _seen(row.get("subnet_id")):
        return None
    shown = ":".join(holder[i : i + 2] for i in range(0, len(holder), 2))
    expire = row.get("expire")
    return {
        "duid": shown,
        "expire": expire.strftime("%Y-%m-%d %H:%M UTC") if hasattr(expire, "strftime") else "",
        "linkable": True,
        "who": shown,
    }


def run6(
    cfg,
    built: dict,
    *,
    visible,
    subnet_id,
    leases,
    reservations,
    accessible_ids=None,
    lease_subnet_name=None,
    every_reservation=None,
    leases_unread="",
    reservations_unread="",
) -> dict:
    """explain6() with the lookups wired: the client, class list and selected subnet from `explain_inputs.build6()`, the pool and
    holder lookups bound to this caller's scope. (Q284, E1) `visible` has no default: None for a caller who may see every subnet,
    else the ids of the IPv6 subnets it may see; the engine and the pool count both keep to it. `every_reservation`:
    `reservations6_of(visible)`'s rows (None: not read), from which the engine learns what is reserved for other clients."""
    from jen.services import dhcp_explain6 as _explain6

    duid = built["client"].get("duid") or ""
    allowed = None if visible is None else {int(i) for i in visible}

    def _global_in_force() -> bool:
        """Does `reservations-global` stand anywhere this caller may read: the top level, a shared network, one of its subnets?"""
        networks = [n for n in cfg.get("shared-networks") or [] if isinstance(n, dict)]
        subnets = [x for x in cfg.get("subnet6") or [] if isinstance(x, dict)]
        subnets += [x for n in networks for x in n.get("subnet6") or [] if isinstance(x, dict)]
        # (Q286, KQ) a shared network with no subnet the caller may see has no say: its flag would show through a withheld free count
        mine = [
            n for n in networks if any(isinstance(x, dict) and x.get("id") in allowed for x in n.get("subnet6") or [])
        ]
        return any(
            scope.get("reservations-global") is True
            for scope in [cfg, *mine, *(x for x in subnets if x.get("id") in allowed)]
        )

    def reserved_in(subnet_id):
        if every_reservation is None:
            return None
        if subnet_id == 0 and allowed is not None and _global_in_force():
            # (Q285, IE with IU) the global reservations are for a caller with every subnet only (RBAC-008), so a limited caller's
            # rows hold none of them; where Kea honors global reservations they are "not read", never "there are none", and no
            # free count is made over them. The same for every DUID, so the words tell nothing of who has one.
            return None
        return [row for row in every_reservation if (row.get("subnet_id") or 0) == subnet_id]

    return _explain6.explain6(
        cfg,
        built["client"],
        visible=allowed,
        subnet_id=subnet_id,
        reservations=reservations,
        leases=leases,
        assigned_classes=built["assigned"],
        selected_by_kea=built["selected"],
        pool_used=lambda sid, kind, pool: pool_used6(sid, kind, pool, allowed),
        holder_of=lambda value, kind: holder_of6(value, kind, duid, accessible_ids),
        lease_subnet_name=lease_subnet_name,
        reserved_in=reserved_in,
        leases_unread=leases_unread,
        reservations_unread=reservations_unread,
    )


def hint_for6(result: dict, log_view: dict) -> str:
    """`hint_for`, for a DHCPv6 result: what is still missing and the kea-dhcp6 log level that would let Jen read it; and, when Jen
    could not tell which subnet Kea selects, the level that names it."""
    missing = list((result or {}).get("missing_inputs") or [])
    selection = ((result or {}).get("selection") or {}).get("state")
    if selection in ("unknown", "undecided") and not (log_view or {}).get("subnet"):
        missing.append("subnet")
    if not missing:
        return ""
    state = (log_view or {}).get("state")
    if state == "not-allowed":
        return "Reading Kea's log for these needs an admin with access to every subnet; type them below."
    if state in ("no-helper", "no-server", "missing", "error"):
        return (log_view.get("message") or "Kea's log is not available.") + " Type what is missing below."
    return _li.level_hint6(missing)


build_inputs6 = _inputs.build6
provenance6 = _inputs.provenance6

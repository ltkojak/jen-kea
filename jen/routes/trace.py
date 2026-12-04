"""
jen/routes/trace.py
────────────────────
v5.48.0 (Q49) — "what actually happened to this client": /tools/trace tails
a Kea server's kea-dhcp4 log (helper op `tail-log` — no capture, no new
privilege), keeps the lines that name one MAC, and shows them grouped
into exchanges next to Explain's prediction for the same client.

Admin only, and subnet-restricted: the log can contain other clients'
data, so the MAC's current lease/reservation subnet must be one the user
can access (a MAC Jen has never seen leased or reserved is only shown to a
user with access to every subnet — there's no subnet to check against).
Never part of the support bundle.
"""

import logging

from flask import Blueprint, abort, render_template, request
from flask_login import current_user, login_required

import jen.services.auth as __auth
import jen.services.capabilities as __caps
import jen.services.investigation_logging as __inv
import jen.services.kea_log_trace as __trace
import jen.services.log_tail as __log_tail
from jen import extensions
from jen.routes.explain import _hex_identifier, _load_lease, _load_reservations
from jen.services import client_subject as __subject
from jen.services.access import admin_required as _admin_required
from jen.services.access import diagnostic_surface, get_accessible_subnet_map
from jen.services.dhcp_explain import explain
from jen.services.subnet_context import dhcp4_config
from jen.services.text import is_whole

logger = logging.getLogger(__name__)
bp = Blueprint("trace", __name__)

# tail-log's own hard cap (jen-kea-helper op_tail_log) — asking for more
# would just be silently truncated to this.
MAX_LINES = 1000
DEFAULT_LINES = 1000
WATCH_STEP_S = 3
WATCH_MAX_S = 600  # ten minutes (v5.68.0-beta.3, Q138: was 5 s for 60 s)
# One tail must not hold a worker for the helper's 60 s default when the host hangs.
TAIL_TIMEOUT_S = 15
NEEDS_HELPER = "Trace needs the Kea host helper (Settings → Kea → SSH → Install helper)."


def _pick_server(raw: str) -> dict | None:
    servers = extensions.KEA_SERVERS or []
    if is_whole(raw):
        for s in servers:
            if str(s.get("id")) == raw:
                return s
    return servers[0] if servers else None


@bp.route("/tools/trace")
@login_required
@_admin_required
@diagnostic_surface(subject="client")
def trace_page():
    # Kea's log has no per-line subnet boundary Jen can trust: the last 1000
    # lines can carry a MAC's EARLIER activity in a subnet the caller cannot
    # access, whatever its current lease says. So, like config history and
    # Doctor, Trace needs unrestricted subnet access (docs/ARCHITECTURE.md §2)
    # — the "unrestricted" policy, via client_subject.authorize() (v5.63.0,
    # Q82), same as the Investigation page's own Trace tab uses.
    try:
        __subject.authorize(
            __subject.ClientSubject(kind="mac"), rule="unrestricted", all_subnets=current_user.all_subnets
        )
    except __subject.ClientNotAuthorized:
        abort(403, description="Trace needs access to all subnets.")
    mac_raw = (request.args.get("mac") or "").strip().lower()
    server = _pick_server((request.args.get("server") or "").strip())
    try:
        lines = max(50, min(int(request.args.get("lines", DEFAULT_LINES)), MAX_LINES))
    except ValueError:
        lines = DEFAULT_LINES
    watch = request.args.get("watch") == "1"
    try:
        watched_s = max(0, int(request.args.get("t", 0)))
    except ValueError:
        watched_s = 0
    # Watch mode re-tails every WATCH_STEP_S via hx-get, for at most
    # WATCH_MAX_S — enforced here, server-side (the partial simply stops
    # emitting hx-trigger), not by page JS.
    watching = watch and watched_s < WATCH_MAX_S

    # v5.69.0-beta.6 (Q175): where THIS server's kea-dhcp4 writes its log - its own logger's file, else [kea] dhcp4_log_path (services/log_tail.path_for, the one definition)
    # (a page that only shows the path never opens a session for it: the cached answer, else the configured one - the read happens when a client is asked about)
    log_path = __log_tail.path_for(server, read=bool(mac_raw)) if server else __trace.log_path_for(None)

    ctx = {
        "mac": mac_raw,
        "servers": extensions.KEA_SERVERS or [],
        "server_id": str(server.get("id")) if server else "",
        "lines": lines,
        "watching": watching,
        "next_t": watched_s + WATCH_STEP_S,
        "watch_step": WATCH_STEP_S,
        "watch_max": WATCH_MAX_S,
        "log_path": log_path,
        "error": "",
        "groups": None,
        "note": "",
        "reservations_unread": "",
        "explained": None,
        "subnet_id": None,
        "total_events": 0,
        # v5.68.0-beta.3 (Q138): what is on, for the control card and the "turning it on would add" note
        "investigation": {e["server_id"]: e for e in __inv.active()},
        "server": server,
    }

    if mac_raw:
        if not __auth.valid_mac(mac_raw):
            ctx["error"] = "That isn't a MAC address (expected aa:bb:cc:dd:ee:ff)."
        elif server is None:
            ctx["error"] = "No Kea server is configured."
        else:
            mac_hex = _hex_identifier(mac_raw)
            lease = _load_lease(mac_hex)
            reservations = _load_reservations(mac_hex, "")
            ctx["reservations_unread"] = __subject.unread_of(
                reservations
            )  # (Q269, BR17) shown beside "What Jen expects"
            subnet_map = get_accessible_subnet_map()
            known_subnets = {int(lease["subnet_id"])} if lease and lease.get("subnet_id") else set()
            known_subnets |= {int(r["subnet_id"]) for r in reservations if r["subnet_id"]}
            # Helper-only: a host Jen has recorded as having NO helper is refused
            # without touching SSH, and tail_log(helper_only) never falls back to
            # the legacy `sudo tail` grant. Any other host — including one
            # recorded below v5 — still gets its attempt: a recorded version can
            # be stale (a helper updated by hand), and the attempt is how Jen
            # learns the real one, so gating on `caps.trace` here would refuse
            # such a host forever. (v5.64.0, Q83 — "known missing" is read from
            # capabilities, and so is the sentence.)
            caps = __caps.for_server(server.get("id"), probe_kea=False)
            if caps.helper_known and not caps.helper:
                res = {"ok": False, "code": "no-helper"}
                trace_refusal = caps.why("trace")
            else:
                # v5.68.0-beta.17 (Q152): one cached read per server and path for WATCH_STEP_S, shared by every watcher and by Explain's
                # log read - two admins watching the same server cost the Kea host one tail per step, not two
                res = (
                    __log_tail.tail(server, log_path, lines, timeout=TAIL_TIMEOUT_S)
                    if log_path
                    else {"ok": False, "code": "missing"}  # no file the host would read: nothing to ask it
                )
                trace_refusal = NEEDS_HELPER
            if res["code"] == "no-helper":
                ctx["error"] = trace_refusal
            elif res["code"] == "missing":
                ctx["error"] = (
                    (
                        f"Log file not found on the Kea server: {log_path}. "
                        if log_path
                        else "Jen has no log file it may read for this server. "
                    )
                    + "If kea-dhcp4 logs to stdout or the system journal, give its logger a file output under /var/log/kea (Doctor shows the lines to paste); "
                    "if it logs elsewhere under /var/log, set the log path under Settings → Kea → SSH (dhcp4_log_path)."
                )
            elif not res["ok"]:
                logger.error(f"trace: tail_log failed: {res.get('detail')}")
                ctx["error"] = "Could not read the Kea log. Check server logs for details."
            else:
                log_lines = res.get("lines", [])
                events = __trace.parse_lines(log_lines, mac_raw)
                ctx["groups"] = list(reversed(__trace.group_exchanges(events)))
                ctx["total_events"] = len(events)
                ctx["note"] = __trace.visibility_note(events, len(log_lines))
                if not any(e["level"] == "DEBUG" for e in events) and str(server.get("id")) not in ctx["investigation"]:
                    ctx["note"] += (
                        f" Investigation logging on {server.get('name')} (the card above) adds the classes Kea assigned, subnet "
                        "selection and each packet's options for a few minutes, and the Kea host puts the level back by itself."
                    )

            chosen = next(iter(known_subnets & set(subnet_map)), None)
            if chosen is not None:
                cfg = dhcp4_config()
                if cfg:
                    result = explain(
                        cfg,
                        {"mac": mac_raw},
                        subnet_id=chosen,
                        reservations=[r for r in reservations if r["subnet_id"] in (0, *subnet_map)],
                        lease=lease,
                    )
                    if result.get("ok"):
                        ctx["explained"] = result
                        ctx["subnet_id"] = chosen

    if request.headers.get("HX-Request") == "true":
        return render_template("_trace_results.html", **ctx)
    return render_template("trace.html", **ctx)

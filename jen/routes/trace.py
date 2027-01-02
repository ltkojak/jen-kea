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

import ipaddress
import logging
import re
from urllib.parse import quote

from flask import Blueprint, abort, render_template, request, session
from flask_login import current_user, login_required

import jen.services.auth as __auth
import jen.services.capabilities as __caps
import jen.services.investigation_logging as __inv
import jen.services.kea6 as __kea6
import jen.services.kea_log_trace as __trace
import jen.services.kea_log_trace6 as __trace6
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
# (Q283, D14) where kea-dhcp6 writes the log when nothing else says: the same default the IPv4 side has, with the daemon's own name
DEFAULT_LOG6 = "/var/log/kea/kea-dhcp6.log"


def _pick_server(raw: str) -> dict | None:
    servers = extensions.KEA_SERVERS or []
    if is_whole(raw):
        for s in servers:
            if str(s.get("id")) == raw:
                return s
    return servers[0] if servers else None


def _log_path6(server: dict | None, read: bool) -> str:
    """Where `server`'s kea-dhcp6 writes the log Jen reads (D14): `log_tail.path_for(server, service="dhcp6")`, the one definition (the `kea-dhcp6` logger's own
    file, else the configured path); with no server, the default path of the daemon."""
    return __log_tail.path_for(server, read=read, service="dhcp6") if server is not None else DEFAULT_LOG6


def _v6_subjects(raw_values: list[str]) -> tuple[list[str], list[str], str]:
    """(DUIDs as lowercase hex, IPv6 addresses, error sentence) of the `duid` values of the query: a DUID in any spelling (`duid:` prefix, colons, hyphens, any case) or an
    IPv6 address. Each value may hold several, separated by commas or spaces. The error is "" when every item was one or the other.

    (Q284, T6) What an item is, is `client_subject.detect_kind`'s answer - the detector `/client` and the search box use - read the way Explain's DHCPv6 field reads
    it (lane E of the same Q): `duid:` in front is always a DUID; text the detector reads as an IPv6 address is an address, except eight colon-separated hex pairs,
    which are a legal 8-byte DUID as well and are refused with both spellings; anything else is a DUID when it is written as one (hex, or hex pairs with `:` or
    `-`). A word of hex letters in groups that are not pairs (`decade-face`) is a hostname and is refused. This function had a detector of its own, which
    searched the eight pairs as an address and took the word as a DUID."""
    duids: list[str] = []
    addrs: list[str] = []
    for raw in raw_values:
        for item in re.split(r"[,\s]+", raw.strip()):
            if not item:
                continue
            kind, value = __subject.detect_kind(item)
            if not item.lower().startswith("duid:"):
                if kind == "ipv6" and __subject.EIGHT_PAIRS.match(item):
                    return (
                        [],
                        [],
                        f"{item} can be read as a DUID of 8 bytes and as an IPv6 address. Write duid:{item} for the DUID, or "
                        f"{ipaddress.IPv6Address(item).compressed} for the address.",
                    )
                if kind == "ipv6":
                    addrs.append(str(ipaddress.ip_address(value)))
                    continue
                kind, value = __subject.detect_kind("duid:" + item) if __subject.DUID_WRITTEN.match(item) else ("", "")
            if kind == "duid" and len(value) % 2 == 0 and 2 <= len(value) // 2 <= 130:
                duids.append(value)
                continue
            return (
                [],
                [],
                f"{item[:60]!r} is neither a DUID (hex, for example 00:03:00:01:aa:bb:cc:dd:ee:01) nor an IPv6 address.",
            )
    return list(dict.fromkeys(duids)), list(dict.fromkeys(addrs)), ""


def _tail_log(server: dict, log_path: str, lines: int) -> tuple[dict, str]:
    """(the tail result, the sentence for a host with no helper): one cached read per server and path for WATCH_STEP_S, shared by every watcher and by Explain's log read
    (v5.68.0-beta.17, Q152). A host Jen has recorded as having NO helper is refused without touching SSH, and tail_log(helper_only) never falls back to the legacy `sudo tail`
    grant. Any other host - including one recorded below v5 - still gets its attempt: a recorded version can be stale (a helper updated by hand), and the attempt is how Jen
    learns the real one, so gating on `caps.trace` here would refuse such a host forever. (v5.64.0, Q83 - "known missing" is read from capabilities, and so is the sentence.)
    Both families' traces read through this one function (Q283)."""
    caps = __caps.for_server(server.get("id"), probe_kea=False)
    if caps.helper_known and not caps.helper:
        return {"ok": False, "code": "no-helper"}, caps.why("trace")
    res = (
        __log_tail.tail(server, log_path, lines, timeout=TAIL_TIMEOUT_S)
        if log_path
        else {"ok": False, "code": "missing"}  # no file the host would read: nothing to ask it
    )
    return res, NEEDS_HELPER


def _trace6(server: dict | None, duids: list[str], addrs: list[str], lines: int, ctx: dict) -> dict:
    """The DHCPv6 half of the page (Q283, D16, D22): kea-dhcp6's log, the lines of these DUIDs (and of the DUIDs that hold these addresses), grouped by packet. Never reached
    with IPv6 off, and subject to the same rule as the IPv4 trace (the caller has been through `authorize(rule="unrestricted")`)."""
    v6 = {
        "duids": duids,
        "addresses": addrs,
        "error": "",
        "groups": None,
        "note": "",
        "total_events": 0,
        "log_path": "",
        "show_who": bool(addrs) or len(duids) > 1,
    }
    if server is None:
        v6["error"] = "No Kea server is configured."
        return v6
    log_path = _log_path6(server, read=True)
    v6["log_path"] = log_path
    res, trace_refusal = _tail_log(server, log_path, lines)
    if res["code"] == "no-helper":
        v6["error"] = trace_refusal
    elif res["code"] == "missing":
        v6["error"] = (
            (
                f"Log file not found on the Kea server: {log_path}. "
                if log_path
                else "Jen has no log file it may read for this server's kea-dhcp6. "
            )
            # (Q284, FP) no "Doctor shows the lines to paste" here: the Doctor reads kea-dhcp4's logger only
            + "If kea-dhcp6 logs to stdout or the system journal, give its logger a file output under /var/log/kea; "
            "if it logs elsewhere under /var/log, set the log path under Settings → Kea → SSH (dhcp6_log_path)."
        )
    elif not res["ok"]:
        logger.error(f"trace: tail_log failed for kea-dhcp6: {res.get('detail')}")
        v6["error"] = "Could not read the Kea log. Check server logs for details."
    else:
        log_lines = res.get("lines", [])
        if log_lines and not __trace6.count_lines6(log_lines):
            v6["error"] = __trace6.unreadable_note6(len(log_lines))
        else:
            # (Q284, T6) ONE reading of the lines for every DUID and address asked: a line of the file is one event. (It was one reading for each address,
            # put together by `id(e)` - and each reading makes its events anew, so two addresses of one client showed every line twice.)
            events = __trace6.parse_lines6(log_lines, duid=duids, address=addrs)
            v6["groups"] = list(reversed(__trace6.group_packets6(events)))
            v6["total_events"] = len(events)
            v6["note"] = __trace6.visibility_note6(events, len(log_lines))
    return v6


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
    # (Q283, D16) a DHCPv6 client by DUID or IPv6 address - only while IPv6 is on; with it off the parameter is not read and the page is what it was
    v6_on = __kea6.is_ipv6_enabled()
    v6_raw = [x for x in request.args.getlist("duid") if x.strip()] if v6_on else []
    v6_duids, v6_addrs, v6_error = _v6_subjects(v6_raw) if v6_raw else ([], [], "")

    # v5.69.0-beta.6 (Q175): where THIS server's kea-dhcp4 writes its log - its own logger's file, else [kea] dhcp4_log_path (services/log_tail.path_for, the one definition)
    # (a page that only shows the path never opens a session for it: the cached answer, else the configured one - the read happens when a client is asked about)
    log_path = __log_tail.path_for(server, read=bool(mac_raw)) if server else __trace.log_path_for(None)
    v6_subject = v6_duids + v6_addrs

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
        "investigation": __inv.by_server(),
        "server": server,
        # (Q283) the DHCPv6 half: None with IPv6 off or no DUID/address asked, so the IPv4 page and its partial are byte-for-byte what they were
        "v6": None,
        "v6_value": ", ".join(v6_raw),
        "v6_query": "".join(f"&duid={quote(x, safe='')}" for x in v6_subject),
        "v6_back": ("duid:" + v6_duids[0]) if v6_duids else (v6_addrs[0] if v6_addrs else ""),
        "v6_log_path": _log_path6(server, read=False) if v6_on and server else "",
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
            res, trace_refusal = _tail_log(server, log_path, lines)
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
                if not any(e["level"] == "DEBUG" for e in events) and "dhcp4" not in ctx["investigation"].get(
                    str(server.get("id")), {}
                ):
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

    if v6_error:
        ctx["v6"] = {
            "error": v6_error,
            "groups": None,
            "duids": [],
            "addresses": [],
            "note": "",
            "total_events": 0,
            "log_path": "",
            "show_who": False,
        }
    elif v6_subject:
        ctx["v6"] = _trace6(server, v6_duids, v6_addrs, lines, ctx)

    if request.headers.get("HX-Request") == "true":
        return render_template("_trace_results.html", **ctx)
    ctx["ends_box"] = session.pop(
        __inv.ENDS_BOX, None
    )  # (Q291, E26) the box of a turn-on that was declined, shown once
    return render_template("trace.html", **ctx)

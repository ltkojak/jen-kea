"""
jen/routes/dashboard.py
────────────────────────
Dashboard and stats routes.
"""

import contextlib
import json
import logging
import secrets

from flask import Blueprint, Response, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

import jen.models.db as __db
import jen.services.alerts as __alerts
import jen.services.client_subject as __client_subject
import jen.services.dashboard_catalog as __dcatalog
import jen.services.dashboard_prefs as __dprefs
import jen.services.fingerprint as __fp
import jen.services.health as __health
import jen.services.ipv6_cards as __cards
import jen.services.kea as __kea
import jen.services.kea6 as __kea6
import jen.services.kea_config_view as __view
import jen.services.kea_store as __store
import jen.services.pools as __pools
from jen import extensions
from jen.services.access import (
    accessible_subnet6_map,
    diagnostic_surface,
    scope_for_user,
    sees_reservation_in,
    subnet6_visible,
)
from jen.services.fingerprint import DEVICE_TYPE_DISPLAY

logger = logging.getLogger(__name__)
bp = Blueprint("dashboard", __name__)


def _JEN_VERSION():
    from jen import JEN_VERSION

    return JEN_VERSION


_STATS6_KEYS = (
    "active",
    "active_why",
    "reserved",
    "reserved_why",
    "na_capacity",
    "na_used",
    "na_pct",
    "pd_capacity",
    "pd_used",
    "pd_pct",
)


def _get_ipv6_dashboard_summary(visible6, cards=None):
    """
    v5.0 Phase 2 — Dashboard's answer to "genuinely v6-aware stats OR an
    explicit v4-only label, never a silently-incomplete number" (plan
    doc). Returns None when v6 is off or unconfigured, in which case the
    template shows the "(IPv4 only)" label on the existing Total Summary
    widget instead — every existing dashboard number stays exactly what
    it always was (a v4 count), just honestly labeled rather than
    implying it's the whole picture.

    Deliberately a small, separate summary rather than folding v6 counts
    into the existing total-active/dynamic/reserved/pool-used numbers:
    those are v4-specific concepts (a single valid_lifetime, a finite
    pool-of-addresses percentage) that don't have a like-for-like v6
    equivalent — see the lease6_history schema note from Phase 0 on why
    NA/PD were kept as separate counts rather than summed into one
    "leases" figure.
    """
    # v5.68.0-beta.8 (Q143) — `visible6` is the CALLER's v6 map (access.accessible_subnet6_map()). It was totaled over EVERY v6
    # subnet for every caller, so a subnet-scoped user's "Active (v6)" and "+ N IPv6" counted (and so disclosed the size of)
    # subnets they cannot see.
    if not __kea6.is_ipv6_enabled() or not visible6:
        return None
    # (Q276) the active figure is ONE count over exactly those subnets (`ipv6_cards`); a count that could not be read is `None` with the
    # store's sentence, printed "Not read": it was no card at all (the whole summary None) or a zero.
    # (Q277, BY8) a page that has already built its cards passes them: the counts are read ONCE per render, not once for the summary and once
    # for the cards (a kea-dhcp6 that hangs cost two timeouts)
    return __cards.totals(__cards.subnet6_cards(visible6) if cards is None else cards)


def _get_subnets6_data(accessible_v4_ids) -> list:
    """
    v5.45.0 (Q46) — per-v6-subnet {active, reserved} counts for the
    dashboard's merged v4/v6 stat-grid: one card per v4 subnet, with a
    paired v6 subnet's numbers nested inside it (matched via
    the v4 subnet it is paired with - the config-driven pairing, deliberately not
    name/VLAN-guessed), and any unpaired v6 subnet rendered as its own
    standalone card.

    A v6 card is held to the one v6 access rule (access.subnet6_visible, v5.68.0-beta.8 / Q143): paired to an
    accessible v4 subnet, or - when unpaired - visible only to an all_subnets user. The card's `paired_v4_id` is for
    NESTING it in its v4 card, never a decision.

    (Q276) `active` is ONE read over the caller's subnets and is None, with `active_why`, where it could not be read (never a zero);
    `reserved` is None, with `reserved_why`, where the install cannot read IPv6 reservations.
    """
    if not __kea6.is_ipv6_enabled() or not extensions.SUBNET6_MAP:
        return []
    visible = {
        subnet_id: info
        for subnet_id, info in extensions.SUBNET6_MAP.items()
        if subnet6_visible(
            subnet_id,
            accessible_v4_ids,
            all_subnets=current_user.all_subnets,
            own6_ids=getattr(
                current_user, "subnet6_access_list", ()
            ),  # (Q280) the IPv6 subnets the account is given by their own id
        )
    }
    return __cards.subnet6_cards(visible)


@bp.route("/")
@login_required
def dashboard():
    # v5.67.0 (Q115) — the one-time /setup entry redirect: a superadmin,
    # the first time they EVER land on the dashboard with Kea not yet
    # connected, goes to /setup once instead — covers every login path
    # (forced password change, a normal login, an answers-file install
    # with the admin password already set, OIDC, a passkey), not just
    # one of them, since this is the one page every successful login
    # reaches. Never fires again after that, even if Kea is later
    # disconnected (a first-run nudge, not a standing gate — Getting
    # started links into /setup for anyone who wants it later).
    if current_user.role == "superadmin":
        from jen.services import setup_wizard

        if setup_wizard.needs_entry_redirect():
            setup_wizard.mark_entry_redirect_shown()
            return redirect(url_for("setup.setup_home"))
    try:
        hours = float(request.args.get("hours", "0.5"))
    except ValueError:
        hours = 0.5
    if hours not in (0.5, 1, 4, 8, 12, 24):
        hours = 0.5
    hours_str = str(int(hours)) if hours == int(hours) else str(hours)

    # Build skeleton stats — filtered to subnets this user can access
    accessible_subnet_map = current_user.filter_subnet_map(extensions.SUBNET_MAP)
    stats = {
        sid: {
            "active": "…",
            "dynamic": "…",
            "reservations": "…",
            "name": info["name"],
            "cidr": info["cidr"],
            "routers": "",
            "dns_servers": "",
        }
        for sid, info in accessible_subnet_map.items()
    }

    # Enrich with routers + DNS from Kea config (static values, render server-side)
    kea_config_error = None
    try:
        kea_cfg = __kea.kea_command("config-get", server=__kea.get_active_kea_server())
        kea_subnets = {}
        if isinstance(kea_cfg, dict) and kea_cfg.get("result") == 0:
            for s, _sn in __view.iter_subnet4((kea_cfg.get("arguments") or {}).get("Dhcp4", {})):
                sid = s.get("id")
                routers = ""
                dns_servers = ""
                for opt in s.get("option-data", []):
                    if opt.get("name") == "routers":
                        routers = opt.get("data", "")
                    elif opt.get("name") == "domain-name-servers":
                        dns_servers = opt.get("data", "")
                kea_subnets[sid] = {"routers": routers, "dns_servers": dns_servers}
        elif isinstance(kea_cfg, dict):
            # v5.28.1 (Q26, D3) — this used to be swallowed silently, so
            # e.g. a direct-mode host answering as the wrong daemon (D1)
            # rendered an otherwise-normal-looking page with every
            # subnet's gateway/DNS fields just blank.
            kea_config_error = kea_cfg.get("text")
        for sid in stats:
            if sid in kea_subnets:
                stats[sid]["routers"] = kea_subnets[sid]["routers"]
                stats[sid]["dns_servers"] = kea_subnets[sid]["dns_servers"]
    except Exception:
        pass  # Non-fatal — cards still render without gateway/DNS

    server_statuses = [
        {"server": s, "up": None, "ha_state": None, "ha_partner": None, "version": ""} for s in extensions.KEA_SERVERS
    ]

    recent = []
    device_info = {}
    try:
        window_seconds = int(hours * 3600)
        # Filter recent leases to accessible subnets: the account's own scope, applied inside the door as it is for every list
        for row in __store.recent_active_leases_since(window_seconds, scope=scope_for_user()):
            mac = ":".join(row["mac_hex"][i : i + 2] for i in range(0, 12, 2)) if row["mac_hex"] else ""
            sname = extensions.SUBNET_MAP.get(row["subnet_id"], {}).get("name", str(row["subnet_id"]))
            recent.append(
                {
                    "ip": row["ip"],
                    "hostname": row["hostname"] or "",
                    "mac": mac,
                    "subnet_id": row["subnet_id"],
                    "subnet_name": sname,
                    "obtained": row["obtained"],
                }
            )
        mac_list = [row["mac"] for row in recent if row.get("mac")]
        device_info = __fp.get_device_info_map(mac_list)
    except Exception as e:
        logger.error(f"Dashboard recent leases error: {e}")

    subnets6 = _get_subnets6_data(
        set(accessible_subnet_map.keys())
    )  # (Q277, BY8) read once: the summary is computed from these cards
    for (
        _card
    ) in subnets6:  # (Q281) a paired IPv6 subnet nests in its IPv4 card only where that card is drawn for this caller
        _card["pair_drawn"] = _card["paired_v4_id"] in stats
    template_vars = {
        "stats": stats,
        "recent": recent,
        "kea_up": None,
        "subnet_map": accessible_subnet_map,
        "pool_sizes": {},
        "hours": hours_str,
        "server_statuses": server_statuses,
        "device_info": device_info,
        "get_manufacturer_icon_url": __fp.get_manufacturer_icon_url,
        "device_type_display": __fp.DEVICE_TYPE_DISPLAY,
        "ipv6_summary": _get_ipv6_dashboard_summary(accessible_subnet6_map(), cards=subnets6),
        "subnets6": subnets6,
        "kea_config_error": kea_config_error,
        "widget_catalog": __dprefs.catalog_for(current_user.role in ("admin", "superadmin")),
    }
    # HTMX time window change — return just the recent leases rows
    if request.headers.get("HX-Request") == "true":
        return render_template("_recent_leases_rows.html", **template_vars), 200
    return render_template("dashboard.html", **template_vars)


# ─────────────────────────────────────────
# Dashboard Preferences
# ─────────────────────────────────────────
@bp.route("/api/dashboard/save-prefs", methods=["POST"])
@login_required
def save_dashboard_prefs():
    """v5.54.0 (Q61) — accepts either the v1 body (`{"widgets": [...]}`, kept
    for any older client-side cache still holding one) or the v2 body
    (`{"v": 2, "panels": [...], "subnets": {...}, "compact": bool}`) and
    validates it server-side either way — `dashboard_prefs.validate()` is the
    only place a client value reaches storage, so an inaccessible subnet id
    can never be pinned/ordered/hidden into a stored preference."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        # a JSON array, string or number passed `"panels" in body` and then blew up on `.get` (a 500)
        return jsonify({"ok": False, "error": "expected a JSON object"}), 400
    raw = body if "panels" in body or body.get("v") == 2 else body.get("widgets", [])
    accessible_ids = set(current_user.filter_subnet_map(extensions.SUBNET_MAP).keys())
    prefs = __dprefs.validate(raw, accessible_ids, admin=current_user.role in ("admin", "superadmin"))
    try:
        with __db.jen_db() as db:
            with db.cursor() as cur:
                cur.execute(
                    """INSERT INTO dashboard_prefs (user_id, widgets)
                               VALUES (%s, %s)
                               ON DUPLICATE KEY UPDATE widgets=%s, updated_at=NOW()""",
                    (current_user.id, json.dumps(prefs), json.dumps(prefs)),
                )
            db.commit()
        return jsonify({"ok": True, **prefs})
    except Exception as e:
        logger.error(f"Error saving dashboard prefs: {e}")
        return jsonify({"error": "Could not save preferences."}), 500


@bp.route("/api/dashboard/get-prefs")
@login_required
def get_dashboard_prefs():
    accessible_ids = set(current_user.filter_subnet_map(extensions.SUBNET_MAP).keys())
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            cur.execute("SELECT widgets FROM dashboard_prefs WHERE user_id=%s", (current_user.id,))
            row = cur.fetchone()
        raw = json.loads(row["widgets"]) if row else None
    except Exception:
        raw = None
    prefs = __dprefs.validate(raw, accessible_ids, admin=current_user.role in ("admin", "superadmin"))
    # v1 shape too, for any cached client script that hasn't reloaded yet.
    prefs["widgets"] = [p["id"] for p in prefs["panels"]]
    return jsonify(prefs)


# ─────────────────────────────────────────
# Global Search


@bp.route("/api/dashboard/catalog-data")
@login_required
@diagnostic_surface(subject="client")
def dashboard_catalog_data():
    """v5.54.0 (Q61) — the seven catalog widgets are lazy, like the
    pre-existing sparklines/top-devices/alert-summary widgets: nothing here
    runs unless the caller names it (its widget must be enabled AND visible
    for the page's own loadCatalogWidget() to ever call this)."""
    requested = {w.strip() for w in request.args.get("widgets", "").split(",") if w.strip()}
    accessible = current_user.filter_subnet_map(extensions.SUBNET_MAP)
    out = {}
    try:
        if "forecast" in requested:
            out["forecast"] = __dcatalog.forecast_widget(accessible.keys())
        if "packet_health" in requested:
            servers = [
                {"id": s["id"], "name": s.get("name") or s.get("ssh_host") or f"Server {s['id']}"}
                for s in extensions.KEA_SERVERS
            ]
            out["packet_health"] = __dcatalog.packet_health_widget(servers)
        # v5.56.1 (Q68k) — readiness and ddns_errors both read Health
        # Center's full run_checks() pass; run it once here (only if one of
        # them is actually requested) instead of once per widget, which
        # doubled every Kea/DB/DNS/remote round trip Health Center makes
        # whenever both catalog widgets were enabled on the same dashboard.
        # Q248 (the "Needs attention" card): `attention` reads the same pass - a page that asks for it together with the two widgets pays for one run, and the
        # server read the card names its down servers from is handed to that run, never made twice.
        checks = None
        server_statuses = None
        if "readiness" in requested or "ddns_errors" in requested or "attention" in requested:
            shared_reads = {}
            if "attention" in requested:
                try:
                    server_statuses = __kea.get_all_server_status()
                    shared_reads["server_status"] = server_statuses
                except Exception as e:
                    logger.warning(f"dashboard catalog-data server status: {e}")
            try:
                checks = __health.run_checks(
                    {
                        "subnet_filter": current_user.can_access_subnet,
                        "unrestricted": current_user.all_subnets,
                        "admin": current_user.role in ("superadmin", "admin"),  # Q248 (V28)
                        "probe_kea6": False,  # (Q279) the dashboard asks no kea-dhcp6: it reads what the alert loop last learned
                        **shared_reads,
                    }
                )  # (Q204 second pass H1: the readiness rows are the caller's)
            except Exception as e:
                logger.warning(f"dashboard catalog-data health run_checks: {e}")
                checks = None
        if "attention" in requested:
            out["attention"] = __dcatalog.attention_widget(checks, server_statuses, accessible)
        if "readiness" in requested:
            out["readiness"] = __dcatalog.readiness_widget(checks)
        if "events_feed" in requested:
            out["events_feed"] = __dcatalog.events_feed_widget(accessible.keys(), current_user.all_subnets)
        if "ha_state" in requested:
            out["ha_state"] = __dcatalog.ha_state_widget(__kea.get_all_server_status())
        if "ddns_errors" in requested:
            out["ddns_errors"] = __dcatalog.ddns_errors_widget(checks)
        if "problems" in requested:
            # (Q283) a DHCPv6 client's row is counted for an account that may see its IPv6 subnet, while IPv6 is on
            problems6 = __kea6.is_ipv6_enabled()
            out["problems"] = __dcatalog.problems_widget(
                accessible.keys(),
                current_user.all_subnets,
                subnet6_ids=accessible_subnet6_map().keys() if problems6 else (),
                ipv6=problems6,
            )
        if "getting_started" in requested and current_user.role in ("admin", "superadmin"):
            out["getting_started"] = __dcatalog.getting_started_widget(current_user, current_user.role == "superadmin")
    except Exception as e:
        logger.error(f"dashboard catalog-data error: {e}")
        return jsonify({"error": "Could not load."}), 500
    return jsonify(out)


@bp.route("/api/stats")
@login_required
def api_stats():
    try:
        with __store.statements(beside_leases=True) as db:
            stats = {}
            accessible = current_user.filter_subnet_map(extensions.SUBNET_MAP)
            active_by_subnet = __store.active_counts(list(accessible), scope=scope_for_user())
            with db.cursor() as cur:
                for subnet_id, info in accessible.items():
                    if subnet_id not in active_by_subnet:
                        continue  # (Q265, BO25) the subnet left the map, or this caller's scope, after the list above was made: it is not in the answer
                    active = active_by_subnet[subnet_id]
                    dynamic = __store.lease_count_on(cur, "dashboard_api_stats_2", subnet_id)
                    cur.dashboard_api_stats_1(subnet_id=subnet_id)
                    reservations = cur.fetchone()["cnt"]
                    stats[str(subnet_id)] = {
                        "active": active,
                        "dynamic": dynamic,
                        "reservations": reservations,
                        "name": info["name"],
                        "cidr": info["cidr"],
                    }
        # v5.45.0 (Q46) — v6 per-subnet {active, reserved}, access-filtered
        # the same way as the v4 stats above, for the merged dashboard
        # grid's live poll. jsonify stringifies int dict keys anyway, so
        # this matches "subnets"'s own str(subnet_id) keying.
        # (Q276) `null` is "not read" (the sentence beside it), never a zero
        # (Q278) and a subnet with a finite pool carries the use of its pools (`na_*` addresses, `pd_*` delegated prefixes) so the card's bars follow the poll
        subnets6 = {
            s["id"]: {key: s[key] for key in _STATS6_KEYS if key in s}
            for s in _get_subnets6_data(set(accessible.keys()))
        }
        # Get pool sizes from Kea config
        pool_sizes = {}
        pool_defs = {}
        kea_config_error = None
        result = __kea.kea_command("config-get", server=__kea.get_active_kea_server())
        if result.get("result") == 0:
            for s, _sn in __view.iter_subnet4(result["arguments"].get("Dhcp4", {})):
                # v5.69.0-beta.2 (Q171): Kea's config lists EVERY subnet; `stats` three lines up is the caller's own. A restricted caller got the id and pool size of
                # each subnet they cannot see in `pool_sizes` - built here only for the subnets the caller may see (an unrestricted one still gets all of Kea's).
                if not (current_user.all_subnets or s["id"] in accessible):
                    continue
                # v5.68.0-beta.18 (Q153): total of every pool (ranges and CIDRs), judged per subnet; pool_used = active leases INSIDE them
                size = __pools.total_pool_size(s.get("pools", []))
                if size:
                    pool_sizes[str(s["id"])] = size
                    pool_defs[s["id"]] = s.get("pools", [])
        else:
            # v5.28.1 (Q26, D3) — surfaced to the frontend alongside the
            # other stats rather than left for pool_sizes to just be
            # empty with no explanation.
            kea_config_error = result.get("text")
        # Get Kea version
        kea_version = ""
        ver_result = __kea.kea_command("version-get")
        if ver_result.get("result") == 0:
            kea_version = (ver_result.get("arguments") or {}).get("extended", ver_result.get("text", ""))
            kea_version = kea_version.splitlines()[0] if kea_version else ""
        server_statuses = [
            {
                "id": s["id"],
                "name": s["name"],
                "up": __kea.kea_is_up(server=s),
                "role": s.get("role", "primary"),
                "ha_state": None,
                "version": "",
            }
            for s in extensions.KEA_SERVERS
        ]
        # v5.68.0-beta.20 (Q155): pool use is `null` until it is MEASURED. When the consumption pass fails (or Kea's config could not be read) the
        # key used to be left out and the page showed `dynamic` under the pool-use label - the old number, on a different question. Now every
        # subnet carries `pool_used: null` and the page says "unavailable".
        for entry in stats.values():
            entry["pool_used"] = None
        if pool_defs:
            try:
                pool_scope = scope_for_user()
                for sid, defs in pool_defs.items():
                    if str(sid) in stats:
                        stats[str(sid)]["pool_used"] = __store.pool_use(sid, defs, scope=pool_scope)
            except Exception as e:
                logger.warning(f"api_stats: pool consumption skipped: {e}")
                for entry in stats.values():
                    entry["pool_used"] = (
                        None  # a pass that died half-way must not leave some subnets measured and others guessed
                    )
        # Add HA state and version for online servers
        for srv in server_statuses:
            if srv["up"]:
                if len(extensions.KEA_SERVERS) > 1:
                    ha = __kea.ha_arguments(
                        __kea.kea_command(
                            "ha-heartbeat", server=next(s for s in extensions.KEA_SERVERS if s["id"] == srv["id"])
                        )
                    )
                    if ha is not None:
                        srv["ha_state"] = __kea.ha_text(ha, "state", "")
                ver = __kea.kea_command(
                    "version-get", server=next(s for s in extensions.KEA_SERVERS if s["id"] == srv["id"])
                )
                if ver.get("result") == 0:
                    v = (ver.get("arguments") or {}).get("extended", ver.get("text", ""))
                    srv["version"] = v.splitlines()[0] if v else ""
        answer = {
            "subnets": stats,
            "pool_sizes": pool_sizes,
            "kea_up": any(s["up"] for s in server_statuses),
            "kea_version": kea_version,
            "servers": server_statuses,
            "kea_config_error": kea_config_error,
            "subnets6": subnets6,
        }
        # (Q269, BR12) the reservation counts above hold the table's rows alone while Kea's file cannot be read: the answer says so, additively
        unread = __store.config_reservations_unread()
        if unread:
            answer["incomplete"], answer["warning"] = True, unread
        return jsonify(answer)
    except __store.SAID_WHY as e:
        # (Q266, BO5) the store said why (Kea not answering, its lease commands not loaded): its own sentence, with the answer's usual shape
        logger.error(f"api_stats error: {e}")
        return jsonify(
            {"subnets": {}, "pool_sizes": {}, "kea_up": False, "servers": [], "subnets6": {}, "error": e.sentence}
        )
    except Exception as e:
        logger.error(f"api_stats error: {e}")
        return jsonify(
            {
                "subnets": {},
                "pool_sizes": {},
                "kea_up": False,
                "servers": [],
                "subnets6": {},
                "error": "Could not load dashboard stats.",
            }
        )


def _int_arg(name, default, low, high):
    """A query-string integer clamped into [low, high]; absent or not a number is `default` (v5.69.0-beta.2, Q171 - `days=abc` used to raise out of the view as a 500 and
    `days=-1` reached the SQL window)."""
    try:
        value = int(str(request.args.get(name, default)).strip())
    except (TypeError, ValueError):
        return default
    return max(low, min(value, high))


@bp.route("/api/lease-history")
@login_required
def api_lease_history():
    """
    Return 7-day utilization history for all subnets.
    Used by sparkline charts on subnet stat cards.
    Returns hourly buckets (or closest snapshot) for each subnet.
    """
    days = _int_arg("days", 7, 1, 90)
    subnet_id = request.args.get("subnet")
    # v4.4.9: this endpoint had no subnet-access check at all — a
    # subnet-restricted user could pass ?subnet=<any_id> for a specific
    # subnet's history, or omit it entirely and get every subnet's
    # history ungrouped by access. Both branches now respect
    # current_user's accessible subnets, same as api_stats()/
    # api_top_devices() in this same file already do correctly.
    if subnet_id:
        try:
            subnet_id_int = int(subnet_id)
        except (TypeError, ValueError):
            return jsonify({"history": {}, "error": "Invalid subnet id"}), 400
        if not current_user.can_access_subnet(subnet_id_int):
            return jsonify({"history": {}, "error": "Access denied"}), 403
    accessible_ids = list(current_user.filter_subnet_map(extensions.SUBNET_MAP).keys())
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            if subnet_id:
                cur.execute(
                    """
                        SELECT subnet_id,
                               DATE_FORMAT(snapshot_time, '%%Y-%%m-%%d %%H:00:00') AS hour,
                               AVG(pool_used)      AS used,
                               AVG(active_leases)  AS active,
                               MAX(pool_size)      AS pool_size
                        FROM lease_history
                        WHERE subnet_id=%s
                          AND snapshot_time >= DATE_SUB(NOW(), INTERVAL %s DAY)
                        GROUP BY subnet_id, hour
                        ORDER BY hour ASC
                    """,
                    (subnet_id, days),
                )
            elif accessible_ids:
                placeholders = ",".join(["%s"] * len(accessible_ids))
                cur.execute(
                    f"""
                        SELECT subnet_id,
                               DATE_FORMAT(snapshot_time, '%%Y-%%m-%%d %%H:00:00') AS hour,
                               AVG(pool_used)      AS used,
                               AVG(active_leases)  AS active,
                               MAX(pool_size)      AS pool_size
                        FROM lease_history
                        WHERE subnet_id IN ({placeholders})
                          AND snapshot_time >= DATE_SUB(NOW(), INTERVAL %s DAY)
                        GROUP BY subnet_id, hour
                        ORDER BY subnet_id, hour ASC
                    """,
                    accessible_ids + [days],
                )
            else:
                cur.execute("SELECT 1 FROM DUAL WHERE 1=0")  # no accessible subnets
            rows = cur.fetchall()

        # Group by subnet_id
        history = {}
        for row in rows:
            sid = str(row["subnet_id"])
            if sid not in history:
                history[sid] = []
            pool = row["pool_size"] or 0
            # v5.68.0-beta.19 (Q154): the percentage is the leases INSIDE the pools (pool_used) over the pool's total size; an hour whose
            # snapshots predate pool_used has none (None: nothing to draw), it is never read as 0. "u" is pool use, "a" the subnet's active count.
            used = None if row["used"] is None else float(row["used"])
            history[sid].append(
                {
                    "t": row["hour"],
                    "u": None if used is None else round(used, 1),
                    "a": round(float(row["active"] or 0), 1),
                    "pct": round(used / pool * 100, 1) if (pool > 0 and used is not None) else None,
                    "pool": pool,
                }
            )
        return jsonify({"history": history, "days": days})
    except Exception as e:
        logger.error(f"api_lease_history error: {e}")
        return jsonify({"history": {}, "error": "Could not load lease history."})


@bp.route("/api/top-devices")
@login_required
def api_top_devices():
    """
    Top 10 devices by lease activity in the last 30 days.
    Activity = number of distinct lease records seen in lease_history window.
    Falls back to most-recently-seen devices from the devices table.
    """
    try:
        accessible = current_user.filter_subnet_map(extensions.SUBNET_MAP)
        accessible_ids = list(accessible.keys())

        devices = []
        with __db.jen_db() as db, __store.statements(beside_leases=True) as kdb:
            with db.cursor() as cur:
                if not accessible_ids:
                    return jsonify({"devices": []})
                placeholders = ",".join(["%s"] * len(accessible_ids))
                # Top devices by how recently active and how many times seen
                cur.execute(
                    f"""
                    SELECT d.mac, d.device_name, d.last_hostname,
                           d.last_ip, d.last_subnet_id, d.last_seen,
                           COALESCE(d.manufacturer_override, d.manufacturer) AS manufacturer,
                           COALESCE(d.device_type_override, d.device_type) AS device_type,
                           COALESCE(d.device_icon_override, d.device_icon) AS device_icon,
                           DATEDIFF(NOW(), d.last_seen) AS days_inactive
                    FROM devices d
                    WHERE d.last_subnet_id IN ({placeholders})
                      AND d.last_seen >= DATE_SUB(NOW(), INTERVAL 30 DAY)
                    ORDER BY d.last_seen DESC
                    LIMIT 10
                """,
                    accessible_ids,
                )
                rows = cur.fetchall()

            with kdb.cursor() as kcur:
                for row in rows:
                    mac_hex = row["mac"].replace(":", "")
                    # (Q249) an IPv4 reservation, the rule of the Leases list (`leases.V4_RESERVATION`): a global one (subnet 0) counts, an IPv6 one (NULL) does not.
                    # (Q250) and only one the caller counts (`sees_reservation_in`: its own subnets and the global ones): the pin read every subnet, so a
                    # one-subnet account's device was pinned by a reservation in a subnet it may not see.
                    kcur.dashboard_api_top_devices_1(mac_hex=mac_hex)
                    has_reservation = any(sees_reservation_in(current_user, h["subnet_id"]) for h in kcur.fetchall())
                    subnet_name = accessible.get(row["last_subnet_id"], {}).get("name", "")
                    devices.append(
                        {
                            "mac": row["mac"],
                            "name": row["device_name"] or row["last_hostname"] or row["mac"],
                            "hostname": row["last_hostname"] or "",
                            "ip": row["last_ip"] or "",
                            "subnet": subnet_name,
                            "manufacturer": row["manufacturer"] or "",
                            "device_type": row["device_type"] or "",
                            "device_icon": row["device_icon"] or "",
                            "last_seen": row["last_seen"].isoformat() if row["last_seen"] else "",
                            "days_inactive": row["days_inactive"] or 0,
                            "has_reservation": has_reservation,
                        }
                    )
        return jsonify({"devices": devices})
    except Exception as e:
        logger.error(f"api_top_devices error: {e}")
        return jsonify({"devices": [], "error": "Could not load top devices."})


@bp.route("/api/alert-summary")
@login_required
def api_alert_summary():
    """Recent alerts for the dashboard alert summary widget."""
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            cur.execute("""
                    SELECT alert_type, channel_type, message, status, error, sent_at
                    FROM alert_log
                    ORDER BY sent_at DESC
                    LIMIT 10
                """)
            rows = cur.fetchall()
        alerts = []
        # v4.4.9: alert_log has no subnet_id column, and message text is
        # freeform — some alert types (utilization_high, new_lease, etc.)
        # embed a subnet name directly in the message. Rather than parse
        # message text to filter it (fragile, and a schema change to add
        # real subnet_id tracking is a bigger job than this fix), a
        # subnet-restricted user gets type/channel/status/timestamp but
        # not the message body itself, which is where any subnet-specific
        # detail actually lives. Unrestricted users are unaffected.
        show_message = current_user.all_subnets
        for row in rows:
            alerts.append(
                {
                    "type": row["alert_type"],
                    "icon": __alerts.ALERT_TYPE_ICONS.get(row["alert_type"], __alerts.DEFAULT_ALERT_ICON),
                    "channel": row["channel_type"],
                    "message": row["message"] if show_message else "",
                    # the client the message names, for the strip's Investigate link (Q134) - from the
                    # message, so it follows the message's own rule: unrestricted callers only
                    "client": __client_subject.identifier_in_text(row["message"]) if show_message else "",
                    "status": row["status"],
                    "error": row["error"] or "" if show_message else "",
                    "sent_at": row["sent_at"].strftime("%Y-%m-%d %H:%M UTC") if row["sent_at"] else "",
                }
            )
        return jsonify({"alerts": alerts})
    except Exception as e:
        logger.error(f"api_alert_summary error: {e}")
        return jsonify({"alerts": [], "error": "Could not load alert summary."})


@bp.route("/api/recent-leases")
@login_required
def api_recent_leases():
    """Recent leases for dashboard widget — returns HTML fragment."""
    from jen.services.fingerprint import get_device_info_map, get_manufacturer_icon_url

    try:
        hours = float(request.args.get("hours", "0.5"))
    except ValueError:
        hours = 0.5
    if hours not in (0.5, 1, 4, 8, 12, 24):
        hours = 0.5

    recent = []
    device_info = {}
    try:
        window_seconds = int(hours * 3600)
        # v4.4.9: this widget had no subnet filtering at all — any logged-in user saw the 50 most recent leases system-wide, including subnets
        # they're restricted away from. The account's own scope, applied inside the door.
        for row in __store.recent_active_leases_since(window_seconds, scope=scope_for_user()):
            mac = ":".join(row["mac_hex"][i : i + 2] for i in range(0, 12, 2)) if row["mac_hex"] else ""
            sname = extensions.SUBNET_MAP.get(row["subnet_id"], {}).get("name", str(row["subnet_id"]))
            recent.append(
                {
                    "ip": row["ip"],
                    "hostname": row["hostname"] or "",
                    "mac": mac,
                    "subnet_id": row["subnet_id"],
                    "subnet_name": sname,
                    "obtained": row["obtained"],
                }
            )
        mac_list = [row["mac"] for row in recent if row.get("mac")]
        device_info = get_device_info_map(mac_list)
    except Exception as e:
        logger.error(f"Recent leases error: {e}")

    return render_template(
        "_recent_leases.html",
        recent=recent,
        device_info=device_info,
        get_manufacturer_icon_url=get_manufacturer_icon_url,
        device_type_display=DEVICE_TYPE_DISPLAY,
    )


def _prom_label(value) -> str:
    """A Prometheus label VALUE in the text exposition format (v5.68.0-beta.19, Q154): backslash, newline and double quote are escaped.
    Subnet and server names are operator-typed free text; interpolated raw, a name containing a quote or a backslash ended the label early and broke
    the whole scrape (and the old workaround for server names STRIPPED the quote, silently renaming the series). Nothing is stripped now."""
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


@bp.route("/metrics")
def prometheus_metrics():
    """
    Prometheus metrics endpoint.
    Protect with a Bearer token by setting metrics_token in jen.config [server] section,
    or by restricting /metrics at the reverse proxy level.
    Only exposes aggregate counts — no individual MACs, IPs, or hostnames.

    v4.4.15: expanded from 2 metric families to 7. Live-queried metrics
    (active leases, reservation counts, per-server up/down) cost one
    cheap COUNT or one Kea API call per subnet/server per scrape — fine
    at homelab scale, and freshness matters for these. Pool size and
    utilization instead read the most recent row from lease_history
    rather than hitting Kea's config-get API on every scrape (which
    could be every 15s under a typical Prometheus scrape_interval) —
    that data is only as fresh as the last snapshot
    (snapshot_interval_minutes, 30min default), which is an explicit,
    documented tradeoff, not an oversight. All of this is exactly what
    Prometheus's own scrape-and-store model needs to produce a real
    trend line in Grafana — Jen doesn't need to compute a "trend"
    itself, repeated scrapes of a gauge over time already are one.

    v5.3.3 — this endpoint used to default to fully open (no
    metrics_token configured meant no auth at all) — a third-party
    review correctly called this out as backwards from a secure-by-
    default posture, even though the data exposed is deliberately
    limited to aggregate counts, never individual MACs/IPs/hostnames.
    Now defaults to closed: with neither metrics_token NOR the new
    metrics_open=true set, requests get 401. This IS a breaking change
    for anyone currently scraping without a token — see the changelog
    for exact upgrade instructions. metrics_open exists specifically
    to restore the old behavior for someone who's already decided that
    tradeoff is fine for their network (e.g. Jen bound to localhost
    behind their own scrape-time ACL), without silently reopening it
    for everyone on every upgrade.
    """
    # Optional token protection — set metrics_token in jen.config [server] to enable
    expected_token = extensions.cfg.get("server", "metrics_token", fallback="").strip() if extensions.cfg else ""
    metrics_open = extensions.cfg.getboolean("server", "metrics_open", fallback=False) if extensions.cfg else False

    if expected_token:
        # Bearer header only — a ?token= query string ends up verbatim in
        # gunicorn's access log (which v5.5.0 sends to stdout/journald).
        # Constant-time compare so a wrong token can't be timed byte-by-byte.
        auth = request.headers.get("Authorization", "")
        token = auth[7:].strip() if auth.startswith("Bearer ") else ""
        # .encode() — compare_digest on str rejects non-ASCII; bytes is safe
        # for any token an admin might have configured.
        if not secrets.compare_digest(token.encode(), expected_token.encode()):
            return Response("Unauthorized\n", status=401, mimetype="text/plain")
    elif not metrics_open:
        # Deliberately terse — don't hand an unauthenticated caller the
        # exact config keys to flip. The upgrade note is in the CHANGELOG.
        return Response("Unauthorized\n", status=401, mimetype="text/plain")

    lines = []

    # ── Active leases per subnet (live) ──────────────────────────────────
    lines.append("# HELP jen_subnet_active_leases Number of active leases per subnet")
    lines.append("# TYPE jen_subnet_active_leases gauge")
    active_by_subnet = {}
    try:
        # every subnet: the metrics are the install's own, read with the metrics token and no account
        counted = __store.active_counts(list(extensions.SUBNET_MAP), scope=__store.Scope.ALL)
        for subnet_id, info in extensions.SUBNET_MAP.items():
            if subnet_id not in counted:
                continue  # (Q265, BO25) the subnet left the map, or this caller's scope, after the list above was made: it is not in the answer
            cnt = counted[subnet_id]
            active_by_subnet[subnet_id] = cnt
            lines.append(
                f'jen_subnet_active_leases{{subnet="{_prom_label(info["name"])}",cidr="{_prom_label(info["cidr"])}"}} {cnt}'
            )
    except Exception:
        pass

    # ── Reservation count per subnet (live) ──────────────────────────────
    lines.append("# HELP jen_subnet_reserved_hosts Number of static reservations per subnet")
    lines.append("# TYPE jen_subnet_reserved_hosts gauge")
    try:
        # (Q278, D6) Where Kea's configuration file also holds reservations and it could not be read, the table's count is part of the
        # number, not the number: no sample, as the IPv6 twin prints none (a scrape then shows a gap where it showed a low number)
        if __store.config_reservations_unread() is None:
            with __store.statements(beside_leases=True) as db, db.cursor() as cur:
                for subnet_id, info in extensions.SUBNET_MAP.items():
                    cur.dashboard_prometheus_metrics_3(subnet_id=subnet_id)
                    cnt = cur.fetchone()["cnt"]
                    lines.append(
                        f'jen_subnet_reserved_hosts{{subnet="{_prom_label(info["name"])}",cidr="{_prom_label(info["cidr"])}"}} {cnt}'
                    )
    except Exception:
        pass

    # ── Pool size + utilization per subnet (from the periodic snapshot,
    #    NOT live — see docstring) ────────────────────────────────────────
    lines.append(
        "# HELP jen_subnet_pool_size Total addresses in the subnet's DHCP pool, "
        "from the most recent periodic snapshot (see snapshot_interval_minutes)"
    )
    lines.append("# TYPE jen_subnet_pool_size gauge")
    lines.append(
        "# HELP jen_subnet_utilization_ratio Pool use (the active leases inside the pools) / pool size (0.0-1.0), "
        "from the most recent periodic snapshot; absent for a subnet whose snapshot recorded no pool use"
    )
    lines.append("# TYPE jen_subnet_utilization_ratio gauge")
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            for subnet_id, info in extensions.SUBNET_MAP.items():
                cur.execute(
                    """
                        SELECT pool_used, pool_size FROM lease_history
                        WHERE subnet_id=%s ORDER BY snapshot_time DESC LIMIT 1
                    """,
                    (subnet_id,),
                )
                row = cur.fetchone()
                if row and row["pool_size"]:
                    # v5.68.0-beta.19 (Q154): pool_used / pool_size - the leases INSIDE the pools. A snapshot with no pool_used (taken before
                    # migration 34) is no reading: the pool size is still exported, the ratio is not.
                    lines.append(
                        f'jen_subnet_pool_size{{subnet="{_prom_label(info["name"])}",cidr="{_prom_label(info["cidr"])}"}} {row["pool_size"]}'
                    )
                    if row["pool_used"] is None:
                        continue
                    util = row["pool_used"] / row["pool_size"]
                    lines.append(
                        f'jen_subnet_utilization_ratio{{subnet="{_prom_label(info["name"])}",cidr="{_prom_label(info["cidr"])}"}} {util:.4f}'
                    )
    except Exception:
        pass

    # ── Pool exhaustion forecast per subnet (v5.36.0's forecast, reused
    #    from the same lease_history window api_v1_subnets already
    #    computes it from) — -1 when not rising or there isn't enough
    #    history yet, since Prometheus has no native "unknown" for a
    #    gauge and a missing series is easy to miss in a dashboard;
    #    -1 is an unambiguous "no forecast" a panel can filter on. ────
    lines.append(
        "# HELP jen_subnet_days_to_90pct Days until the lease trend reaches 90% of the pool "
        "(-1 when flat, falling, or there's not yet enough history)"
    )
    lines.append("# TYPE jen_subnet_days_to_90pct gauge")
    try:
        from jen.services import capacity as __capacity
        from jen.services.health import lease_history_window

        history = lease_history_window()
        for subnet_id, info in extensions.SUBNET_MAP.items():
            rows = history.get(subnet_id, [])
            days = __capacity.forecast(rows)["days_to_90pct"] if rows else None
            lines.append(
                f'jen_subnet_days_to_90pct{{subnet="{_prom_label(info["name"])}",cidr="{_prom_label(info["cidr"])}"}} '
                f"{days if days is not None else -1}"
            )
    except Exception:
        pass

    # ── Packet health counters per server (v5.41.0/Q42's server_stats —
    #    the latest snapshot row per server, same "read the snapshot,
    #    don't hit Kea live" tradeoff as pool_size/utilization above).
    #    Only pkt4-* keys, hyphens to underscores for a valid Prometheus
    #    name; v4-allocation-fail*/v4-lease-reuses are in packet_health.py's
    #    UI but out of scope for this metric family. Each pkt4-* counter
    #    is its own metric family (jen_server_pkt4_received_total, …) —
    #    grouped by metric name, not by server, since the exposition
    #    format requires every sample of one metric to be contiguous;
    #    collect everything first, then emit family by family. ──────────
    try:
        server_names = {s["id"]: s["name"] for s in extensions.KEA_SERVERS}
        by_metric: dict[str, list[tuple[str, int]]] = {}
        with __db.jen_db() as db, db.cursor() as cur:
            cur.execute(
                """
                SELECT ss.server_id, ss.stats FROM server_stats ss
                INNER JOIN (
                    SELECT server_id, MAX(snapshot_time) AS mx FROM server_stats GROUP BY server_id
                ) m ON m.server_id = ss.server_id AND m.mx = ss.snapshot_time
            """
            )
            for row in cur.fetchall():
                name = str(server_names.get(row["server_id"], row["server_id"]))
                stats = row["stats"]
                if isinstance(stats, str):
                    stats = json.loads(stats)
                for key, value in (stats or {}).items():
                    if not key.startswith("pkt4-"):
                        continue
                    metric_name = f"jen_server_{key.replace('-', '_')}_total"
                    by_metric.setdefault(metric_name, []).append((name, int(value)))
        for metric_name in sorted(by_metric):
            lines.append(
                f"# HELP {metric_name} DHCPv4 packet counter from the latest statistic-get-all "
                "snapshot per server (see Servers → Packet health) — a real counter, use rate()/increase()"
            )
            lines.append(f"# TYPE {metric_name} counter")
            for name, value in by_metric[metric_name]:
                lines.append(f'{metric_name}{{server="{_prom_label(name)}"}} {value}')
    except Exception:
        pass

    # ── Alerts sent, cumulative — a real Prometheus counter. alert_log is pruned by
    #    retention since v5.68.0-beta.17 (Q152), so the pruned rows are counted
    #    into a stored total first and added back (alerts.alert_sent_totals):
    #    the exported number never goes down ──────────────────────────────
    lines.append(
        "# HELP jen_alerts_sent_total Cumulative alerts sent, by type and status. "
        "A real counter — use rate()/increase() in PromQL for a firing rate."
    )
    lines.append("# TYPE jen_alerts_sent_total counter")
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            for (atype, status), cnt in sorted(__alerts.alert_sent_totals(cur).items()):
                lines.append(
                    f'jen_alerts_sent_total{{alert_type="{_prom_label(atype)}",status="{_prom_label(status)}"}} {cnt}'
                )
    except Exception:
        pass

    # ── Kea reachability, per-server (live — freshness matters here) ────
    lines.append("# HELP jen_kea_up Whether Kea DHCP is reachable (aggregate — see jen_server_up for multi-server)")
    lines.append("# TYPE jen_kea_up gauge")
    lines.append(f"jen_kea_up {1 if __kea.kea_is_up() else 0}")
    lines.append("# HELP jen_server_up Whether a specific configured Kea server is reachable")
    lines.append("# TYPE jen_server_up gauge")
    try:
        for status in __kea.get_all_server_status():
            name = str(status["server"].get("name", status["server"].get("id", "unknown")))
            lines.append(f'jen_server_up{{server="{_prom_label(name)}"}} {1 if status["up"] else 0}')
    except Exception:
        pass

    # ── v5.0 Phase 4 — IPv6 metrics. Deliberately separate metric names
    #    (jen_subnet6_*, jen_kea6_up) rather than adding a protocol label
    #    onto the existing v4 gauges — overloading jen_subnet_active_leases
    #    with an implicit "these are v4-only" assumption would silently
    #    break every dashboard/alert built against it the moment v6 numbers
    #    got mixed in. jen_ipv6_enabled is emitted unconditionally (0 or 1)
    #    so a scraper can tell the difference between "disabled" and
    #    "no v6 subnets reported anything this scrape" — the subnet-level
    #    families below are simply absent (not zeroed) when v6 is off,
    #    matching how a v4-only install produces no v6 series at all today.
    #
    #    (Q278) jen_subnet6_pool_size / jen_subnet6_pool_used carry a sample
    #    only for a FINITE pool (a /64 has no pool size comparable to v4's,
    #    so a subnet with a pool over `pools6.FINITE_MAX` has none).
    #    active_leases carries a "type" label (IA_NA vs IA_PD) rather than
    #    summing them into one number, for the same reason.
    lines.append(
        "# HELP jen_ipv6_enabled Whether IPv6 support is enabled in Jen (not whether kea-dhcp6 itself is reachable — see jen_kea6_up)"
    )
    lines.append("# TYPE jen_ipv6_enabled gauge")
    ipv6_on = False
    with contextlib.suppress(Exception):
        ipv6_on = __kea6.is_ipv6_enabled()
    lines.append(f"jen_ipv6_enabled {1 if ipv6_on else 0}")

    if ipv6_on and extensions.SUBNET6_MAP:
        lines.append(
            "# HELP jen_subnet6_active_leases Number of active IPv6 leases per subnet, by lease type (IA_NA address vs IA_PD delegated prefix)"
        )
        lines.append("# TYPE jen_subnet6_active_leases gauge")
        # (Q276) ONE count over every configured subnet; a count that could not be read prints no line, never a 0.
        # (Q277, BY9) A count that WAS read prints a 0 for each subnet and each of IA_NA and IA_PD that holds no lease (IA_TA only when it is
        # not 0), so a series that is missing means the count was not read.
        # (Q278, H5) the two reads of the page are made by `read_counts`: a kea-dhcp6 that did not answer the first is not asked the second
        counts, _why, reserved, _reserved_why, silent = __cards.read_counts(extensions.SUBNET6_MAP)
        if counts is not None:
            for subnet_id, info in extensions.SUBNET6_MAP.items():
                held = counts.get(subnet_id, {})
                for type_name in ("IA_NA", "IA_TA", "IA_PD"):
                    cnt = held.get(type_name, 0)
                    if cnt or type_name != "IA_TA":
                        lines.append(
                            f'jen_subnet6_active_leases{{subnet="{_prom_label(info["name"])}",cidr="{_prom_label(info["cidr"])}",type="{_prom_label(type_name)}"}} {cnt}'
                        )

        lines.append("# HELP jen_subnet6_reserved_hosts Number of static IPv6 host reservations per subnet")
        lines.append("# TYPE jen_subnet6_reserved_hosts gauge")
        # (Q277) ONE read of the reservations of every configured subnet, wherever kea-dhcp6 keeps them (it was one read of Kea's tables
        # per subnet). A read that could not be made prints no line, never a 0; one that was made prints a 0 for a subnet with none.
        if reserved is not None:
            for subnet_id, info in extensions.SUBNET6_MAP.items():
                lines.append(
                    f'jen_subnet6_reserved_hosts{{subnet="{_prom_label(info["name"])}",cidr="{_prom_label(info["cidr"])}"}} {reserved.get(subnet_id, 0)}'
                )

        # (Q278) The size of each FINITE pool and the leases inside it, one sample per pool of a kind (`na` addresses, `pd` delegated
        # prefixes), from kea-dhcp6's configuration. A subnet with a pool over the finite bound, or none, has no sample, and a read that could
        # not be made prints none (the HELP and TYPE lines stay, as for the series above).
        lines.append(
            "# HELP jen_subnet6_pool_size Addresses (kind na) or delegated prefixes (kind pd) in the IPv6 subnet's pools, for a finite pool"
        )
        lines.append("# TYPE jen_subnet6_pool_size gauge")
        lines.append(
            "# HELP jen_subnet6_pool_used Current leases inside the IPv6 subnet's pools: addresses (kind na) or delegated prefixes (kind pd)"
        )
        lines.append("# TYPE jen_subnet6_pool_used gauge")
        pool_use = {} if silent else __cards.read_pool_use(extensions.SUBNET6_MAP)
        for subnet_id, info in extensions.SUBNET6_MAP.items():
            for kind in ("na", "pd"):
                capacity = pool_use.get(subnet_id, {}).get(kind)
                if not capacity:
                    continue
                label = f'subnet="{_prom_label(info["name"])}",cidr="{_prom_label(info["cidr"])}",kind="{kind}"'
                lines.append(f"jen_subnet6_pool_size{{{label}}} {capacity}")
                lines.append(f"jen_subnet6_pool_used{{{label}}} {pool_use[subnet_id][f'{kind}_used']}")

        # (Q286, JC) no sample when there is no kea-dhcp6 to ask about (no address for it, or a Control Agent that forwards to none) or when
        # asking raised: a 0 would say a daemon that does not exist, or one nobody asked, is down
        try:
            up = __kea6.kea6_up_state()
        except Exception:
            up = None
        if up is not None:
            lines.append("# HELP jen_kea6_up Whether kea-dhcp6 is reachable")
            lines.append("# TYPE jen_kea6_up gauge")
            lines.append(f"jen_kea6_up {1 if up else 0}")

        # (Q278) kea-dhcp6 of EACH server that has an address for it, from what the alert loop last learned (a scrape asks no server): a
        # server whose state is not known yet, or that has no kea-dhcp6 address, has no sample
        lines.append(
            "# HELP jen_kea6_server_up Whether kea-dhcp6 answers on each Kea server that has an address for it"
        )
        lines.append("# TYPE jen_kea6_server_up gauge")
        for server in extensions.KEA_SERVERS:
            known = __kea6.cached_kea6_health(server)
            if known["configured"] and known["up"] is not None:
                lines.append(
                    f'jen_kea6_server_up{{server="{_prom_label(__health._server_name(server))}"}} {1 if known["up"] else 0}'
                )

    return Response("\n".join(lines) + "\n", mimetype="text/plain")


# ─────────────────────────────────────────

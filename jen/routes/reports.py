"""
jen/routes/reports.py
──────────────────────
Reports routes.
"""

import logging

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

import jen.models.db as __db
import jen.models.user as __user
import jen.services.capacity as __capacity
import jen.services.health as __health
import jen.services.kea6 as __kea6
import jen.services.kea_store as __store
import jen.services.pools6 as __pools6
import jen.services.setting_bounds as __bounds
from jen import extensions
from jen.services.access import accessible_subnet6_map, diagnostic_surface, scope_for_user
from jen.services.access import admin_required as _admin_required

logger = logging.getLogger(__name__)
bp = Blueprint("reports", __name__)


def _pool_peak6(rows, kind):
    """(Q278) The peak use of one kind of IPv6 pool (`na` addresses, `pd` delegated prefixes) over `rows` of `lease6_history`, as
    `{"peak", "pool", "pct"}`: the highest `used_<kind>` among the rows that recorded both the use and a finite pool, with THAT row's pool
    (a later row may have a different pool) and the percentage of it. None where no row did (every row from before Q278, or a subnet with no
    finite pool of that kind): such a subnet shows what it always showed."""
    best = None
    for row in rows:
        used, pool = row.get(f"used_{kind}"), row.get(f"pool_{kind}")
        if used is None or not pool:
            continue
        if best is None or used >= best[0]:
            best = (used, pool)
    if best is None:
        return None
    return {"peak": best[0], "pool": best[1], "pct": __pools6.percent(best[0], best[1])}


def _JEN_VERSION():
    from jen import JEN_VERSION

    return JEN_VERSION


@bp.route("/reports")
@login_required
@diagnostic_surface(subject="client")
def reports():
    days = request.args.get("days", "7")
    try:
        days = max(1, min(int(days), 90))
    except ValueError:
        days = 7

    history = {}
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            for subnet_id, info in current_user.filter_subnet_map(extensions.SUBNET_MAP).items():
                cur.execute(
                    """
                        SELECT
                            DATE_FORMAT(snapshot_time, '%%Y-%%m-%%d %%H:%%i') as ts,
                            active_leases, dynamic_leases, reserved_leases, pool_used, pool_size
                        FROM lease_history
                        WHERE subnet_id=%s
                        AND snapshot_time >= DATE_SUB(NOW(), INTERVAL %s DAY)
                        ORDER BY snapshot_time ASC
                    """,
                    (subnet_id, days),
                )
                rows = cur.fetchall()
                history[subnet_id] = {"name": info["name"], "cidr": info["cidr"], "data": rows}
    except Exception as e:
        logger.error(f"Reports error: {e}")
        flash("Could not load history data. Check server logs for details.", "error")

    # Summary stats
    summary = {}
    try:
        visible = current_user.filter_subnet_map(extensions.SUBNET_MAP)
        active_by_subnet = __store.active_counts(list(visible), scope=scope_for_user())
        with __db.jen_db() as jdb, jdb.cursor() as jcur:
            for subnet_id, info in visible.items():
                if subnet_id not in active_by_subnet:
                    continue  # (Q265, BO25) the subnet left the map, or this caller's scope, after the list above was made: it is not in the answer
                active = active_by_subnet[subnet_id]
                jcur.execute(
                    """
                                SELECT active_leases, pool_used, pool_size, snapshot_time
                                FROM lease_history WHERE subnet_id=%s
                                ORDER BY snapshot_time DESC LIMIT 1
                            """,
                    (subnet_id,),
                )
                last = jcur.fetchone()
                jcur.execute(
                    """
                                SELECT MAX(pool_used) as peak FROM lease_history
                                WHERE subnet_id=%s AND snapshot_time >= DATE_SUB(NOW(), INTERVAL %s DAY)
                            """,
                    (subnet_id, days),
                )
                peak = jcur.fetchone()
                summary[subnet_id] = {
                    "name": info["name"],
                    "cidr": info["cidr"],
                    "current": active,
                    "pool_size": last["pool_size"] if last else 0,
                    "pool_used": last["pool_used"] if last else None,
                    "peak": peak["peak"] if peak and peak["peak"] is not None else None,
                }
    except __store.SAID_WHY as e:
        # (Q268, BP8) the store said why: its own sentence, instead of a summary that is silently empty
        logger.error(f"Reports summary error: {e}")
        flash(e.sentence, "error")
    except Exception as e:
        logger.error(f"Reports summary error: {e}")

    # v5.36.0 (Q35): the exhaustion forecast per subnet, from the last
    # 30 days regardless of the range shown. Missing history simply
    # leaves a subnet out of `forecast`.
    forecast = {}
    try:
        window = __health.lease_history_window()
        for subnet_id in current_user.filter_subnet_map(extensions.SUBNET_MAP):
            rows = window.get(subnet_id)
            if not rows:
                continue
            f = __capacity.forecast(rows)
            hw = __capacity.high_water(rows)
            f["line"] = __capacity.summary_line(f)
            f["projection_note"] = __capacity.projection_note(f)
            f["high_water"] = {"peak": hw["peak"], "on": hw["on"].isoformat()} if hw else None
            forecast[subnet_id] = f
    except Exception as e:
        logger.error(f"Reports forecast error: {e}")

    # v5.68.0-beta.17 (Q152): IPv6 subnets' lease COUNTS over the same range, from lease6_history (written by the snapshot job
    # when IPv6 is on). Only the v6 subnets this user may see (accessible_subnet6_map), and nothing at all with IPv6 off.
    history6 = {}
    try:
        if __kea6.is_ipv6_enabled():
            with __db.jen_db() as db, db.cursor() as cur:
                for subnet_id, info in accessible_subnet6_map().items():
                    cur.execute(
                        """
                            SELECT DATE_FORMAT(snapshot_time, '%%Y-%%m-%%d %%H:%%i') as ts,
                                   active_na, active_ta, active_pd, reserved_na, reserved_pd,
                                   pool_na, pool_pd, used_na, used_pd
                            FROM lease6_history
                            WHERE subnet_id=%s AND snapshot_time >= DATE_SUB(NOW(), INTERVAL %s DAY)
                            ORDER BY snapshot_time ASC
                        """,
                        (subnet_id, days),
                    )
                    history6[subnet_id] = {"name": info["name"], "cidr": info["cidr"], "data": cur.fetchall()}
    except Exception as e:
        logger.error(f"Reports IPv6 history error: {e}")
    data_points6 = sum(len(h["data"]) for h in history6.values())

    # (Q278) The pools of an IPv6 subnet, from the four columns the snapshot writes: the peak use over the range with its percent of the pool, and
    # the newest row's pool for "Scale to Pool". A subnet whose rows have no pool figure (NULL: a pool over the finite bound, one that could not
    # be read, or a row from before Q278) is in neither, and shows what it showed before. No IPv6 forecast.
    summary6 = {}
    for subnet_id, h in history6.items():
        newest = h["data"][-1] if h["data"] else {}
        h["pool"] = {"na": newest.get("pool_na") or None, "pd": newest.get("pool_pd") or None}
        peaks = {kind: _pool_peak6(h["data"], kind) for kind in ("na", "pd")}
        if any(peaks.values()):
            summary6[subnet_id] = {"name": h["name"], "cidr": h["cidr"], **peaks}
    scale6 = any(h["pool"]["na"] or h["pool"]["pd"] for h in history6.values())

    # (Q227, AM10; BOUND-001) the page prints the number the snapshot job and the prune apply, never the stored text: a stored 0 or 5000 was shown as it was typed
    snapshot_interval = __bounds.bounded_setting("snapshot_interval_minutes")
    retention_days = __bounds.bounded_setting("history_retention_days")
    data_points = sum(len(h["data"]) for h in history.values())

    return render_template(
        "reports.html",
        history=history,
        summary=summary,
        forecast=forecast,
        days=days,
        subnet_map=current_user.filter_subnet_map(extensions.SUBNET_MAP),
        data_points=data_points,
        history6=history6,
        summary6=summary6,
        scale6=scale6,
        data_points6=data_points6,
        snapshot_interval=snapshot_interval,
        retention_days=retention_days,
    )


@bp.route("/reports/settings", methods=["POST"])
@login_required
@_admin_required
def save_report_settings():
    interval = request.form.get("snapshot_interval", "30").strip()
    retention = request.form.get("retention_days", "90").strip()
    # (Q226, AL9) the bounds are the table's (`setting_bounds`), the same the readers apply
    if not __bounds.in_bounds("snapshot_interval_minutes", interval):
        flash("Snapshot interval must be between 5 and 1440 minutes.", "error")
        return redirect(url_for("reports.reports"))
    if not __bounds.in_bounds("history_retention_days", retention):
        flash("Retention must be between 1 and 365 days.", "error")
        return redirect(url_for("reports.reports"))
    interval, retention = str(int(interval)), str(int(retention))
    if not __user.set_global_settings({"snapshot_interval_minutes": interval, "history_retention_days": retention}):
        flash(
            "Report settings could not be saved. Check server logs for details.", "error"
        )  # (Q226) one transaction, "saved" only when it is
        return redirect(url_for("reports.reports"))
    flash(f"Report settings saved — snapshots every {interval} minutes, kept for {retention} days.", "success")
    __user.audit("SAVE_SETTINGS", "reports", f"interval={interval}min retention={retention}days")
    return redirect(url_for("reports.reports"))


# ─────────────────────────────────────────
# API
# ─────────────────────────────────────────

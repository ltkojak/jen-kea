"""
jen/routes/settings/
────────────────────
The Settings blueprint. Split into focused modules (v5.6.1) — all
register on the one `bp` below so every endpoint stays `settings.<fn>`
and every existing `url_for("settings.…")` keeps resolving:

  alerts          — channels, templates, thresholds (+ the metrics card; the DDNS cards live on the Kea page since v5.69.0-beta.7)
  infrastructure  — the Kea page (Control Agent / SSH / servers / HA)
                    and the save handlers for Kea, DB, SSH, DDNS, HA,
                    ports, metrics
  authoring       — "generate a Kea config over SSH" flow + binary checks
  branding        — icons, favicon, nav logo, nav color (Appearance page)
  theme           — install default theme + custom palette (v5.55.0, Q63,
                    also on the Appearance page)
  security        — session timeout, rate limiting, SSL certs
  updates         — check-for-update, update-status, self-update trigger
  nav             — the navigation model base.html renders (v5.9.0)

v5.9.0 — Settings was reorganized into seven task-shaped groups (see
nav.py and CHANGELOG). This module keeps the landing page, the System
page (updates hub, ports, restart, retention), and the Access & Security
and Appearance pages. Every POST endpoint URL is unchanged; only GET
pages moved, and the old URLs 301 to their new homes.
"""

import logging
import os

from flask import Blueprint, Response, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

import jen.config as __config
import jen.models.db as __db
import jen.models.user as __user
import jen.services.alerts as __alerts
import jen.services.auth as __auth
import jen.services.capabilities as __caps
import jen.services.mfa as __mfa
import jen.services.reltime as __reltime
import jen.services.session_timeout as __session_timeout
import jen.services.setting_bounds as __alerts_bounds
import jen.services.text as _text
import jen.version as __version
from jen import extensions
from jen.services.access import admin_required as _admin_required

logger = logging.getLogger(__name__)
bp = Blueprint("settings", __name__)


def _JEN_VERSION():
    from jen import JEN_VERSION

    return JEN_VERSION


def _cert_info():
    """subject / issuer / expires (+ days_left) for the installed cert.
    v5.12.0 — the openssl logic moved to jen/services/certs.py so the
    Health Center and the cert-expiry alert can share it."""
    if not __config.ssl_configured():
        return {}
    from jen.services import certs

    return certs.cert_info(certs.installed_cert_path())


def _count(sql, params=()):
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchone()["cnt"]
    except Exception:
        return None


def _enabled_channels():
    """(Q227, AM22) How many enabled channels the Alerts page lists for THIS account: the same `_may_act_on` the list, the edit, the test and the delete ask. The landing page counted
    every enabled channel, so a subnet-restricted admin read a number that told them channels existed which the Alerts page does not show them."""
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            cur.execute("SELECT subnet_scope FROM alert_channels WHERE enabled=1")
            # (Q228, AN3) the service's one answer; `/getting-started` asks it too
            return __alerts.enabled_channels_for(current_user, cur.fetchall())
    except Exception:
        return None


# ── Landing page ─────────────────────────────────────────────────────────────


@bp.route("/settings")
@login_required
@_admin_required
def settings():
    """
    v5.9.0 — a grid of the Settings groups with a live hint or two each.
    On a phone this IS the Settings navigation. Hints are deliberately
    cheap: one Kea version-get, one openssl call, a few COUNTs, a
    directory listing — nothing that contacts GitHub or SSHes anywhere.

    v5.13.0 — the backup hint counts `.json.gz` files instead of
    decompressing and JSON-parsing every one, and the version-get runs
    on a 3s timeout so an unreachable Kea can't stall the whole page.
    """
    from jen.services.plugins import discover_plugins

    hints = {}

    # v5.10.0 — one version-get does double duty: reachability + the
    # number we need to warn when ca mode won't survive the running Kea.
    # v5.64.0 (Q83) — the same single version-get, read through
    # jen.services.capabilities instead of comparing tuples here.
    _caps = __caps.for_primary(with_config=False)
    kea_up = _caps.reachable
    hints["kea"] = [("Kea: connected", "ok") if kea_up else ("Kea: unreachable", "bad")]
    if kea_up and _caps.ca_removed:
        hints["kea"].append(("Control Agent removed in this Kea — switch to direct mode", "bad"))
    elif kea_up and _caps.ca_deprecated:
        hints["kea"].append(("Control Agent deprecated — switch to direct mode", "warn"))
    if not extensions.KEA_SSH_HOST:
        hints["kea"].append(("SSH not configured", "warn"))

    cert = _cert_info()
    if __config.ssl_configured():
        days = cert.get("days_left")
        if days is None:
            hints["security"] = [("HTTPS on", "ok")]
        elif days < 0:
            hints["security"] = [("Certificate EXPIRED", "bad")]
        elif days <= 30:
            hints["security"] = [(f"Certificate expires in {days}d", "warn")]
        else:
            hints["security"] = [(f"HTTPS on · cert {days}d", "ok")]
    else:
        hints["security"] = [("HTTP only — no certificate", "warn")]
    users = _count("SELECT COUNT(*) AS cnt FROM users")
    if users is not None:
        hints["security"].append((f"{users} user{'s' if users != 1 else ''}", "muted"))
    mfa_mode = __mfa.get_mfa_mode()
    if mfa_mode == "off":
        hints["security"].append(("MFA off", "warn"))

    channels = _enabled_channels()
    # (Q228, AN4) a count that could not be read is not a number: this printed "None channels enabled"
    hints["alerts"] = (
        [("channels could not be counted", "warn")]
        if channels is None
        else [(f"{channels} channel{'s' if channels != 1 else ''} enabled", "ok" if channels else "warn")]
    )
    failed = _count(
        "SELECT COUNT(*) AS cnt FROM alert_log WHERE status NOT IN ('ok','sent') AND sent_at >= DATE_SUB(NOW(), INTERVAL 1 DAY)"
    )
    if failed:
        hints["alerts"].append((f"{failed} failed in 24h", "bad"))

    plugins = discover_plugins()
    hints["system"] = [(f"v{_JEN_VERSION()}", "muted")]
    if plugins:
        enabled = sum(1 for p in plugins if p.get("enabled"))
        hints["system"].append((f"{enabled}/{len(plugins)} plugins enabled", "muted"))
    if __user.get_global_setting("restart_pending", "false") == "true":
        hints["system"].append(("Restart pending", "warn"))

    hints["databases"] = [(f"Jen: {extensions.JEN_DB_HOST}", "muted"), (f"Kea: {extensions.KEA_DB_HOST}", "muted")]
    try:
        from jen.services import dbexport

        n = dbexport.backup_count()
        if n is None:
            # (Q230, AP10) not read is not "none yet"
            hints["databases"].append(("Backups could not be counted", "warn"))
        elif n:
            hints["databases"].append((f"{n} backup{'s' if n != 1 else ''}", "ok"))
        else:
            hints["databases"].append(("No backups yet", "warn"))
    except Exception:
        pass

    audit = _count("SELECT COUNT(*) AS cnt FROM audit_log")
    if audit is not None:
        hints["logs"] = [
            (__reltime.plural(audit, "audit entry", "audit entries"), "muted")
        ]  # Q248 (V21): "1 audit entry"

    has_logo = any(os.path.exists(f"{extensions.NAV_LOGO_PATH}.{e}") for e in ("png", "svg", "jpg", "jpeg", "webp"))
    hints["appearance"] = [("Custom logo", "muted")] if has_logo else []

    return render_template("settings_home.html", hints=hints)


# ── System: updates hub, ports, restart, retention ──────────────────────────


def _waiting_changes() -> list[dict]:
    """(Q289, D14) The changes that wait to be settled, for the line on the Updates card. Two readings, both Jen's own
    records, no Kea asked: the Servers banner's (`kea_changeset.unsettled_changes`, with its condition for "Settle it
    now": the incident holds `not_proved`), and the Write mode card's (`config_revisions.pending`: the row a change
    over the API wrote before it sent `config-set`), so a notice dismissed on Servers and a Jen stopped in the middle
    of a change still show here. A store that cannot be read is said on the card, not here. One entry per server and
    daemon."""
    from jen.services import config_revisions, kea6, kea_changeset

    found = {}
    six = kea6.is_ipv6_enabled()
    for server in extensions.KEA_SERVERS or []:
        sid = server.get("id")
        if sid is None:
            continue
        for service in ("dhcp4", "dhcp6") if six else ("dhcp4",):
            try:
                waits = config_revisions.pending(sid, service) is not None
            except config_revisions.RevisionStoreUnreadable:
                waits = False
            if waits:
                found[(str(sid), service)] = {
                    "server_id": sid,
                    "name": server.get("name") or f"Kea Server {sid}",
                    "service": service,
                }
    for incident in kea_changeset.unsettled_changes():
        if not incident.get("not_proved"):
            continue
        service = "dhcp6" if incident.get("service") == "dhcp6" else "dhcp4"
        if service == "dhcp6" and not six:
            continue  # with IPv6 off there is no kea-dhcp6 card to link to
        for sid, name in zip(incident.get("unproved_ids") or [], incident.get("unproved") or [], strict=False):
            found.setdefault((str(sid), service), {"server_id": sid, "name": name, "service": service})
    return list(found.values())


@bp.route("/settings/system")
@login_required
@_admin_required
def settings_system():
    from jen.services.plugins import discover_plugins, is_systemd_host

    audit_retention_days = str(
        __alerts_bounds.bounded_setting("audit_retention_days")
    )  # (Q226, AL5) what the prune applies, never the stored text
    audit_log_count = _count("SELECT COUNT(*) AS cnt FROM audit_log")
    return render_template(
        "settings_system.html",
        jen_version=_JEN_VERSION(),
        plugins=discover_plugins(),
        is_systemd_host=is_systemd_host(),
        ssl_configured=__config.ssl_configured(),
        http_port=extensions.HTTP_PORT,
        https_port=extensions.HTTPS_PORT,
        worker_threads=extensions.WORKER_THREADS,
        restart_pending=__user.get_global_setting("restart_pending", "false") == "true",
        update_channel=extensions.UPDATE_CHANNEL,
        # Q248 (V27): a pre-release running on the stable channel is said in words - the header read "v7.2.0-beta.5 · stable channel" and left the reader to work it out
        running_prerelease=__version.is_prerelease(_JEN_VERSION()),
        audit_retention_days=audit_retention_days,
        audit_log_count=audit_log_count if audit_log_count is not None else "?",
        config_revision_keep=__user.get_global_setting("config_revision_keep", "50"),
        waiting_changes=_waiting_changes(),
    )


@bp.route("/settings/system/grafana-dashboard.json")
@login_required
@_admin_required
def grafana_dashboard_json():
    """v5.43.0 (Q44) — serves contrib/grafana/jen-kea.json straight from
    disk rather than /static/ (which the browser may cache across a
    version bump that ships a changed dashboard at the same path) —
    the tarball carries the repo tree, so this file is always present
    at $JEN_ROOT/contrib/grafana/jen-kea.json."""
    path = os.path.join(extensions.JEN_ROOT, "contrib", "grafana", "jen-kea.json")
    try:
        with open(path, encoding="utf-8") as f:
            body = f.read()
    except OSError as e:
        logger.error(f"grafana dashboard read failed: {e}")
        flash("Could not read the Grafana dashboard file — see server logs.", "error")
        return redirect(url_for("settings.settings_system"))
    return Response(
        body, mimetype="application/json", headers={"Content-Disposition": "attachment; filename=jen-kea.json"}
    )


# ── Access & Security: MFA policy, sessions, rate limiting, SSL ─────────────


@bp.route("/settings/security")
@login_required
@_admin_required
def settings_security():
    session_settings = {
        # Q215 (Z18): the minutes the server APPLIES, not the stored text (a hand-edited row reads as 60 there)
        "timeout": str(__session_timeout.global_minutes()),
        "enabled": __user.get_global_setting("session_timeout_enabled", "true"),
    }
    # (Q226, AL5) the same rule as the line above, for the three rate-limit rows: the page prints what `is_locked_out` APPLIES (`get_rate_limit_settings`, the one reader), never the
    # stored text - a stored `00` said rate limiting was on while the server applied off, `5000` printed where 1000 applied
    applied = __auth.get_rate_limit_settings()
    rl_settings = {
        "max_attempts": str(applied["max_attempts"]),
        "lockout_minutes": str(applied["lockout_minutes"]),
        "mode": applied["mode"],
    }
    rl_active_ips = _count(
        "SELECT COUNT(DISTINCT ip_address) AS cnt FROM login_attempts WHERE attempted_at >= DATE_SUB(NOW(), INTERVAL 1 HOUR)"
    )
    rl_attempts_1h = _count(
        "SELECT COUNT(*) AS cnt FROM login_attempts WHERE attempted_at >= DATE_SUB(NOW(), INTERVAL 1 HOUR)"
    )
    # (Q227, AM3) the permanent lockouts in force, by kind: a count and no name. A lockout of 0 is a row since Q226 and nothing on the page said one existed
    rl_lockouts_username = _count("SELECT COUNT(*) AS cnt FROM login_lockouts WHERE kind=%s", ("username",))
    rl_lockouts_ip = _count("SELECT COUNT(*) AS cnt FROM login_lockouts WHERE kind=%s", ("ip",))
    oidc_settings = {
        "enabled": extensions.OIDC_ENABLED,
        "issuer": extensions.OIDC_ISSUER,
        "client_id": extensions.OIDC_CLIENT_ID,
        "has_client_secret": bool(extensions.OIDC_CLIENT_SECRET),
        "scopes": extensions.OIDC_SCOPES,
        "username_claim": extensions.OIDC_USERNAME_CLAIM,
        "role_claim": extensions.OIDC_ROLE_CLAIM,
        "role_map": extensions.OIDC_ROLE_MAP,
        "default_role": extensions.OIDC_DEFAULT_ROLE,
        "auto_create": extensions.OIDC_AUTO_CREATE,
        "button_label": extensions.OIDC_BUTTON_LABEL,
        "redirect_uri": extensions.OIDC_REDIRECT_URI,
        "local_login": extensions.OIDC_LOCAL_LOGIN,
        "subnet_map": extensions.OIDC_SUBNET_MAP,
        "subnet_map_default": extensions.OIDC_SUBNET_MAP_DEFAULT,
    }
    return render_template(
        "settings_security.html",
        mfa_mode=__mfa.get_mfa_mode(),
        session=session_settings,
        rl=rl_settings,
        # (Q228, AN4) the four counts of this card are handed over as read: None is "could not be read" on the page, never 0
        rl_active_ips=rl_active_ips,
        rl_attempts_1h=rl_attempts_1h,
        # (Q228, AN4) None when the table could not be read: the card says so. `or 0` printed "0 account name(s), 0 address(es)" at the moment `is_locked_out` was failing closed
        # and refusing every login
        rl_lockouts_username=rl_lockouts_username,
        rl_lockouts_ip=rl_lockouts_ip,
        ssl_configured=__config.ssl_configured(),
        cert_info=_cert_info(),
        http_port=extensions.HTTP_PORT,
        https_port=extensions.HTTPS_PORT,
        oidc=oidc_settings,
        # Q204 (RBAC-005, S16): the OIDC mapping preview prints a subnet's name for an id; the page is an admin's, so it is given the subnets this account may see (a superadmin's is all of them)
        subnet_map=current_user.filter_subnet_map(extensions.SUBNET_MAP),
    )


# ── Appearance: branding, favicon, brand icons ──────────────────────────────


@bp.route("/settings/appearance")
@login_required
@_admin_required
def settings_appearance():
    from jen.routes.settings import branding as _branding
    from jen.routes.settings.branding import icon_lists
    from jen.services import theme as _theme

    nav_logo_url = None
    for ext in ("png", "svg", "jpg", "jpeg", "webp"):
        if os.path.exists(f"{extensions.NAV_LOGO_PATH}.{ext}"):
            nav_logo_url = (
                f"/content/branding/nav_logo.{ext}?v={int(os.path.getmtime(f'{extensions.NAV_LOGO_PATH}.{ext}'))}"
            )
            break
    bundled, custom = icon_lists()
    return render_template(
        "settings_appearance.html",
        branding={"nav_logo": nav_logo_url, "nav_color": __user.get_global_setting("branding_nav_color", "")},
        has_favicon=os.path.exists(extensions.FAVICON_PATH),
        bundled=bundled,
        custom=custom,
        # v5.55.0 (Q63) — the Theme card's "Start from…" buttons and its
        # unsaved-state defaults need every preset's raw tokens, not just
        # the (id, name) pairs inject_theme() hands every page.
        theme_all_presets=_theme.PRESETS,
        theme_token_names=list(_theme.TOKENS),
        # Q248 (V4) - the live preview draws what a SAVED custom palette would: the names a theme derives from its tokens, with the values
        # a custom palette is given (its --on-accent is recomputed in the page from the accent being typed)
        theme_custom_derived=_theme.derived_vars(_theme.PRESETS["dark"]["tokens"], preset=False),
        # Q265 - the Login Page card (superadmin only, as the Theme card is): the nine fields in their order, what each is called, the defaults, and the
        # constants its live preview derives the page's colors with (the same table the server's own derivation reads). The stored values come from the one reader.
        login_look_form={
            "labels": _branding.LOGIN_LOOK_LABELS,
            "defaults": _branding.LOGIN_LOOK_DEFAULTS,
            "color_keys": _branding.LOGIN_LOOK_COLOR_KEYS,
            "switch_keys": _branding.LOGIN_LOOK_SWITCH_KEYS,
            "opacity_max": _branding.LOGIN_ANIM_OPACITY_MAX,
            "rules": _branding.LOGIN_LOOK_RULES,
        },
    )


# ── Save handlers that stay here ────────────────────────────────────────────


MAX_AUDIT_RETENTION_DAYS = (
    __alerts.MAX_RETENTION_DAYS
)  # (Q225, AK13) one bound: the page refuses above it and the daily prune reads no higher


@bp.route("/settings/save-audit-retention", methods=["POST"])
@login_required
@_admin_required
def save_audit_retention():
    days_raw = request.form.get("audit_retention_days", "90").strip()
    days = _text.whole(
        days_raw
    )  # (Q224, AJ18) a whole number of days from 0 (forever) to ten years, as `save_config_revision_keep` bounds its own
    if days is None or days > MAX_AUDIT_RETENTION_DAYS:
        flash(
            f"Invalid value — must be a whole number of days from 0 (keep forever) to {MAX_AUDIT_RETENTION_DAYS}.",
            "error",
        )
        return redirect(url_for("settings.settings_system"))
    if not __user.set_global_setting("audit_retention_days", str(days)):  # (Q226) "saved" only when it is
        flash("The audit retention could not be saved. Check server logs for details.", "error")
        return redirect(url_for("settings.settings_system"))
    # Run cleanup immediately if retention > 0
    if days > 0:
        try:
            with __db.jen_db() as db:
                with db.cursor() as cur:
                    # v5.68.0-beta.19 (Q154): `created_at` - the table has no `timestamp` column, so this (and the daily cleanup) always failed
                    cur.execute("DELETE FROM audit_log WHERE created_at < DATE_SUB(NOW(), INTERVAL %s DAY)", (days,))
                    deleted = cur.rowcount
                db.commit()
            flash(f"Audit log retention set to {days} days. {deleted} old entries removed.", "success")
        except Exception as e:
            logger.error(f"Audit log cleanup failed: {e}")
            flash("Setting saved, but cleanup of old entries failed. Check server logs for details.", "warning")
    else:
        flash("Audit log retention set to keep forever (0 = no limit).", "success")
    __user.audit("SETTINGS", "audit_retention", f"retention_days={days}")
    return redirect(url_for("settings.settings_system"))


@bp.route("/settings/save-config-revision-keep", methods=["POST"])
@login_required
@_admin_required
def save_config_revision_keep():
    raw = request.form.get("config_revision_keep", "50").strip()
    try:
        keep = int(raw)
        if not 1 <= keep <= 1000:
            raise ValueError()
    except ValueError:
        flash("Invalid value — enter a number between 1 and 1000.", "error")
        return redirect(url_for("settings.settings_system"))
    __user.set_global_setting("config_revision_keep", str(keep))
    __user.audit("SETTINGS", "config_revision_keep", f"keep={keep}")
    flash(f"Kea config history will keep the newest {keep} revisions per server and service.", "success")
    return redirect(url_for("settings.settings_system"))


_MFA_RANK = {"off": 0, "optional": 1, "required_admins": 2, "required_all": 3}


@bp.route("/settings/system/save-mfa-mode", methods=["POST"])
@login_required
@_admin_required
def save_mfa_mode():
    mode = request.form.get("mfa_mode", "off")
    if mode not in ("off", "optional", "required_admins", "required_all"):
        flash("Invalid MFA mode.", "error")
        return redirect(url_for("settings.settings_security"))
    # v5.69.0-beta.2 (Q171, G5 of the release audit): an admin makes the policy STRICTER only. "off" lifts the second factor from every account, and so does any step down
    # (required_all -> optional stops enrollment being demanded of anyone); the rank table says which is which.
    current = __mfa.get_mfa_mode()
    if current_user.role != "superadmin" and _MFA_RANK[mode] < _MFA_RANK.get(current, 1):
        flash("Only a superadmin can make the MFA policy less strict.", "error")
        return redirect(url_for("settings.settings_security"))
    __user.set_global_setting("mfa_mode", mode)
    labels = {
        "off": "Off",
        "optional": "Optional",
        "required_admins": "Required for Admins",
        "required_all": "Required for All",
    }
    flash(f"MFA policy set to: {labels.get(mode, mode)}", "success")
    __user.audit("SAVE_MFA_MODE", "settings", f"mode={mode} by {current_user.username}")
    return redirect(url_for("settings.settings_security"))


# ── Register the split-out route modules (imported for their @bp.route side
# effects; module-name form so nothing shadows a local) ──────────────────────
import jen.routes.settings.alerts  # noqa: E402
import jen.routes.settings.authoring  # noqa: E402
import jen.routes.settings.branding  # noqa: E402
import jen.routes.settings.infrastructure  # noqa: E402
import jen.routes.settings.kea_transport  # noqa: E402  (Q212: the per-server card's five routes)
import jen.routes.settings.security  # noqa: E402
import jen.routes.settings.theme  # noqa: E402
import jen.routes.settings.updates  # noqa: E402, F401

# Re-exported for tests that import these helpers by their old path.
from jen.routes.settings.authoring import (  # noqa: E402
    _parse_subnet_lines,  # noqa: F401
    _subnets_to_lines,  # noqa: F401
)

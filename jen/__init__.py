"""
jen/__init__.py
───────────────
Application factory. Creates the Flask app, initializes all
extensions, registers blueprints, and wires up global middleware.

Usage:
    from jen import create_app
    app = create_app()
"""

import logging
import os
from datetime import datetime, timezone

from flask import Flask, flash, redirect, request, session, url_for
from flask_login import LoginManager, current_user, logout_user
from werkzeug.exceptions import HTTPException

from jen import extensions
from jen.config import ConfigChangeRefused, app_config, ssl_configured
from jen.models.user import User, get_global_setting
from jen.services import csp as csp_svc
from jen.services import csrf as csrf_svc
from jen.services import session_timeout as session_timeout_svc
from jen.services.runtime import deployment

logger = logging.getLogger(__name__)

JEN_VERSION = "7.4.4"

# Cache ssl_configured result — cert files don't change at runtime
_ssl_configured_cache: bool | None = None


def _ssl_configured_cached() -> bool:
    global _ssl_configured_cache
    if _ssl_configured_cache is None:
        _ssl_configured_cache = ssl_configured()
    return _ssl_configured_cache


def _https_context() -> bool:
    """True when the browser reaches Jen over HTTPS — either Jen terminates
    TLS itself, or a trusted reverse proxy does (v5.17.0 / Q6 6D; the proxy
    is required to serve HTTPS). Gates the Secure cookie flag and HSTS."""
    return _ssl_configured_cached() or bool(extensions.TRUSTED_PROXIES)


def _venv_migration_incomplete() -> bool:
    """v5.8.1 — a bare-metal app_dir install running on the *system*
    interpreter with no venv: the v5.8.0 venv migration didn't finish
    (an older box without python3-venv, or a failed build), so Jen is
    running without the isolation it advertises. `sudo ./install.sh
    --repair` rebuilds it. Docker and dev checkouts deliberately have no
    venv and are not flagged.

    v5.67.0 (Q114) — a relocated install still sets JEN_ROOT (via the
    rendered unit's Environment= line, not a dev/CI checkout), so this
    checks app_root/current/venv rather than a literal /opt/jen; the
    install-root derivation is the same one extensions.PLUGIN_DIR_ROOT
    uses (strip the versioned layout's /current/app suffix, else the
    historical /opt/jen default).

    v5.67.0-beta.6 (Q118) — "JEN_ROOT set, not ending in /current/app" was
    this function's own stand-in for "a dev/CI checkout," which happened
    to be accurate only because nothing else that sets JEN_ROOT also ran
    under systemd — not true in general, and the exact assumption that
    broke is_systemd_host() and content_dir_incomplete() the same way.
    runtime.deployment() is the real answer, never derived from JEN_ROOT."""
    import sys

    if sys.prefix != sys.base_prefix:
        return False  # already running inside a venv
    dep = deployment()
    if dep == "docker":
        return False  # container
    if dep == "dev":
        return False  # a raw dev/CI checkout, not a relocated versioned install
    install_root = extensions._INSTALL_ROOT
    if os.path.exists(os.path.join(install_root, "current", "venv", "bin", "python")):
        return False  # v5.14.0 versioned layout — the per-release venv is there
    return os.path.isfile(os.path.join(install_root, "run.py")) and not os.path.exists(
        os.path.join(install_root, "venv", "bin", "python")
    )


# Static for the process lifetime — a --repair that builds the venv also
# restarts the service.
_VENV_MIGRATION_INCOMPLETE = _venv_migration_incomplete()

# Set by create_app() after ensure_content_dirs() probes CONTENT_DIR (v5.15.0).
_CONTENT_DIR_INCOMPLETE = False


# ── Login manager (module-level so decorators can reference it) ───────────────
login_manager = LoginManager()


def create_app() -> Flask:
    """
    Create and configure the Flask application.
    Loads config, initializes all globals, registers every blueprint.
    """
    # ── Config & globals ──────────────────────────────────────────────────────
    # v5.68.0-beta.28 (Q164): the identity guard registers itself when its module is imported; import it here, explicitly, so a config write made before any
    # route module was loaded (the setup wizard's, a plugin's) is guarded too - tests/test_identity_guard.py asserts it is registered after create_app().
    # RBAC-004 (v5.69.0-beta.10, Q179): the second identity guard - where Jen reaches a Kea server is a superadmin's setting - registers itself the same way.
    from jen.services import access as _access  # noqa: F401
    from jen.services import investigation_logging as _investigation_logging  # noqa: F401

    app_config.reload()

    # ── User content (v5.13.0) — create the /var/lib/jen subtree, then a
    # best-effort copy of anything a pre-5.13 box still has under /opt/jen.
    from jen.services.content import content_dir_incomplete, ensure_content_dirs, migrate_legacy_content

    ensure_content_dirs()
    try:
        migrate_legacy_content()
    except Exception as e:
        logger.warning(f"content migration skipped: {e}")
    # v5.58.3 (Q88) — before load_plugins() runs (below), so a stray
    # writable copy of a bundled plugin (shadowing the real one, the bug
    # this release fixes) is gone before this same startup ever loads it.
    try:
        from jen.services.plugins import heal_stray_writable_plugin_copies

        heal_stray_writable_plugin_copies()
    except Exception as e:
        logger.warning(f"plugin self-heal skipped: {e}")
    # Static for the process lifetime — `sudo ./install.sh` restarts jen.
    global _CONTENT_DIR_INCOMPLETE
    _CONTENT_DIR_INCOMPLETE = content_dir_incomplete()

    # ── Flask app ─────────────────────────────────────────────────────────────
    app = Flask(__name__, static_folder=extensions.STATIC_DIR, template_folder=extensions.TEMPLATE_DIR)

    # v5.50.0 (Q57) — the inline Lucide sprite: `{{ icon("pencil") }}` in any template,
    # including HTMX partials rendered on their own (jen/services/icons.py).
    from jen.services.icons import icon as _icon
    from jen.services.icons import nav_icon as _nav_icon

    app.jinja_env.globals["icon"] = _icon
    app.jinja_env.globals["nav_icon"] = _nav_icon

    # v5.57.0 (Q73) — register_row_action()'s render side: the three row
    # partials (_lease_rows.html, _reservation_row.html, _device_rows.html)
    # call this directly, same pattern as icon()/nav_icon() above.
    from jen.services.row_actions import row_actions_for as _plugin_row_actions

    app.jinja_env.globals["plugin_row_actions"] = _plugin_row_actions

    # v5.57.0 (Q73) — Timeline's kind badges render a plugin kind
    # (plugin.<id>.<name>) as the plugin's display name + a puzzle icon
    # instead of the raw string; every other kind is unchanged.
    from jen.services.events import describe_kind as _describe_kind

    app.jinja_env.globals["describe_kind"] = _describe_kind

    # v5.55.0 (Q63) — lets the Settings -> Appearance Theme card show the
    # same contrast warnings server-side (after a save) that its own JS
    # computes live while the form is being edited, off the one function.
    from jen.services.theme import palette_warnings as _palette_warnings

    app.jinja_env.globals["palette_warnings"] = _palette_warnings
    app.secret_key = _load_secret_key()

    # ── Session cookie hardening (v4.4.2) ─────────────────────────────────────
    # SECURE is conditional on SSL actually being configured — Jen supports a
    # plain-HTTP-only deployment mode, and an unconditional Secure flag would
    # silently stop the browser from ever sending the cookie back in that mode.
    # HTTPONLY and SAMESITE are unconditional; there's no legitimate reason for
    # JS to read this cookie, and Lax still allows normal top-level navigation.
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = _https_context()

    # v5.66.0-beta.6 (Q108) — a blanket cap on any request body Werkzeug will accept at all;
    # the DB import route's own [backups] max_import_mb check (jen/routes/database.py) is the
    # one that actually explains itself to the operator, but nothing upstream of it stopped an
    # oversized upload before this. Every other upload in the app (an icon, a plugin zip) is
    # far smaller, so one generous ceiling covers all of them with room to spare.
    app.config["MAX_CONTENT_LENGTH"] = (
        extensions.cfg.getint("backups", "max_import_mb", fallback=512) * 1024 * 1024 if extensions.cfg else None
    )

    # v5.17.0 (Q6 6D) — behind a trusted reverse proxy, rewrite REMOTE_ADDR /
    # url_scheme from the forwarding headers BEFORE Flask sees the request.
    if extensions.TRUSTED_PROXIES:
        from jen.services.proxy import TrustedProxyMiddleware

        app.wsgi_app = TrustedProxyMiddleware(app.wsgi_app, extensions.TRUSTED_PROXIES)

    # ── Jinja filters ─────────────────────────────────────────────────────────
    from jen.services.auth import register_url_filters

    register_url_filters(app.jinja_env)  # Q190 (AF2): an address in a page is shown without user-info

    # v5.70.0-beta.1 (Q205, AU3) - the four time filters emit a `<time>` element whose TEXT is the UTC wording they always printed (jen/services/timefmt.py); the browser rewriter in
    # base.html shows it in the reader's zone when they pick local. AU9/AU10: `duration_short` and `plural` are the other two shared text filters.
    from jen.services import reltime as _reltime
    from jen.services import text as _text
    from jen.services import timefmt as _timefmt

    app.add_template_filter(_timefmt.fmt_filter, "utcfmt")
    app.add_template_filter(_timefmt.iso_filter, "isofmt")  # (Q230, AP11) a moment stored as ISO text
    app.add_template_filter(_timefmt.rel_filter, "relfmt")
    app.add_template_filter(_timefmt.date_filter, "utcdate")
    app.add_template_filter(_timefmt.time_filter, "utctime")
    app.add_template_filter(_reltime.duration_short, "duration_short")
    app.add_template_filter(_reltime.plural, "plural")
    app.add_template_filter(_reltime.number, "number")  # Q208 (AX5): a count with thousands separators
    app.add_template_filter(_text.mark_match, "mark")  # Q208 (AX6): what a search matched
    app.add_template_filter(
        _reltime.relative_time, "reltext"
    )  # (the relative phrase as plain text: a `title=` attribute, never a <time> element)

    @app.template_filter("hostname")
    def hostname_filter(value):
        """Strip trailing dots from hostnames (Kea sometimes stores 'tardis.' as FQDN)."""
        if not value:
            return value
        return value.rstrip(".")

    # v5.70.0-beta.1 (Q205, AU1/AU8) - the subnet badge: its tone comes from one per-request map keyed by id (never from a name), and a badge that is a filter links to the same page with
    # `?subnet=<id>` (the Leases, Devices and Reservations pages keep their other arguments and drop `page`) or to /leases?subnet=<id> from anywhere else
    from jen.services import subnet_tones as _subnet_tones

    app.jinja_env.globals["subnet_tone"] = _subnet_tones.tone_for

    def author_draft_done():
        """Q205 (SP-1): the service whose authored config was just written, once (the page after the apply drops that service's draft from the tab's sessionStorage)."""
        from flask import has_request_context, session

        if not has_request_context():
            return None
        service = session.pop("author_draft_done", None)
        return service if service in ("dhcp4", "dhcp6") else None

    app.jinja_env.globals["author_draft_done"] = author_draft_done

    def subnet_filter_href(subnet_id):
        from urllib.parse import urlencode

        from flask import request

        try:
            sid = int(subnet_id)
        except (TypeError, ValueError):
            return None
        if request.endpoint in ("leases.leases", "devices.devices", "reservations.reservations"):
            args = request.args.to_dict()
            args["subnet"] = str(sid)
            args.pop("page", None)
            return request.path + "?" + urlencode(args)
        return f"/leases?subnet={sid}"

    app.jinja_env.globals["subnet_filter_href"] = subnet_filter_href

    # ── Login manager ─────────────────────────────────────────────────────────
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please sign in to access Jen."

    @login_manager.unauthorized_handler
    def _anonymous_to_login():
        """Q215 (Z5): an ANONYMOUS request is sent to the sign-in page by the SAME builder an expired session is (`session_timeout.login_redirect_location`), so the two producers of that
        `Location` cannot disagree about what is worth coming back to (`/api/`, `/logout`, `/session/` and a POST carry no `next`; a long address is dropped). Flask-Login's own message still flashes."""
        if login_manager.login_message:
            flash(login_manager.login_message, login_manager.login_message_category)
        return redirect(
            session_timeout_svc.login_redirect_location(
                url_for("auth.login"), request.method, request.full_path, request.args.get("next", "")
            )
        )

    @login_manager.user_loader
    def load_user(user_id):
        from flask import g as _g

        from jen.models.db import jen_db

        # Fast path: check g cache first (within same request)
        cached = getattr(_g, "_cached_user", None)
        if cached is not None and str(cached.id) == str(user_id):
            return cached

        # Fast path: reconstruct from session data, but only if it's still
        # fresh. v5.1.11 — this used to trust session['_user_cache']
        # indefinitely once set at login, so an admin demoting a user,
        # narrowing their subnet access, shortening their timeout, or
        # deleting their account outright had NO effect on that user's
        # already-open session until it happened to expire on its own
        # (using the OLD cached timeout). users.token_version is bumped by
        # every one of those actions (users.py), so a single indexed-column
        # SELECT here is enough to detect staleness without paying for a
        # full row fetch on every request in the common (unchanged) case.
        sess_user = session.get("_user_cache")
        if sess_user and str(sess_user.get("id")) == str(user_id):
            have_current = False
            tv_row = None
            try:
                with jen_db() as db, db.cursor() as cur:
                    cur.execute("SELECT token_version, password FROM users WHERE id=%s", (user_id,))
                    tv_row = cur.fetchone()
                have_current = True
            except Exception as e:
                logger.error(f"load_user token_version check error: {e}")

            if have_current:
                if tv_row is None:
                    # Account no longer exists — don't serve a cache that
                    # describes a deleted user.
                    session.pop("_user_cache", None)
                    return None
                # v5.69.0-beta.2 (Q171): a bump of token_version only REFRESHES a session's cached role and subnets (below), so it can never end a session. A password
                # change must: the cache carries a fingerprint of the password hash it was opened under, and a session whose fingerprint is not the row's ends here.
                # A session opened before this release has none: it adopts the row's (one-time) rather than being logged out.
                from jen.models.user import password_fingerprint

                db_fp = password_fingerprint(tv_row.get("password"))
                sess_fp = sess_user.get("pw_fp")
                if sess_fp and sess_fp != db_fp:
                    session.clear()
                    return None
                if tv_row["token_version"] == sess_user.get("token_version", 0):
                    if not sess_fp:
                        session["_user_cache"] = {**sess_user, "pw_fp": db_fp}
                    user = User(
                        sess_user["id"],
                        sess_user["username"],
                        sess_user["role"],
                        sess_user.get("session_timeout"),
                        sess_user.get("subnet_access"),
                        sess_user.get("must_change_password", False),
                        sess_user.get("subnet6_access"),
                    )
                    _g._cached_user = user
                    return user
                # else: cache is stale — fall through to the slow path below
                # to refresh it with the current row.
            # else: couldn't check freshness (DB hiccup) — fall through to
            # the slow path rather than silently trusting a cache we could
            # not verify.

        # Slow path: full DB lookup — first login, cache missing, or cache
        # found to be stale/unverifiable above.
        try:
            with jen_db() as db, db.cursor() as cur:
                cur.execute(
                    "SELECT id, username, role, session_timeout, subnet_access, subnet6_access, "
                    "token_version, must_change_password, password FROM users WHERE id=%s",
                    (user_id,),
                )
                row = cur.fetchone()
            if row:
                from jen.models.user import password_fingerprint

                user = User(
                    row["id"],
                    row["username"],
                    row["role"],
                    row["session_timeout"],
                    row["subnet_access"],
                    row["must_change_password"],
                    row.get("subnet6_access"),
                )
                session["_user_cache"] = {
                    "id": row["id"],
                    "username": row["username"],
                    "role": row["role"],
                    "session_timeout": row["session_timeout"],
                    "subnet_access": row["subnet_access"],
                    "subnet6_access": row.get("subnet6_access"),
                    "token_version": row["token_version"],
                    "must_change_password": bool(row["must_change_password"]),
                    "pw_fp": password_fingerprint(row.get("password")),
                }
                _g._cached_user = user
                return user
        except Exception as e:
            logger.error(f"load_user error: {e}")
        return None

    # ── Middleware ────────────────────────────────────────────────────────────
    @app.before_request
    def _time_request_start():
        import time

        from flask import g

        g._request_start = time.time()
        g._after_load_user = time.time()  # overwritten by load_user

    @app.after_request
    def _time_request_end(response):
        import time

        from flask import g

        if hasattr(g, "_request_start") and not request.path.startswith("/static/"):
            elapsed = (time.time() - g._request_start) * 1000
            if elapsed > 500:
                import logging

                logging.getLogger("jen.timing").warning(f"SLOW {elapsed:.0f}ms  {request.method} {request.path}")
        return response

    @app.before_request
    def _set_csp_nonce():
        """v5.22.0 (Q18) — one nonce per request, generated before any
        template can render and reused verbatim in the response's CSP
        header (_set_security_headers, below) and every nonced <script>
        tag the template emits. Skipped for static assets — nothing
        there ever renders a template or needs the header's nonce to
        match anything."""
        from flask import g

        if not request.path.startswith("/static/"):
            g.csp_nonce = csp_svc.nonce()

    @app.after_request
    def _set_security_headers(response):
        """v4.4.5 — Jen is a DHCP admin panel; these are unconditional and
        cheap. Clickjacking (missing X-Frame-Options / frame-ancestors) is
        a real vector against an admin UI even with CSRF tokens in place,
        since a real click on a real embedded page bypasses CSRF entirely.
        HSTS is conditional on the browser reaching Jen over HTTPS —
        either Jen terminates TLS or a trusted reverse proxy does
        (_https_context()), same as the SESSION_COOKIE_SECURE flag above.
        Sending it to a plain-HTTP client would be actively wrong.

        CSP note: templates use inline style= attributes throughout (1,200+
        of them) — hardening style-src would mean a real redesign, not a
        hardening pass, so it keeps 'unsafe-inline' deliberately (v5.22.0
        note, Q18). script-src is the one that changed: every inline
        <script> now carries a per-request nonce (jen/services/csp.py,
        _set_csp_nonce above) and every inline on*= handler was converted
        to either the data-confirm/data-href/data-submit dispatcher in
        base.html or a named function bound with addEventListener inside
        that page's own nonced script — so 'unsafe-inline' is no longer
        needed for scripts at all.

        v5.22.0 (Q18) step 2/2 — step 1 shipped this nonce-based
        script-src as Content-Security-Policy-Report-Only next to an
        unchanged, still-inline-permitting enforcing header, so a missed
        conversion spot would only show up in the browser console.
        Nothing did; this promotes the nonce-based policy to the
        enforcing header and drops Report-Only.
        """
        from flask import g

        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        nonce = getattr(g, "csp_nonce", "")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            f"script-src 'self' 'nonce-{nonce}'; "
            "style-src 'self' 'unsafe-inline'; "
            # v5.31.1 — the TOTP enrollment QR and uploaded avatars are
            # data: URLs; with no img-src of its own they fell through to
            # default-src 'self' and the browser blocked them (broken
            # since the header arrived in v4.4.5). A data: image can't
            # run script under this policy; only images get the scheme.
            "img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
        )
        if _https_context():
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    @app.before_request
    def check_session_timeout():
        if not current_user.is_authenticated:
            return
        # Skip static assets entirely
        if request.path.startswith("/static/"):
            return
        # v5.70.0-beta.5 (Q210, AZ9 b): a session established before the label existed (an upgrade with a person signed in) gets one now; it is not a write of `last_active`
        if not session.get("login_id"):
            session["login_id"] = session_timeout_svc.new_login_id()
        # v5.70.0-beta.4 (Q208, AX2): the deadline is defined once (jen/services/session_timeout.py) and the same number goes to the browser (X-Jen-Session-Expires, below)
        # v5.70.0-beta.5 (Q210, AZ3): a request marked X-Jen-Poll: 1 only refreshes a view and never moves `last_active`, in any branch below (the bootstrap included)
        # session_timeout.extends() is the ONE definition, asked in all three branches (second pass 5)
        extends = session_timeout_svc.extends(request.path, request.headers, request.args, request.method)
        if session_timeout_svc.timeout_minutes(current_user) is None:
            if extends:
                session["last_active"] = datetime.now(timezone.utc).isoformat()
            return
        now = datetime.now(timezone.utc)
        last = session.get("last_active")
        if not last:
            if extends:
                session["last_active"] = now.isoformat()
        else:
            when = session_timeout_svc.deadline(session, current_user)
            if when is not None and now > when:
                # the browser's script goes to the sign-in page itself at the deadline; a request that still arrives past it (another tab, a stale form) is sent there too, and a GET
                # comes back to the page it asked for (the form data of a POST is gone either way, so a POST carries no `next`)
                logout_user()
                flash("Session expired. Please sign in again.", "error")
                return redirect(
                    session_timeout_svc.login_redirect_location(
                        url_for("auth.login"), request.method, request.full_path, request.args.get("next", "")
                    )
                )
            # /session/touch is the one writer of last_active for its own path: a request to it that CSRF or routing then refuses must not have extended the session; /api/, /metrics
            # and a request that says it only refreshes a view (X-Jen-Poll: 1) do not extend it either - session_timeout.extends() is the one definition
            if extends:
                session["last_active"] = now.isoformat()

    @app.after_request
    def _announce_session_deadline(response):
        """v5.70.0-beta.4 (Q208, AX2): every response to a signed-in person says when the idle session ends (epoch seconds), so the page can warn two minutes ahead. Never on
        /static/ or to an anonymous caller, and an error in working it out is never a reason to fail the response. v5.70.0-beta.5 (Q210, AZ1 b): when the person's timeout is OFF the
        header says `off` - an absence cannot tell a page that the deadline it holds no longer applies."""
        try:
            if request.path.startswith("/static/") or not current_user.is_authenticated:
                return response
            said = session_timeout_svc.announcement(session, current_user)
            if said is not None:
                response.headers["X-Jen-Session-Expires"] = str(said)
                # the server's own clock beside it: the page counts down against THIS (a client clock that is wrong changes nothing), and orders replies by it (Q210, AZ9 a)
                response.headers["X-Jen-Session-Now"] = str(session_timeout_svc.now_epoch())
                # the session state the deadline was computed from: the browser orders replies by THIS (Q210, second pass 1). Q215 (Z2): beside EVERY Expires, `off` included, and `0` when the session
                # has no readable last_active - a deadline without its state is ignored by the page, so the two travel together
                active = session_timeout_svc.active_epoch(session)
                response.headers["X-Jen-Session-Active"] = str(0 if active is None else active)
        except Exception:  # a header is a convenience; the page is served without it
            pass
        return response

    @app.context_processor
    def inject_page_chrome():
        """What `templates/base.html` needs beyond the theme: the session deadline for the first paint (`<body data-session-expires>`, Q208 AX2), the pending field errors (AX4,
        popped only when the flash block renders) and the print-only line's timestamp (AX8)."""
        from jen.services import forms as _forms
        from jen.services import timefmt as _tf

        out = {
            "session_expires": None,
            "session_now": None,
            "session_login": "",
            "session_active": "",
            "take_field_errors": _forms.take_field_errors,
            "print_stamp": "",
        }
        try:
            if current_user.is_authenticated:
                # an epoch second, or the word "off" when the person's timeout is switched off (Q210, AZ1 b); the sign-in label names the browser's cross-tab key (AZ9 b)
                out["session_expires"] = session_timeout_svc.announcement(session, current_user)
                out["session_now"] = session_timeout_svc.now_epoch()
                out["session_login"] = session.get("login_id") or ""
                # Q215 (Z2): the session state the deadline was computed from; `0` when the session has no readable last_active (never an empty string: the page ignores a deadline whose state it cannot read)
                active = session_timeout_svc.active_epoch(session)
                out["session_active"] = 0 if active is None else active
                out["print_stamp"] = _tf.fmt_filter(datetime.now(timezone.utc))
        except Exception:  # the first paint without them still arms from the next response's header
            pass
        return out

    @app.before_request
    def redirect_to_https():
        if request.is_secure:
            return
        if _ssl_configured_cached():
            # v5.9.1 — the Host header is client-supplied; only redirect to
            # something that is a plain hostname/IP (never `evil.example/x`
            # or a header-injected value), and keep the query string — the
            # Settings tabs are ?tab=… and this used to drop them.
            from jen.httpredirect import safe_host

            host = safe_host(request.host)
            if host is None:
                # An explicit response, not abort(): the app's generic
                # Exception handler would turn an HTTPException here into a
                # 500 page.
                return "Bad Request: invalid Host header\n", 400, {"Content-Type": "text/plain"}
            qs = request.query_string.decode("utf-8", "replace")
            target = f"https://{host}:{extensions.HTTPS_PORT}{request.path}" + (f"?{qs}" if qs else "")
            return redirect(target, code=301)

    @app.before_request
    def _enforce_password_change():
        """v5.2.7 security fix — see the users.must_change_password
        migration's docstring (jen/models/migrations.py) for the full
        rationale: a fresh install's default admin/admin credential,
        and any admin-set initial password for a new user, previously
        had nothing enforcing that it ever actually gets changed.

        While this flag is set, every authenticated request is
        redirected to the forced password-change screen — the rest of
        the application is genuinely unavailable, not just documented
        as something you should go do. Allowlists: the change-password
        route itself (or this would redirect-loop), logout (a user
        stuck on this screen must still be able to sign out), the
        entire /mfa/ path (so this doesn't fight with an in-progress
        MFA enrollment/verification flow — whichever the user lands on
        first, the other still isn't reachable until this resolves),
        and static assets.
        """
        if not current_user.is_authenticated:
            return
        if not getattr(current_user, "must_change_password", False):
            return
        if request.path.startswith("/static/") or request.path.startswith("/mfa/"):
            return
        # v5.70.0-beta.5 (Q210, AZ1 d): /session/touch too - a person held at this screen may keep their session ("Stay signed in" on the notice the screen now carries); the endpoint writes
        # `last_active` and nothing else, so it opens nothing the gate protects
        if request.path in (
            url_for("auth.force_password_change"),
            url_for("auth.logout"),
            url_for("auth.session_touch"),
        ):
            return
        return redirect(url_for("auth.force_password_change"))

    @app.before_request
    def _csrf_protect():
        """Reject state-changing requests without a valid CSRF token.
        Exempt: safe methods, static assets, API-key-authenticated requests
        (see jen/services/csrf.py for why), and WTF_CSRF_ENABLED=False
        (used by the test suite, mirroring Flask-WTF's own config key)."""
        if not app.config.get("WTF_CSRF_ENABLED", True):
            return
        if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
            return
        if request.path.startswith("/static/"):
            return
        # v5.8.4 — the Bearer exemption is scoped to the API routes that
        # actually use Bearer auth. Before, ANY route skipped CSRF the
        # moment a request carried an Authorization: Bearer header — even
        # a bogus one — while the session cookie still authenticated it.
        # Not exploitable cross-site (a custom header forces a CORS
        # preflight Jen never answers), but the invariant was "a header
        # disables CSRF", which is the wrong shape to keep around.
        if request.path.startswith("/api/v1/") and csrf_svc.is_api_key_request():
            return
        token = csrf_svc.get_submitted_token()
        if not csrf_svc.validate_csrf_token(app, token):
            logger.warning(f"CSRF check failed: {request.method} {request.path} from {request.remote_addr}")
            # v7.2.0-beta.1 (Q243) - the sign-in form is the one form a person meets with a page that can be hours old (a session that expired overnight, a tab the
            # browser restored): its token is past its four hours or belongs to a session cookie that is gone. The token is still REFUSED - nothing the form carried is
            # read but the username - and the answer is the sign-in page again with a fresh token, not a page with no way forward. A message the old page already
            # showed ("Session expired") is dropped, so it is not shown a second time above the new one.
            if request.endpoint == "auth.login":
                from flask import flash, session

                from jen.routes.auth import SIGN_IN_AGAIN, _render_login

                session.pop("_flashes", None)
                flash(SIGN_IN_AGAIN, "error")
                return _render_login(prefill_username=request.form.get("username", "").strip()[:100]), 403
            from flask import render_template

            return render_template(
                "error.html",
                code=403,
                message="Your session security token is missing or expired. Please refresh the page and try again.",
            ), 403

    # ── Context processor ─────────────────────────────────────────────────────
    @app.context_processor
    def inject_branding():
        avatar_url = None
        nav_logo_url = None
        restart_pending = False
        if current_user and current_user.is_authenticated:
            # Cache avatar in session — only query DB when not yet cached
            avatar_url = session.get("_avatar_url", "__unset__")
            if avatar_url == "__unset__":
                try:
                    from jen.models.db import jen_db

                    with jen_db() as db, db.cursor() as cur:
                        cur.execute("SELECT avatar_url FROM users WHERE id=%s", (current_user.id,))
                        row = cur.fetchone()
                        avatar_url = row.get("avatar_url") if row else None
                except Exception:
                    avatar_url = None
                session["_avatar_url"] = avatar_url
        nav_logo_path = extensions.NAV_LOGO_PATH
        for ext in ("png", "svg", "jpg", "jpeg", "webp"):
            path = f"{nav_logo_path}.{ext}"
            if os.path.exists(path):
                nav_logo_url = f"/content/branding/nav_logo.{ext}?v={int(os.path.getmtime(path))}"
                break
        if current_user and current_user.is_authenticated:
            try:
                restart_pending = get_global_setting("restart_pending", "false") == "true"
            except Exception:
                restart_pending = False
        # v5.0 Phase 1 — IPv6 display gate, injected here (not cached on
        # extensions) so base.html's nav can gate the future v6 nav item
        # off this alone, matching how restart_pending's banner already
        # works. Genuinely absent when False, not just hidden-but-present
        # — templates must wrap the v6 nav item in {% if ipv6_enabled %},
        # not just style it disabled.
        ipv6_enabled = False
        if current_user and current_user.is_authenticated:
            try:
                from jen.services.kea6 import is_ipv6_enabled

                ipv6_enabled = is_ipv6_enabled()
            except Exception:
                ipv6_enabled = False
        # v5.11.0 — name Kea hosts still on the legacy root `python3` path
        # (no jen-kea-helper). Read from the persisted status only — never
        # SSH at render time.
        kea_legacy_hosts = []
        if current_user and current_user.is_authenticated and current_user.role in ("admin", "superadmin"):
            try:
                from jen.services.kea_host import helper_status

                _status = helper_status()
                for s in extensions.KEA_SERVERS:
                    if s.get("ssh_host") and not _status.get(str(s.get("id")), {}).get("version"):
                        kea_legacy_hosts.append(s.get("name", f"Kea Server {s.get('id')}"))
            except Exception:
                kea_legacy_hosts = []
        # v5.68.0-beta.3 (Q138): a banner on Trace, Servers, the dashboard and the Investigation page while investigation logging
        # (DEBUG on a production DHCP server) is on, with the time left. From Jen's own index only - never SSH at render time.
        investigation_banner = []
        if current_user and current_user.is_authenticated and current_user.role in ("admin", "superadmin"):
            from flask import request as _request

            if _request.endpoint in (
                "trace.trace_page",
                "servers.servers",
                "dashboard.dashboard",
                "client.client_page",
            ):
                try:
                    from jen.services import investigation_logging as _inv

                    investigation_banner = _inv.active()
                except Exception:
                    investigation_banner = []
        from flask import g

        def _investigation_logging_enabled():
            try:
                from jen.services import investigation_logging as _inv

                return bool(current_user and current_user.is_authenticated and _inv.enabled())
            except Exception:
                return False

        # Q265: the sign-in pages' look has ONE reader (jen/routes/settings/branding.py login_look). It is handed over as the function, so only a page that draws
        # the look (the three sign-in pages, and the Login Page card's preview) reads the nine settings. Jen's own logo in the navigation bar is the light or the
        # dark file by what is behind it: the saved bar color when there is one, else the theme (base.html's stylesheet decides that one).
        from jen.routes.settings import branding as _branding

        nav_color = get_global_setting("branding_nav_color", "")
        nav_ground = _branding.ground_is_light(nav_color)
        return {
            "investigation_banner": investigation_banner,
            "branding_name": "Jen",
            "branding_nav_color": nav_color,
            "branding_nav_ground": None if nav_ground is None else ("light" if nav_ground else "dark"),
            "branding_nav_logo": nav_logo_url,
            "login_look": _branding.login_look,
            "current_user_avatar": avatar_url,
            "jen_version": JEN_VERSION,
            "restart_pending": restart_pending,
            "venv_migration_incomplete": _VENV_MIGRATION_INCOMPLETE,
            "content_dir_incomplete": _CONTENT_DIR_INCOMPLETE,
            "ipv6_enabled": ipv6_enabled,
            "investigation_logging_enabled": _investigation_logging_enabled(),
            "jen_layout": extensions.layout(),
            "kea_legacy_hosts": kea_legacy_hosts,
            "csrf_token": lambda: csrf_svc.generate_csrf_token(app),
            "csp_nonce": getattr(g, "csp_nonce", ""),
        }

    # v5.55.0 (Q63) — the theme engine. base.html's token blocks are generated
    # from here rather than hand-written: every built-in preset
    # (jen.services.theme.PRESETS) plus the install's custom palette, if one
    # is defined. theme_custom's tokens went through validate_palette() at
    # save time (jen/routes/settings/theme.py) AND are re-validated below on
    # every render (v5.56.1, Q68o: a restored database, a manual edit or a
    # changed validator must not put an unvalidated string into a |safe
    # style block); render_css() then emits only the fields that call
    # returned, so a corrupted row is ignored with one warning.
    # v5.56.1 (Q68o) — "once per process, not per request" for the warning
    # below. A closure-local flag rather than a module-level one: each
    # create_app() call (one per test's `app` fixture, one per gunicorn
    # worker in production) gets its own, so tests stay isolated from
    # each other and production still only logs it once.
    _custom_theme_warned = [False]

    @app.context_processor
    def inject_theme():
        import json

        from jen.services import theme as _theme

        theme_css = [
            (
                tid,
                _theme.render_css(
                    tid, p["tokens"], p["radius"], p["mono_ui"], p["color_scheme"], p.get("extra_css", "")
                ),
            )
            for tid, p in _theme.PRESETS.items()
        ]
        theme_presets = [(tid, p["name"]) for tid, p in _theme.PRESETS.items()]
        theme_custom = None
        custom_raw = get_global_setting("theme_custom", "")
        if custom_raw:
            try:
                parsed = json.loads(custom_raw)
                # v5.56.1 (Q68o) — validate_palette() only ever ran at save
                # time; a restored DB from an older Jen, a manual edit, or a
                # future validator change could put an unvalidated string
                # straight into a |safe style block. Re-run it here, flattened
                # back into the form shape validate_palette() expects, and
                # trust only its OWN output (never the stored dict directly).
                flat_form = dict(parsed.get("tokens") or {})
                flat_form["radius"] = parsed.get("radius")
                flat_form["mono_ui"] = parsed.get("mono_ui")
                revalidated, errors = _theme.validate_palette(flat_form)
                if errors:
                    if not _custom_theme_warned[0]:
                        logger.warning(f"stored custom theme palette failed validation, ignoring it: {errors}")
                        _custom_theme_warned[0] = True
                    theme_custom = None
                else:
                    theme_custom = revalidated
                    theme_css.append(
                        (
                            "custom",
                            _theme.render_css(
                                "custom",
                                revalidated["tokens"],
                                revalidated["radius"],
                                revalidated["mono_ui"],
                                _theme.guess_color_scheme(revalidated["tokens"]),
                            ),
                        )
                    )
                    theme_presets.append(("custom", "Custom"))
            except Exception:
                theme_custom = None
        theme_default = get_global_setting("theme_default", "dark")
        if theme_default not in [tid for tid, _ in theme_presets]:
            theme_default = "dark"
        # SSR value for <meta name="theme-color"> — the JS picker overwrites
        # it with the ACTIVE theme's --primary the moment it runs, but a
        # browser can read the meta tag before any script executes.
        if theme_default == "custom" and theme_custom:
            theme_meta_color = theme_custom["tokens"]["primary"]
        else:
            theme_meta_color = _theme.PRESETS.get(theme_default, _theme.PRESETS["dark"])["tokens"]["primary"]
        # v5.55.3 (Q66) — the picker's own "Install default (<name>)" entry
        # label, rendered server-side (Jinja, not |tojson'd into a script —
        # it's never used as a JS value).
        theme_default_name = dict(theme_presets).get(theme_default, theme_default)
        # Q248 (addition 17) - the Display menu shows a sample of each theme beside its name: (id, page background, surface, accent). The colors are the presets' own tokens
        # and the custom palette's REVALIDATED ones (hex colors, nothing else), so base.html may print them into its style block. "system" (Match My System) shows the dark
        # page and the light page side by side.
        theme_samples = [
            (tid, p["tokens"]["bg"], p["tokens"]["surface"], p["tokens"]["primary"])
            for tid, p in _theme.PRESETS.items()
        ]
        if theme_custom:
            t = theme_custom["tokens"]
            theme_samples.append(("custom", t["bg"], t["surface"], t["primary"]))
        theme_samples.append(
            (
                "system",
                _theme.PRESETS["dark"]["tokens"]["bg"],
                _theme.PRESETS["light"]["tokens"]["bg"],
                _theme.PRESETS["light"]["tokens"]["primary"],
            )
        )
        return {
            "theme_css": theme_css,
            "theme_presets": theme_presets,
            "theme_samples": theme_samples,
            "theme_default": theme_default,
            "theme_default_name": theme_default_name,
            "theme_custom": theme_custom,
            "theme_meta_color": theme_meta_color,
        }

    # ── Error handlers ────────────────────────────────────────────────────────
    @app.errorhandler(404)
    def not_found(e):
        from flask import render_template

        # Q248 (V47): the page had no navigation and ignored the theme. A signed-in person who NAVIGATED to an address Jen does not have is shown the normal page
        # (top row, their theme) with the address and the way back. Everything else keeps the standalone page: a signed-out request (this handler runs for any path
        # anyone sends, so that page reads nothing about an account), and a fetch or an htmx swap - a page nobody reads, which must not consume a message waiting
        # for the next real page (Q215). `asked` is the path alone, cut to a length a page can hold; the templates escape it.
        asked = request.path[:200]
        navigation = not request.headers.get("HX-Request") and request.headers.get("Sec-Fetch-Mode", "navigate") in (
            "navigate",
            "nested-navigate",
        )
        if navigation and request.method == "GET" and current_user.is_authenticated:
            return render_template("not_found.html", asked=asked), 404
        return render_template("error.html", code=404, message="Page not found.", asked=asked), 404

    @app.errorhandler(500)
    def server_error(e):
        from flask import render_template

        return render_template("error.html", code=500, message="Internal server error."), 500

    @app.errorhandler(ConfigChangeRefused)
    def handle_config_change_refused(e):
        # v5.68.0-beta.28 (Q164): a config write a guard refused (a Kea server with investigation logging outstanding may not change which Kea Jen reaches
        # for it). The writer raised BEFORE the first byte, so nothing was saved; whichever route asked, the person reads the reason where they were. The
        # message is Jen's own sentence (never an exception's text), so it is safe to show.
        if request.is_json or request.accept_mimetypes.best == "application/json":
            from flask import jsonify

            return jsonify({"ok": False, "error": e.sentence}), 409
        flash(e.sentence, "error")
        from urllib.parse import urlparse

        back = request.referrer or ""
        if not back or urlparse(back).netloc != request.host:
            back = url_for("settings.settings_kea")
        return redirect(back)

    @app.errorhandler(HTTPException)
    def handle_http_exception(e):
        # v5.28.0 (Q24, D2) — before this, the catch-all Exception
        # handler below caught every abort(400/401/403/405/...) too
        # (Flask/werkzeug's HTTPException IS an Exception), always
        # rendering the generic 500 page regardless of the real status
        # — a 405 read as "Internal Server Error" and lost its `Allow`
        # header, a 401 lost `WWW-Authenticate`. The 404 handler above
        # stays (more specific, and Flask already prefers it over this
        # one for that code).
        from flask import render_template

        if e.code and e.code >= 500:
            logger.error(f"HTTP {e.code}: {e.description}")
            return render_template("error.html", code=e.code, message="Internal server error."), e.code
        resp = e.get_response()  # keeps status + Allow / WWW-Authenticate / Retry-After
        resp.data = render_template("error.html", code=e.code, message=e.description)
        resp.content_type = "text/html; charset=utf-8"
        return resp

    @app.errorhandler(Exception)
    def handle_exception(e):
        from flask import render_template

        # Belt and braces — Flask already prefers the more specific
        # HTTPException handler above, so this should never actually
        # see one, but never re-derive a raw exception's message as a
        # generic 500 if it somehow does.
        if isinstance(e, HTTPException):
            return e

        # v5.3.3 fix — this previously interpolated the raw exception
        # into the user-facing message (f"An error occurred: {e}"),
        # which is exactly the class of leak the entire
        # tests/test_no_raw_exception_leaks.py effort (v5.2.14) exists
        # to prevent — missed here specifically because that scanner
        # only checked flash()/jsonify()/api_error() call patterns,
        # never a message built from an interpolated exception string,
        # since this is a single global catch-all rather than a
        # per-route pattern. Full traceback still goes to the server
        # log via logger.exception() below — nothing about debugging
        # capability is lost, only what reaches the browser. Matches
        # the same generic-message convention the 404 and explicit 500
        # handlers right above this one already correctly use.
        logger.exception(f"Unhandled exception: {e}")
        return render_template(
            "error.html", code=500, message="An unexpected error occurred. Check server logs for details."
        ), 500

    # ── Favicon ───────────────────────────────────────────────────────────────
    @app.route("/favicon.ico")
    def favicon():
        from flask import send_from_directory

        # An uploaded override in CONTENT_DIR wins; else the shipped default.
        if os.path.exists(extensions.FAVICON_PATH):
            return send_from_directory(extensions.CONTENT_BRANDING_DIR, "favicon.ico")
        if os.path.exists(extensions.FAVICON_DEFAULT_PATH):
            return send_from_directory(extensions.STATIC_DIR, "favicon.ico")
        return "", 204

    # ── Blueprints ────────────────────────────────────────────────────────────
    _register_blueprints(app)

    # ── OIDC single sign-on (v5.26.0, Q21) — lazy: no network call here,
    # even when enabled; the client only fetches the issuer's discovery
    # document on the first actual login attempt.
    from jen.services.oidc import init_oidc

    init_oidc(app)

    # ── DB init ───────────────────────────────────────────────────────────────
    # (Q288, MM 1) BEFORE load_plugins(): a plugin's migrations record what they did (`plugin_schema_migrations`, `plugin_tables`, `plugin_migrated_ok:<id>`)
    # in Jen's own tables, so on an empty database, with plugins already enabled, those tables have to exist first or the record is lost until the next start.
    from jen.models.db import init_jen_db

    init_jen_db()

    # ── Plugin loader — after core blueprints and DB init ─────────────────────
    from jen.services.plugins import get_nav_items, load_plugins

    load_plugins(app)

    # v5.68.0-beta.17 (Q152) - the provider pool is sized for this server: one worker per request thread, a ceiling of
    # max(16, 2 x threads x registered providers). AFTER load_plugins(), which is what registers the providers.
    try:
        from jen import extensions as _ext
        from jen.services import investigation_providers as _ip
        from jen.services import provider_budget as _pb
        from jen.services import search_providers as _sp

        _pb.configure(
            _ext.WORKER_THREADS,
            len(_ip.registered_investigation_providers()) + len(_sp.registered_search_providers()),
        )
    except Exception as e:  # the module's own defaults are a working pool
        logger.warning(f"provider pool sizing skipped: {e}")

    # v5.62.1 (Q81) — resolve every `@diagnostic_surface`-tagged route into
    # access.DIAGNOSTIC_SURFACES now that app.url_map is fully populated
    # (Blueprint route registration is deferred until register_blueprint()
    # runs, so this can't happen at decoration time).
    # v5.65.2 (Q91 d) — AFTER load_plugins(): it used to run inside
    # _register_blueprints(), before any plugin route existed, so a plugin's
    # client-facing route could never be collected (or flagged).
    from jen.services.access import collect_diagnostic_surfaces

    collect_diagnostic_surfaces(app)

    # ── Plugin nav injection context processor ────────────────────────────────
    @app.context_processor
    def inject_plugin_nav():
        # v5.9.0 — the whole navigation (top links, drawer, section strip,
        # Settings groups + sub-tabs) is computed once per request from
        # jen/routes/settings/nav.py. base.html renders `nav`; nothing else
        # hand-lists endpoint names anymore.
        from jen.routes.settings.nav import nav_context

        items = get_nav_items()
        role = current_user.role if current_user and current_user.is_authenticated else None
        pill = None
        if role in ("admin", "superadmin"):
            try:
                from jen.services.onboarding import cached_pill

                pill = cached_pill(current_user, is_superadmin=role == "superadmin")
            except Exception:
                pill = None
        # v7.2.0-beta.1 (Q243) - the person's own navigation (favorites, the phone bar). Read for a page, never for an htmx fragment: a fragment carries no navigation, and
        # the polled ones would ask the database every few seconds for a row nothing renders. `load` never raises (the default navigation is what a failed read gives).
        prefs = None
        if role and not request.headers.get("HX-Request"):
            from jen.services import nav_prefs

            prefs = nav_prefs.load(current_user.id)
        return {
            "plugin_nav_items": items,
            "nav": nav_context(
                request.endpoint,
                role,
                items,
                all_subnets=bool(getattr(current_user, "all_subnets", True)) if role else True,
                prefs=prefs,
            ),
            "getting_started_pill": pill,
        }

    # v4.4.21: clear any pending-restart flag on every startup, not just
    # when the "Restart Jen Now" button's own route handles it. Found
    # live: 9 call sites across settings.py and plugins.py set
    # restart_pending=true (plugin install/enable/disable/uninstall,
    # several infrastructure settings saves), but only that one button's
    # route ever cleared it back to false. Any restart triggered another
    # way — a manual `systemctl restart jen`, the self-update flow, a
    # server reboot, crash recovery — left the persistent "⚠️ Jen restart
    # required" banner stuck showing forever, even though a real restart
    # had just genuinely happened. The app booting at all is definitive
    # proof whatever restart was pending has now occurred, regardless of
    # how it was triggered — so clear it here unconditionally rather than
    # relying on one specific UI action to have been the cause.
    try:
        from jen.models.user import set_global_setting

        set_global_setting("restart_pending", "false")
    except Exception as e:
        logger.warning(f"Could not clear restart_pending flag at startup: {e}")

    # v5.69.0-beta.11 (Q180, CRED-004 U2; Q181 V3): an endpoint with no password of its own used to inherit its parent's whatever host it was on (extra servers since 5.10, Kea6 and D2
    # since 5.0); the resolver does not. Convert them ONCE, audibly (a copy written into the section, a marker, one audit row each) so an HA peer that worked yesterday works today.
    # ONCE is a fact about the FILE: `[jen] credential_model = explicit` is written in the same atomic write as the copies, so a file that has it is never converted again, a restored
    # older database changes nothing, and a fresh install (installer, wizard, container) is born with it. The settings-table row beta.11 wrote is read once more for a release - an
    # install that already converted gets the key without a second round of copies. Not in a request, never fatal.
    try:
        from jen.models.user import audit as _audit
        from jen.services import credentials as _credentials

        _bridge = _credentials.beta11_flag()  # None = the settings table could not be read: do nothing this start (it cannot tell "absent" from "unreadable")
        if _bridge is not None:
            _converted = _credentials.materialize(app_config, audit=_audit, already_converted=_bridge)
            if _converted is not None and _bridge:
                _credentials.forget_beta11_flag()
    except Exception as e:
        logger.warning(f"Could not run the credential conversion at startup: {type(e).__name__}: {e}")

    # ── Background workers ────────────────────────────────────────────────────
    # v5.5.0 — the scheduler and alert loop are NOT started here anymore.
    # The factory only builds the app; the entrypoint that owns this
    # process (jen/wsgi.py under gunicorn, or run.py's fallback path)
    # calls jen.services.background.start_background_workers(). The test
    # suite imports this factory and must not spin up threads.

    return app


def _register_blueprints(app: Flask) -> None:
    """Import and register all route blueprints."""
    from jen.routes.api import bp as api_bp
    from jen.routes.auth import bp as auth_bp
    from jen.routes.client import bp as client_bp
    from jen.routes.content import bp as content_bp
    from jen.routes.dashboard import bp as dashboard_bp
    from jen.routes.database import bp as database_bp
    from jen.routes.ddns import bp as ddns_bp
    from jen.routes.devices import bp as devices_bp
    from jen.routes.doctor import bp as doctor_bp
    from jen.routes.explain import bp as explain_bp
    from jen.routes.health import bp as health_bp
    from jen.routes.leases import bp as leases_bp
    from jen.routes.mfa_routes import bp as mfa_bp
    from jen.routes.navigation import bp as navigation_bp
    from jen.routes.onboarding import bp as onboarding_bp
    from jen.routes.plugins import bp as plugins_bp
    from jen.routes.problems import bp as problems_bp
    from jen.routes.reports import bp as reports_bp
    from jen.routes.reservations import bp as reservations_bp
    from jen.routes.search import bp as search_bp
    from jen.routes.servers import bp as servers_bp
    from jen.routes.settings import bp as settings_bp
    from jen.routes.setup import bp as setup_bp
    from jen.routes.subnets import bp as subnets_bp
    from jen.routes.timeline import bp as timeline_bp
    from jen.routes.trace import bp as trace_bp
    from jen.routes.users import bp as users_bp

    for blueprint in [
        api_bp,
        auth_bp,
        client_bp,
        content_bp,
        dashboard_bp,
        database_bp,
        ddns_bp,
        health_bp,
        devices_bp,
        doctor_bp,
        explain_bp,
        trace_bp,
        leases_bp,
        mfa_bp,
        navigation_bp,
        onboarding_bp,
        plugins_bp,
        problems_bp,
        reports_bp,
        reservations_bp,
        search_bp,
        servers_bp,
        settings_bp,
        setup_bp,
        subnets_bp,
        timeline_bp,
        users_bp,
    ]:
        app.register_blueprint(blueprint)


def _load_secret_key() -> str:
    """Load (or create) the persistent Flask session secret key.

    Tries the config dir's secret_key first, then falls back to a
    location under the app's own install dir if that isn't writable
    (e.g. permissions drift). Only if BOTH fail do we fall back to a
    purely in-memory random key — and that path logs loudly, because it
    silently invalidates every session on every single restart, which is
    a confusing "why do I keep getting logged out" bug for the person
    running this (v4.4.2).
    """
    candidates = [
        os.path.join(extensions.CONFIG_DIR, "secret_key"),
        os.path.join(extensions.CONTENT_KEYS_DIR, ".secret_key"),
    ]
    for key_file in candidates:
        try:
            if os.path.exists(key_file):
                with open(key_file) as f:
                    key = f.read().strip()
                if len(key) >= 32:
                    return key
            key = os.urandom(32).hex()
            os.makedirs(os.path.dirname(key_file), exist_ok=True)
            # v5.68.0-beta.15 (Q150): 0600 until complete, then the 0640 it is meant to be - never created with the umask
            from jen.services.private_files import write_private_file

            write_private_file(key_file, key, 0o640)
            return key
        except Exception as e:
            logger.warning(f"Could not read/persist secret key at {key_file}: {e}")
            continue

    logger.critical(
        "SECRET KEY COULD NOT BE PERSISTED anywhere (%s). Falling back to an "
        "ephemeral in-memory key — EVERY user will be logged out on the next "
        "restart of this process, and this will repeat every restart until "
        "the permissions issue is fixed. Check that www-data can write to "
        "either of these paths.",
        " or ".join(candidates),
    )
    return os.urandom(32).hex()

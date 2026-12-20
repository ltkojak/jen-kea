"""
jen/routes/auth.py
───────────────────
Authentication routes: login, logout.
"""

import logging
from datetime import datetime, timezone

from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, logout_user

import jen.models.db as __db
import jen.models.user as __user
import jen.services.auth as __auth
import jen.services.mfa as __mfa
import jen.services.oidc as __oidc
import jen.services.passkeys as __passkeys
import jen.services.session_timeout as __session_timeout
from jen.services.reltime import plural as _plural

logger = logging.getLogger(__name__)
bp = Blueprint("auth", __name__)


def _JEN_VERSION():
    from jen import JEN_VERSION

    return JEN_VERSION


def _safe_next(raw) -> str:
    """`raw` (a ?next= value) when it is a path on this host - one slash, no scheme, no backslash (a browser reads a slash-backslash start as `//host`) - else ''."""
    raw = raw or ""
    if raw and (
        raw.startswith("//")
        or "://" in raw
        or "\\" in raw
        or not raw.startswith("/")
        # a tab, a newline, any control character: a browser's URL parser DROPS tabs and newlines (so "/<TAB>/host" is "//host"), and werkzeug refuses a newline in a header
        or any(ord(c) < 32 or ord(c) == 127 for c in raw)
    ):
        return ""
    return raw


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def _delete_initial_admin_password_file():
    import os

    from jen import extensions

    path = os.path.join(extensions.CONTENT_DIR, "initial-admin-password")
    try:
        if os.path.exists(path):
            os.remove(path)
    except OSError as e:
        logger.warning(f"could not remove {path}: {e}")


#: v7.2.0-beta.1 (Q243) - what the sign-in page says when its form came back with a token that is missing, expired or another session's (`_csrf_protect`, jen/__init__.py)
SIGN_IN_AGAIN = "This sign-in page was open too long. Sign in again."


def _render_login(prefill_username=""):
    """v5.25.0 (Q21) — every login.html render needs the same SSO
    context: whether to show the button (enabled AND actually
    registered — a config typo shouldn't crash the login page), and
    whether the local form shows at all (?local=1 is always the escape
    hatch, even when the operator has hidden it by default)."""
    from flask import make_response

    from jen import extensions

    response = make_response(
        render_template(
            "login.html",
            jen_version=_JEN_VERSION(),
            prefill_username=prefill_username,
            oidc_enabled=extensions.OIDC_ENABLED and __oidc.oidc_client() is not None,
            oidc_button_label=extensions.OIDC_BUTTON_LABEL,
            show_local_form=extensions.OIDC_LOCAL_LOGIN or request.args.get("local") == "1",
        )
    )
    # v7.2.0-beta.1 (Q243) - the page carries a token bound to this session and good for four hours: a browser must ask for it again, never show a kept copy (a
    # restored tab, the back button) whose token the next POST would be refused for
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:100]
        password = request.form.get("password", "")
        ip = request.remote_addr

        if not username or not password:
            flash("Username and password are required.", "error")
            return _render_login(prefill_username=username)

        # Single DB connection for the entire login flow
        try:
            with __db.jen_db() as db, db.cursor() as cur:
                # User lookup
                cur.execute(
                    "SELECT id, username, role, session_timeout, password, subnet_access, subnet6_access, token_version, "
                    "must_change_password, auth_provider FROM users WHERE username=%s",
                    (username,),
                )
                row = cur.fetchone()

                mfa_mode = __user.get_global_setting("mfa_mode", "off")

                mfa_enrolled = False
                if row:
                    cur.execute(
                        "SELECT (SELECT COUNT(*) FROM mfa_methods WHERE user_id=%s AND enabled=1) + "
                        "(SELECT COUNT(*) FROM webauthn_credentials WHERE user_id=%s) as cnt",
                        (row["id"], row["id"]),
                    )
                    mfa_enrolled = cur.fetchone()["cnt"] > 0

        except Exception as e:
            logger.error(f"Login DB error: {e}")
            flash("Database error. Please try again.", "error")
            return _render_login(prefill_username=username)

        # v5.8.4 — one implementation of the lockout rule. This route used
        # to carry its own inline copy of jen.services.auth.is_locked_out()
        # that reported the *whole* window as "minutes remaining" rather
        # than the time left from the oldest attempt (the same bug 5.8.0
        # fixed on the MFA side), leaving the shared function dead code.
        locked, remaining = __auth.is_locked_out(ip, username)

        if locked:
            if remaining == __auth.PERMANENT_LOCKOUT:  # (Q226, AL12) the sentinel, never a magnitude
                flash("Account is locked. Contact an administrator.", "error")
            else:
                flash(f"Too many failed attempts. Try again in {_plural(remaining, 'minute')}.", "error")
            return _render_login(prefill_username=username)

        # v5.25.0 (Q21) — an OIDC-linked account has no usable local
        # password (a discarded random one — see oidc.find_or_create_user).
        # Refuse BEFORE the password check, with the exact same generic
        # message a wrong password gets: telling a client "this account is
        # SSO-only" would let /login be used to enumerate which accounts
        # are locally-managed and which aren't.
        if row and row.get("auth_provider") == "oidc":
            __auth.record_login_attempt(ip, username)
            __user.audit("oidc_denied", username, "local login attempted for an OIDC-linked account")
            flash("Invalid username or password.", "error")
            return _render_login(prefill_username=username)

        if row and __user.verify_password(row["password"], password):
            # Upgrade legacy SHA-256 / pbkdf2 / off-param scrypt to the current
            # scheme. The expensive part (hashing) is already done above via
            # verify_password + here; the write is a single UPDATE, done
            # synchronously and *conditionally* on the hash we just verified
            # still being the stored one — so a password change that lands
            # between here and the write is never clobbered by a stale rehash
            # (the old fire-and-forget thread did an unconditional UPDATE).
            old_hash = row["password"]
            if not old_hash.startswith("scrypt:") or __user.needs_rehash(old_hash):
                try:
                    new_hash = __user.hash_password(password)
                    with __db.jen_db() as db2:
                        with db2.cursor() as cur:
                            cur.execute(
                                "UPDATE users SET password=%s WHERE id=%s AND password=%s",
                                (new_hash, row["id"], old_hash),
                            )
                            rehashed = cur.rowcount == 1
                        db2.commit()
                    if rehashed:
                        # v5.69.0-beta.2 (Q171 fixup, G1): the session below fingerprints the row's hash, so it must be the one now stored - with the old one the first request
                        # after login saw a changed password and ended the session (one silent bounce per account still on a legacy hash)
                        row["password"] = new_hash
                except Exception as e:
                    logger.error(f"Password rehash error: {e}")

            # Clear rate limit attempts
            __auth.clear_login_attempts(ip, username)

            # MFA check
            needs_mfa = mfa_mode == "required_all" or (
                mfa_mode == "required_admins" and row["role"] in ("admin", "superadmin")
            )
            if mfa_enrolled or needs_mfa:
                _next = _safe_next(request.args.get("next", ""))
                if mfa_enrolled and not __mfa.is_trusted_device(row["id"], request):
                    session["mfa_pending_user_id"] = row["id"]
                    session["mfa_pending_username"] = username
                    session.pop("mfa_pending_enroll", None)
                    session["mfa_next"] = _next or url_for("dashboard.dashboard")
                    session["auth_at"] = _now_iso()  # password done; "pending" counts as fresh
                    return redirect(url_for("mfa_routes.mfa_verify"))
                elif needs_mfa and not mfa_enrolled:
                    # Password is verified, but MFA is mandatory and the
                    # user hasn't set it up. Hold them in a pending state —
                    # NOT a Flask-Login session — so nothing else in the app
                    # is reachable until they enroll and verify a factor.
                    # (Pre-5.8.0 this called login_user() here, leaving a
                    # fully-authenticated session one redirect away from the
                    # enrollment page.)
                    session["mfa_pending_user_id"] = row["id"]
                    session["mfa_pending_username"] = username
                    session["mfa_pending_enroll"] = True
                    session["mfa_next"] = _next or url_for("dashboard.dashboard")
                    session["auth_at"] = _now_iso()  # password done; "pending" counts as fresh
                    flash("MFA is required for your account — set up an authenticator to finish signing in.", "warning")
                    return redirect(url_for("mfa_routes.mfa_enroll"))

            # v5.17.0 (Q6 6B) — drop everything the pre-auth session carried
            # (Flask sessions are signed cookies; "rotate" == clear + rebuild).
            # v5.25.0 (Q21) — the clear/login_user/session-keys/audit block
            # moved to oidc.establish_session() so the OIDC callback can
            # share it exactly, rather than keeping its own copy in sync.
            __oidc.establish_session(row, f"User {username} signed in from {ip}")
            # v5.69.0-beta.5 (Q174): the page the person was sent from (Flask-Login's ?next=), as the MFA and OIDC paths always honored - a plain login dropped it
            return redirect(_safe_next(request.args.get("next", "")) or url_for("dashboard.dashboard"))

        # Failed login — record attempt (async, don't block response)
        __auth.record_login_attempt(ip, username)
        flash("Invalid username or password.", "error")
        return _render_login(prefill_username=username)

    return _render_login()


@bp.route("/login/oidc")
def login_oidc():
    """v5.25.0 (Q21) — kick off the OIDC authorization redirect. 503-style
    flash (not a raw error) when SSO isn't actually enabled/registered —
    a stale bookmark or a race with a config change must not 500."""
    client = __oidc.oidc_client()
    if client is None:
        flash("Single sign-on is not configured.", "error")
        return redirect(url_for("auth.login"))

    from jen import extensions

    _next = _safe_next(request.args.get("next", ""))
    session["oidc_next"] = _next

    redirect_uri = extensions.OIDC_REDIRECT_URI or url_for("auth.login_oidc_callback", _external=True)
    return client.authorize_redirect(redirect_uri)


@bp.route("/login/oidc/callback")
def login_oidc_callback():
    """The IdP redirects back here with the authorization code. Locked
    out by IP BEFORE the token exchange — an attacker hammering the
    callback shouldn't get unlimited attempts just because there's no
    password to check here. (Q227, AM4) The attempt names no account
    (`NO_ACCOUNT`), so it has an address bucket and no username bucket:
    the literal "oidc" it used to pass was one subject for every user,
    and anyone's failed callbacks refused single sign-on for everyone."""
    from jen import extensions

    client = __oidc.oidc_client()
    if client is None:
        flash("Single sign-on is not configured.", "error")
        return redirect(url_for("auth.login"))

    ip = request.remote_addr
    locked, remaining = __auth.is_locked_out(ip, __auth.NO_ACCOUNT)
    if locked:
        if remaining == __auth.PERMANENT_LOCKOUT:
            flash("Sign-in is locked. Contact an administrator.", "error")
        else:
            flash(f"Too many failed sign-in attempts. Try again in {_plural(remaining, 'minute')}.", "error")
        return redirect(url_for("auth.login"))

    try:
        token = client.authorize_access_token()
    except Exception as e:
        logger.warning(f"OIDC token exchange failed: {e}")
        __auth.record_login_attempt(ip, __auth.NO_ACCOUNT)
        flash("Sign-in with SSO failed. Please try again.", "error")
        return redirect(url_for("auth.login"))

    claims = token.get("userinfo") or {}
    if extensions.OIDC_USERNAME_CLAIM not in claims and extensions.OIDC_ROLE_CLAIM not in claims:
        try:
            claims = client.userinfo(token=token)
        except Exception as e:
            logger.warning(f"OIDC userinfo fetch failed: {e}")

    # v5.28.0 (Q24, D1) — a step-up reauth (auth.reauth_oidc), not a
    # fresh login: never call find_or_create_user/establish_session or
    # touch the role here — this only confirms the SAME identity that's
    # already signed in still controls the IdP session.
    if session.pop("oidc_reauth_pending", False) and current_user.is_authenticated:
        sub = str(claims.get("sub") or "")
        if sub and sub == __oidc.external_id_for(current_user.id):
            session["auth_at"] = _now_iso()
            __auth.clear_login_attempts(ip, __auth.NO_ACCOUNT)
            __user.audit("REAUTH", "auth", f"{current_user.username} re-confirmed identity via SSO")
            next_url = session.pop("reauth_next", "") or url_for("mfa_routes.mfa_enroll")
            if not next_url.startswith("/") or next_url.startswith("//"):
                next_url = url_for("mfa_routes.mfa_enroll")
            return redirect(next_url)
        __auth.record_login_attempt(ip, __auth.NO_ACCOUNT)
        flash("That sign-on doesn't match the account you're signed in as.", "error")
        return redirect(url_for("dashboard.dashboard"))

    row, reason = __oidc.find_or_create_user(claims)
    if row is None:
        __auth.record_login_attempt(ip, __auth.NO_ACCOUNT)
        messages = {
            "no_role": "Your account has no role mapped — contact an administrator.",
            "username_collision": "An account with that username already exists — ask an admin to rename it or link it.",
            "auto_create_disabled": "Your account isn't provisioned yet — contact an administrator.",
            "no_username": "Could not determine a username from your identity provider.",
            "no_subject": "Your identity provider did not return a subject identifier.",
        }
        flash(messages.get(reason, "Sign-in with SSO failed."), "error")
        return redirect(url_for("auth.login"))

    # v5.25.0 fixup — must read (and pop) oidc_next BEFORE
    # establish_session(), which calls session.clear(): reading it after
    # would always see it already gone, silently discarding `next` for
    # every real login. Same reason local login() computes the MFA
    # `_next` value before it ever gets to that block.
    next_url = session.pop("oidc_next", "") or url_for("dashboard.dashboard")

    __auth.clear_login_attempts(ip, __auth.NO_ACCOUNT)
    __oidc.establish_session(row, f"User {row['username']} signed in via SSO from {ip}")
    return redirect(next_url)


@bp.route("/logout", methods=["GET", "POST"])
@login_required
def logout():
    # v5.17.0 (Q6 6C) — GET confirms, POST acts. A stray link / prefetch /
    # <img src> can no longer sign a user out.
    if request.method == "GET":
        return render_template("logout_confirm.html")
    __user.audit("LOGOUT", "auth", f"User {current_user.username} signed out")
    logout_user()
    session.clear()
    return redirect(url_for("auth.login"))


@bp.route("/session/touch", methods=["POST"])
@login_required
def session_touch():
    """v5.70.0-beta.4 (Q208, AX2): 'Stay signed in'. Moves `session["last_active"]` to now and nothing else, and answers when the session now ends (epoch seconds, or null when the
    idle timeout is off). POST only and CSRF-checked like every POST; an anonymous caller never reaches it (login_required), and the timeout middleware has already signed out a session
    that was past its deadline before this view runs."""
    session["last_active"] = _now_iso()
    return {
        "ok": True,
        "expires_at": __session_timeout.expires_at(session, current_user),
        "now": __session_timeout.now_epoch(),
        "active": __session_timeout.active_epoch(session),
    }


@bp.route("/auth/reauth", methods=["GET", "POST"])
@login_required
def reauth():
    """v5.17.0 (Q6 6A) — password (and MFA, if enrolled) confirmation for
    a route guarded by `recent_auth_required`. On success it stamps a
    fresh `session["auth_at"]` and returns to `session["reauth_next"]`."""
    if __oidc.is_oidc_user(current_user.id):
        return redirect(url_for("auth.reauth_oidc"))

    next_url = session.get("reauth_next") or url_for("mfa_routes.mfa_enroll")
    if not next_url.startswith("/") or next_url.startswith("//"):
        next_url = url_for("mfa_routes.mfa_enroll")
    factors = __mfa.user_factors(current_user.id)
    has_mfa = factors["totp"] or factors["passkey"]
    has_passkey = factors["passkey"]

    if request.method == "GET":
        return render_template("reauth.html", has_mfa=has_mfa, has_passkey=has_passkey, next_url=next_url)

    ip = request.remote_addr
    username = current_user.username

    locked, remaining = __auth.is_locked_out(ip, username)
    if locked:
        if remaining == __auth.PERMANENT_LOCKOUT:
            flash("Account is locked. Contact an administrator.", "error")
        else:
            flash(f"Too many failed attempts. Try again in {_plural(remaining, 'minute')}.", "error")
        return render_template("reauth.html", has_mfa=has_mfa, has_passkey=has_passkey, next_url=next_url)

    password = request.form.get("password", "")
    code = request.form.get("code", "").strip().replace(" ", "")
    # v5.31.0 (Q31) — a passkey assertion just made on this page
    # (mfa_routes.passkey_reauth_finish) stands in for the code. Single
    # use: popped on every attempt, fresh only inside the window.
    passkey_ok = __passkeys.stamp_is_fresh(session.pop("reauth_passkey_at", None), __passkeys.REAUTH_WINDOW_SECONDS)

    ok = False
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            cur.execute("SELECT password FROM users WHERE id=%s", (current_user.id,))
            row = cur.fetchone()
        if row and __user.verify_password(row["password"], password):
            if has_mfa:
                ok = (
                    passkey_ok
                    or (len(code) >= 16 and __mfa.verify_backup_code(current_user.id, code))
                    or (bool(code) and __mfa.verify_totp(current_user.id, code))
                )
            else:
                ok = True
    except Exception as e:
        logger.error(f"reauth error for {username}: {e}")

    if not ok:
        __auth.record_login_attempt(ip, username)
        flash("Confirmation failed — check your password" + (" and code." if has_mfa else "."), "error")
        return render_template("reauth.html", has_mfa=has_mfa, has_passkey=has_passkey, next_url=next_url)

    __auth.clear_login_attempts(ip, username)
    session["auth_at"] = _now_iso()
    session.pop("reauth_next", None)
    __user.audit("REAUTH", "auth", f"{username} re-confirmed identity")
    return redirect(next_url)


@bp.route("/auth/reauth/oidc")
@login_required
def reauth_oidc():
    """v5.28.0 (Q24, D1) — the step-up path for an OIDC-managed account:
    `reauth()`'s password/MFA form doesn't apply to them (their local
    password is a discarded random value — find_or_create_user). Kicks
    off a fresh authorization redirect with `prompt=login` so the IdP
    can't just silently re-assert an existing SSO session; the callback
    compares the returned `sub` against this account's own before
    treating it as a successful step-up."""
    client = __oidc.oidc_client()
    if client is None:
        flash("Single sign-on is not configured.", "error")
        return redirect(url_for("dashboard.dashboard"))

    from jen import extensions

    session["oidc_reauth_pending"] = True
    redirect_uri = extensions.OIDC_REDIRECT_URI or url_for("auth.login_oidc_callback", _external=True)
    return client.authorize_redirect(redirect_uri, prompt="login")


@bp.route("/force-password-change", methods=["GET", "POST"])
@login_required
def force_password_change():
    """
    v5.2.7 security fix — the destination the _enforce_password_change()
    before_request hook (jen/__init__.py) sends every request to while
    current_user.must_change_password is set. See the
    users.must_change_password migration's docstring
    (jen/models/migrations.py) for the full rationale: a fresh install's
    default admin/admin credential, and any admin-set initial password
    for a new user, previously had nothing enforcing it ever actually
    gets changed.

    Deliberately does NOT re-verify the current password the way
    users.py's general change_password() route does for an already-
    logged-in user changing their password voluntarily — reaching this
    route at all already proves the user knows the current password
    (they just logged in with it), so asking again has no security
    benefit, only friction.
    """
    if request.method == "GET":
        return render_template("force_password_change.html")

    new_pw = request.form.get("new_password", "")
    confirm_pw = request.form.get("confirm_password", "")

    if new_pw != confirm_pw:
        flash("New passwords do not match.", "error")
        return render_template("force_password_change.html")
    # This check must run BEFORE the length check below — "admin" is
    # only 5 characters, so the length check would always catch it
    # first and this one would never fire for its actual intended
    # purpose. Checking the specific, security-relevant case ahead of
    # the generic one ensures the person actually sees why their choice
    # was rejected, not a generic length complaint that happens to
    # also be true.
    if new_pw.lower() == "admin" or new_pw == current_user.username:
        flash("Please choose a password other than the default or your own username.", "error")
        return render_template("force_password_change.html")
    if len(new_pw) < 8:
        flash("New password must be at least 8 characters.", "error")
        return render_template("force_password_change.html")

    try:
        with __db.jen_db() as db:
            with db.cursor() as cur:
                # v5.69.0-beta.2 (Q171): token_version moves in the same statement, like every other admin-side change to an account
                cur.execute(
                    "UPDATE users SET password=%s, must_change_password=0, token_version=token_version+1 WHERE id=%s",
                    (__user.hash_password(new_pw), current_user.id),
                )
            db.commit()
        session.pop("_user_cache", None)
        # v5.17.0 (Q6 6G) — the generated bootstrap credential is now
        # useless; remove the file that held it.
        _delete_initial_admin_password_file()
        __user.audit(
            "CHANGE_PASSWORD",
            current_user.username,
            "Password changed (forced — first login or admin-assigned password)",
        )
        flash("Password changed successfully.", "success")
        # v5.67.0 (Q115) — the one-time /setup entry redirect lives in
        # dashboard.dashboard() (every login path lands there, not just
        # this one — an answers-file install with a pre-set admin
        # password never passes through here at all), so this always
        # just goes to the dashboard same as before Q115.
        return redirect(url_for("dashboard.dashboard"))
    except Exception as e:
        logger.error(f"Forced password change error: {e}")
        flash("Error changing password. Please try again.", "error")
        return render_template("force_password_change.html")


# ─────────────────────────────────────────
# Dashboard
# ─────────────────────────────────────────

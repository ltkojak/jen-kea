"""
jen/services/access.py
──────────────────────
Shared access control decorators and helpers for the three-tier
role system: superadmin > admin > viewer.

Permission matrix
─────────────────
Superadmin : full access to everything, all subnets, always
Admin      : full management capability on assigned subnets only;
             can access Settings, Audit; cannot manage users or touch
             Database (export/import/migrate — v4.4.2, see database.py)
Viewer     : read-only on assigned subnets; cannot access Settings/DB/Audit

Import decorators from here rather than defining them per-route-file.
"""

from functools import wraps

from flask import abort, current_app, flash, redirect, request, session, url_for
from flask_login import current_user

# ── Role check helpers ────────────────────────────────────────────────────────


def is_superadmin():
    return current_user.is_authenticated and current_user.role == "superadmin"


def is_admin_or_above():
    return current_user.is_authenticated and current_user.role in ("superadmin", "admin")


def is_any_role():
    return current_user.is_authenticated


# ── Decorators ────────────────────────────────────────────────────────────────


def refusal_sentence(who):
    """Q248 (V47): a refusal names the page that refused. The person lands on the dashboard with this flash, and "Admin access required." alone did not say what
    they had asked for.

    Q249: it names only the FIXED part of the route that matched - the text of the rule before its first variable, without a trailing slash - and nothing of the
    address that was typed. `/database/backup/download/<path:filename>` took any words after its last slash, and a crafted link put them in Jen's own red banner.
    With no matched route, or a route that is a variable from its first character, the sentence names no page."""
    rule = getattr(getattr(request, "url_rule", None), "rule", "") or ""
    fixed = rule.split("<", 1)[0].rstrip("/")
    return f"{who} access required for {fixed}." if fixed else f"{who} access required."


# Q249 - the lowest role a view lets in, written on the view by the three decorators below (`_jen_min_role`) and read by `role_may_open`. A view wrapped twice keeps
# the stricter mark, whatever the order of the decorators.
_ROLE_RANK = {"viewer": 0, "admin": 1, "superadmin": 2}


def _mark_min_role(decorated, f, role):
    held = getattr(f, "_jen_min_role", None)
    decorated._jen_min_role = held if _ROLE_RANK.get(held, -1) > _ROLE_RANK[role] else role
    return decorated


def _endpoint_of(path):
    """The endpoint the GET page at `path` matches (a path of Jen; its query and fragment are not read), or None for a path that matches no route."""
    from urllib.parse import urlsplit

    from werkzeug.exceptions import HTTPException
    from werkzeug.routing import RequestRedirect

    path = str(path or "").split("#", 1)[0].split("?", 1)[0]
    if not path.startswith("/"):
        return None
    adapter = current_app.url_map.bind("localhost")
    endpoint = None
    for _ in range(
        2
    ):  # a route written with a trailing slash answers a path without one by a redirect to itself: follow it once
        try:
            endpoint, _args = adapter.match(path, method="GET")
            break
        except RequestRedirect as moved:
            path = urlsplit(moved.new_url).path
        except HTTPException:
            return None
    return endpoint


def _role_may_open_endpoint(endpoint, role) -> bool:
    if endpoint is None:
        return False
    need = getattr(current_app.view_functions.get(endpoint), "_jen_min_role", None)
    if need is None:
        return True
    return _ROLE_RANK.get(role, -1) >= _ROLE_RANK.get(need, 99)


def role_may_open(path, role) -> bool:
    """Q249 - may an account of `role` open the page at `path` (a path of Jen; its query and fragment are not read)? The answer is the mark of the view the path
    matches: a view the decorators did not mark is open to every signed-in role, and a path that matches no route is False. It reads the role only, never the
    account's subnets: a link shown to a person is held to `account_may_open`, which asks this and then the account's scope."""
    return _role_may_open_endpoint(_endpoint_of(path), role)


#: Q250 - the GET pages whose view turns away an account that does not see every subnet, before it renders: each reads `current_user.all_subnets` in its own body
#: (a redirect with a flash, or a 403), which the role mark above cannot see. Endpoint names. `tests/test_q250_b.py` opens every GET page that takes no argument as
#: an unrestricted admin and as a one-subnet admin and fails when a page that turns the second away is not here; the ones that take a server id are read by hand.
NEEDS_EVERY_SUBNET = frozenset(
    {
        "doctor.doctor_page",  # /tools/doctor
        "trace.trace_page",  # /tools/trace
        "users.audit_log",  # /settings/logs
        "users.audit_log_export",  # /settings/logs/export (Q258): the same rows as a file
        "subnets.add_subnet",  # /subnets/add
        "subnets.dhcp_classes_page",  # /subnets/classes
        "subnets.dhcp_class_new_page",  # /subnets/classes/new
        "subnets.dhcp_class_edit_page",  # /subnets/classes/edit
        "servers.config_history",  # /servers/<id>/config-history and the three pages under it (`_history_gate`)
        "servers.config_history_detail",
        "servers.config_history_download",
        "servers.config_history_download_raw",
    }
)


def account_may_open(path, role, all_subnets) -> bool:
    """Q250 - may an account of `role` that sees every subnet (`all_subnets`) or only some of them open the page at `path`? `role_may_open`, and for an account
    that does not see every subnet the matched page is not one of `NEEDS_EVERY_SUBNET`. The one rule a link shown to a person is held to (Health's rows)."""
    endpoint = _endpoint_of(path)
    if not _role_may_open_endpoint(endpoint, role):
        return False
    return bool(all_subnets) or endpoint not in NEEDS_EVERY_SUBNET


def sees_reservation_in(account, subnet_id) -> bool:
    """Q250 - ONE rule for "this client has a reservation" on a list or a card (the Leases list, the Devices list, the dashboard's Top devices). `subnet_id` is the
    `dhcp4_subnet_id` of a `hosts` row. An IPv4 reservation is a row whose id is not NULL (NULL is an IPv6 reservation: it never counts). An account that sees
    every subnet counts every one. An account that does not counts a reservation in one of its own subnets and Kea's global ones (subnet 0, which belongs to no
    subnet an account can be scoped out of - the rule `client_subject.authorize` has always applied on Investigate), and no reservation in a subnet it may not see.
    (Q257) "One of its own subnets" is one Jen's subnet map names: the Reservations list and Investigate show such an account the subnets of its list cut to the map
    (`add_subnet_restriction`, `get_accessible_subnet_map`), so a reservation in a subnet its list holds and the map does not name was marked Reserved on Leases
    and opened an empty list."""
    if subnet_id is None:
        return False
    if account.all_subnets:
        return True
    if not isinstance(subnet_id, bool) and subnet_id == 0:
        return True
    from jen import extensions

    # `can_access_subnet` is True only for a whole number, so `int` cannot raise here
    return account.can_access_subnet(subnet_id) and int(subnet_id) in extensions.SUBNET_MAP


def superadmin_required(f):
    """Restrict to superadmin only (user management, role assignment)."""

    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated:
            return redirect(url_for("auth.login"))
        if current_user.role != "superadmin":
            flash(refusal_sentence("Superadmin"), "error")
            return redirect(url_for("dashboard.dashboard"))
        return f(*args, **kwargs)

    return _mark_min_role(decorated, f, "superadmin")


def admin_required(f):
    """Restrict to admin or superadmin (settings, database, subnet editing, etc.)."""

    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated:
            return redirect(url_for("auth.login"))
        if current_user.role not in ("superadmin", "admin"):
            flash(refusal_sentence("Admin"), "error")
            return redirect(url_for("dashboard.dashboard"))
        return f(*args, **kwargs)

    return _mark_min_role(decorated, f, "admin")


def viewer_or_above(f):
    """Any authenticated user (superadmin, admin, viewer)."""

    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated:
            return redirect(url_for("auth.login"))
        return f(*args, **kwargs)

    return _mark_min_role(decorated, f, "viewer")


# ── Step-up (recent-auth) gate — v5.17.0 (Q6 6A) ─────────────────────────────
#
# A live session isn't enough for the security-sensitive MFA-management
# routes: `session["auth_at"]` (ISO-UTC, set wherever a password — and MFA
# if enrolled — was just verified) must be within `minutes`, else the user
# is bounced through GET /auth/reauth to confirm their password.


def auth_is_recent(minutes: int) -> bool:
    from datetime import datetime, timezone

    raw = session.get("auth_at")
    if not raw:
        return False
    try:
        when = datetime.fromisoformat(raw)
    except (TypeError, ValueError):
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - when).total_seconds() <= minutes * 60


def identity_change_needs_superadmin(before: dict, after: dict) -> str:
    """RBAC-004 (v5.69.0-beta.10, Q179; on `config.destination_view` since v5.69.0-beta.11, Q180): a config write that changes where Jen reaches a Kea server or sends a credential
    (every endpoint `credentials.resolve` names, both database host:ports, ssh_host, ssh_user, kea_conf, the connection mode, a server added or removed) is a superadmin's with a recent password, WHICHEVER route asked - the question is put where every write already passes
    (`AppConfig._write_parser`, `jen.config._run_identity_guards`), not on the list of routes that happen to write it. Where Jen connects decides where its credentials
    go, so it belongs to the role that owns Jen's secrets. Outside a request (install.sh --configure, tools, the test harness) there is no caller to judge, and a
    request that is not a signed-in session (an API key) is not asked either - the key's own scope is judged where the key is."""
    from flask import g, has_request_context

    if not has_request_context() or not getattr(current_user, "is_authenticated", False):
        return ""
    if getattr(current_user, "role", "") != "superadmin":
        return "Where Jen reaches a Kea server is a superadmin's setting."
    # a route that already stepped up within ten minutes at its start (`step_up_redirect`) is not asked again at its last write: the direct-socket routes act on the Kea host
    # first and write Jen's own settings last, and a confirmation that aged out in between would leave the daemon changed and Jen's record not
    if getattr(g, "reauth_ok_minutes", None) is not None and g.reauth_ok_minutes <= 10:
        return ""
    if not auth_is_recent(10):
        return "Confirm your password to change where Jen reaches a Kea server."
    return ""


def _same_origin_path(url) -> str | None:
    """The path (+query) of `url` if it is same-origin (or relative), else
    None. Used to sanitize `request.referrer` before storing it as a
    post-reauth redirect target."""
    if not url:
        return None
    from urllib.parse import urlparse

    p = urlparse(url)
    if p.scheme and p.scheme not in ("http", "https"):
        return None
    if p.netloc and p.netloc != request.host:
        return None
    path = p.path or "/"
    if not path.startswith("/") or path.startswith("//"):
        return None
    return path + (f"?{p.query}" if p.query else "")


def _reauth_return_target() -> str:
    if request.method == "GET":
        return (request.full_path or request.path).rstrip("?") or request.path
    # A POST route has no GET page of its own — return to the page that
    # held the button, falling back to the MFA/security page.
    return _same_origin_path(request.referrer) or url_for("mfa_routes.mfa_enroll")


def step_up_redirect(minutes: int = 10, fetch: bool = False):
    """None when this request may go on - the session confirmed its password within `minutes` (or is not a signed-in session at all: the route's own login logic handles that) -
    else the redirect that sends the person to confirm. A route that must check INSIDE its body (the setup wizard's POST branches: its GET steps need no confirmation) calls this;
    `recent_auth_required` is the same check as a decorator. A pass is remembered on the request (`g.reauth_ok_minutes`), so a guard asked later in the SAME request (the config
    writer's, RBAC-004) does not ask again after the route has already acted on a Kea host - a second ask after a remote change would leave it half done (Q179, second pass).

    `fetch=True` (Q204 AT6) is for a route the page calls with `jenFetch`: a redirect would be followed by the fetch into an HTML page, so the answer is 401 JSON
    `{"ok": false, "error": ..., "reauth": <the confirmation page>}` and `jenFetch` (templates/base.html) navigates to it once. Either way the work does not start and the body is
    not replayed after the confirmation - the person clicks again."""
    from flask import g

    if not current_user.is_authenticated:
        return None
    if auth_is_recent(minutes):
        g.reauth_ok_minutes = min(getattr(g, "reauth_ok_minutes", minutes), minutes)
        return None
    session["reauth_next"] = _reauth_return_target()
    from jen.services import oidc as _oidc

    oidc_user = _oidc.is_oidc_user(current_user.id)
    target = url_for("auth.reauth_oidc") if oidc_user else url_for("auth.reauth")
    message = (
        "Confirm your identity with your sign-on provider to continue."
        if oidc_user
        else "Confirm your password to continue."
    )
    flash(message, "warning")  # (a fetch's flash is shown on the confirmation page the answer sends the person to)
    if fetch:
        from flask import jsonify

        return jsonify({"ok": False, "error": message, "reauth": target}), 401
    return redirect(target)


def recent_auth_required(minutes: int = 10, fetch: bool = False):
    def deco(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            # Not a Flask-Login session yet (forced MFA enrollment) or not
            # logged in at all — the route's own @login_required / pending
            # logic handles that; nothing to step up.
            stepped = step_up_redirect(minutes, fetch=fetch)
            if stepped is not None:
                return stepped
            return f(*args, **kwargs)

        return decorated

    return deco


# ── Subnet access helpers ─────────────────────────────────────────────────────


def get_accessible_subnet_map():
    """
    Return SUBNET_MAP filtered to subnets the current user can access.
    Superadmins and users with subnet_access=None get the full map.
    """
    from jen import extensions

    return current_user.filter_subnet_map(extensions.SUBNET_MAP)


def assert_subnet_access(subnet_id, *, notify=True):
    """
    Return True if current user can access subnet_id.
    Flashes an error and returns False if not. `notify=False` for a JSON or poll route (v5.65.10):
    a flash queued on an answer that is not a page shows up on the NEXT page the person opens.
    """
    if current_user.can_access_subnet(subnet_id):
        return True
    if notify:
        flash("You do not have access to that subnet.", "error")
    return False


# ── IPv6 subnet access: ONE rule (v5.68.0-beta.8, Q143) ───────────────────────
#
# A user's scope is a list of IPv4 subnet ids. A v6 subnet has no scope of its own: a decision about it can only be made through the
# v4 subnet it is paired with (`[subnets6]`'s third field, `paired_subnet4_id`) - never by comparing the v6 subnet's OWN id with
# that list (two numbering spaces; an id that happens to match means nothing). The policy, stated once and in docs/ARCHITECTURE.md §2:
#
#   * an unrestricted user (all_subnets: a superadmin, or no subnet list) sees every v6 subnet Jen knows;
#   * a PAIRED v6 subnet is accessible exactly when its paired v4 subnet id is in the user's list;
#   * an UNPAIRED v6 subnet has no v4 side to inherit access from: unrestricted users only.
#
# A subnet that is not in Jen's v6 map is accessible to no one (it has no pairing to judge). Everything below that touches the
# pairing lives in THIS module; tests/test_ipv6_access.py refuses the string `paired_subnet4_id` anywhere else in jen/routes and
# jen/services except the files that write or display the pairing (config.py, setup_wizard.py, settings/authoring.py).


def paired_v4_id(subnet6_id):
    """The v4 subnet id a v6 subnet is paired to, or None (unpaired, or not a known v6 subnet). For DISPLAY - nesting a v6 card
    inside its v4 card; every ACCESS decision goes through `subnet6_visible` and the trio below."""
    from jen import extensions

    info = extensions.SUBNET6_MAP.get(_as_int(subnet6_id))
    paired = info.get("paired_subnet4_id") if info else None
    return _as_int(paired)


def _as_int(value):
    if isinstance(value, bool):  # (Q280) True is not subnet 1: a JSON `true` in a list of ids is no id
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


class CallerSubnets(frozenset):
    """(Q280) A caller's IPv4 subnet ids, carrying the IPv6 subnet ids the caller is given by their own id (`own6`). The services that are
    handed a caller's subnets as one value (`client_subject`, `timeline`, `explain_context`) pass it on unchanged, and `subnet6_visible` reads
    `own6` from it. A plain set, or a copy made with `set(...)`, carries none: the answer is then the pair rule alone, which is never wider."""

    own6: frozenset = frozenset()

    @classmethod
    def of(cls, v4_ids, own6_ids=()):
        made = cls(i for i in (_as_int(x) for x in (v4_ids or ())) if i is not None)
        made.own6 = frozenset(i for i in (_as_int(x) for x in (own6_ids or ())) if i is not None)
        return made


def session_subnets():
    """(Q280) The signed-in account's subnets as the one value the Flask-free services take: None for an account with every subnet, else its
    IPv4 subnet ids carrying its own IPv6 ids (`CallerSubnets`)."""
    from jen import extensions

    if current_user.all_subnets:
        return None
    return CallerSubnets.of(
        current_user.accessible_subnet_ids(extensions.SUBNET_MAP), getattr(current_user, "subnet6_access_list", ())
    )


def subnet6_visible(subnet6_id, accessible_v4_ids, *, all_subnets: bool = False, own6_ids=None) -> bool:
    """The policy as a pure function, for the services that stay Flask-free and are handed the caller's scope (`client_subject`,
    `timeline`): may a caller who sees `accessible_v4_ids` (an iterable of v4 subnet ids) - or everything, when `all_subnets` -
    see something in v6 subnet `subnet6_id`? A subnet not in the v6 map is False for everyone.

    (Q280) The rule has two halves and either is enough: the subnet is PAIRED with an IPv4 subnet the caller has, or the caller is given the
    IPv6 subnet BY ITS OWN ID (`own6_ids`: `users.subnet6_access`, `api_keys.subnet6_access`; where it is not passed, the `own6` a
    `CallerSubnets` carries, else none). Subnet 0, kea-dhcp6's global reservations, is in no map and is never given by id."""
    from jen import extensions

    sid = _as_int(subnet6_id)
    info = extensions.SUBNET6_MAP.get(sid) if sid is not None else None
    if info is None:
        return False
    if all_subnets:
        return True
    if own6_ids is None:
        own6_ids = getattr(accessible_v4_ids, "own6", ())
    if sid in {i for i in (_as_int(x) for x in (own6_ids or ())) if i is not None}:
        return True
    paired = _as_int(info.get("paired_subnet4_id"))
    return paired is not None and paired in {
        i for i in (_as_int(x) for x in (accessible_v4_ids or ())) if i is not None
    }


def can_access_subnet6(subnet6_id) -> bool:
    """May the SESSION user see something in v6 subnet `subnet6_id`? See the policy above. Unknown subnet: False."""
    from jen import extensions

    if not current_user.is_authenticated:
        return False
    return subnet6_visible(
        subnet6_id,
        [] if current_user.all_subnets else current_user.accessible_subnet_ids(extensions.SUBNET_MAP),
        all_subnets=current_user.all_subnets,
        own6_ids=getattr(current_user, "subnet6_access_list", ()),
    )


def accessible_subnet6_map() -> dict:
    """SUBNET6_MAP restricted to the v6 subnets the session user may see (the whole map for an unrestricted user). The only v6 map a
    template, a loop or a query may be given - never `extensions.SUBNET6_MAP` itself, which names and numbers every subnet."""
    from jen import extensions

    if not current_user.is_authenticated:
        return {}
    if current_user.all_subnets:
        return dict(extensions.SUBNET6_MAP)
    ids = set(current_user.accessible_subnet_ids(extensions.SUBNET_MAP))
    own6 = getattr(current_user, "subnet6_access_list", ())
    return {sid: info for sid, info in extensions.SUBNET6_MAP.items() if subnet6_visible(sid, ids, own6_ids=own6)}


def assert_subnet6_access(subnet6_id) -> None:
    """Abort 404 unless the session user may see v6 subnet `subnet6_id` - the same answer for "no such subnet" and "not yours", so a
    scoped user cannot probe which v6 subnet ids exist, and never a fallback to some wider view."""
    if not can_access_subnet6(subnet6_id):
        abort(404)


# Device fields that describe WHERE a client is / what is recorded about it
# there; hidden when the device's own subnet is not the caller's.
_DEVICE_PLACEMENT_FIELDS = ("last_ip", "last_hostname", "last_subnet_id", "device_name", "owner", "notes")


def filter_client_view(view: dict, accessible_ids) -> dict:
    """The single rule for showing ONE client (a MAC) to a caller who may see
    only some subnets. `view` is `{"device", "lease", "reservation", ...}` as
    the Timeline / device API build it; `accessible_ids` is `None` for an
    unrestricted caller (returned untouched) else the set of subnet ids the
    caller may see.

    A client that moved subnets used to leak through its OLD one: the caller
    was authorized on a single "subject" subnet and then handed the lease and
    reservation from ANY subnet. Now every object is judged on ITS OWN subnet:

    * `lease` / `reservation` are dropped unless their `subnet_id` is accessible;
    * the device keeps its MAC and first/last-seen bookends, but its placement
      fields (last_ip, last_hostname, last_subnet_id, name, owner, notes) are
      blanked when `last_subnet_id` is None (unattributed — unrestricted
      callers only) or not accessible;
    * `subnet_id` is recomputed from what is left, so it is None when nothing
      remains — the caller then refuses (403), it never guesses.
    """
    if accessible_ids is None:
        return view
    ids = {int(i) for i in accessible_ids}

    def ok(sid):
        try:
            return sid is not None and int(sid) in ids
        except (TypeError, ValueError):
            return False

    out = dict(view)
    lease = view.get("lease")
    out["lease"] = lease if lease and ok(lease.get("subnet_id")) else None
    res = view.get("reservation")
    out["reservation"] = res if res and ok(res.get("subnet_id")) else None
    device = view.get("device")
    if device and not ok(device.get("last_subnet_id")):
        device = {**device, **dict.fromkeys(_DEVICE_PLACEMENT_FIELDS)}
    out["device"] = device
    if device and ok(device.get("last_subnet_id")):
        out["subnet_id"] = device["last_subnet_id"]
    elif out["lease"]:
        out["subnet_id"] = out["lease"]["subnet_id"]
    elif out["reservation"]:
        out["subnet_id"] = out["reservation"]["subnet_id"]
    else:
        out["subnet_id"] = None
    return out


# ── Diagnostic-surface coverage (v5.62.1, Q81) ────────────────────────────────
#
# tests/test_authz_matrix.py::SURFACES is a hand-maintained list of every
# route that can show data about a client across subnets a restricted caller
# must not see. It was complete the day it was audited; nothing stopped the
# next diagnostic route shipping without a row. `diagnostic_surface` makes
# that an invariant instead of a convention: every route it marks MUST have
# a matching SURFACES row, and the matrix test enforces the set equality
# both ways (see `collect_diagnostic_surfaces` below and the two-way test).

DIAGNOSTIC_SURFACES: list[tuple[str, tuple[str, ...], str]] = []


def diagnostic_surface(*, subject="client"):
    """Mark a route as part of the diagnostic surface. Does nothing at
    request time — it only tags the view function; Flask doesn't bind a
    Blueprint route's endpoint/methods/rule into `app.url_map` until
    `app.register_blueprint()` runs, so the actual triple can't be known at
    decoration time. `collect_diagnostic_surfaces()` resolves it once, right
    after every blueprint is registered (`jen/__init__.py`).

    Apply it as the innermost decorator (directly above `def`, below any
    `@login_required`/`@_admin_required`): every decorator in this module
    uses `functools.wraps`, which merges `__dict__`, so the tag written here
    survives being wrapped by the decorators above it.
    """

    def deco(f):
        f._diagnostic_surface_subject = subject
        return f

    return deco


def collect_diagnostic_surfaces(app) -> None:
    """Populate DIAGNOSTIC_SURFACES from every route `diagnostic_surface`
    tagged, once, right after every blueprint has been registered on `app`."""
    DIAGNOSTIC_SURFACES.clear()
    for rule in app.url_map.iter_rules():
        view = app.view_functions.get(rule.endpoint)
        if view is None or not hasattr(view, "_diagnostic_surface_subject"):
            continue
        methods = tuple(sorted((rule.methods or set()) - {"HEAD", "OPTIONS"}))
        DIAGNOSTIC_SURFACES.append((rule.endpoint, methods, rule.rule))


def add_subnet_restriction(where_clauses, params, table_alias="l", column="subnet_id"):
    """
    If the current user has restricted subnet access, append a
    WHERE clause limiting results to their assigned subnets.

    Usage:
        where, params = add_subnet_restriction(where, params, "l", "subnet_id")
    """
    from jen import extensions

    if not current_user.all_subnets:
        ids = current_user.accessible_subnet_ids(extensions.SUBNET_MAP)
        if not ids:
            # User has no subnet access at all — return nothing
            where_clauses.append("1=0")
        else:
            placeholders = ",".join(["%s"] * len(ids))
            where_clauses.append(f"{table_alias}.{column} IN ({placeholders})")
            params.extend(ids)
    return where_clauses, params


def scope_for_user():
    """The signed-in account's subnets as the `Scope` a function of the door (`jen.services.kea_store`) takes. It is `add_subnet_restriction` as a value:
    every subnet for an account that has them all, else exactly the ids that function would put in its `IN (...)` (none: the scope of no subnet,
    where that function writes `1=0`). `tests/test_kea_store.py` holds the two equal."""
    from jen import extensions
    from jen.services.kea_store import Scope

    if current_user.all_subnets:
        return Scope.ALL
    return Scope.of(current_user.accessible_subnet_ids(extensions.SUBNET_MAP))


def scope6_for_user():
    """(Q276) The signed-in account's IPv6 subnets as the `Scope` an IPv6 function of the door takes: exactly the ids of
    `accessible_subnet6_map()` (none for an account that may see no IPv6 subnet). IPv6 subnet ids are a numbering of their own, so this is
    never `scope_for_user()`."""
    from jen.services.kea_store import Scope

    return Scope.of(accessible_subnet6_map())


def subnet6_map_for_key(key_row) -> dict:
    """(Q279) The IPv6 subnets an API key may be answered about, as `{id: info}` (a copy of `SUBNET6_MAP`'s entries): every IPv6 subnet for a
    key with every subnet, else the PAIRED ones whose IPv4 subnet the key lists and (Q280) the ones the key is given by their own id
    (`api_keys.subnet6_access`): `subnet6_visible`, the one rule. The two lists are two numberings and are never read as each other."""
    from jen import extensions
    from jen.services.api_auth import key_subnet6_ids, key_subnet_ids

    if not isinstance(key_row, dict) or not key_row:
        raise TypeError(
            "subnet6_map_for_key takes the key row api_auth validated; a request with no key has no key scope"
        )
    ids = key_subnet_ids(key_row)
    return {
        sid: dict(info)
        for sid, info in extensions.SUBNET6_MAP.items()
        if subnet6_visible(sid, ids or (), all_subnets=ids is None, own6_ids=key_subnet6_ids(key_row))
    }


def scope6_for_key(key_row, *, with_global: bool = False):
    """(Q279) An API key's IPv6 subnets as the `Scope` an IPv6 function of the door takes: exactly the ids of `subnet6_map_for_key`. IPv6 subnet
    ids are a numbering of their own, so this is never `scope_for_key`. `with_global` adds subnet 0, kea-dhcp6's global reservations, for a key
    with every subnet and never for a restricted one (the account's `_scope6_res` rule)."""
    from jen.services.kea_store import Scope

    ids = set(subnet6_map_for_key(key_row))
    if with_global:
        from jen.services.api_auth import key_subnet_ids

        if key_subnet_ids(key_row) is None:
            ids.add(0)
    return Scope.of(ids)


def scope_for_key(key_row):
    """An API key's subnets as a `Scope`: every subnet for an unrestricted key, else `api_auth.key_subnet_ids` (a stored value that cannot be read is no
    subnet, as there)."""
    from jen.services.api_auth import key_subnet_ids
    from jen.services.kea_store import Scope

    if not isinstance(key_row, dict) or not key_row:
        raise TypeError("scope_for_key takes the key row api_auth validated; a request with no key has no key scope")
    ids = key_subnet_ids(key_row)
    return Scope.ALL if ids is None else Scope.of(ids)


# RBAC-004: registered when this module is imported, and `create_app` imports it explicitly (beside the investigation guard) so a write made before any route module
# loaded is judged too.
from jen import config as _config  # noqa: E402

# (v5.69.0-beta.11, Q180 U5: registered on the DESTINATION view - every endpoint a credential is sent to - not on `identity_view`, which is the investigation guard's)
_config.register_destination_guard(identity_change_needs_superadmin)


# (Q286 JB) A deleted subnet's id leaves the grants. The id comes back (Add proposes the highest id plus one, and a person can type any), and an account or
# key whose stored list still held it was given the NEW subnet. NULL is never written: NULL `subnet_access` is every subnet.
_GRANT_STATEMENTS = {
    ("users", "v4"): (
        "SELECT id, subnet_access AS grants FROM users WHERE subnet_access IS NOT NULL FOR UPDATE",
        "UPDATE users SET subnet_access=%s, token_version=token_version+1 WHERE id=%s",
    ),
    ("users", "v6"): (
        "SELECT id, subnet6_access AS grants FROM users WHERE subnet6_access IS NOT NULL FOR UPDATE",
        "UPDATE users SET subnet6_access=%s, token_version=token_version+1 WHERE id=%s",
    ),
    ("api_keys", "v4"): (
        "SELECT id, subnet_access AS grants FROM api_keys WHERE subnet_access IS NOT NULL FOR UPDATE",
        "UPDATE api_keys SET subnet_access=%s WHERE id=%s",
    ),
    ("api_keys", "v6"): (
        "SELECT id, subnet6_access AS grants FROM api_keys WHERE subnet6_access IS NOT NULL FOR UPDATE",
        "UPDATE api_keys SET subnet6_access=%s WHERE id=%s",
    ),
}


def drop_subnet_from_grants(cur, family: str, subnet_id: int) -> int:
    """Take `subnet_id` of one family ("v4" or "v6"; the two numberings are never read as each other) out of the stored subnet lists of users and API
    keys, on the caller's cursor, so the caller's transaction decides. Returns how many rows changed. A stored value that cannot be read grants nothing
    (`read_subnet_scope`) and is left as it is."""
    import json

    from jen.models.user import read_subnet_scope

    changed = 0
    for table in ("users", "api_keys"):
        select, update = _GRANT_STATEMENTS[(table, family)]
        cur.execute(select)
        for row in cur.fetchall():
            ids = read_subnet_scope(row["grants"]) or []
            if subnet_id not in ids:
                continue
            cur.execute(update, (json.dumps([i for i in ids if i != subnet_id]), row["id"]))
            changed += 1
    return changed


# (Q288, LL) The other stores that hand an IPv4 subnet id to somebody: an alert channel's scope, the v6 subnet paired to it, and the SSO map. Deleting a
# subnet takes its id out of them in the same act, for the reason the grants are emptied above: the id comes back.


def drop_subnet_from_channels(cur, subnet_id: int) -> tuple[int, int]:
    """Take the IPv4 `subnet_id` out of every alert channel's subnet scope, on the caller's cursor. Returns (how many channels changed, how many of
    them are left with no subnet). A scope left with no subnet is stored as `[]`, which delivers no subnet-specific alert: NEVER NULL, which is every
    subnet. A channel for every subnet, and a scope that cannot be read, are left as they are (`alerts.channel_scope` is the one reading of it)."""
    import json

    from jen.services.alerts import channel_scope

    changed = emptied = 0
    cur.execute("SELECT * FROM alert_channels WHERE subnet_scope IS NOT NULL FOR UPDATE")
    for row in cur.fetchall():
        scope = channel_scope(row)
        if not scope or subnet_id not in scope:
            continue
        kept = [i for i in scope if i != subnet_id]
        cur.execute("UPDATE alert_channels SET subnet_scope=%s WHERE id=%s", (json.dumps(kept), row["id"]))
        changed += 1
        emptied += 0 if kept else 1
    return changed, emptied


def subnets6_unpaired_from(subnet6_map: dict, subnet4_id: int) -> tuple[dict, list]:
    """(a copy of `[subnets6]` with no IPv6 subnet paired to the IPv4 `subnet4_id`, the ids of the entries that were). The pairing key is read and
    written in this module and `config.py` (`tests/test_ipv6_access.py`)."""
    out, unpaired = {}, []
    for sid, info in subnet6_map.items():
        if _as_int(info.get("paired_subnet4_id")) == subnet4_id:
            unpaired.append(sid)
            info = {**info, "paired_subnet4_id": None}
        out[sid] = info
    return out, sorted(unpaired)


def forget_subnet4_rows(cur, subnet_id: int) -> None:
    """The rows of Jen's own tables that carry the deleted IPv4 `subnet_id` and say who was there: a device's last subnet, the event stream, the
    DHCPv4 client problems, and the subnet's note. A row with no subnet is for an account with every subnet only, so a new subnet with this id shows
    none of the old one's. Counts (`lease_history`) stay. A DHCPv6 problem row's subnet id is an IPv6 one and is left alone."""
    from jen.services import client_problems

    cur.execute("UPDATE devices SET last_subnet_id=NULL WHERE last_subnet_id=%s", (subnet_id,))
    cur.execute("UPDATE events SET subnet_id=NULL WHERE subnet_id=%s", (subnet_id,))
    client_problems.forget_subnet4(cur, subnet_id)
    cur.execute("DELETE FROM subnet_notes WHERE subnet_id=%s", (subnet_id,))


def forget_subnet4(cur, subnet_id: int) -> dict:
    """Everything that gives the IPv4 `subnet_id` to somebody besides Jen's `[subnets]` entry itself, which the caller removes: the account and API
    key grants, the alert channel scopes and Jen's own rows that name it (`forget_subnet4_rows`) on the caller's cursor (so the caller's transaction
    decides), and the `[subnets6]` pairing in the config file and in Jen's owed list (`kea_changeset.unpair_owed`: an IPv6 subnet whose add was not proved
    is written there by a later settlement). The pairing is written last: cleared and then not committed it narrows what an account sees, never widens it.
    Returns {"grants", "channels", "emptied", "unpaired"}."""
    from jen import extensions
    from jen.services.kea_changeset import unpair_owed

    unpair_owed(subnet_id)
    grants = drop_subnet_from_grants(cur, "v4", subnet_id)
    channels, emptied = drop_subnet_from_channels(cur, subnet_id)
    forget_subnet4_rows(cur, subnet_id)
    subnets6, unpaired = subnets6_unpaired_from(extensions.SUBNET6_MAP, subnet_id)
    if unpaired:
        _config.write_subnets6_config(subnets6)
    return {"grants": grants, "channels": channels, "emptied": emptied, "unpaired": unpaired}


def sso_groups_listing(subnet_id: int) -> list[str]:
    """The groups of `[oidc] subnet_map` whose list names the IPv4 `subnet_id`. The map is the operator's: it is named to them, never rewritten."""
    from jen import extensions
    from jen.services.oidc import parse_subnet_map

    mapped = parse_subnet_map(extensions.OIDC_SUBNET_MAP)
    return sorted(group for group, ids in mapped.items() if ids != "*" and subnet_id in ids)


def forgotten_note(done: dict, subnet_id: int) -> str:
    """What the audit row of a removed IPv4 subnet says of `forget_subnet4` and of the SSO map, or ""."""
    from jen.services.reltime import plural

    parts = []
    if done["grants"]:
        parts.append(f"removed from {plural(done['grants'], 'account or key grant')}")
    if done["channels"]:
        parts.append(f"removed from {plural(done['channels'], 'alert channel scope')}")
    if done["unpaired"]:
        parts.append("unpaired IPv6 subnet " + ", ".join(str(i) for i in done["unpaired"]))
    groups = sso_groups_listing(subnet_id)
    if groups:
        parts.append("still listed by SSO group " + ", ".join(groups))
    return "".join(f" {part}" for part in parts)


def forgotten_messages(done: dict, subnet_id: int) -> list[tuple[str, str]]:
    """The flashes (category, text) a removed IPv4 subnet owes its operator: what was changed for them that they would not expect, and what was not."""
    from jen.services.reltime import plural

    out = []
    if done["unpaired"]:
        ids = ", ".join(str(i) for i in done["unpaired"])
        out.append(
            (
                "info",
                f"IPv6 subnet {ids} was paired with subnet {subnet_id} and is no longer paired. A limited account keeps it only if it is given that "
                "IPv6 subnet by its own id.",
            )
        )
    if done["channels"]:
        text = f"Subnet {subnet_id} was taken out of the scope of {plural(done['channels'], 'alert channel')}."
        if done["emptied"]:
            single = done["emptied"] == 1
            text += (
                f" {plural(done['emptied'], 'channel')} now {'covers' if single else 'cover'} no subnet and {'sends' if single else 'send'} no "
                f"subnet alert: choose {'its' if single else 'their'} subnets again under Settings → Alerts."
            )
        out.append(("warning" if done["emptied"] else "info", text))
    groups = sso_groups_listing(subnet_id)
    if groups:
        out.append(
            (
                "warning",
                f"The single sign-on subnet map still lists subnet {subnet_id} for {', '.join(groups)}: an account of such a group is given the id "
                "again at its next sign-on, and with it any new subnet that takes the id. Change it under Settings → Security.",
            )
        )
    return out

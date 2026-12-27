"""
jen/plugin_api.py
─────────────────
v5.34.0 (Q33) — the ONE import surface a plugin may use.

Both bundled plugins used to reach into `jen.models.db`,
`jen.services.access`, `jen.services.alerts`, … directly. That worked
while the maintainer owned every plugin, but it made every internal
rename a silent plugin break. This module is a thin, versioned
re-export of exactly the things plugins have needed so far — nothing
new lives behind it, and nothing here does work at import time.

Rules (also in plugins/README.md):

* A plugin imports from `jen.plugin_api` and nowhere else inside `jen`.
  `tests/test_plugin_api.py` enforces that for the bundled copies.
* `PLUGIN_API_VERSION` moves when a name is removed or a signature
  changes — a MAJOR for Jen. Adding a name is MINOR and doesn't move it.
* A manifest may declare `"plugin_api": N`; Jen refuses to load a
  plugin whose N is newer than what it offers (a clear chip on the
  Plugins page, not an ImportError at boot).
"""

from flask_login import current_user as _current_user

from jen import extensions as _extensions

# ── Version ──────────────────────────────────────────────────────────────────
PLUGIN_API_VERSION = 3

# ── Database ─────────────────────────────────────────────────────────────────
# Context managers (preferred): `with jen_db() as db, db.cursor() as cur: …`
# — pooled connection, auto commit/rollback/return. The raw `get_*_db()`
# forms remain for plugins written before v5.34.0; they must close() what
# they open.
from jen.models.db import get_jen_db, get_kea_db, jen_db, kea6_db, kea_db  # noqa: E402

# ── Audit log, global settings ───────────────────────────────────────────────
from jen.models.user import audit, get_global_setting, set_global_setting  # noqa: E402

# ── Access control ───────────────────────────────────────────────────────────
from jen.services.access import (  # noqa: E402
    admin_required,
    assert_subnet_access,
    can_access_subnet6,  # v5.68.0-beta.8 (Q143): IPv4-only plugins have no caller yet
    diagnostic_surface,
    get_accessible_subnet_map,
    is_admin_or_above,
    is_superadmin,
    superadmin_required,
    viewer_or_above,
)

# ── Alerts (register_alert_type added v5.57.0, Q73) ──────────────────────────
# `safe_text` (v7.2.0, Q244): escape one device- or operator-supplied value before it goes into an alert's subject or body
from jen.services.alerts import register_alert_type, safe_text, send_alert  # noqa: E402

# ── API-key auth for plugin routes (v5.57.0, Q73) ────────────────────────────
from jen.services.api_auth import (  # noqa: E402
    api_key_required,
    filter_subnet_ids,
    json_object_body,  # v5.65.10 (Q99 d)
    str_field,
)
from jen.services.api_auth import key_subnet_ids as _key_subnet_ids  # noqa: E402

# ── Background work ──────────────────────────────────────────────────────────
# PERIODIC_MIN_MINUTES added v5.60.1 (Q89) — register_periodic() already
# enforces it and raises below it; exporting the number itself lets a plugin
# read the floor instead of guessing (Host Watchdog 1.0.0 guessed wrong).
from jen.services.background import (  # noqa: E402
    PERIODIC_MIN_MINUTES,
    periodic_jobs,
    register_periodic,
    unregister_periodic,
)

# ── Which subnet a client is in (v5.65.6, Q95) ───────────────────────────────
from jen.services.client_subject import client_subnet_for_mac  # noqa: E402

# ── Secrets (v5.57.0, Q73) ────────────────────────────────────────────────────
from jen.services.crypto import decrypt_secret, encrypt_secret  # noqa: E402

# ── CSV formula guard ────────────────────────────────────────────────────────
from jen.services.csv_safe import safe_cell, safe_row  # noqa: E402

# ── Events (v5.42.0, Q43; emit() added v5.57.0, Q73) ─────────────────────────
from jen.services.events import KINDS as event_kinds  # noqa: E402
from jen.services.events import emit, subscribe, unsubscribe  # noqa: E402

# ── Device fingerprinting ────────────────────────────────────────────────────
from jen.services.fingerprint import classify_device  # noqa: E402

# ── Investigation providers (v5.68.0-beta.4, Q139) ────────────────────────────
from jen.services.investigation_providers import register_investigation_provider  # noqa: E402

# ── The one definition of a CURRENT lease (v5.68.0-beta.18, Q153) ─────────────────
# `state = 0 AND expire > NOW()` - Kea keeps a state-0 row past its expiry until reclamation, so `state = 0` alone calls an expired
# lease current. Interpolate these (they are constants, not input); a plugin never spells the predicate itself.
from jen.services.leases_sql import ACTIVE_LEASE4, ACTIVE_LEASE6  # noqa: E402

# ── Small helpers every plugin copied by hand (v5.65.10, Q99 l) ──────────────────
from jen.services.plugin_helpers import (  # noqa: E402
    in_placeholders,
    like_pattern,
    normalize_mac,
    require_write,
    search_scope,
    subnet_for_ip,
    subnet_or_404,
)

# ── Kea's leases and reservations, whichever store Kea keeps them in (v7.3.0-beta.7, Q271) ──
# The four reads a plugin makes of Kea's data. They answer the same where Kea keeps its leases and reservations in MySQL tables, in a database
# it reaches itself, in a lease file or in its configuration file; a store that cannot be read raises, it is never an empty list. A plugin that
# uses them (and no longer `get_kea_db`) says so in its manifest: `"kea_stores": ["sql", "api"]`. `get_kea_db`, `kea_db`, `kea6_db` and
# `ACTIVE_LEASE4` stay exported for a plugin written before this release: they reach Kea's MySQL tables only.
# (v7.4.0-beta.2, Q279) The same for IPv6: the leases and reservations of kea-dhcp6, wherever it keeps them, under the rules of the four
# above. A read that could not be made raises, and so does each of the IPv6 four while IPv6 is off in Jen (ask `ipv6_enabled()` first). A
# subnet id in an IPv6 row is an IPv6 subnet id: judge it with `can_access_subnet6`. `subnet6_map()` is a copy of what is configured.
# (v7.4.0-beta.5, Q286) The two reservation reads leave the holder of a GLOBAL reservation out for a caller who does not have every subnet
# (`"withheld": True` on that row). `scope=EVERY_SUBNET` / `SOME_SUBNETS` says whom a read is for where there is no request to tell.
from jen.services.plugin_store import (  # noqa: E402
    EVERY_SUBNET,
    SOME_SUBNETS,
    ipv6_enabled,
    leases4,
    leases4_of_mac,
    leases4_of_macs,
    leases4_of_subnet,
    leases6,
    leases6_of_duid,
    leases6_of_subnet,
    reservations4,
    reservations6,
    subnet6_for_ip,
    subnet6_map,
)

# ── Plugin system introspection ──────────────────────────────────────────────
from jen.services.plugins import discover_plugins as installed_plugins  # noqa: E402
from jen.services.plugins import is_systemd_host  # noqa: E402

# ── Row actions (v5.57.0, Q73) ────────────────────────────────────────────────
from jen.services.row_actions import register_row_action  # noqa: E402

# ── Search providers (v5.57.0, Q73) ──────────────────────────────────────────
from jen.services.search_providers import register_search_provider  # noqa: E402

# ── What Jen knows about a subnet ────────────────────────────────────────────
# (Q285) the IPv6 twins: `dhcp6_config()` is kea-dhcp6's inner `Dhcp6` map or None, and `subnet6_context(subnet6_id)` what Jen knows of one
# IPv6 subnet (its address pools, its prefix-delegation pools, its DNS servers) or None. Both answer None while IPv6 is off in Jen.
from jen.services.subnet_context import (  # noqa: E402
    classify_address,
    dhcp4_config,
    dhcp6_config,
    in_pool,
    subnet6_context,
    subnet_context,
)


def subnet_map() -> dict:
    """{subnet_id: {"name", "cidr"}} for every IPv4 subnet Jen knows,
    unfiltered — use get_accessible_subnet_map() for the caller's view."""
    return _extensions.SUBNET_MAP


def can_access_subnet(subnet_id, *, allow_unattributed: bool = False) -> bool:
    """May the SESSION user see something in `subnet_id`? (v5.65.2, Q91 i.)

    The one place a plugin asks that question, so "no attributable subnet" means
    the same thing everywhere: `None` is False for a subnet-restricted user unless
    the caller passes `allow_unattributed=True` (say why in a comment at the call
    site). An unrestricted user is always True. Core's rule (docs/ARCHITECTURE.md
    §2) is the same: an object with no subnet is for unrestricted callers only. Four
    plugins used to write `if sid is not None and sid not in allowed: deny`, which
    made None mean ALLOW."""
    if not _current_user.is_authenticated:
        return False
    if _current_user.all_subnets:
        return True
    if subnet_id is None:
        return bool(allow_unattributed)
    try:
        return bool(_current_user.can_access_subnet(int(subnet_id)))
    except (TypeError, ValueError):
        return False


def api_key_can_access_subnet(key, subnet_id, *, allow_unattributed: bool = False) -> bool:
    """`can_access_subnet` for an API key row (`flask.g.api_key`): True for an
    unrestricted key, False for `None` on a scoped key unless `allow_unattributed`,
    and a malformed scope fails closed (it reads as "no subnets"). A MISSING key (`None`, an
    empty row: a plugin route reached outside `api_key_required`) is False for everything, as the
    session twin is for an anonymous user - `key_subnet_ids(None)` reads "no scope", which is
    "unrestricted" for a real key row, and this used to inherit that and grant every subnet."""
    if not key:
        return False
    scope = _key_subnet_ids(key)
    if scope is None:
        return True
    if subnet_id is None:
        return bool(allow_unattributed)
    try:
        return int(subnet_id) in scope
    except (TypeError, ValueError):
        return False


def get_accessible_subnet6_map() -> dict:
    """(Q285) `get_accessible_subnet_map()` for IPv6: `{subnet6_id: {"name", "cidr", ...}}` for the IPv6 subnets the SESSION user may see,
    a copy. Empty while IPv6 is off in Jen and for a caller who is not signed in. The ids are IPv6 subnet ids, a numbering of their own:
    never compare one with an IPv4 subnet id."""
    from jen.services import access as _access
    from jen.services import plugin_store as _plugin_store

    if not _plugin_store.ipv6_enabled():
        return {}
    return {int(sid): dict(info) for sid, info in _access.accessible_subnet6_map().items()}


def api_key_can_access_subnet6(key, subnet6_id) -> bool:
    """(Q285) `api_key_can_access_subnet` for an IPv6 subnet: may the API key row (`flask.g.api_key`) be answered about IPv6 subnet
    `subnet6_id`? The one rule of `can_access_subnet6`, for a key: every known IPv6 subnet for a key with every subnet, else the subnets
    paired with an IPv4 subnet the key lists and the ones the key is given by their own id. False for a missing key, for an id that is no
    known IPv6 subnet (None included: there is nothing unattributed to allow), and for everything while IPv6 is off in Jen."""
    from jen.services import access as _access
    from jen.services import plugin_store as _plugin_store

    if not key or not isinstance(key, dict):
        return False
    if isinstance(subnet6_id, bool):
        return False
    try:
        sid = int(subnet6_id)
    except (TypeError, ValueError):
        return False
    if not _plugin_store.ipv6_enabled():
        return False
    return sid in _access.subnet6_map_for_key(key)


def loaded_plugins() -> dict:
    """(Q286) `{plugin id: version}` of the plugins whose code is running in THIS process (what was loaded at start, which after an update
    without a restart is not what is on disk). A plugin that shares a table with another asks it whether the other one can read what it writes."""
    from jen.services.plugins import get_loaded_plugins

    return {pid: str(manifest.get("version") or "") for pid, manifest in get_loaded_plugins().items()}


def jen_version() -> str:
    from jen import JEN_VERSION

    return JEN_VERSION


__all__ = [
    "ACTIVE_LEASE4",
    "ACTIVE_LEASE6",
    "EVERY_SUBNET",
    "PERIODIC_MIN_MINUTES",
    "PLUGIN_API_VERSION",
    "SOME_SUBNETS",
    "admin_required",
    "api_key_can_access_subnet",
    "api_key_can_access_subnet6",
    "api_key_required",
    "assert_subnet_access",
    "audit",
    "can_access_subnet",
    "can_access_subnet6",
    "classify_address",
    "classify_device",
    "client_subnet_for_mac",
    "decrypt_secret",
    "dhcp4_config",
    "dhcp6_config",
    "diagnostic_surface",
    "emit",
    "encrypt_secret",
    "event_kinds",
    "filter_subnet_ids",
    "get_accessible_subnet6_map",
    "get_accessible_subnet_map",
    "get_global_setting",
    "get_jen_db",
    "get_kea_db",
    "in_placeholders",
    "in_pool",
    "installed_plugins",
    "ipv6_enabled",
    "is_admin_or_above",
    "is_superadmin",
    "is_systemd_host",
    "jen_db",
    "jen_version",
    "json_object_body",
    "kea6_db",
    "kea_db",
    "leases4",
    "leases4_of_mac",
    "leases4_of_macs",
    "leases4_of_subnet",
    "leases6",
    "leases6_of_duid",
    "leases6_of_subnet",
    "like_pattern",
    "loaded_plugins",
    "normalize_mac",
    "periodic_jobs",
    "register_alert_type",
    "register_investigation_provider",
    "register_periodic",
    "register_row_action",
    "register_search_provider",
    "require_write",
    "reservations4",
    "reservations6",
    "safe_cell",
    "safe_row",
    "safe_text",
    "search_scope",
    "send_alert",
    "set_global_setting",
    "str_field",
    "subnet6_context",
    "subnet6_for_ip",
    "subnet6_map",
    "subnet_context",
    "subnet_for_ip",
    "subnet_map",
    "subnet_or_404",
    "subscribe",
    "superadmin_required",
    "unregister_periodic",
    "unsubscribe",
    "viewer_or_above",
]

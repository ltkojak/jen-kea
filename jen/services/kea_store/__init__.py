"""
jen/services/kea_store/
───────────────────────
Q260 (a step toward 7.3.0-beta.1) - the door to what Kea keeps: its leases and its reservations, whichever store they are in.

Q260 was the frame: the model (`model.py`), which engine each half is read with (`engine()`), what a store cannot do (`supports()`), and the gate
every function of the door passes in this release (`needs_sql()`). Q261 moved the first readers behind it: the lease reads of the service modules,
each one statement with its SQL unchanged (`sql_engine.py`), under `tests/test_q259.py`.

Rules of the door, for every function added to it:

- No Flask and no `current_user` in here. A caller passes `scope`, keyword-only and with no default (`access.scope_for_user()`, `access.scope_for_key(key)`,
  or `Scope.ALL` with the reason in a comment). A row outside the scope is not returned and not counted.
- A store that could not be asked raises `StoreUnavailable`. `None` means "asked, not there"; an empty list means "asked, none".
- The engine is a function of `jen.config`, never of a Kea reply.
"""

from jen.services.kea_store import sql_engine as _sql
from jen.services.kea_store.model import (
    API,
    IDENTIFIER_TYPES,
    INFINITE_LIFETIME,
    SQL,
    Lease,
    LeasePage,
    LeaseQuery,
    NotOnThisStore,
    Reservation,
    Scope,
    StoreInfo,
    StoreUnavailable,
    cltt_of_row,
    is_active,
    normalize_identifier,
    parse_reservation_key,
    reservation_key,
    resolve,
)

__all__ = [
    "API",
    "EXPIRING_SOON",
    "FEATURES",
    "IDENTIFIER_TYPES",
    "INFINITE_LIFETIME",
    "LEASE_SORTS",
    "Lease",
    "LeasePage",
    "LeaseQuery",
    "NotOnThisStore",
    "Reservation",
    "SQL",
    "Scope",
    "StoreInfo",
    "StoreUnavailable",
    "active_count_in_range",
    "active_counts",
    "active_holder_hex",
    "active_hostname_at",
    "active_lease6_counts",
    "active_lease_at",
    "active_lease_to_release",
    "active_leases_at",
    "active_leases_named",
    "active_leases_of_mac",
    "active_leases_of_subnet",
    "active_named_leases",
    "active_subnet_of_mac",
    "cltt_of_row",
    "declined_leases",
    "delete_stale_leases",
    "engine",
    "is_active",
    "lease6_rows",
    "lease_expiries",
    "lease_page",
    "leased_addresses_between",
    "leases_for_api",
    "needs_sql",
    "newest_lease_of_device",
    "newest_lease_of_mac",
    "normalize_identifier",
    "not_active_lease_names",
    "parse_reservation_key",
    "pool_use",
    "recent_active_leases",
    "recent_active_leases_since",
    "release_lease",
    "reservation_key",
    "resolve",
    "search_leases",
    "statements",
    "statements6",
    "statements_over",
    "supports",
]

#: What only Kea's own database can do, and which half of it each needs: (half, what it is called in a sentence).
FEATURES = {
    "lease_table_export": ("leases", "Exporting Kea's lease table"),
    "raw_export_restore": ("hosts", "Restoring an export of Kea's database tables"),
    "migrate": ("hosts", "Migrating Kea's database"),
    "identifier_repair": ("hosts", "The repair of reservation identifiers"),
    "ipv6": ("leases", "IPv6 leases and reservations"),
    "atomic_import": ("hosts", "An import that is saved whole or not at all"),
    "host_id": ("hosts", "A reservation addressed by its row id"),
}

_NOT_YET = {
    "leases": "{reason} Jen reads Kea's leases from Kea's database only: reading them from Kea itself is not in this release.",
    "hosts": "{reason} Jen reads Kea's reservations from Kea's database only: reading them from Kea itself is not in this release.",
}


def engine() -> StoreInfo:
    """Which engine reads each half on this install: `resolve()` over what `AppConfig.apply()` read from `[kea_db]`."""
    from jen import extensions

    return resolve(extensions.KEA_DB_HOST, extensions.KEA_DB_HOLDS_LEASES, extensions.KEA_DB_HOLDS_HOSTS)


def supports(feature: str) -> tuple:
    """`(True, "")` when this install's store can do `feature` (a name of FEATURES), else `(False, sentence)` with the sentence a page shows in place
    of the control. A page asks this and never the engine's name."""
    if feature not in FEATURES:
        raise ValueError(f"unknown store feature: {feature!r}")
    half, what = FEATURES[feature]
    info = engine()
    if getattr(info, half) == SQL:
        return True, ""
    return (
        False,
        f"{what} needs Kea's MySQL database, and this install reads Kea's {'leases' if half == 'leases' else 'reservations'} from Kea itself.",
    )


def needs_sql(half: str) -> None:
    """The gate of this release: every function of the door calls it first with `"leases"` or `"hosts"`, and it raises `StoreUnavailable` when that half
    is not read from Kea's database. It dials nothing."""
    if half not in _NOT_YET:
        raise ValueError(f"unknown half of the store: {half!r}")
    info = engine()
    if getattr(info, half) != SQL:
        raise StoreUnavailable(_NOT_YET[half].format(reason=info.reason))


# ── leases (Q261) ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
# One function per statement that was at a call site (see `sql_engine.py`). Each takes `scope`, keyword-only and with no default. A read whose
# statement has no subnet in it answers for every subnet and says so: it takes `Scope.ALL` only, and its caller is the one that judges the row.


def _leases(scope) -> None:
    if not isinstance(scope, Scope):
        raise TypeError("a function of the door takes scope=Scope.ALL or a Scope of subnet ids")
    needs_sql("leases")


def _leases_of_every_subnet(scope) -> None:
    _leases(scope)
    if not scope.every_subnet:
        raise ValueError(
            "this read answers for every subnet: pass Scope.ALL and judge the row's subnet where it is used"
        )


def active_subnet_of_mac(mac_hex: str, *, scope):
    """The row (`subnet_id`) of the newest current lease of a hardware address (hex, no separators), or None."""
    _leases_of_every_subnet(scope)
    return _sql.active_subnet_of_mac(mac_hex)


def active_leases_of_mac(mac_hex: str, *, scope) -> list:
    """Every current lease of a hardware address (hex), newest first: ip, subnet_id, hostname, expire, valid_lifetime, client_id, user_context."""
    _leases_of_every_subnet(scope)
    return _sql.active_leases_of_mac(mac_hex)


def active_leases_at(ip: str, *, scope) -> list:
    """The current lease at an address, as a list of the same rows `active_leases_of_mac` gives."""
    _leases_of_every_subnet(scope)
    return _sql.active_leases_at(ip)


def active_holder_hex(ip: str, *, scope):
    """The row (`mac_hex`) of the current lease at an address, or None."""
    _leases_of_every_subnet(scope)
    return _sql.active_holder_hex(ip)


def active_leases_named(hostname: str, *, scope):
    """The rows (`h`: the hardware address as hex, `subnet_id`) of every current lease with this hostname."""
    _leases_of_every_subnet(scope)
    return _sql.active_leases_named(hostname)


def active_count_in_range(subnet_id: int, first: int, last: int, *, scope) -> int:
    """How many current leases of a subnet lie from `first` to `last` (addresses as numbers)."""
    _leases_of_every_subnet(scope)
    return _sql.active_count_in_range(subnet_id, first, last)


def active_lease_at(ip: str, *, scope):
    """The row (`mac_hex`, `expire`, `subnet_id`) of the current lease at an address, or None."""
    _leases_of_every_subnet(scope)
    return _sql.active_lease_at(ip)


def active_hostname_at(ip: str, *, scope):
    """The row (`hostname`) of the current lease at an address, or None."""
    _leases_of_every_subnet(scope)
    return _sql.active_hostname_at(ip)


def declined_leases(limit: int, *, scope) -> list:
    """Up to `limit` leases in state 1 whose expiry is ahead, newest first: ip, mac_hex, subnet_id."""
    _leases_of_every_subnet(scope)
    return _sql.declined_leases(limit)


def lease_expiries(addresses, *, scope):
    """The rows (`ip`, `ts`: the expiry in epoch seconds) of the leases at these addresses (numbers), in any state."""
    _leases_of_every_subnet(scope)
    return _sql.lease_expiries(addresses)


def recent_active_leases(limit: int, *, scope):
    """The `limit` most recently obtained current leases of the scope's subnets: ip, hostname, mac_hex, subnet_id, obtained."""
    _leases(scope)
    return _sql.recent_active_leases(limit, scope)


# ── leases (Q262): the routes' statements, the two lease writes, and IPv6 ─────────────────────────────────────────────────────────────────────
# Three kinds. A read whose statement carries the restriction takes the caller's scope and the engine applies it. A read of ONE named subnet is
# refused for a subnet outside the scope. A read with no subnet in it takes `Scope.ALL` only (Q261's rule) and its caller judges the row.

EXPIRING_SOON = _sql.EXPIRING_SOON
LEASE_SORTS = tuple(_sql.LEASE_SORTS)


def _named_subnet(subnet_id, scope) -> None:
    if not scope.allows(subnet_id):
        raise ValueError("this subnet is outside the scope the caller passed")


def active_counts(subnet_ids, *, scope) -> dict:
    """`{subnet_id: count}` of current leases, for each of `subnet_ids` the scope allows; a subnet outside the scope is not in the answer."""
    _leases(scope)
    return _sql.active_counts([subnet_id for subnet_id in subnet_ids if scope.allows(subnet_id)])


def pool_use(subnet_id, pools, *, scope) -> int:
    """The current leases of one subnet inside the union of its pools (`pools.consumption`)."""
    _leases(scope)
    _named_subnet(subnet_id, scope)
    return _sql.pool_use(subnet_id, pools)


def leases_for_api(subnet_id, mac_like: str, hostname_like: str, limit: int, *, scope):
    """Current leases of the scope's subnets for the REST list: ip, hostname, mac_hex, subnet_id, obtained, expires, valid_lifetime."""
    _leases(scope)
    return _sql.leases_for_api(subnet_id, mac_like, hostname_like, limit, scope)


def newest_lease_of_mac(mac_hex: str, *, scope):
    """The newest lease row of a hardware address, in any state, or None (the REST lookup's row, with `state`)."""
    _leases_of_every_subnet(scope)
    return _sql.newest_lease_of_mac(mac_hex)


def newest_lease_of_device(mac_hex: str, *, scope):
    """The newest lease row of a device's hardware address, in any state, or None: ip, hostname, state, subnet_id, obtained, expires."""
    _leases_of_every_subnet(scope)
    return _sql.newest_lease_of_device(mac_hex)


def recent_active_leases_since(window_seconds: int, *, scope):
    """The 50 most recently obtained current leases of the scope's subnets, obtained inside the window."""
    _leases(scope)
    return _sql.recent_active_leases_since(window_seconds, scope)


def active_named_leases(*, scope):
    """The address and hostname of every current lease of the scope's subnets that has a hostname, by address."""
    _leases(scope)
    return _sql.active_named_leases(scope)


def not_active_lease_names(*, scope):
    """The rows (`subnet_id`, `hostname`) of every lease that is not current and has a hostname."""
    _leases_of_every_subnet(scope)
    return _sql.not_active_lease_names()


def leased_addresses_between(first: int, last: int, *, scope):
    """The rows (`address`, a number) from `first` to `last` held by a lease row not past its expiry."""
    _leases_of_every_subnet(scope)
    return _sql.leased_addresses_between(first, last)


def lease_page(query, *, scope):
    """The Leases page: `LeasePage(rows, total, expiring_soon)` for a `LeaseQuery`. With `query.subnet_id` it is that one subnet (refused outside the
    scope); without, the scope's subnets."""
    _leases(scope)
    if not isinstance(query, LeaseQuery):
        raise TypeError("lease_page takes a LeaseQuery")
    if query.sort not in _sql.LEASE_SORTS:
        raise ValueError(f"unknown sort key: {query.sort!r}")
    if query.subnet_id is not None:
        _named_subnet(query.subnet_id, scope)
    return _sql.lease_page(query, scope)


def delete_stale_leases(*, scope) -> int:
    """Deletes the lease rows of the scope's subnets that are out of state 0. How many."""
    _leases(scope)
    return _sql.delete_stale_leases(scope)


def active_lease_to_release(ip: str, *, scope):
    """The row (`subnet_id`, `mac_hex`) of the current lease at an address, or None: what a release reads before it decides."""
    _leases_of_every_subnet(scope)
    return _sql.active_lease_to_release(ip)


def release_lease(ip: str, *, scope) -> int:
    """Marks the lease at an address released. How many rows changed. The caller has read `active_lease_to_release` and judged its subnet."""
    _leases_of_every_subnet(scope)
    return _sql.release_lease(ip)


def active_leases_of_subnet(subnet_id, *, scope):
    """The address, hostname and hardware address (hex) of every current lease of one subnet."""
    _leases(scope)
    _named_subnet(subnet_id, scope)
    return _sql.active_leases_of_subnet(subnet_id)


def search_leases(text: str, *, scope):
    """Up to 20 lease rows of the scope's subnets, in any state, whose address, hostname or hardware address holds `text`."""
    _leases(scope)
    return _sql.search_leases(text, scope)


# IPv6. Its leases are read from `[kea6_db]`, which may be a database of its own, so the gate of the IPv4 store (`needs_sql`) is not theirs: a missing
# IPv6 database is `get_kea6_db`'s own refusal, as before. IPv6 subnet ids are a numbering of their own; both reads answer for every subnet.


def _every_subnet6(scope) -> None:
    if not isinstance(scope, Scope):
        raise TypeError("a function of the door takes scope=Scope.ALL or a Scope of subnet ids")
    if not scope.every_subnet:
        raise ValueError(
            "this read answers for every subnet: pass Scope.ALL and judge the row's subnet where it is used"
        )


def lease6_rows(where_str: str, params: list, *, scope):
    """The lease6 rows `kea6.list_lease6`'s filters select, by address."""
    _every_subnet6(scope)
    return _sql.lease6_rows(where_str, params)


def active_lease6_counts(*, scope):
    """The rows (`subnet_id`, `lease_type`, `cnt`) of current IPv6 leases per subnet and type."""
    _every_subnet6(scope)
    return _sql.active_lease6_counts()


# ── the reservation half, and the statements that read both tables (Q263) ────────────────────────────────────────────────────────────────────
# These callers keep their own statements, each moved to the engine with its text unchanged, and run them on ONE connection in the order and the
# transaction they always did (the CSV import checks and inserts inside one). `statements()` is that connection: it can run only the engine's
# named statements. The subnet restriction of these statements is still written by the caller, as it was (`add_subnet_restriction`,
# `can_access_subnet`, `sees_reservation_in`): `tests/test_q263.py` records every one of them for an account with every subnet and for one with
# a single subnet, and sweep S16 holds the callers. Folding them into scoped functions is the work of the release that adds the second engine.


def statements():
    """A context manager: one connection to Kea's database that runs the engine's named statements (`sql_engine.Statements`). Refused when Kea's
    leases or its reservations are not read from that database."""
    needs_sql("leases")
    needs_sql("hosts")
    return _sql.statements()


def statements6():
    """The same on the IPv6 database. Not gated by the IPv4 store, as the IPv6 lease reads are not."""
    return _sql.statements6()


def statements_over(cursor):
    """The engine's named statements on a cursor of Kea's database that the caller was handed (`alerts.check_utilization_alerts(cur, ...)`,
    `alerts.check_stale_reservation_alerts(cur)`): the door's own connection is returned as it is. It opens nothing."""
    return _sql.Statements.over(cursor)

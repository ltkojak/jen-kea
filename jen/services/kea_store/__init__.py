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
    "FEATURES",
    "IDENTIFIER_TYPES",
    "INFINITE_LIFETIME",
    "SQL",
    "Lease",
    "NotOnThisStore",
    "Reservation",
    "Scope",
    "StoreInfo",
    "StoreUnavailable",
    "active_count_in_range",
    "active_holder_hex",
    "active_hostname_at",
    "active_lease_at",
    "active_leases_at",
    "active_leases_named",
    "active_leases_of_mac",
    "active_subnet_of_mac",
    "cltt_of_row",
    "declined_leases",
    "engine",
    "is_active",
    "lease_expiries",
    "needs_sql",
    "normalize_identifier",
    "parse_reservation_key",
    "recent_active_leases",
    "reservation_key",
    "resolve",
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

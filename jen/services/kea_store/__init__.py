"""
jen/services/kea_store/
───────────────────────
Q260 (a step toward 7.3.0-beta.1) - the door to what Kea keeps: its leases and its reservations, whichever store they are in.

This commit is the frame: the model (`model.py`), which engine each half is read with (`engine()`), what a store cannot do (`supports()`), and the gate
every function of the door passes in this release (`needs_sql()`). Nothing reads through the door yet; the readers of Kea's database move behind it
next, with their SQL unchanged, under `tests/test_q259.py`.

Rules of the door, for every function added to it:

- No Flask and no `current_user` in here. A caller passes `scope`, keyword-only and with no default (`access.scope_for_user()`, `access.scope_for_key(key)`,
  or `Scope.ALL` with the reason in a comment). A row outside the scope is not returned and not counted.
- A store that could not be asked raises `StoreUnavailable`. `None` means "asked, not there"; an empty list means "asked, none".
- The engine is a function of `jen.config`, never of a Kea reply.
"""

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
    "cltt_of_row",
    "engine",
    "is_active",
    "needs_sql",
    "normalize_identifier",
    "parse_reservation_key",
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

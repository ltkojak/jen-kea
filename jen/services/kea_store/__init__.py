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

import contextlib
import dataclasses

from jen.services.kea_store import host_rows as _rows
from jen.services.kea_store import host_set as _hosts
from jen.services.kea_store import sql_engine as _sql
from jen.services.kea_store.model import (
    API,
    IDENTIFIER_TYPES,
    INFINITE_LIFETIME,
    LEASE6_SORTS,
    SQL,
    Lease,
    Lease6,
    Lease6Query,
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
    "CONFIG_NOT_SHOWN",
    "EXPIRING_SOON",
    "FEATURES",
    "HOSTS",
    "IDENTIFIER_TYPES",
    "IPV6_DATABASE_WITHHELD",
    "INFINITE_LIFETIME",
    "LEASES",
    "LEASE6_SORTS",
    "LEASE_SORTS",
    "Lease",
    "Lease6",
    "Lease6Query",
    "LeasePage",
    "LeaseQuery",
    "NO_IPV6_DATABASE",
    "NotOnThisStore",
    "Reservation",
    "SAID_WHY",
    "SQL",
    "Scope",
    "StoreInfo",
    "StoreUnavailable",
    "active_count_in_range",
    "active_counts",
    "active_holder_hex",
    "active_hostname_at",
    "active_lease6_counts",
    "drop_lease6_snapshot",
    "engine6",
    "active_lease_at",
    "active_lease_to_release",
    "active_leases_at",
    "active_leases_named",
    "active_leases_of_mac",
    "active_leases_of_macs",
    "active_leases_of_subnet",
    "addresses_are_unique",
    "active_named_leases",
    "active_subnet_of_mac",
    "available",
    "cltt_of_row",
    "config_reservations_read",
    "config_reservations_unread",
    "declined_leases",
    "delete_stale_leases",
    "drop_lease_snapshot",
    "drop_reservations",
    "engine",
    "export_kind",
    "export_reservations",
    "held_rows_on",
    "is_active",
    "lease6_page",
    "lease6_snapshot_facts",
    "lease6_to_release",
    "lease_count_on",
    "lease_expiries",
    "lease_page",
    "lease_rows_on",
    "leased_addresses_between",
    "leases_for_api",
    "needs_sql",
    "newest_lease_of_device",
    "newest_lease_of_mac",
    "normalize_identifier",
    "not_active_lease_names",
    "parse_reservation_key",
    "pool_use",
    "pool_use_on",
    "recent_active_leases",
    "recent_active_leases_since",
    "release_lease",
    "release_lease6",
    "required_hooks",
    "reservation_key",
    "refuse_if_file_may_hold",
    "refuse_if_kea_stopped",
    "require_config_rows",
    "reservation_page_on",
    "reservations_from_rows",
    "reservations_readable",
    "resolve",
    "search_leases",
    "snapshot_facts",
    "statements",
    "statements6",
    "statements_over",
    "supports",
    "taken_by_another",
]

#: (Q266) The two halves of the store, as `available()` and `needs_sql()` take them.
LEASES = "leases"
HOSTS = "hosts"

#: What only Kea's own database can do, and which half of it each needs: (half, what it is called in a sentence).
FEATURES = {
    "lease_table_export": ("leases", "Exporting Kea's lease table"),
    "raw_export_restore": ("hosts", "Restoring an export of Kea's database tables"),
    "migrate": ("hosts", "Migrating Kea's database"),
    "identifier_repair": ("hosts", "The repair of reservation identifiers"),
    # (Q275) its own half: IPv6 is read from `[kea6_db]`, which may be a database of its own, so neither half of the IPv4 store answers for it.
    # (Q276) IPv6 RESERVATIONS: the leases are read from kea-dhcp6 itself where no database holds them, and ask nothing here
    "ipv6": ("ipv6", "IPv6 reservations"),
    "atomic_import": ("hosts", "An import that is saved whole or not at all"),
    "host_id": ("hosts", "A reservation addressed by its row id"),
    # (Q269) "either": the ping of Kea's database applies when Jen reads ANY half from it
    "database_ping": ("either", "Reaching Kea's database"),
}

_NOT_YET = {
    "leases": "{reason} This needs Kea's leases in a MySQL database that Jen reads ([kea_db]).",
    "hosts": "{reason} This needs Kea's reservations in a MySQL database that Jen reads ([kea_db]).",
}


#: (Q275) What an IPv6 page says in place of its table on an install with no database for IPv6. Until 7.4.0 the page said "Could not load IPv6
#: leases. Check server logs for details." over an empty table, and the log held the driver's refusal. (Q276) It is about RESERVATIONS now: the
#: leases of such an install are read from kea-dhcp6 itself. A `[kea6_db] host =` line that is present and blank is "no IPv6 database"; the
#: section inherits `[kea_db]` only when it has no host line (BX5 of the pass on Q275).
NO_IPV6_DATABASE = (
    "IPv6 reservations need Kea's MySQL database in this release, and this install has none configured for IPv6 "
    "([kea6_db], or [kea_db] when [kea6_db] has no host line)."
)
IPV6_DATABASE_WITHHELD = (
    "IPv6 leases and reservations are read from a database on a different host from Kea's own, and it has no password of its own: "
    "set one under Settings, Kea."
)


def _ipv6_database() -> tuple:
    """`(True, "")` when a database is configured for IPv6 and Jen holds its password, else `(False, sentence)`: the two refusals of
    `get_kea6_db`, asked before a connection is tried and answered in words a page may show."""
    from jen import extensions

    if not extensions.KEA6_DB_HOST:
        return False, NO_IPV6_DATABASE
    if extensions.KEA6_DB_WITHHELD:
        return False, IPV6_DATABASE_WITHHELD
    return True, ""


def _needs_ipv6_database() -> None:
    ok, sentence = _ipv6_database()
    if not ok:
        raise NotOnThisStore(sentence)


def engine6() -> str:
    """(Q276) Which engine reads Kea's IPv6 LEASES on this install: `SQL` (the table `lease6` in `[kea6_db]`) when that section names a host and
    does not say `leases = no`, else `API` (kea-dhcp6 itself). `[kea6_db] leases` is `[kea_db] leases` when it is not written. A function of
    `jen.config` alone, as `engine()` is."""
    from jen import extensions

    if (extensions.KEA6_DB_HOST or "").strip() and extensions.KEA6_DB_HOLDS_LEASES:
        return SQL
    return API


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
    if half == "ipv6":
        return _ipv6_database()
    info = engine()
    if half == "either":
        if SQL in (info.leases, info.hosts):
            return True, ""
        return False, f"{what} needs Kea's MySQL database, and this install reads Kea's data from Kea itself."
    if getattr(info, half) == SQL:
        return True, ""
    return (
        False,
        f"{what} needs Kea's MySQL database, and this install reads Kea's {'leases' if half == 'leases' else 'reservations'} from Kea itself.",
    )


def available(half: str) -> tuple:
    """`(True, "")` when that half (`"leases"` or `"hosts"`) is read from Kea's database on this install, else `(False, sentence)`. (Q266) What a
    page that IS the reservations asks before it does anything (`access.reservations_required`): the sentence is shown, not logged."""
    if half not in _NOT_YET:
        raise ValueError(f"unknown half of the store: {half!r}")
    info = engine()
    if getattr(info, half) == SQL:
        return True, ""
    return False, _NOT_YET[half].format(reason=info.reason)


def needs_sql(half: str) -> None:
    """The gate of a statement that runs on Kea's database: it raises `StoreUnavailable` when that half (`"leases"` or `"hosts"`) is not read
    from there. It dials nothing."""
    ok, sentence = available(half)
    if not ok:
        raise StoreUnavailable(sentence)


def reservations_readable() -> tuple:
    """(Q268) `(True, "")` when this install has somewhere to read reservations from: Kea's database, or a Kea server to ask (its
    configuration file's reservations, and a hosts database it reaches itself). Else `(False, sentence)`. What the pages that ARE the
    reservations ask before they do anything. It dials nothing: a Kea that does not answer is the read's own `StoreUnavailable`."""
    from jen import extensions

    if engine().hosts == SQL or extensions.KEA_SERVERS:
        return True, ""
    return False, _hosts.NO_SERVER


#: (Q269, R37) What an export of Kea's reservations is on this install: Kea's own MySQL tables, Kea's hosts database asked through Kea, or nothing
#: (Kea keeps its reservations in its configuration file only, which Config history holds).
EXPORT_TABLES = "tables"
EXPORT_API = "api"
EXPORT_NONE = "none"
EXPORT_NONE_SENTENCE = "Kea keeps its reservations in its configuration file here; Jen's Config history holds them."


def export_kind() -> str:
    """(Q269) `EXPORT_TABLES` where reservations are read from Kea's MySQL tables; else `EXPORT_API` when Kea's own configuration names a hosts
    database; else `EXPORT_NONE`. The engine decides, never a setting. Asks Kea (its configuration, kept ten seconds) only where reservations are asked
    of Kea: raises `StoreUnavailable` when Kea cannot be asked."""
    if engine().hosts == SQL:
        return EXPORT_TABLES
    return EXPORT_API if _hosts.config_part().has_database else EXPORT_NONE


def export_reservations() -> dict:
    """(Q269) Every reservation of Kea's hosts database as the objects Kea's own `reservation-get-page` returned, with the server asked and its
    version: `{"reservations": [...], "server": name, "version": text}`. Raises `StoreUnavailable` when Kea cannot be asked or does not name a hosts
    database: an export that could not read everything is never a shorter one."""
    if export_kind() != EXPORT_API:
        raise StoreUnavailable(
            EXPORT_NONE_SENTENCE if engine().hosts != SQL else "Kea's reservations are in its MySQL tables here."
        )
    server = _hosts._server()
    hosts = _hosts.database_hosts_from_kea()
    version = _hosts.server_version(server)
    return {"reservations": hosts, "server": _hosts._name(server), "version": version}


#: (Q266, BO5) What a route may catch above its broad `except` and SHOW: the store's own two exceptions, whose `sentence` is written here
#: and carries no credential and no driver's text. 7.3.0-beta.1 logged the sentence and showed "check the logs". A route never shows what a
#: broad `except` caught (sweep S11), so this is a clause of its own at each place.
SAID_WHY = (StoreUnavailable, NotOnThisStore)


_LEASE_HOOK_WHY = "lease4-get / lease4-get-page / lease4-del (every page that shows, counts or releases a lease)"
_HOST_HOOK_WHY = "reservation-add / reservation-del / reservation-get-page (reservations kept in a database: list, add, edit, delete, CSV import)"


def required_hooks() -> dict:
    """(Q266) `{hook library file: what Jen uses it for}` for the hook libraries THIS install needs Kea to load: the lease commands where leases
    are read from Kea itself, the reservation commands where reservations are in Kea's database. Health, the setup wizard and the card under
    Settings -> Kea read this one function; a hook that is not here is never called missing."""
    from jen.services.kea_store import facts

    info = engine()
    out = {}
    if info.leases != SQL:
        out[facts.LEASE_HOOK] = _LEASE_HOOK_WHY
    if info.hosts == SQL or _kea_names_a_hosts_database():
        out[facts.HOST_HOOK] = _HOST_HOOK_WHY
    return out


def _kea_names_a_hosts_database() -> bool:
    """(Q268) Whether Kea's own configuration names a hosts database, as far as Jen knows without waiting: False when Kea was not asked
    or did not answer (the hook is then not called missing; the reservation read says what is wrong)."""
    from jen import extensions

    if not extensions.KEA_SERVERS:
        return False
    try:
        return _hosts.config_part().has_database
    except StoreUnavailable:
        return False


def snapshot_facts():
    """(Q266) `{"at": epoch seconds, "leases": n, "seconds": how long the read took}` of Jen's reading of Kea's leases, or None when it holds
    none now (or leases are read from Kea's database, where there is no reading to hold)."""
    if _lease_engine() is _sql:
        return None
    return _lease_engine().SNAPSHOT.facts()


# ── leases (Q261) ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
# One function per statement that was at a call site (see `sql_engine.py`). Each takes `scope`, keyword-only and with no default. A read whose
# statement has no subnet in it answers for every subnet and says so: it takes `Scope.ALL` only, and its caller is the one that judges the row.


def _lease_engine():
    """The engine that reads Kea's leases on this install: `sql_engine` (Kea's database) or `api_engine` (Kea itself, Q265). Both answer every
    lease function of the door with rows of one shape."""
    if engine().leases == SQL:
        return _sql
    from jen.services.kea_store import api_engine

    return api_engine


def _leases(scope):
    if not isinstance(scope, Scope):
        raise TypeError("a function of the door takes scope=Scope.ALL or a Scope of subnet ids")
    return _lease_engine()


def _leases_of_every_subnet(scope):
    found = _leases(scope)
    if not scope.every_subnet:
        raise ValueError(
            "this read answers for every subnet: pass Scope.ALL and judge the row's subnet where it is used"
        )
    return found


def active_subnet_of_mac(mac_hex: str, *, scope):
    """The row (`subnet_id`) of the newest current lease of a hardware address (hex, no separators), or None."""
    return _leases_of_every_subnet(scope).active_subnet_of_mac(mac_hex)


def active_leases_of_mac(mac_hex: str, *, scope) -> list:
    """Every current lease of a hardware address (hex), newest first: ip, subnet_id, hostname, expire, valid_lifetime, client_id, user_context."""
    return _leases_of_every_subnet(scope).active_leases_of_mac(mac_hex)


def active_leases_of_macs(mac_hexes, *, scope) -> dict:
    """(Q272) The current leases of several hardware addresses in ONE read: `{hex in capitals: [rows, newest first]}`, the rows as
    `active_leases_of_mac` gives them. An address with no current lease is not in the answer."""
    wanted = sorted({str(mac_hex).upper() for mac_hex in mac_hexes if mac_hex})
    if not wanted:
        _leases_of_every_subnet(scope)
        return {}
    return _leases_of_every_subnet(scope).active_leases_of_macs(wanted)


def active_leases_at(ip: str, *, scope) -> list:
    """The current lease at an address, as a list of the same rows `active_leases_of_mac` gives."""
    return _leases_of_every_subnet(scope).active_leases_at(ip)


def active_holder_hex(ip: str, *, scope):
    """The row (`mac_hex`) of the current lease at an address, or None."""
    return _leases_of_every_subnet(scope).active_holder_hex(ip)


def active_leases_named(hostname: str, *, scope):
    """The rows (`h`: the hardware address as hex, `subnet_id`) of every current lease with this hostname."""
    return _leases_of_every_subnet(scope).active_leases_named(hostname)


def active_count_in_range(subnet_id: int, first: int, last: int, *, scope) -> int:
    """How many current leases of a subnet lie from `first` to `last` (addresses as numbers)."""
    return _leases_of_every_subnet(scope).active_count_in_range(subnet_id, first, last)


def active_lease_at(ip: str, *, scope):
    """The row (`mac_hex`, `expire`, `subnet_id`) of the current lease at an address, or None."""
    return _leases_of_every_subnet(scope).active_lease_at(ip)


def active_hostname_at(ip: str, *, scope):
    """The row (`hostname`) of the current lease at an address, or None."""
    return _leases_of_every_subnet(scope).active_hostname_at(ip)


def declined_leases(limit: int, *, scope) -> list:
    """Up to `limit` leases in state 1 whose expiry is ahead, newest first: ip, mac_hex, subnet_id."""
    return _leases_of_every_subnet(scope).declined_leases(limit)


def lease_expiries(addresses, *, scope):
    """The rows (`ip`, `ts`: the expiry in epoch seconds) of the leases at these addresses (numbers), in any state."""
    return _leases_of_every_subnet(scope).lease_expiries(addresses)


def recent_active_leases(limit: int, *, scope):
    """The `limit` most recently obtained current leases of the scope's subnets: ip, hostname, mac_hex, subnet_id, obtained."""
    return _leases(scope).recent_active_leases(limit, scope)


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
    return _leases(scope).active_counts([subnet_id for subnet_id in subnet_ids if scope.allows(subnet_id)])


def pool_use(subnet_id, pools, *, scope) -> int:
    """The current leases of one subnet inside the union of its pools (`pools.consumption`)."""
    found = _leases(scope)
    _named_subnet(subnet_id, scope)
    return found.pool_use(subnet_id, pools)


def leases_for_api(subnet_id, mac_like: str, hostname_like: str, limit: int, *, scope):
    """Current leases of the scope's subnets for the REST list: ip, hostname, mac_hex, subnet_id, obtained, expires, valid_lifetime."""
    return _leases(scope).leases_for_api(subnet_id, mac_like, hostname_like, limit, scope)


def newest_lease_of_mac(mac_hex: str, *, scope):
    """The newest lease row of a hardware address, in any state, or None (the REST lookup's row, with `state`)."""
    return _leases_of_every_subnet(scope).newest_lease_of_mac(mac_hex)


def newest_lease_of_device(mac_hex: str, *, scope):
    """The newest lease row of a device's hardware address, in any state, or None: ip, hostname, state, subnet_id, obtained, expires."""
    return _leases_of_every_subnet(scope).newest_lease_of_device(mac_hex)


def recent_active_leases_since(window_seconds: int, *, scope):
    """The 50 most recently obtained current leases of the scope's subnets, obtained inside the window."""
    return _leases(scope).recent_active_leases_since(window_seconds, scope)


def active_named_leases(*, scope):
    """The address and hostname of every current lease of the scope's subnets that has a hostname, by address."""
    return _leases(scope).active_named_leases(scope)


def not_active_lease_names(*, scope):
    """The rows (`subnet_id`, `hostname`) of every lease that is not current and has a hostname."""
    return _leases_of_every_subnet(scope).not_active_lease_names()


def leased_addresses_between(first: int, last: int, *, scope):
    """The rows (`address`, a number) from `first` to `last` held by a lease row not past its expiry."""
    return _leases_of_every_subnet(scope).leased_addresses_between(first, last)


def lease_page(query, *, scope):
    """The Leases page: `LeasePage(rows, total, expiring_soon)` for a `LeaseQuery`. With `query.subnet_id` it is that one subnet (refused outside the
    scope); without, the scope's subnets."""
    found = _leases(scope)
    if not isinstance(query, LeaseQuery):
        raise TypeError("lease_page takes a LeaseQuery")
    if query.sort not in _sql.LEASE_SORTS:
        raise ValueError(f"unknown sort key: {query.sort!r}")
    if query.subnet_id is not None:
        _named_subnet(query.subnet_id, scope)
    if found is _sql and query.conditions and query.reserved_of is not None and reservations_from_rows():
        # (Q268) the page's Reserved filter is a condition on the reservation TABLE; where reservations are read from rows it is asked
        # as the hardware addresses those rows reserve, which is what the engine that reads leases from Kea is given too
        hexes = sorted({str(value).upper() for value in query.reserved_of()})
        marks = ",".join(["%s"] * len(hexes))
        condition = (f"HEX(l.hwaddr) IN ({marks})", tuple(hexes)) if hexes else ("1=0", ())
        query = dataclasses.replace(query, conditions=(condition,))
    return found.lease_page(query, scope)


def delete_stale_leases(*, scope) -> int:
    """Deletes the leases of the scope's subnets that are out of state 0. How many. Where leases are read from Kea itself it is one command a
    lease, and a fault part-way raises `StoreUnavailable` with `done`: how many were deleted before it."""
    return _leases(scope).delete_stale_leases(scope)


def active_lease_to_release(ip: str, *, scope):
    """The row (`subnet_id`, `mac_hex`, `client_id_hex`) of the current lease at an address, or None: what a release reads before it decides."""
    return _leases_of_every_subnet(scope).active_lease_to_release(ip)


def release_lease(ip: str, *, scope, skip=()) -> int:
    """Deletes the lease at an address (Q266: it used to mark the row declined). 1 when a lease was deleted, 0 when there was none. The caller
    has read `active_lease_to_release` and judged its subnet. (Q269) `skip`: names of Kea servers that did not answer an earlier delete of the same
    request, which are not asked again (a bulk release waits for a silent server once, not once per lease)."""
    return _leases_of_every_subnet(scope).release_lease(ip, skip)


def active_leases_of_subnet(subnet_id, *, scope):
    """The address, hostname and hardware address (hex) of every current lease of one subnet."""
    found = _leases(scope)
    _named_subnet(subnet_id, scope)
    return found.active_leases_of_subnet(subnet_id)


def search_leases(text: str, *, scope):
    """Up to 20 lease rows of the scope's subnets, in any state, whose address, hostname or hardware address holds `text`."""
    return _leases(scope).search_leases(text, scope)


# IPv6 (Q276). The leases are read from `[kea6_db]` (`sql_engine`) or from kea-dhcp6 itself (`api_engine6`): `engine6()` says which. IPv6 subnet
# ids are a numbering of their own, so a scope passed here is a scope of IPv6 subnet ids. The rows are `lease6.py`'s, the same from both engines.


def _lease6_engine():
    """The engine that reads IPv6 leases on this install. Where it is Kea's database and Jen was not given its password, the read is refused
    with the sentence a page shows (`IPV6_DATABASE_WITHHELD`), before a connection is tried."""
    if engine6() == SQL:
        from jen import extensions

        if extensions.KEA6_DB_WITHHELD:
            raise NotOnThisStore(IPV6_DATABASE_WITHHELD)
        return _sql
    from jen.services.kea_store import api_engine6

    return api_engine6


def _leases6(scope):
    if not isinstance(scope, Scope):
        raise TypeError("a function of the door takes scope=Scope.ALL or a Scope of subnet ids")
    return _lease6_engine()


def _leases6_of_every_subnet(scope):
    if not isinstance(scope, Scope):
        raise TypeError("a function of the door takes scope=Scope.ALL or a Scope of subnet ids")
    if not scope.every_subnet:
        raise ValueError(
            "this read answers for every subnet: pass Scope.ALL and judge the row's subnet where it is used"
        )
    return _lease6_engine()


def lease6_page(query, *, scope):
    """(Q276) The IPv6 leases a `Lease6Query` selects: `LeasePage(rows, total, expiring_soon)`, the rows as `lease6.py` describes them. With
    `query.subnet_id` it is that one subnet (refused outside the scope); without, the scope's subnets. A row outside the scope is not
    returned and not counted."""
    found = _leases6(scope)
    if not isinstance(query, Lease6Query):
        raise TypeError("lease6_page takes a Lease6Query")
    if query.sort not in LEASE6_SORTS:
        raise ValueError(f"unknown sort key: {query.sort!r}")
    if query.lease_type not in (None, 0, 1, 2):
        raise ValueError(f"unknown lease type: {query.lease_type!r}")
    if query.subnet_id is not None:
        _named_subnet(query.subnet_id, scope)
    return found.lease6_page(query, scope)


def active_lease6_counts(*, scope):
    """The rows (`subnet_id`, `lease_type`, `cnt`) of current IPv6 leases per subnet and type, of the scope's subnets."""
    return _leases6(scope).active_lease6_counts(scope)


def lease6_to_release(address: str, *, scope):
    """(Q276) The row (`address`, `subnet_id`, `lease_type`, `prefix_len`, `duid_hex`, `hostname`) of the current lease at an IPv6 address
    (a delegated prefix by its own address), or None: what a release reads before it decides. The caller judges the row's subnet."""
    return _leases6_of_every_subnet(scope).lease6_to_release(address)


def release_lease6(address: str, *, scope, skip=()) -> int:
    """(Q276) Deletes the IPv6 lease at an address. 1 when a lease was deleted, 0 when there was none. The caller has read `lease6_to_release`
    and judged its subnet. `skip` is as `release_lease` takes it."""
    return _leases6_of_every_subnet(scope).release_lease6(address, skip)


def lease6_snapshot_facts():
    """(Q276) As `snapshot_facts()`, for Jen's reading of kea-dhcp6's leases: None where IPv6 leases are read from Kea's database, or none is
    held now."""
    if engine6() == SQL:
        return None
    from jen.services.kea_store import api_engine6

    return api_engine6.SNAPSHOT6.facts()


def drop_lease6_snapshot() -> None:
    """(Q276) Forget Jen's reading of kea-dhcp6's leases (a configuration write that may change which server is asked)."""
    from jen.services.kea_store import api_engine6

    api_engine6.SNAPSHOT6.drop()


# ── the reservation half, and the statements that read both tables (Q263) ────────────────────────────────────────────────────────────────────
# These callers keep their own statements, each moved to the engine with its text unchanged, and run them on ONE connection in the order and the
# transaction they always did (the CSV import checks and inserts inside one). `statements()` is that connection: it can run only the engine's
# named statements. The subnet restriction of these statements is still written by the caller, as it was (`add_subnet_restriction`,
# `can_access_subnet`, `sees_reservation_in`): `tests/test_q263.py` records every one of them for an account with every subnet and for one with
# a single subnet, and sweep S16 holds the callers. Folding them into scoped functions is the work of the release that adds the second engine.


def _config_rows_beside_the_table():
    """(Q268) On an install whose reservations are read from Kea's database: the reservations of Kea's configuration file, or None when
    Kea could not be asked for them (no server, no answer). One function, so that the unit suite can make it inert (`tests/conftest.py`):
    a test that does not name Kea's configuration then runs the table's own statements, as every test before this release did."""
    from jen import extensions

    if not extensions.KEA_SERVERS:
        return None
    try:
        return _hosts.config_part().rows
    except StoreUnavailable:
        return None


#: (Q269, BR12) the ONE sentence a surface that shows reservations says when the file's reservations are missing from what it shows
#: (`templates/_reservations_results.html` carries the same words; `tests/test_q269_n.py` holds them equal).
CONFIG_NOT_SHOWN = "Kea did not answer, so reservations in its configuration file are not shown."


def _config_unreadable(whole: bool = False):
    """(Q269) The store's own sentence when this install reads reservations from Kea's database AND Kea's configuration file may hold some
    that cannot be read now (Kea did not answer for it), else None. On an install that reads reservations from Kea itself the read raises
    its own `StoreUnavailable`, so there is nothing to add there. One function, so that the unit suite can make it inert
    (`tests/conftest.py`, beside `_config_rows_beside_the_table`).

    (Q274, BV13) `whole`: Kea is asked NOW and no kept reading answers (`host_set.config_part(whole=True)`), on every install that has a Kea
    to ask: the read that follows takes the file's reservations from this asking, on an install that reads them from Kea itself as well."""
    from jen import extensions

    if not extensions.KEA_SERVERS or (engine().hosts != SQL and not whole):
        return None
    try:
        _hosts.config_part(whole=whole)
    except StoreUnavailable as error:
        return error.sentence
    return None


def require_config_rows() -> None:
    """(Q269) A function that needs the file's reservations to DECIDE or to CHANGE something calls this first: it raises `StoreUnavailable`
    with the store's own sentence when they cannot be read. Without it, the table's own statements answer "none in the file" for a file that
    was not read."""
    sentence = _config_unreadable()
    if sentence:
        raise StoreUnavailable(sentence)


def refuse_if_file_may_hold() -> None:
    """(Q269, BR12; Q273, BU10) For what leaves Jen whole (the CSV exports, the DDNS reconcile, what a plugin is told): `StoreUnavailable` with
    the store's sentence whenever the file's reservations cannot be read. A file that cannot be read may hold a reservation, whatever an
    earlier read of it showed. Until Q273 a file last read with none in it let the answer go out, and a reservation moved into the file
    after that read was left out of it: DNS Sync removed its record while Kea was stopped (BU10 of the pass on v7.3.0-beta.8).

    (Q274, BV13 and BV37 of the pass on v7.3.1) It asks Kea NOW: a reading of the file kept from up to ten seconds earlier answered here, and
    a reservation moved into the file by hand in those seconds was left out with Kea running. The caller's read comes next and takes the
    file's reservations from this asking, so the check and the read are one reading of the file. `require_config_rows()` is unchanged: a
    form that decides on one reservation may still use the reading that was kept."""
    sentence = _config_unreadable(whole=True)
    if sentence:
        raise StoreUnavailable(sentence)


def _kea_unanswering():
    """(Q275, BW7) The store's own sentence when the Kea server this store reads from does not answer a `version-get` now, else None. No
    server configured: None, as for `_config_unreadable`. One function, so that the unit suite can make it inert beside that one
    (`tests/conftest.py`)."""
    return _hosts.unanswering()


def refuse_if_kea_stopped() -> None:
    """(Q275, BW7 of the pass on v7.3.2) The cheap second half of `refuse_if_file_may_hold()` for a read that takes the file's reservations
    from that gate's asking: `StoreUnavailable` with the store's sentence when the Kea server does not answer a `version-get` now. It asks
    for Kea's liveness, not for its whole configuration, which `refuse_if_file_may_hold()` already read before the read it follows. A Kea
    that stopped during the read is caught as before; what it no longer notices is a file edited during the read, which the next read
    sees."""
    sentence = _kea_unanswering()
    if sentence:
        raise StoreUnavailable(sentence)


def config_reservations_unread():
    """(Q269, BR12) `CONFIG_NOT_SHOWN` while the file's reservations are missing from what a table over Kea's database shows, else None."""
    return CONFIG_NOT_SHOWN if _config_unreadable() else None


def addresses_are_unique() -> bool:
    """(Q269) Whether Kea refuses a second reservation of one address in a subnet: its `ip-reservations-unique`, true unless the running
    configuration says `false`. A Kea that cannot be asked is taken to refuse it (Kea's default); the callers ask after `require_config_rows()`."""
    try:
        return _hosts.config_part().ip_unique
    except StoreUnavailable:
        return True


def taken_by_another(cur, subnet_id, ip: str, id_name: str, identifier_hex: str) -> tuple:
    """(Q269, BR10) `(address taken, client taken)` in one subnet, over every source the cursor's statements read: the one check the CSV import,
    the Add form and the REST create all make. The caller has called `require_config_rows()`. An address is never "taken" where Kea's own
    `ip-reservations-unique` is `false` (`addresses_are_unique`): Kea accepts a second client at it there, and so does Jen."""
    cur.reservations_import_reservations_3(ip=ip, subnet_id=subnet_id)
    ip_taken = bool(cur.fetchone()) and addresses_are_unique()
    if id_name == "hw-address":
        cur.reservations_import_reservations_2(mac_bytes=identifier_hex, subnet_id=subnet_id)
    else:
        cur.reservation_by_key(
            subnet_id=subnet_id, id_type=IDENTIFIER_TYPES.index(id_name), identifier_hex=identifier_hex
        )
    return ip_taken, bool(cur.fetchone())


def config_reservations_read() -> bool:
    """(Q268) Whether the reservations of Kea's configuration file are on the pages now. False only on an install that reads reservations
    from Kea's database while Kea does not answer: the pages then show the database's alone, and the Reservations list says so."""
    return engine().hosts != SQL or _config_rows_beside_the_table() is not None


def reservations_from_rows() -> bool:
    """(Q268) Whether `statements()` answers reservation statements from rows (`host_rows.HostRows`) and not from the table's own SQL:
    wherever Kea's database does not hold the reservations, and where it does AND Kea's configuration file holds some too."""
    return engine().hosts != SQL or bool(_config_rows_beside_the_table())


@contextlib.contextmanager
def _row_statements(fresh: bool):
    from jen import extensions

    info = engine()
    if (extensions.KEA_DB_HOST or "").strip() and SQL in (info.leases, info.hosts):
        with _sql.statements(fresh=True) if fresh else _sql.statements() as base:
            table = base if info.hosts == SQL else None
            yield _rows.HostRows(base, lambda: _hosts.read(table_db=table, fresh=fresh).rows)
    else:
        yield _rows.HostRows(None, lambda: _hosts.read(fresh=fresh).rows)


def statements(fresh: bool = False, beside_leases: bool = False):
    """A context manager: the door's named reservation statements (`sql_engine.Statements`), for one holder.

    (Q268) Where every reservation is a row of Kea's database it is one connection to that database, as it always was. Where Kea's
    database does not hold them (`[kea_db] reservations = no`, or no database), or Kea's configuration file holds reservations as well,
    it is `host_rows.HostRows`: the same names, answered from every reservation Kea has (`host_set`). The statements that read only the
    lease table still run on the connection, where there is one.

    `fresh`: for a read that must see what Kea has just written. On the database it ends the holder's transaction first (a thread holds
    one connection, KEASTORE-009); from Kea it asks Kea now.

    `beside_leases=True` is for a caller that reads reservations BESIDE the leases it shows or counts (the dashboard, Subnets, the Leases
    page, the alert loop). On an install with no Kea server to ask and no reservations in a database it is `no_database.NoReservations`,
    whose reservation reads answer "none": there is nowhere a reservation could be. A caller that IS the reservations leaves it False;
    its page asks `reservations_readable()` first."""
    from jen import extensions

    info = engine()
    if info.hosts == SQL and not reservations_from_rows():
        return _sql.statements(fresh=True) if fresh else _sql.statements()
    if beside_leases and info.hosts != SQL and not extensions.KEA_SERVERS:
        if info.leases != SQL:
            from jen.services.kea_store import no_database

            return no_database.statements()
        return _sql.statements(fresh=True) if fresh else _sql.statements()
    return _row_statements(fresh)


def statements6():
    """The same on the IPv6 database. Not gated by the IPv4 store, as the IPv6 lease reads are not; (Q275) refused with a sentence when no
    database is configured for IPv6."""
    _needs_ipv6_database()
    return _sql.statements6()


def statements_over(cursor):
    """The door's named statements for a caller that was HANDED a cursor of Kea's database (`alerts.check_utilization_alerts(cur, ...)`,
    `alerts.check_stale_reservation_alerts(cur)`): the door's own statements are returned as they are. It opens nothing. (Q268) Over a
    plain cursor the reservation statements are answered from rows wherever `statements()` would answer them so: a caller handed a
    cursor reads the same reservations as one that asked the door."""
    if isinstance(cursor, _sql.Statements):
        return cursor
    base = _sql.Statements.over(cursor)
    if not reservations_from_rows():
        return base
    table = base if engine().hosts == SQL else None
    return _rows.HostRows(base, lambda: _hosts.read(table_db=table).rows)


# ── the lease half of a holder's statements (Q265) ───────────────────────────────────────────────────────────────────────────────────────────
# Nine statements of `Statements` read the lease table, four of them joined to the reservation table (`sql_engine.LEASE_STATEMENTS`). A holder of
# `statements()` runs one through the function of its kind below, never by its own name: where the leases are in Kea's database the function runs
# that statement on the holder's connection and fetches, exactly as the holder did; where they are read from Kea itself it reads the reservation
# half on the holder's connection and the lease half from Kea. `db` is the holder's `statements()` (or its cursor: they are one object). The
# subnet restriction of these reads is the holder's own, as it was.


def lease_count_on(db, statement: str, subnet_id) -> int:
    """A count of one subnet's current leases, by one of the four counting statements: every current lease, or the ones whose hardware address has
    no reservation in that subnet (the "dynamic" count)."""
    kind = _sql.LEASE_STATEMENTS.get(statement)
    if kind not in ("active_count", "dynamic_count"):
        raise ValueError(f"{statement!r} is not a statement that counts leases")
    found = _lease_engine()
    if found is _sql and not isinstance(db, _rows.HostRows):
        getattr(db, statement)(subnet_id=subnet_id)
        return db.fetchone()["cnt"]
    if kind == "active_count":
        return found.active_count(subnet_id)
    db.reserved_hw_of_subnet(subnet_id)
    return found.dynamic_count(subnet_id, frozenset(row["mac_hex"] for row in db.fetchall()))


def lease_rows_on(db, statement: str, fresh: bool = False) -> list:
    """Every current lease, by one of the alert loop's two statements: the address, the hardware address as bytes, the hostname and the subnet, and
    with `alerts_check_alerts_2` whether the client has a reservation by hardware address in the lease's subnet. `fresh` asks Kea now where the
    leases are read from Kea (the loop's first read of a cycle); Kea's database is always read now."""
    kind = _sql.LEASE_STATEMENTS.get(statement)
    if kind not in ("active_rows", "active_rows_with_reserved"):
        raise ValueError(f"{statement!r} is not a statement that lists leases")
    found = _lease_engine()
    if found is _sql and not isinstance(db, _rows.HostRows):
        getattr(db, statement)()
        return db.fetchall()
    if kind == "active_rows":
        return found.active_lease_rows(fresh=fresh)
    db.reserved_hw_by_subnet()
    reserved = frozenset((row["subnet_id"], row["mac_hex"]) for row in db.fetchall())
    return found.active_lease_rows_with_reserved(reserved, fresh=fresh)


def pool_use_on(db, subnet_id, pools) -> int:
    """The current leases of one subnet inside the union of its pools, for a holder (the history snapshot, the utilization alert)."""
    found = _lease_engine()
    if found is _sql and not isinstance(db, _rows.HostRows):
        return db.pool_use(subnet_id, pools)
    return found.pool_use(subnet_id, pools)


def held_rows_on(db, limit: int) -> list:
    """Up to `limit` reservations by hardware address whose address is held by a current lease of a different hardware address: the reservation's
    hardware address (hex), the address, the subnet and the holder's hardware address (hex)."""
    found = _lease_engine()
    if found is _sql and not isinstance(db, _rows.HostRows):
        db.client_problems_held_rows_1(MAX_DB_ROWS=limit)
        return list(db.fetchall())
    db.reserved_addresses_by_hw()
    holders = found.active_holders()
    out = []
    for row in db.fetchall():
        holder = holders.get(row["ip"])
        if holder is None or not holder[1] or holder[1] == row["res_mac_hex"]:
            continue
        out.append({**row, "holder_hex": holder[1]})
        if len(out) >= limit:
            break
    return out


def reservation_page_on(db, where, params, status, sort_col, direction, per_page, page):
    """The Reservations list: `(rows, total)` for the list's own conditions (`where`, `params`: the caller's fixed fragments and their values), its
    Active filter (`status`: "active", "inactive" or anything else for every reservation), its order and its page. Each row carries `lease_expire`
    and `lease_mac_hex` of the current lease at its address, or None for both."""
    found = _lease_engine()
    if found is _sql and not isinstance(db, _rows.HostRows):
        where = list(where)
        condition = _sql.reservation_status_condition(status)
        if condition is not None:
            where.append(condition)
        db.reservations_reservations_2(where=where, params=params)
        total = db.fetchone()["cnt"]
        limit_clause = f"LIMIT {int(per_page)} OFFSET {(int(page) - 1) * int(per_page)}" if per_page else ""
        db.reservations_reservations_1(
            sort_col=sort_col, direction=direction, limit_clause=limit_clause, where=where, params=params
        )
        return db.fetchall(), total
    db.reservations_without_leases(sort_col=sort_col, direction=direction, where=where, params=params)
    holders = found.active_holders()
    rows = []
    for row in db.fetchall():
        expire, holder_hex = holders.get(row["ip"], (None, None))
        if (status == "active" and expire is None) or (status == "inactive" and expire is not None):
            continue
        rows.append({**row, "lease_expire": expire, "lease_mac_hex": holder_hex})
    total = len(rows)
    if per_page:
        offset = (int(page) - 1) * int(per_page)
        rows = rows[offset : offset + int(per_page)]
    return rows, total


def drop_lease_snapshot() -> None:
    """Forget Jen's reading of Kea's leases, so the next read asks Kea. Nothing to do where the leases are read from Kea's database."""
    if _lease_engine() is not _sql:
        _lease_engine().SNAPSHOT.drop()


def drop_reservations() -> None:
    """(Q268) Forget what Jen read of Kea's configuration, so the next reservation read asks Kea. After every reservation write, and
    after any change of Kea's configuration that Jen makes."""
    _hosts.drop()

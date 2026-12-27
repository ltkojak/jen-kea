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

from jen.services.kea_store import host6 as _hosts6
from jen.services.kea_store import host_rows as _rows
from jen.services.kea_store import host_set as _hosts
from jen.services.kea_store import sql_engine as _sql
from jen.services.kea_store.model import (
    API,
    IDENTIFIER_TYPES,
    INFINITE_LIFETIME,
    LEASE6_SORTS,
    RESERVATION6_SORTS,
    SQL,
    Lease,
    Lease6,
    Lease6Query,
    LeasePage,
    LeaseQuery,
    NotOnThisStore,
    Reservation,
    Reservation6Query,
    Scope,
    StoreInfo,
    StoreUnavailable,
    cltt_of_row,
    is_active,
    normalize_identifier,
    parse_reservation_key,
    parse_reservation_key6,
    reservation_key,
    reservation_key6,
    resolve,
)

__all__ = [
    "API",
    "CONFIG_NOT_SHOWN",
    "EXPIRING_SOON",
    "FEATURES",
    "HOSTS",
    "IDENTIFIER_TYPES",
    "IPV6_DATABASE_NOT_READ",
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
    "CONFIG6_NOT_SHOWN",
    "RESERVATION6_SORTS",
    "Reservation6Query",
    "Hosts6",
    "ReservationPage6",
    "drop_reservations6",
    "engine6_hosts",
    "parse_reservation_key6",
    "pool6_capacities",
    "pool6_subnets",
    "pool6_use",
    "reservation6_by_key",
    "reservation6_counts",
    "reservation6_page",
    "reservation_key6",
    "reservations6",
    "reservations6_readable",
    "reserved6_clients",
    "lease6_reservation_key",
    "NotOnThisStore",
    "Reservation",
    "SAID_WHY",
    "kea6_did_not_answer",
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
    "config6_reservations_unread",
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
    "atomic_import": ("hosts", "An import that is saved whole or not at all"),
    "host_id": ("hosts", "A reservation addressed by its row id"),
    # (Q269) "either": the ping of Kea's database applies when Jen reads ANY half from it
    "database_ping": ("either", "Reaching Kea's database"),
}

_NOT_YET = {
    "leases": "{reason} This needs Kea's leases in a MySQL database that Jen reads ([kea_db]).",
    "hosts": "{reason} This needs Kea's reservations in a MySQL database that Jen reads ([kea_db]).",
}


#: (Q275) What an IPv6 page says in place of its table when `[kea6_db]` names a database on a different host from Kea's own and has no
#: password of its own. (Q277) An install with NO database for IPv6 has no sentence of its own any more: its leases (Q276) and its
#: reservations (Q277) are read from kea-dhcp6 itself. A `[kea6_db] host =` line that is present and blank is "no IPv6 database"; the
#: section inherits `[kea_db]` only when it has no host line (BX5 of the pass on Q275).
IPV6_DATABASE_WITHHELD = (
    "IPv6 leases and reservations are read from a database on a different host from Kea's own, and it has no password of its own: "
    "set one under Settings, Kea."
)


def engine6_hosts() -> str:
    """(Q277) Which engine reads kea-dhcp6's DATABASE reservations on this install: `SQL` (the tables `hosts` and `ipv6_reservations` in
    `[kea6_db]`) when that section names a host and does not say `reservations = no`, else `API` (kea-dhcp6 itself, which is asked for the
    reservations of a hosts database it names). `[kea6_db] reservations` is `[kea_db] reservations` only when `[kea6_db]` has no host line.
    The reservations of kea-dhcp6's configuration file are read from kea-dhcp6 on every install. A function of `jen.config` alone."""
    from jen import extensions

    if (extensions.KEA6_DB_HOST or "").strip() and extensions.KEA6_DB_HOLDS_HOSTS:
        return SQL
    return API


def reservations6_readable() -> tuple:
    """(Q277) `(True, "")` when this install has somewhere to read IPv6 reservations from: Kea's database, or a Kea server to ask. Else
    `(False, sentence)`. What the pages that ARE the IPv6 reservations ask before they do anything. It dials nothing: a kea-dhcp6 that does
    not answer is the read's own `StoreUnavailable`."""
    from jen import extensions

    if engine6_hosts() == SQL:
        if extensions.KEA6_DB_WITHHELD:
            return False, IPV6_DATABASE_WITHHELD
        return True, ""
    if extensions.KEA_SERVERS:
        return True, ""
    return False, _hosts6.NO_SERVER


def engine6() -> str:
    """(Q276) Which engine reads Kea's IPv6 LEASES on this install: `SQL` (the table `lease6` in `[kea6_db]`) when that section names a host and
    does not say `leases = no`, else `API` (kea-dhcp6 itself). `[kea6_db] leases` is `[kea_db] leases` when it is not written and `[kea6_db]`
    has no host line (a section that names its own database answers for itself: `model.holds6`). A function of `jen.config` alone, as
    `engine()` is."""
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


def database_reservation_rows() -> list:
    """(Q286, JV) Every IPv4 reservation Kea's hosts DATABASE holds, with its options as stored, as rows (`host_set.rows_of_table`): read from
    the tables where this install reads them there, else asked of Kea. The configuration file's reservations are not among them, and an install
    with no hosts database has none. Raises `StoreUnavailable` when it cannot be read: a list that could not be read is never an empty one."""
    kind = export_kind()
    if kind == EXPORT_TABLES:
        with _sql.statements(fresh=True) as db:
            return _hosts.rows_of_table(db)
    return _hosts.database_rows_from_kea() if kind == EXPORT_API else []


#: (Q266, BO5) What a route may catch above its broad `except` and SHOW: the store's own two exceptions, whose `sentence` is written here
#: and carries no credential and no driver's text. 7.3.0-beta.1 logged the sentence and showed "check the logs". A route never shows what a
#: broad `except` caught (sweep S11), so this is a clause of its own at each place.
SAID_WHY = (StoreUnavailable, NotOnThisStore)


def kea6_did_not_answer(error) -> bool:
    """(Q278) True when `error` is the refusal of an IPv6 LEASE read that went to kea-dhcp6 itself and got no answer (a timeout, a refused
    connection): the daemon is not there, so a second read of the same page made of the same daemon would wait as long again. A refusal of
    any other kind (the hook not loaded, a reply Kea refused, a database that did not answer) is False: kea-dhcp6 answered, or was not asked."""
    if engine6() != API or not isinstance(error, StoreUnavailable):
        return False
    from jen.services.kea_store import api_engine6

    return isinstance(error, api_engine6._NoAnswer)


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
    if query.reserved is None:
        return found.lease6_page(query, scope)
    # (Q277) the Reserved filter, the same Python for both engines: the engine answers the query whole and in order, and the leases of a
    # client with a reservation in the lease's own subnet are kept, counted and cut here
    whole = found.lease6_page(dataclasses.replace(query, per_page=None, page=1, reserved=None), scope)
    rows = [row for row in whole.rows if _lease6_is_reserved(row, query.reserved)]
    total = len(rows)
    expiring_soon = 0 if query.show_expired else sum(1 for row in rows if row["expires_soon"])
    if query.per_page:
        offset = (max(1, query.page) - 1) * query.per_page
        rows = rows[offset : offset + query.per_page]
    return LeasePage(rows, total, expiring_soon)


def lease6_reservation_key(row, reserved) -> str | None:
    """(Q277) The key of the IPv6 reservation the client of a lease row has in the lease's own subnet, or None: by its DUID, else by its
    hardware address (the one Kea captured, else the one inside the DUID). `reserved` is `reserved6_clients`. The ONE answer to "is this
    lease a reserved client's": the Reserved filter of the IPv6 Leases list and the mark on each of its rows both ask it."""
    duid = (row["duid_hex"] or "").upper()
    if duid and (row["subnet_id"], "duid", duid) in reserved:
        return reservation_key6(row["subnet_id"], "duid", duid)
    mac = (row["mac"] or "").replace(":", "").upper()
    if mac and (row["subnet_id"], "hw-address", mac) in reserved:
        return reservation_key6(row["subnet_id"], "hw-address", mac)
    return None


def _lease6_is_reserved(row, reserved) -> bool:
    return lease6_reservation_key(row, reserved) is not None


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
    held now. (Q277, R13) No page prints it yet: the lists say that a reading may be ten seconds old and not how old this one is (registered)."""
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


def config6_reservations_unread():
    """(Q278) `CONFIG6_NOT_SHOWN` while the reservations of kea-dhcp6's configuration file are missing from what a list over Kea's
    database shows, else None: the IPv6 twin of `config_reservations_unread`, for a page that lists rows it got from a helper. The
    table is not read and kea-dhcp6 is asked only if the reading Jen keeps is older than its few seconds."""
    if engine6_hosts() != SQL:
        return None
    from jen import extensions

    if extensions.KEA6_DB_WITHHELD:
        return None
    return CONFIG6_NOT_SHOWN if _config6_beside_the_table() is None else None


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
    """The door's named statements on the IPv6 database, for `host6.rows_of_table6` and nothing else since Q277. Refused with a sentence
    where `[kea6_db]` does not hold kea-dhcp6's reservations, or holds them and Jen was not given its password."""
    from jen import extensions

    if engine6_hosts() != SQL:
        raise NotOnThisStore("IPv6 reservations are read from kea-dhcp6 itself on this install, not from a database.")
    if extensions.KEA6_DB_WITHHELD:
        raise NotOnThisStore(IPV6_DATABASE_WITHHELD)
    return _sql.statements6()


# ── IPv6 reservations (Q277) ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────
# One shape of row from every source (`host6.py`): the tables of `[kea6_db]`, kea-dhcp6's configuration file, and a hosts database
# kea-dhcp6 reaches itself. Unlike the IPv4 half above, no caller writes a statement: every function takes the caller's scope (of IPv6
# subnet ids) and answers rows, and the search, the sort and the page are the same Python whichever engine read them.

#: The ONE sentence a surface that shows IPv6 reservations says when the file's reservations are missing from what it shows.
CONFIG6_NOT_SHOWN = "kea-dhcp6 did not answer, so reservations in its configuration file are not shown."


@dataclasses.dataclass(frozen=True)
class Hosts6:
    """IPv6 reservations of the caller's scope. `config_read` is False only where the database's rows are shown alone because kea-dhcp6
    could not be asked for its configuration file's (`config_sentence` is then `CONFIG6_NOT_SHOWN`)."""

    rows: tuple
    config_read: bool = True
    config_sentence: str = ""
    #: kea-dhcp6's `ip-reservations-unique`: False only when its configuration says so (an address may then be reserved for two clients)
    ip_unique: bool = True


@dataclasses.dataclass(frozen=True)
class ReservationPage6:
    """One page of the IPv6 Reservations list. `total` counts every row the query selects. `leases_read` is False when the leases could
    not be read beside them: every row's `is_active` is then None and `leases_sentence` is the store's sentence."""

    rows: list
    total: int
    config_read: bool = True
    leases_read: bool = True
    leases_sentence: str = ""


def _config6_beside_the_table(fresh: bool = False, whole: bool = False):
    """On an install whose IPv6 reservations are read from Kea's database: what kea-dhcp6's configuration file holds
    (`host6.ConfigPart6`), or None when kea-dhcp6 could not be asked for it. With `whole` a file that cannot be read RAISES its
    `StoreUnavailable`: the answer decides a write or leaves Jen. An install with no Kea server has no file to ask for. One function, so
    that the unit suite can make it inert (`tests/conftest.py`): a test that does not name kea-dhcp6's configuration reads the table
    alone, as every test before Q277 did."""
    from jen import extensions

    if not extensions.KEA_SERVERS:
        return _hosts6.ConfigPart6((), False)
    try:
        return _hosts6.config_part6(fresh=fresh, whole=whole)
    except StoreUnavailable:
        if whole:
            raise
        return None


def _table_rows6() -> list:
    with statements6() as db, db.cursor() as cur:
        return _hosts6.rows_of_table6(cur)


def _all_rows6(fresh: bool = False, whole: bool = False, complete: bool = False) -> tuple:
    """`(rows, config_read)`: every IPv6 reservation of this install, database rows first and then the configuration file's.
    (Q278) `complete`: the answer is counted, filtered by, stored or decides a write, so the table alone is never it: where
    kea-dhcp6 could not be asked for its file's part, the refusal that was kept for it is raised (nothing is asked again)."""
    if engine6_hosts() != SQL:
        return _hosts6.read6(fresh=fresh, whole=whole), True
    from jen import extensions

    if extensions.KEA6_DB_WITHHELD:
        raise NotOnThisStore(IPV6_DATABASE_WITHHELD)
    part = _config6_beside_the_table(fresh=fresh, whole=whole)
    if part is None and complete:
        # the refusal `_config6_beside_the_table` swallowed is the kept answer: this raises it with kea-dhcp6's own sentence
        part = _hosts6.config_part6()
    database_rows = _table_rows6()
    if part is None:
        return tuple(database_rows), False
    config_rows = [_hosts6.copy_row(row) for row in part.rows]
    _hosts6.mark_shadowed(database_rows, config_rows)
    return tuple(database_rows + config_rows), True


def _ip_unique6() -> bool:
    """kea-dhcp6's `ip-reservations-unique`, from the reading of its configuration the rows came with (kept, not asked again). True
    unless that configuration says `false`: where it was not read, an address another client holds is refused."""
    try:
        part = _config6_beside_the_table() if engine6_hosts() == SQL else _hosts6.config_part6()
    except StoreUnavailable:
        return True
    return True if part is None else part.ip_unique


def _scope6(scope) -> None:
    if not isinstance(scope, Scope):
        raise TypeError("a function of the door takes scope=Scope.ALL or a Scope of subnet ids")


def reservations6(*, scope, fresh: bool = False, whole: bool = False, complete: bool = False) -> Hosts6:
    """(Q277) Every IPv6 reservation whose subnet the scope allows (`host6.py` describes a row), database rows first and then the
    configuration file's. `fresh`: kea-dhcp6 is asked now. `whole`: for an answer that leaves Jen or decides a write: the file's part is
    asked now and a part that cannot be read raises `StoreUnavailable` on both engines. (Q278) `complete`: for an answer that is
    counted, filtered by or stored: the reading Jen has is used, and one without the file's part raises `StoreUnavailable`. A caller
    that passes neither shows the rows as a list and must show `config_sentence` beside them
    (`tests/test_q278_door.py::TestEveryReaderOfIpv6ReservationsAnswersForTheFile`)."""
    _scope6(scope)
    rows, config_read = _all_rows6(fresh=fresh, whole=whole, complete=complete)
    return Hosts6(
        tuple(row for row in rows if scope.allows(row["subnet_id"])),
        config_read,
        "" if config_read else CONFIG6_NOT_SHOWN,
        _ip_unique6(),
    )


def reservation6_counts(*, scope) -> list:
    """(Q277) `{"subnet_id", "rtype", "cnt"}` per subnet and type of the scope's IPv6 reservations: `rtype` 0 counts address entries, 2
    prefix entries (one host with an address and a prefix is one of each). (Q278) A count is of every reservation or it is not
    made: where the configuration file's part could not be read this raises `StoreUnavailable`."""
    return _hosts6.counts(reservations6(scope=scope, complete=True).rows)


def reservation6_by_key(key, *, scope, fresh: bool = False, whole: bool = False):
    """(Q277) The IPv6 reservation a key names (the configuration file's when both stores have it), or None; None too for text that is
    no IPv6 reservation key. It answers for every subnet: pass `Scope.ALL` and judge the row's subnet where it is used. (Q278) Which
    copy a key names is known only with the file's part, so a reading without it raises `StoreUnavailable`; `whole` asks kea-dhcp6
    now, for the row an edit or a delete acts on."""
    _scope6(scope)
    if not scope.every_subnet:
        raise ValueError(
            "this read answers for every subnet: pass Scope.ALL and judge the row's subnet where it is used"
        )
    try:
        parse_reservation_key6(key)
    except ValueError:
        return None
    rows, _config_read = _all_rows6(fresh=fresh, whole=whole, complete=True)
    return _hosts6.by_key(rows, key)


def reserved6_clients(*, scope) -> frozenset:
    """(Q277) `(subnet id, identifier type name, IDENTIFIER HEX)` of every IPv6 reservation of the scope: what the Reserved filter of the
    IPv6 Leases list is given (`Lease6Query.reserved`). (Q278) A filter over part of the reservations would hide a client the file
    reserves for, so a reading without the file's part raises `StoreUnavailable`."""
    return frozenset(
        (row["subnet_id"], row["id_name"], row["identifier_hex"])
        for row in reservations6(scope=scope, complete=True).rows
        if row["id_name"] and row["identifier_hex"]
    )


def _current_lease6_by_address(scope) -> dict:
    """`{(is a prefix, address): lease row}` of the scope's current IPv6 leases, from one read."""
    page = lease6_page(Lease6Query(), scope=scope)
    return {(row["lease_type"] == 2, row["address"]): row for row in page.rows}


def reservation6_page(query, *, scope) -> ReservationPage6:
    """(Q277) The IPv6 reservations a `Reservation6Query` selects. Each row is a row of `host6.py` with `is_active` (a current lease at
    one of its addresses or prefixes), `lease_expire` and `lease_duid_hex` of that lease, and `is_conflict` (the lease's DUID is not this
    reservation's, for a reservation by DUID). A lease read that was refused leaves `is_active` None on every row and says so
    (`leases_read`, `leases_sentence`); with a `status` filter the list cannot be decided, and the lease read's own refusal is raised."""
    _scope6(scope)
    if not isinstance(query, Reservation6Query):
        raise TypeError("reservation6_page takes a Reservation6Query")
    if query.sort not in RESERVATION6_SORTS:
        raise ValueError(f"unknown sort key: {query.sort!r}")
    if query.status not in ("all", "active", "inactive"):
        raise ValueError(f"unknown status: {query.status!r}")
    if query.subnet_id is not None:
        _named_subnet(query.subnet_id, scope)
    found = reservations6(scope=scope)
    rows = [row for row in found.rows if query.subnet_id is None or row["subnet_id"] == query.subnet_id]
    if query.search:
        rows = [row for row in rows if _hosts6.matches(row, query.search)]
    leases_read, leases_sentence = True, ""
    try:
        holders = _current_lease6_by_address(scope)
    except SAID_WHY as error:
        if query.status != "all":
            raise
        holders, leases_read, leases_sentence = None, False, error.sentence
    for row in rows:
        lease = None
        if holders is not None:
            for entry in row["reservations"]:
                lease = holders.get((entry["type"] == 2, entry["address"]))
                if lease is not None:
                    break
        row["is_active"] = None if holders is None else lease is not None
        row["lease_expire"] = lease["expire"] if lease else None
        row["lease_duid_hex"] = lease["duid_hex"] if lease else ""
        row["is_conflict"] = bool(
            lease and row["id_name"] == "duid" and (lease["duid_hex"] or "").upper() != row["identifier_hex"]
        )
    if query.status == "active":
        rows = [row for row in rows if row["is_active"]]
    elif query.status == "inactive":
        rows = [row for row in rows if not row["is_active"]]
    total = len(rows)
    rows = _hosts6.sort_rows(rows, query.sort, query.desc)
    if query.per_page:
        offset = (max(1, query.page) - 1) * query.per_page
        rows = rows[offset : offset + query.per_page]
    return ReservationPage6(rows, total, found.config_read, leases_read, leases_sentence)


#: (Q278) What a page says when the DRIVER refused Kea's IPv6 database (a wrong password in `[kea6_db]`, a host that is gone): the
#: driver's own text names an account and a host and never reaches a page. One sentence, for the cards, `/metrics` and the exports.
IPV6_DATABASE_NOT_READ = (
    "Jen could not read Kea's IPv6 database ([kea6_db]). Check its host, user and password under Settings, Kea."
)


def pool6_subnets(*, fresh: bool = False) -> dict:
    """(Q278) `{subnet id: {"id", "pools", "pd-pools"}}` of the active server's kea-dhcp6: the pools its running configuration has
    (`host6.pools_of_config6`), on every install (the pools are in kea-dhcp6's configuration wherever leases and reservations are
    kept). From the reading the door keeps for the reservations, a few seconds old at most (`fresh`: asked now). Raises
    `StoreUnavailable` when kea-dhcp6 could not be asked; an install with no Kea server has no pool."""
    from jen import extensions

    if not extensions.KEA_SERVERS:
        return {}
    return {subnet["id"]: subnet for subnet in _hosts6.config_part6(fresh=fresh).pools}


def pool6_capacities(*, fresh: bool = False) -> dict:
    """(Q278) `{subnet id: pools6.Capacity6}` of the active server's kea-dhcp6 (`pool6_subnets`). `Capacity6.na` / `.pd` are None
    where the subnet has no finite pool of that kind. Raises `StoreUnavailable`."""
    from jen.services import pools6

    return {subnet_id: pools6.capacity6(subnet) for subnet_id, subnet in pool6_subnets(fresh=fresh).items()}


def pool6_use(*, scope) -> dict:
    """(Q278) `{subnet id: {"na": capacity or None, "pd": capacity or None, "na_used": n, "pd_used": n}}` for every subnet of the
    scope that has a FINITE pool (the others are not in the answer): the current leases that sit inside its pools, from ONE read of
    the scope's current leases, made only when some subnet of the scope is finite. Raises the store's refusal when kea-dhcp6's
    configuration or the leases could not be read: a use that was not read is never a zero."""
    from jen.services import pools6

    _scope6(scope)
    subnets = {subnet_id: subnet for subnet_id, subnet in pool6_subnets().items() if scope.allows(subnet_id)}
    capacities = {subnet_id: pools6.capacity6(subnet) for subnet_id, subnet in subnets.items()}
    finite = {subnet_id: c for subnet_id, c in capacities.items() if c.na is not None or c.pd is not None}
    if not finite:
        return {}
    leases = lease6_page(Lease6Query(), scope=scope).rows
    by_subnet: dict = {}
    for lease in leases:
        by_subnet.setdefault(lease["subnet_id"], []).append(lease)
    out = {}
    for subnet_id, capacity in finite.items():
        na_used, pd_used = pools6.use6(by_subnet.get(subnet_id, ()), subnets[subnet_id])
        out[subnet_id] = {"na": capacity.na, "pd": capacity.pd, "na_used": na_used, "pd_used": pd_used}
    return out


def drop_reservations6() -> None:
    """(Q277) Forget what was read of kea-dhcp6's configuration: after a write of an IPv6 reservation, and after a configuration write
    that may change which server is asked."""
    _hosts6.drop6()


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

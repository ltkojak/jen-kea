"""
jen/services/kea_store/model.py
───────────────────────────────
Q260 (a step toward 7.3.0-beta.1) - what a lease and a reservation ARE to Jen, whatever Kea keeps them in.

No Flask, no database, no Kea: every name here is a value or a pure function, importable from anywhere and testable with nothing running.

  Lease, Lease6, Reservation   one row of each, with the same fields from every engine
  Scope                    which subnets a caller may be answered about: `Scope.ALL`, or `Scope.of(ids)`. A caller of the door passes one; there is no default
  StoreInfo, resolve()     where Jen reads leases and reservations, worked out from `jen.config` alone
  StoreUnavailable         the store could not be asked. Never an empty answer: `None` is "asked, not there" and `[]` is "asked, none"
  NotOnThisStore           the question has no meaning on this store (a host id where reservations are not rows of a table)
  is_active()              "this lease is current", on Jen's clock: the one Python spelling of `leases_sql.ACTIVE_LEASE4`
  cltt_of_row()            the moment a lease row of Kea's database was last renewed
  reservation_key()        the one name of a reservation on every store, and `parse_reservation_key()`, its inverse
"""

import re
from dataclasses import dataclass

#: Kea's valid lifetime for a lease that never expires (`Lease::INFINITY_LFT`).
INFINITE_LIFETIME = 4294967295

SQL = "sql"
API = "api"

#: Kea's identifier types, in the order of `hosts.dhcp_identifier_type` (0 to 4).
IDENTIFIER_TYPES = ("hw-address", "duid", "circuit-id", "client-id", "flex-id")

#: The longest identifier Kea keeps for a reservation, in bytes (a client identifier of up to 255 bytes is accepted and stored; Q268, BQ3). The longest key
#: is then 10+1+10+1+510 = 532 characters, the width of `reservation_notes.res_key` (migration 43).
MAX_IDENTIFIER_BYTES = 255

_KEY = re.compile(
    r"(0|[1-9][0-9]{0,9})~(" + "|".join(IDENTIFIER_TYPES) + r")~((?:[0-9a-f]{2}){1," + str(MAX_IDENTIFIER_BYTES) + r"})"
)
_HEX = re.compile(r"(?:[0-9a-f]{2})+")


class StoreUnavailable(Exception):
    """The store could not be asked. `sentence` is what a page may show; it never carries a credential or a driver's own text. (Q266) `done` is how
    many leases a write that works one lease at a time had removed when it stopped (Kea has no "all of these or none"): they stand, and the caller
    says so and records them."""

    def __init__(self, sentence: str, done: int = 0):
        super().__init__(sentence)
        self.sentence = sentence
        self.done = done


class NotOnThisStore(Exception):
    """The question has no meaning on the store this install reads. `sentence` says which question and why."""

    def __init__(self, sentence: str):
        super().__init__(sentence)
        self.sentence = sentence


@dataclass(frozen=True)
class Scope:
    """The subnets a caller may be answered about. `subnets` is None for every subnet, else a frozenset of subnet ids (empty: no subnet at all)."""

    subnets: frozenset | None

    @classmethod
    def of(cls, subnet_ids) -> "Scope":
        """A scope of exactly these subnet ids. An id that is not a whole number is refused: a scope is never widened or narrowed by a guess."""
        ids = []
        for subnet_id in subnet_ids:
            if isinstance(subnet_id, bool) or not isinstance(subnet_id, int):
                raise TypeError(f"a subnet id in a scope is a whole number, not {subnet_id!r}")
            ids.append(subnet_id)
        return cls(frozenset(ids))

    @property
    def every_subnet(self) -> bool:
        return self.subnets is None

    def allows(self, subnet_id) -> bool:
        """Whether a row of `subnet_id` may be answered. A subnet id that is not a whole number (a NULL, a string) is in no restricted scope."""
        if self.subnets is None:
            return True
        if isinstance(subnet_id, bool) or not isinstance(subnet_id, int):
            return False
        return subnet_id in self.subnets


Scope.ALL = Scope(None)


@dataclass(frozen=True)
class Lease:
    ip: str  # dotted
    mac: str  # "aa:bb:cc:dd:ee:ff", "" when the lease has none
    client_id: str  # lowercase hex, "" when not set
    hostname: str  # as stored
    subnet_id: int
    state: int  # 0 default, 1 declined, 2 expired-reclaimed, 3 released
    cltt: int  # epoch seconds, UTC: when the client last renewed
    valid_lft: int  # seconds; INFINITE_LIFETIME for a lease that never expires
    user_context: dict | None = None

    @property
    def expire(self) -> int | None:
        """Epoch seconds at which the lease ends, None for a lease that never does."""
        if self.valid_lft == INFINITE_LIFETIME:
            return None
        return self.cltt + self.valid_lft


@dataclass(frozen=True)
class Lease6:
    """(Q276) One IPv6 lease, the same from every engine. Kea names a lease by its ADDRESS: one client (a DUID and an IAID) may hold several."""

    address: str  # canonical compressed text; for a delegated prefix, the prefix's address
    lease_type: int  # 0 IA_NA, 1 IA_TA, 2 IA_PD
    prefix_len: int  # 128 for an address
    duid: str  # lowercase hex, no separators, "" when there is none
    iaid: int
    mac: str  # "aa:bb:cc:dd:ee:ff" when KEA captured a hardware address for the lease, else ""
    hostname: str  # as stored
    subnet_id: int
    state: int  # 0 default, 1 declined, 2 expired-reclaimed, 3 released
    cltt: int  # epoch seconds, UTC: when the client last renewed
    valid_lft: int  # seconds; INFINITE_LIFETIME for a lease that never expires
    preferred_lft: int
    user_context: dict | None = None

    @property
    def ip(self) -> str:
        """The address, under the name the reading of every lease indexes by (`snapshot.Reading`)."""
        return self.address

    @property
    def expire(self) -> int | None:
        """Epoch seconds at which the lease ends, None for a lease that never does."""
        if self.valid_lft == INFINITE_LIFETIME:
            return None
        return self.cltt + self.valid_lft


def is_active(lease, now) -> bool:
    """Whether `lease` (a `Lease` or a `Lease6`) is current at `now` (epoch seconds on Jen's clock). The ONE Python spelling of "current lease"; the SQL one is
    `leases_sql.ACTIVE_LEASE4`, and `tests/vectors/kea_store_active.json` holds the two equal on every case but the one it names: a lease that never
    expires is current here, and Kea's database row for it carries `expire` = the moment it was renewed, so the SQL predicate calls it not current."""
    if lease.state != 0:
        return False
    if lease.valid_lft == INFINITE_LIFETIME:
        return True
    return lease.cltt + lease.valid_lft > now


def cltt_of_row(expire: int, valid_lifetime: int) -> int:
    """The moment a lease row of Kea's database was last renewed: `expire` less the lifetime, and `expire` itself for a lease that never expires
    (Kea writes `expire` = cltt for it, so that the column cannot overflow). `expire` is epoch seconds."""
    if valid_lifetime == INFINITE_LIFETIME:
        return expire
    return expire - valid_lifetime


@dataclass(frozen=True)
class Reservation:
    key: str  # reservation_key(subnet_id, id_type, identifier)
    subnet_id: int  # 0 = global
    id_type: str  # one of IDENTIFIER_TYPES
    identifier: str  # lowercase hex, no separators
    ip: str = ""  # "" when the reservation has no address
    hostname: str = ""
    option_data: tuple = ()
    client_classes: tuple = ()
    source: str = "database"  # "database" | "config"
    host_id: int | None = None  # a row id, on the SQL engine only


def normalize_identifier(identifier: str) -> str:
    """`identifier` as lowercase hex with no separators. Colons, hyphens and spaces between bytes are dropped; anything else that is not hex raises ValueError."""
    if not isinstance(identifier, str):
        raise ValueError("a reservation's identifier is text")
    text = identifier.strip().lower().replace(":", "").replace("-", "").replace(" ", "")
    if not _HEX.fullmatch(text) or len(text) > 2 * MAX_IDENTIFIER_BYTES:
        raise ValueError("a reservation's identifier is 1 to 255 bytes of hex")
    return text


def reservation_key(subnet_id: int, id_type: str, identifier: str) -> str:
    """`"<subnet>~<type>~<hex>"`: the one name of a reservation, the same on every store. Kea addresses a reservation by subnet and identifier and has no
    row id outside a database, so this is what a URL, a form and a note carry. Raises ValueError for a part that is not one."""
    if isinstance(subnet_id, bool) or not isinstance(subnet_id, int) or not 0 <= subnet_id <= 4294967295:
        raise ValueError("a reservation's subnet id is a whole number from 0 to 4294967295")
    if id_type not in IDENTIFIER_TYPES:
        raise ValueError("a reservation's identifier type is one of " + ", ".join(IDENTIFIER_TYPES))
    return f"{subnet_id}~{id_type}~{normalize_identifier(identifier)}"


def parse_reservation_key(key: str) -> tuple:
    """`(subnet_id, id_type, identifier)` of a key `reservation_key` made, and ValueError for any other text. A key arrives in a URL, so it is read
    strictly: one spelling per reservation (no capitals, no separators, no leading zero), and `reservation_key(*parse_reservation_key(k)) == k`."""
    found = _KEY.fullmatch(key) if isinstance(key, str) else None
    if not found or int(found.group(1)) > 4294967295:
        raise ValueError("not a reservation key")
    return int(found.group(1)), found.group(2), found.group(3)


#: (Q277) What an IPv6 reservation's key starts with. IPv6 subnet ids are a numbering of their own, so IPv4 subnet 5 and IPv6 subnet 5 are two
#: subnets and a reservation by DUID may exist in each: the family is part of the name.
KEY6_PREFIX = "6~"


def reservation_key6(subnet_id: int, id_type: str, identifier: str) -> str:
    """(Q277) `"6~<subnet>~<type>~<hex>"`: the one name of an IPv6 reservation, the same on every store. `subnet_id` is an IPv6 subnet id
    (0 is kea-dhcp6's global reservations). Raises ValueError for a part that is not one."""
    return KEY6_PREFIX + reservation_key(subnet_id, id_type, identifier)


def parse_reservation_key6(key: str) -> tuple:
    """(Q277) `(subnet_id, id_type, identifier)` of a key `reservation_key6` made, and ValueError for any other text, an IPv4 reservation's
    key included. `parse_reservation_key` refuses every IPv6 key in turn (its subnet part is digits only), so no key names two reservations."""
    if not isinstance(key, str) or not key.startswith(KEY6_PREFIX):
        raise ValueError("not an IPv6 reservation key")
    return parse_reservation_key(key[len(KEY6_PREFIX) :])


@dataclass(frozen=True)
class StoreInfo:
    """Where Jen reads Kea's leases and Kea's database reservations: each `sql` (Kea's MySQL database, `[kea_db]`) or `api` (Kea itself).
    Reservations in Kea's config file are not part of this: they are Kea's own config, on every install."""

    leases: str
    hosts: str
    reason: str


_NO = ("no", "false", "off", "0")


def holds(value) -> bool:
    """Whether a `[kea_db] leases` or `reservations` value says the database holds that store: yes unless it is one of no, false, off, 0."""
    return str(value if value is not None else "").strip().lower() not in _NO


def holds6(cfg, switch: str) -> bool:
    """(Q277) Whether `[kea6_db]` holds that store of kea-dhcp6 (`switch` is "leases" or "reservations"), from a parsed `jen.config`. THE HOST
    LINE DECIDES whose switch is read (the maintainer, 2026-12-17, on W9 of the pass on Q276): a `[kea6_db]` with no `host` line IS `[kea_db]`, so
    it reads `[kea_db]`'s switch when it has none of its own; a `[kea6_db]` that names its own host answers for itself, yes unless it says no.
    Until Q277 `[kea_db] leases = no` (kea-dhcp4 on a lease file) also turned off the read of a kea-dhcp6 database named in `[kea6_db]`."""
    inherited = "yes" if cfg.has_option("kea6_db", "host") else cfg.get("kea_db", switch, fallback="yes")
    return holds(cfg.get("kea6_db", switch, fallback=inherited))


def resolve(host: str, leases="yes", reservations="yes") -> StoreInfo:
    """The engine for each half, from `[kea_db]` alone: `host`, and the two switches `leases` and `reservations` that say which of Kea's stores that
    database holds (each yes unless it says no, false, off or 0). A pure function: it never asks Kea and never opens a connection, so the same
    `jen.config` gives the same answer with Kea down."""
    if not (host or "").strip():
        return StoreInfo(API, API, "No Kea database is configured ([kea_db] host is blank).")
    has_leases, has_hosts = holds(leases), holds(reservations)
    if has_leases and has_hosts:
        return StoreInfo(SQL, SQL, "Kea's leases and reservations are read from its database ([kea_db]).")
    if has_leases:
        return StoreInfo(
            SQL,
            API,
            "Kea's leases are read from its database; [kea_db] reservations = no says its reservations are not there.",
        )
    if has_hosts:
        return StoreInfo(
            API,
            SQL,
            "Kea's reservations are read from its database; [kea_db] leases = no says its leases are not there.",
        )
    return StoreInfo(API, API, "[kea_db] says the database holds neither Kea's leases nor its reservations.")


@dataclass(frozen=True)
class LeaseQuery:
    """What the Leases page asks for (Q262). `subnet_id` is one subnet the caller was checked for, or None for the scope's subnets. `conditions` are
    more conditions of the same WHERE, each `(sql, values)`: the page's "reserved" filter, which asks the reservation table and is written where the
    reservation rule lives until the reservation half moves behind the door. (Q265) `reserved_of` is the same filter for the engine that reads leases
    from Kea itself and cannot run a condition of SQL: a function of no arguments that gives the hardware addresses (hex, capitals) of the clients the
    caller counts as reserved. It is called only by that engine, and only when `conditions` is not empty."""

    subnet_id: int | None = None
    show_expired: bool = False
    minutes: int | None = None
    search: str = ""
    expiring: bool = False
    conditions: tuple = ()
    reserved_of: object = None
    sort: str = "expires"
    desc: bool = True
    per_page: int | None = None
    page: int = 1


@dataclass(frozen=True)
class LeasePage:
    rows: list
    total: int
    expiring_soon: int


#: (Q276) The sort keys of the IPv6 Leases list.
LEASE6_SORTS = ("type", "address", "hostname", "duid", "iaid", "subnet", "obtained", "expires")


@dataclass(frozen=True)
class Lease6Query:
    """(Q276) What a caller asks of the IPv6 leases. `subnet_id` is one subnet the caller was checked for, or None for the scope's subnets.
    `duid_hex` and `address` are exact: the leases of one DUID (colons ignored), the lease at one address (any spelling of it; text that is not
    an IPv6 address selects nothing). `expiring` keeps the leases that end within the hour and is ignored with `show_expired`."""

    subnet_id: int | None = None
    lease_type: int | None = None
    search: str = ""
    show_expired: bool = False
    expiring: bool = False
    duid_hex: str = ""
    address: str = ""
    sort: str = "address"
    desc: bool = False
    per_page: int | None = None
    page: int = 1
    #: (Q277) the Reserved filter: the answer of `kea_store.reserved6_clients` (`(subnet id, "duid" | "hw-address", HEX)` each), or None
    #: for every lease. With it only the leases of a client that has a reservation in the lease's own subnet are kept.
    reserved: frozenset | None = None


#: (Q277) The sort keys of the IPv6 Reservations list.
RESERVATION6_SORTS = ("hostname", "identifier", "address", "subnet")


@dataclass(frozen=True)
class Reservation6Query:
    """(Q277) What a caller asks of the IPv6 reservations. `subnet_id` is one subnet the caller was checked for, or None for the scope's
    subnets. `status`: "all", or "active" / "inactive" for the reservations with / without a current lease at one of their addresses or
    prefixes."""

    subnet_id: int | None = None
    search: str = ""
    status: str = "all"
    sort: str = "hostname"
    desc: bool = False
    per_page: int | None = None
    page: int = 1

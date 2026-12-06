"""
jen/services/kea_store/api_engine.py
────────────────────────────────────
Q265 (a step toward 7.3.0-beta.2) - the reads of Kea's leases from Kea ITSELF, through its lease commands (the `lease_cmds` hook library).

This is the second engine of the door. Every function here has the name and the arguments of the function in `sql_engine.py` it stands beside, and
answers ROWS OF THE SAME SHAPE (the keys and the types a cursor gave), so no caller of the door knows which engine answered. The two differ in four
things, and the registry names them (KEASTORE-010):

  1. a lease that never expires is current here (`model.is_active`); Kea's database row for it reads as not current (`leases_sql.ACTIVE_LEASE4`)
  2. a lease with no hostname has `""` here; the database may hold NULL
  3. rows that are equal in what a statement orders by come in address order here; the database gives them in no promised order
  4. names are compared and sorted without regard to case, by their characters; the database follows the collation of Kea's own tables

How leases are read: ONE client's or ONE address's leases are asked for by key (`lease4-get`, `-get-by-hw-address`, `-get-by-hostname`); every read
of many leases comes from the snapshot (`snapshot.py`), which reads them all with `lease4-get-page`. `lease4-get-page` is sent from one function
with one limit (`LEASE_PAGE_LIMIT`): Kea's memfile backend answers a large limit in time that grows with its square, and a limit of a million
stopped a daemon answering; and Kea answers no DHCP packet while a lease command runs, so `lease4-get-all`, asked once every five seconds, dropped
packets that a walk in pages of 1,000 did not (measured on kea-dhcp4 3.0.5 and 3.2.1: `docs/ARCHITECTURE.md` section 3.18). `lease4-get-all` is
never sent.

A read that could not be made raises `StoreUnavailable` with a sentence a page may show. It is never an empty answer.

Only `jen.services.kea_store` calls this module. It is the only module that sends a `lease4-` command.
"""

import datetime
import ipaddress
import json
import logging
import re
import time

from jen.services import kea as _kea
from jen.services.kea_store import snapshot as _snapshot
from jen.services.kea_store.model import INFINITE_LIFETIME, Lease, LeasePage, StoreUnavailable, is_active

logger = logging.getLogger(__name__)

#: The one `limit` Jen sends with `lease4-get-page`.
LEASE_PAGE_LIMIT = 1000
#: The most pages one reading takes: ten million leases. A walk longer than that is a walk that is not ending.
MAX_PAGES = 10000

HOOK = "libdhcp_lease_cmds.so"

NO_SERVER = "No Kea server is configured, so Jen cannot ask Kea for its leases."
NO_HOOK = (
    "Kea's lease commands are not loaded on {server}: this install reads Kea's leases from Kea itself, and that needs the "
    + HOOK
    + " hook library in Kea's configuration."
)
NO_ANSWER = "Kea ({server}) did not answer when Jen asked it for its leases: {text}"
REFUSED = "Kea ({server}) refused the command Jen reads its leases with ({command}). The details are in Jen's log."
NOT_READABLE = (
    "Kea ({server}) answered {command} with something Jen cannot read as leases. The details are in Jen's log."
)
#: (Q266) a lease write Kea refused. `lease4-del` is the one lease command of Jen's that changes Kea.
WRITE_REFUSED = "Kea ({server}) refused to delete a lease ({command}). The details are in Jen's log."
#: (Q267, BP1) kea-dhcp4 3.0.5 and 3.2.1 abort when a lease command returns a lease whose hardware address is NULL in Kea's database.
NO_HWADDR = (
    "{count} in Kea's database (the table lease4 in [kea_db]) {have} no hardware address, and Kea 3.0 and 3.2 stop when they are asked for "
    "such a lease. Jen did not ask Kea. Find {them} with: SELECT INET_NTOA(address) FROM lease4 WHERE hwaddr IS NULL"
)
STOPPED_PART_WAY = "Kea ({server}) stopped answering after {done} of its stale leases were deleted: {text}"


# ── asking Kea ────────────────────────────────────────────────────────────────


def _now() -> float:
    """Jen's clock, read in one place: "current" is judged on it (`model.is_active`), never on Kea's."""
    return time.time()


def _server() -> dict:
    server = _kea.get_active_kea_server()
    if not server:
        raise StoreUnavailable(NO_SERVER)
    return server


def _name(server: dict) -> str:
    return str(server.get("name") or "the Kea server")


def _reply(command: str, arguments: dict, server: dict, refused: str = REFUSED):
    """Kea's reply to a lease command when it is one Jen can act on: result 0 (done, or found) or result 3 (nothing matched). Anything else raises
    `StoreUnavailable`: no answer, the hook not loaded (result 2), or a refusal (`refused` is its sentence)."""
    reply = _kea.kea_command(command, "dhcp4", arguments, server=server)
    result = reply.get("result")
    if reply.get("transport"):
        raise StoreUnavailable(NO_ANSWER.format(server=_name(server), text=str(reply.get("text") or "no answer")))
    if result == 2:
        raise StoreUnavailable(NO_HOOK.format(server=_name(server)))
    if result not in (0, 3) or isinstance(result, bool):
        logger.error(f"Kea refused {command}: result {result!r}: {str(reply.get('text'))[:300]}")
        raise StoreUnavailable(refused.format(server=_name(server), command=command))
    return reply


def refuse_a_lease_kea_stops_on() -> None:
    """(Q267, BP1, KEASTORE-014) Raises `StoreUnavailable` when the lease table in `[kea_db]` holds a row with a NULL hardware address:
    kea-dhcp4 3.0.5 and 3.2.1 abort (an assertion on a null `HWAddr`) when `lease4-get` or `lease4-get-page` returns such a lease, and a
    DHCP server that exits serves no client. Kea's own commands write no such row (Kea binds NULL only for a lease object with no hardware
    address, and `lease4-add` refuses one); a hand edit, another tool or a restored table can.

    Asked before EVERY lease command that reads (`_ask`), so the checked change of where leases are read is covered by its first command.
    With no `[kea_db]` host there is no table to ask and Kea keeps no such row Jen could find: nothing is refused. A database that cannot
    be read refuses nothing either (the reason is logged): Jen then knows no more than it did before this guard."""
    from jen import extensions
    from jen.services.kea_store import sql_engine as _sql

    if not (extensions.KEA_DB_HOST or "").strip():
        return
    try:
        count = _sql.lease_rows_without_hwaddr()
    except Exception as error:
        logger.warning(
            f"the lease table in [kea_db] could not be asked for rows with no hardware address: {type(error).__name__}"
        )
        return
    if count:
        raise StoreUnavailable(
            NO_HWADDR.format(
                count="1 lease" if count == 1 else f"{count} leases",
                have="has" if count == 1 else "have",
                them="it" if count == 1 else "them",
            )
        )


def _ask(command: str, arguments: dict, server: dict):
    """Kea's `arguments` for a lease command, or None when Kea answered that nothing matched (result 3). Anything else raises `StoreUnavailable`:
    no answer, the hook not loaded (result 2), a refusal, an answer that is not a reply's shape, or (Q267) a lease in Kea's database that
    Kea stops on (`refuse_a_lease_kea_stops_on`), in which case Kea is not asked."""
    refuse_a_lease_kea_stops_on()
    reply = _reply(command, arguments, server)
    if reply.get("result") == 3:
        return None
    found = reply.get("arguments")
    if not isinstance(found, dict):
        logger.error(f"Kea's answer to {command} has no arguments")
        raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command))
    return found


def _lease(raw, server: dict, command: str) -> Lease:
    """One lease of a reply as a `model.Lease`. A lease Jen cannot read is an error of the whole read: a lease left out would be a count that is wrong."""
    try:
        ip = str(ipaddress.IPv4Address(raw["ip-address"]))
        context = raw.get("user-context")
        return Lease(
            ip=ip,
            mac=str(raw.get("hw-address") or "").lower(),
            client_id=str(raw.get("client-id") or "").replace(":", "").lower(),
            hostname=str(raw.get("hostname") or ""),
            subnet_id=int(raw["subnet-id"]),
            state=int(raw.get("state", 0)),
            cltt=int(raw["cltt"]),
            valid_lft=int(raw["valid-lft"]),
            user_context=context if isinstance(context, dict) else None,
        )
    except (KeyError, TypeError, ValueError) as error:
        logger.error(f"a lease in Kea's answer to {command} could not be read: {type(error).__name__}")
        raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command)) from None


def _leases_of(found, server: dict, command: str) -> list:
    if found is None:
        return []
    rows = found.get("leases")
    if not isinstance(rows, list):
        logger.error(f"Kea's answer to {command} has no list of leases")
        raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command))
    return [_lease(raw, server, command) for raw in rows]


def _walk_every_lease() -> tuple:
    """Every lease Kea holds, in ascending address order: the one place `lease4-get-page` is sent, with the one limit."""
    server = _server()
    command = "lease4-get-page"
    out = []
    start, last_number = "start", -1
    for _ in range(MAX_PAGES):
        page = _leases_of(_ask(command, {"from": start, "limit": LEASE_PAGE_LIMIT}, server), server, command)
        for lease in page:
            number = _number(lease.ip)
            if number <= last_number:
                logger.error("Kea's pages of leases did not come in ascending address order")
                raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command))
            last_number = number
            out.append(lease)
        if len(page) < LEASE_PAGE_LIMIT:
            return tuple(out)
        start = page[-1].ip
    logger.error(f"Kea holds more leases than Jen reads ({MAX_PAGES * LEASE_PAGE_LIMIT})")
    raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command))


#: The one reading of every lease in this process (`tests/conftest.py` forgets it between tests).
SNAPSHOT = _snapshot.LeaseSnapshot(_walk_every_lease)


def _all(fresh: bool = False):
    return SNAPSHOT.leases(fresh=fresh)


def _at(ip: str):
    """The lease at an address, in any state, or None. Text that is not an IPv4 address matches no lease, as it matched no row."""
    try:
        address = str(ipaddress.IPv4Address(ip))
    except (ipaddress.AddressValueError, TypeError, ValueError):
        return None
    if address != ip:
        return None
    server = _server()
    found = _ask("lease4-get", {"ip-address": address}, server)
    return None if found is None else _lease(found, server, "lease4-get")


_HEX_MAC = re.compile(r"(?:[0-9A-Fa-f]{2}){1,20}")


def _of_mac(mac_hex: str) -> list:
    """Every lease of a hardware address (hex, no separators), in any state."""
    if not isinstance(mac_hex, str) or not _HEX_MAC.fullmatch(mac_hex):
        # not a hardware address Kea can be asked for (empty, odd, too long): compared with every lease, as the statement compared it with every row
        wanted = str(mac_hex or "").upper()
        return [lease for lease in _all().rows if _hex(lease) == wanted]
    server = _server()
    colons = ":".join(mac_hex[i : i + 2] for i in range(0, len(mac_hex), 2)).lower()
    command = "lease4-get-by-hw-address"
    return _leases_of(_ask(command, {"hw-address": colons}, server), server, command)


def _named(hostname: str) -> list:
    """Every lease with this hostname, exactly and without regard to case, in any state."""
    if not hostname:
        return [lease for lease in _all().rows if not lease.hostname]
    server = _server()
    command = "lease4-get-by-hostname"
    return _leases_of(_ask(command, {"hostname": hostname}, server), server, command)


# ── a lease as a row of the database gave it ─────────────────────────────────


def _number(ip: str) -> int:
    return int(ipaddress.IPv4Address(ip))


def _hex(lease: Lease) -> str:
    """`HEX(hwaddr)`."""
    return lease.mac.replace(":", "").upper()


def _expire_at(lease: Lease) -> int:
    """The moment the lease ends, epoch seconds. For a lease that never expires it is 136 years after its renewal, which is what Kea's two numbers add up to."""
    return lease.cltt + lease.valid_lft


def _when(moment: int) -> datetime.datetime:
    """A moment as the database gave one: a naive datetime in UTC."""
    return datetime.datetime.fromtimestamp(moment, datetime.timezone.utc).replace(tzinfo=None)


def _ahead(lease: Lease, now: float) -> bool:
    """`expire > NOW()`, whatever the state."""
    return lease.valid_lft == INFINITE_LIFETIME or _expire_at(lease) > now


def _context(lease: Lease):
    return None if lease.user_context is None else json.dumps(lease.user_context)


def _like(pattern: str):
    """A matcher for SQL's `LIKE pattern`: `%` any run, `_` any one character, a backslash before either takes it literally; without regard to case.
    None never matches, as NULL never did."""
    out, i = [], 0
    while i < len(pattern):
        char = pattern[i]
        if char == "\\" and i + 1 < len(pattern):
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        out.append(".*" if char == "%" else "." if char == "_" else re.escape(char))
        i += 1
    compiled = re.compile("".join(out), re.IGNORECASE | re.DOTALL)
    return lambda value: value is not None and compiled.fullmatch(value) is not None


def _newest_first(leases) -> list:
    """`ORDER BY expire DESC`, rows of one expiry in address order."""
    return sorted(sorted(leases, key=lambda lease: _number(lease.ip)), key=_expire_at, reverse=True)


def _mac_row(lease: Lease) -> dict:
    return {
        "ip": lease.ip,
        "subnet_id": lease.subnet_id,
        "hostname": lease.hostname,
        "expire": _when(_expire_at(lease)),
        "valid_lifetime": lease.valid_lft,
        "client_id": lease.client_id.upper() or None,
        "user_context": _context(lease),
    }


# ── the reads of Q261 ────────────────────────────────────────────────────────


def active_subnet_of_mac(mac_hex: str):
    now = _now()
    found = _newest_first(lease for lease in _of_mac(mac_hex) if is_active(lease, now))
    return {"subnet_id": found[0].subnet_id} if found else None


def active_leases_of_mac(mac_hex: str) -> list:
    now = _now()
    return [_mac_row(lease) for lease in _newest_first(lease for lease in _of_mac(mac_hex) if is_active(lease, now))]


def active_leases_of_macs(mac_hexes) -> dict:
    """(Q272) The same for several hardware addresses (hex in capitals), from ONE read of Kea's leases: `{hex: [rows, newest first]}`."""
    now = _now()
    wanted = frozenset(mac_hexes)
    found: dict = {}
    for lease in _all().rows:
        if is_active(lease, now) and _hex(lease) in wanted:
            found.setdefault(_hex(lease), []).append(lease)
    return {mac_hex: [_mac_row(lease) for lease in _newest_first(leases)] for mac_hex, leases in found.items()}


def active_leases_at(ip: str) -> list:
    lease = _at(ip)
    return [_mac_row(lease)] if lease is not None and is_active(lease, _now()) else []


def active_holder_hex(ip: str):
    lease = _at(ip)
    return {"mac_hex": _hex(lease)} if lease is not None and is_active(lease, _now()) else None


def active_leases_named(hostname: str) -> list:
    now = _now()
    return [{"h": _hex(lease), "subnet_id": lease.subnet_id} for lease in _named(hostname) if is_active(lease, now)]


def active_count_in_range(subnet_id: int, first: int, last: int) -> int:
    now = _now()
    return sum(
        1
        for lease in _all().by_subnet.get(subnet_id, ())
        if is_active(lease, now) and first <= _number(lease.ip) <= last
    )


def active_lease_at(ip: str):
    lease = _at(ip)
    if lease is None or not is_active(lease, _now()):
        return None
    return {"mac_hex": _hex(lease), "expire": _when(_expire_at(lease)), "subnet_id": lease.subnet_id}


def active_hostname_at(ip: str):
    lease = _at(ip)
    return {"hostname": lease.hostname} if lease is not None and is_active(lease, _now()) else None


def declined_leases(limit: int) -> list:
    now = _now()
    found = _newest_first(lease for lease in _all().rows if lease.state == 1 and _ahead(lease, now))
    return [{"ip": lease.ip, "mac_hex": _hex(lease), "subnet_id": lease.subnet_id} for lease in found[: int(limit)]]


def lease_expiries(addresses: tuple) -> list:
    by_address = _all().by_address
    out = []
    for number in sorted({int(address) for address in addresses}):
        lease = by_address.get(str(ipaddress.IPv4Address(number)))
        if lease is not None:
            out.append({"ip": lease.ip, "ts": _expire_at(lease)})
    return out


def _recent_row(lease: Lease) -> dict:
    return {
        "ip": lease.ip,
        "hostname": lease.hostname,
        "mac_hex": _hex(lease),
        "subnet_id": lease.subnet_id,
        "obtained": _when(lease.cltt),
    }


def _most_recent_first(leases) -> list:
    """`ORDER BY (expire - valid_lifetime) DESC`, rows of one moment in address order."""
    return sorted(sorted(leases, key=lambda lease: _number(lease.ip)), key=lambda lease: lease.cltt, reverse=True)


def recent_active_leases(limit: int, scope) -> list:
    now = _now()
    found = _most_recent_first(
        lease for lease in _all().rows if is_active(lease, now) and scope.allows(lease.subnet_id)
    )
    return [_recent_row(lease) for lease in found[: int(limit)]]


# ── the reads of Q262 ────────────────────────────────────────────────────────


def active_counts(subnet_ids) -> dict:
    now = _now()
    by_subnet = _all().by_subnet
    return {
        subnet_id: sum(1 for lease in by_subnet.get(subnet_id, ()) if is_active(lease, now)) for subnet_id in subnet_ids
    }


def pool_use(subnet_id, pools) -> int:
    from jen.services import pools as _pools

    now = _now()
    numbers = [_number(lease.ip) for lease in _all().by_subnet.get(subnet_id, ()) if is_active(lease, now)]
    return sum(sum(1 for number in numbers if first <= number <= last) for first, last in _pools.pool_ranges(pools))


def _api_row(lease: Lease) -> dict:
    return {
        "ip": lease.ip,
        "hostname": lease.hostname,
        "mac_hex": _hex(lease),
        "subnet_id": lease.subnet_id,
        "obtained": _when(lease.cltt),
        "expires": _when(_expire_at(lease)),
        "valid_lifetime": lease.valid_lft,
    }


def leases_for_api(subnet_id, mac_like: str, hostname_like: str, limit: int, scope) -> list:
    now = _now()
    by_mac = _like("%" + mac_like + "%") if mac_like else None
    by_name = _like("%" + hostname_like + "%") if hostname_like else None
    found = []
    for lease in _all().rows:
        if not is_active(lease, now) or not scope.allows(lease.subnet_id):
            continue
        if subnet_id is not None and lease.subnet_id != subnet_id:
            continue
        if by_mac is not None and not by_mac(_hex(lease)):
            continue
        if by_name is not None and not by_name(lease.hostname):
            continue
        found.append(lease)
    return [_api_row(lease) for lease in _newest_first(found)[: int(limit)]]


def newest_lease_of_mac(mac_hex: str):
    found = _newest_first(_of_mac(mac_hex))
    return {**_api_row(found[0]), "state": found[0].state} if found else None


def newest_lease_of_device(mac_hex: str):
    found = _newest_first(_of_mac(mac_hex))
    if not found:
        return None
    lease = found[0]
    return {
        "ip": lease.ip,
        "hostname": lease.hostname,
        "state": lease.state,
        "subnet_id": lease.subnet_id,
        "obtained": _when(lease.cltt),
        "expires": _when(_expire_at(lease)),
    }


def recent_active_leases_since(window_seconds: int, scope) -> list:
    now = _now()
    found = _most_recent_first(
        lease
        for lease in _all().rows
        if is_active(lease, now) and lease.cltt > now - window_seconds and scope.allows(lease.subnet_id)
    )
    return [_recent_row(lease) for lease in found[:50]]


def active_named_leases(scope) -> list:
    now = _now()
    return [
        {"ip": lease.ip, "hostname": lease.hostname}
        for lease in _all().rows
        if is_active(lease, now) and lease.hostname and scope.allows(lease.subnet_id)
    ]


def not_active_lease_names() -> list:
    now = _now()
    seen = {(lease.subnet_id, lease.hostname) for lease in _all().rows if lease.hostname and not is_active(lease, now)}
    return [{"subnet_id": subnet_id, "hostname": hostname} for subnet_id, hostname in sorted(seen)]


def leased_addresses_between(first: int, last: int) -> list:
    now = _now()
    return [
        {"address": number}
        for number in (_number(lease.ip) for lease in _all().rows if _ahead(lease, now))
        if first <= number <= last
    ]


_SORT_KEYS = {
    "ip": lambda lease: _number(lease.ip),
    "hostname": lambda lease: lease.hostname.upper(),
    "mac": lambda lease: bytes.fromhex(lease.mac.replace(":", "")),
    "subnet": lambda lease: lease.subnet_id,
    "obtained": lambda lease: lease.cltt,
    "expires": _expire_at,
}


def lease_page(query, scope):
    """The Leases page from the snapshot: the filtered count, how many of it expire within the hour, and the page of rows. The page's "reserved"
    filter asks the reservation half, so it arrives as `query.reserved_of`: a function that gives the hardware addresses (hex, capitals) of the
    clients the caller counts as reserved."""
    now = _now()
    selected = []
    if (
        query.minutes is None
    ):  # with a window the page shows no lease on either engine (a registered flaw of the statement: its window matches no row)
        search = _like(f"%{query.search}%") if query.search else None
        search_mac = _like(f"%{query.search}%".replace(":", "")) if query.search else None
        reserved = None
        if query.conditions:
            if query.reserved_of is None:
                raise TypeError("a LeaseQuery with conditions needs reserved_of where leases are read from Kea itself")
            reserved = frozenset(query.reserved_of())
        for lease in _all().rows:
            if not query.show_expired and not is_active(lease, now):
                continue
            if query.subnet_id is not None:
                if lease.subnet_id != query.subnet_id:
                    continue
            elif not scope.allows(lease.subnet_id):
                continue
            if search is not None and not (search(lease.ip) or search(lease.hostname) or search_mac(_hex(lease))):
                continue
            if query.expiring and not _expire_at(lease) <= now + 3600:
                continue
            if reserved is not None and (not lease.mac or _hex(lease) not in reserved):
                continue
            selected.append(lease)
    total = len(selected)
    expiring_soon = 0
    if not query.show_expired and total:
        expiring_soon = sum(1 for lease in selected if _expire_at(lease) <= now + 3600)
    selected.sort(key=_SORT_KEYS[query.sort], reverse=bool(query.desc))  # stable: rows of one key stay in address order
    if query.per_page:
        offset = (query.page - 1) * query.per_page
        selected = selected[offset : offset + query.per_page]
    rows = [
        {
            "ip": lease.ip,
            "hostname": lease.hostname,
            "mac_hex": _hex(lease),
            "subnet_id": lease.subnet_id,
            "state": lease.state,
            "expire": _when(_expire_at(lease)),
            "obtained": _when(lease.cltt),
            "expires": _when(_expire_at(lease)),
            "expires_soon": 1 if _expire_at(lease) <= now + 3600 else 0,
        }
        for lease in selected
    ]
    return LeasePage(rows, total, expiring_soon)


# ── the lease writes (Q266) ──────────────────────────────────────────────────
# One command changes Kea's leases: `lease4-del`, sent from `_delete` alone. Kea answers 0 (deleted) or 3 (no lease at that
# address: someone, or Kea's own reclaim, was first), and neither is a fault. Kea has no "all of these or none", so a write of many leases is
# many commands: what was deleted before a fault stands, and the fault says how many (`StoreUnavailable.done`). Jen's reading of the leases is
# forgotten after every write, whether it worked or not, so no page shows a lease that is gone.
#
# (Q269, plan R36) Kea's HA copies the leases that DHCP clients make and never a lease command: a `lease4-del` on one server leaves the lease on
# its partner, which answers 0 to the same delete (it held the lease), and the next sync puts the lease back (measured on kea-dhcp4 3.0.5 and
# 3.2.1, `docs/ARCHITECTURE.md` section 3.18). So where more than one server is configured the delete goes to EVERY server, the active one first.
# With one server it is the one command it always was.


class Released(int):
    """What `release_lease` and `delete_stale_leases` return here: the count they always returned (an `int`, so `== 1` and `if released` hold), with
    `servers` (a list of `{"name", "result"}`: result is Kea's 0 or 3, or None for a server that did not answer or refused) and `warning` (a sentence,
    or "" when every server was reached). A store that reads Kea's database returns a plain `int`: callers read both with `getattr`."""

    servers: list
    warning: str

    def __new__(cls, count: int, servers=None, warning: str = ""):
        value = super().__new__(cls, count)
        value.servers = list(servers or [])
        value.warning = warning
        return value


def _delete(address: str, server: dict) -> bool:
    """`lease4-del` for one address: True when Kea deleted a lease, False when it held none there."""
    return _reply("lease4-del", {"ip-address": address}, server, refused=WRITE_REFUSED).get("result") == 0


def _every_server(active: dict) -> list:
    """The configured servers with the active one first. One element for one server (no second command is ever sent)."""
    from jen import extensions

    others = [server for server in (extensions.KEA_SERVERS or []) if server is not active and server != active]
    return [active] + others


def _delete_on_every_server(address: str, active: dict, skip=()) -> list:
    """`lease4-del` to each server, the active one first. `[{"name", "result"}]`, result 0, 3 or None (no answer, or a refusal: logged by `_reply`).
    A fault of the ACTIVE server raises, as it always did, and nothing else is asked: the release did not happen. A server in `skip` (names that
    did not answer earlier in this run) is not asked again and is reported as None."""
    out = []
    for server in _every_server(active):
        name = _name(server)
        if server is active or server == active:
            out.append({"name": name, "result": 0 if _delete(address, server) else 3})
        elif name in skip:
            out.append({"name": name, "result": None})
        else:
            try:
                out.append({"name": name, "result": 0 if _delete(address, server) else 3})
            except StoreUnavailable as error:
                logger.warning(f"lease4-del for {address} did not reach {name}: {error.sentence}")
                out.append({"name": name, "result": None})
    return out


def _names(names: list) -> str:
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def _not_reached(deleted_on: list, missed: list, many: bool) -> str:
    """The one sentence for servers that did not answer a delete. `deleted_on` are the servers that deleted at least one lease, `missed` those that did
    not answer. `many` is a bulk write (one summary line, not one per lease)."""
    if not missed:
        return ""
    they = "them" if many else "it"
    hold = "hold" if (many or len(missed) > 1) else "holds"
    if deleted_on:
        done = f"{'The leases were' if many else 'The lease was'} deleted on {_names(deleted_on)}."
    else:
        done = "Nothing was deleted."
    return (
        f"{done} {_names(missed)} did not answer, and still {hold} {they}: "
        f"Kea's servers copy leases to each other, so {'they' if many else 'it'} can come back. "
        f"Release {they} again when {_names(missed)} answers."
    )


def delete_stale_leases(scope) -> int:
    """Deletes every lease of the scope's subnets that is out of state 0, as the statement does, one `lease4-del` each (to every server, Q269).
    How many Kea deleted (a `Released`, whose `warning` is ONE sentence for a server that did not answer)."""
    server = _server()
    deleted = 0
    down: dict = {}
    reached_names: list = []
    try:
        for lease in _all(fresh=True).rows:
            if lease.state == 0 or not scope.allows(lease.subnet_id):
                continue
            try:
                answers = _delete_on_every_server(lease.ip, server, skip=set(down))
            except StoreUnavailable as error:
                if not deleted:
                    raise
                raise StoreUnavailable(
                    STOPPED_PART_WAY.format(server=_name(server), done=deleted, text=error.sentence), done=deleted
                ) from None
            if any(a["result"] == 0 for a in answers):
                deleted += 1
            for a in answers:
                if a["result"] == 0 and a["name"] not in reached_names:
                    reached_names.append(a["name"])
                if a["result"] is None:
                    down[a["name"]] = down.get(a["name"], 0) + 1
    finally:
        SNAPSHOT.drop()
    servers = [{"name": _name(s), "result": None if _name(s) in down else 0} for s in _every_server(server)]
    return Released(deleted, servers, _not_reached(reached_names, list(down), many=True))


def active_lease_to_release(ip: str):
    lease = _at(ip)
    if lease is None or not is_active(lease, _now()):
        return None
    return {"subnet_id": lease.subnet_id, "mac_hex": _hex(lease), "client_id_hex": lease.client_id.upper()}


def release_lease(ip: str, skip=()) -> int:
    """Deletes the lease at an address, on every server. 1 when Kea deleted it (on any server), 0 when it held none there (or `ip` is not an address).
    The result is a `Released`: `servers` says which answered what, and `warning` is the sentence for a server that did not answer. `skip` names
    servers that did not answer an earlier delete of the same request (a bulk release): they are not asked again and are reported as not reached."""
    try:
        address = str(ipaddress.IPv4Address(ip))
    except (ipaddress.AddressValueError, TypeError, ValueError):
        return 0
    if address != ip:
        return 0
    try:
        answers = _delete_on_every_server(address, _server(), skip)
    finally:
        SNAPSHOT.drop()
    deleted_on = [a["name"] for a in answers if a["result"] == 0]
    missed = [a["name"] for a in answers if a["result"] is None]
    return Released(1 if deleted_on else 0, answers, _not_reached(deleted_on, missed, many=False))


def active_leases_of_subnet(subnet_id) -> list:
    now = _now()
    return [
        {"ip": lease.ip, "hostname": lease.hostname, "mac_hex": _hex(lease)}
        for lease in _all().by_subnet.get(subnet_id, ())
        if is_active(lease, now)
    ]


def search_leases(text: str, scope) -> list:
    match = _like(f"%{text}%")
    match_mac = _like(f"%{text}%".replace(":", ""))
    out = []
    for lease in _all().rows:
        if not scope.allows(lease.subnet_id):
            continue
        if not (match(lease.ip) or match(lease.hostname) or match_mac(_hex(lease))):
            continue
        out.append(
            {
                "ip": lease.ip,
                "hostname": lease.hostname,
                "mac_hex": _hex(lease),
                "subnet_id": lease.subnet_id,
                "expire": _when(_expire_at(lease)),
                "state": lease.state,
            }
        )
        if len(out) == 20:
            break
    return out


# ── the lease half of the statements a holder runs (Q265) ────────────────────
# Each stands beside a statement of `sql_engine.Statements` that reads `lease4`, alone or joined to the reservation table. Here the lease half is
# read from Kea and the reservation half is handed in by the door, which read it from the holder's own connection.


def active_count(subnet_id) -> int:
    return active_counts([subnet_id])[subnet_id]


def dynamic_count(subnet_id, reserved_hexes) -> int:
    """The current leases of a subnet whose hardware address is none of `reserved_hexes` (the subnet's reservations by hardware address, hex, capitals)."""
    now = _now()
    return sum(
        1
        for lease in _all().by_subnet.get(subnet_id, ())
        if is_active(lease, now) and (not lease.mac or _hex(lease) not in reserved_hexes)
    )


def active_lease_rows(fresh: bool = False) -> list:
    """Every current lease as the alert loop reads it: the address, the hardware address as bytes, the hostname and the subnet."""
    now = _now()
    return [
        {
            "ip": lease.ip,
            "hwaddr": bytes.fromhex(lease.mac.replace(":", "")),
            "hostname": lease.hostname,
            "subnet_id": lease.subnet_id,
        }
        for lease in _all(fresh=fresh).rows
        if is_active(lease, now)
    ]


def active_lease_rows_with_reserved(reserved, fresh: bool = False) -> list:
    """The same rows with `is_reserved`: 1 when `(subnet id, hardware address as hex in capitals)` is in `reserved`, else 0."""
    out = active_lease_rows(fresh=fresh)
    for row in out:
        row["is_reserved"] = 1 if row["hwaddr"] and (row["subnet_id"], row["hwaddr"].hex().upper()) in reserved else 0
    return out


def active_holders() -> dict:
    """`{address: (expire, hardware address as hex in capitals)}` of every current lease: what a list of reservations joins to."""
    now = _now()
    return {lease.ip: (_when(_expire_at(lease)), _hex(lease)) for lease in _all().rows if is_active(lease, now)}

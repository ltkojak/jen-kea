"""
jen/services/kea_store/host6.py
───────────────────────────────
Q277 (7.4.0-beta.1) - every IPv6 reservation Kea has, as rows of ONE shape, wherever kea-dhcp6 keeps it.

kea-dhcp6 reads reservations from two places at once: its configuration file (`Dhcp6.reservations`, its global ones, and each subnet's
`reservations`) and a hosts database, when it has one. Until 7.4.0 Jen read the second only, and only from the MySQL tables of `[kea6_db]`.
This module reads all of them, as `host_set.py` does for IPv4:

  - `rows_of_config6(dhcp6)`     the configuration file's reservations, from a `config-get` reply. Pure.
  - `rows_of_kea6(hosts)`        a hosts database's reservations as kea-dhcp6 itself gives them (`reservation-get-page`). Pure.
  - `rows_of_table6(db)`         the `hosts` and `ipv6_reservations` tables read whole through the door's own two statements
  - `config_part6()`             the first of these for the active server, kept ten seconds, with whether kea-dhcp6 names a hosts database
  - `read6(table_db)`            every row: the database's first, then the configuration file's

A row is a dict:

  key (`model.reservation_key6`, None for an identifier that has none: listed and counted, no actions), host_id (the table's row id; None
  for a row that is not from the table), subnet_id (0 is kea-dhcp6's global reservations), id_type (0 to 4, the order of
  `model.IDENTIFIER_TYPES`), id_name, identifier_hex (the WHOLE identifier as hex in capitals), hostname, addresses (canonical text, in
  Kea's order), prefixes ("address/length"), classes (comma-separated), source ("database" or "config"), shadowed (a database row whose
  client the configuration file also reserves in that subnet: Kea uses the file's), raw (Kea's own reservation, for a row Kea gave; None
  for a row of the table)

and, under the names the callers of `kea6.get_ipv6_reservations` have always read: duid_hex (the identifier, whatever its type),
dhcp_identifier_type, client_classes, and reservations: one `{reservation_id, address, excluded_prefix, excluded_prefix_len, prefix_len,
type (0 an address, 2 a prefix), type_name, iaid}` per address and per prefix.

Unlike IPv4's `host_rows`, nothing here imitates a SQL statement: both engines answer from these rows, and the filter, the scope, the
sort and the page are the same Python for both (`matches`, `sort_rows`, the door).

A read that could not be made raises `StoreUnavailable` with a sentence a page may show. It is never an empty answer.

Only `jen.services.kea_store` calls this module. `reservation-get-page` is sent to kea-dhcp6 from here and from nowhere else.
"""

import ipaddress
import logging
import re
import threading
import time
from dataclasses import dataclass

from jen.services.kea_store import lease6 as _lease6
from jen.services.kea_store.model import IDENTIFIER_TYPES, StoreUnavailable, reservation_key6

logger = logging.getLogger(__name__)

CONFIG = "config"
DATABASE = "database"

HOOK = "libdhcp_host_cmds.so"

#: How long kea-dhcp6's own configuration is kept before it is asked for again.
CONFIG_TTL = 10.0
#: The one `limit` Jen sends with `reservation-get-page`, and the most pages one reading takes (a million reservations).
HOST_PAGE_LIMIT = 1000
MAX_PAGES = 1000

TYPE_NAMES = {0: "IA_NA", 2: "IA_PD"}

NO_SERVER = "No Kea server is configured, so Jen cannot ask kea-dhcp6 for its reservations."
NO_ANSWER = "kea-dhcp6 ({server}) did not answer when Jen asked it for its reservations: {text}"
NO_CONFIG = "kea-dhcp6 ({server}) did not give its configuration, so Jen cannot read the reservations in it. The details are in Jen's log."
NO_HOOK = (
    "Kea's reservation commands are not loaded in kea-dhcp6 on {server}: kea-dhcp6 keeps reservations in a database that Jen reads "
    "through it, and that needs the " + HOOK + " hook library in kea-dhcp6's configuration."
)
REFUSED = "kea-dhcp6 ({server}) refused the command Jen reads its reservations with ({command}). The details are in Jen's log."
NOT_READABLE = "kea-dhcp6 ({server}) answered {command} with something Jen cannot read as reservations. The details are in Jen's log."


# ── one reservation as a row ─────────────────────────────────────────────────


def _hex_of(value) -> str | None:
    """A reservation's identifier as hex in capitals, the way Kea reads it (`kea_config_edit.reservation_identifier_hex`, the one reading)."""
    from jen.services import kea_config_edit

    return kea_config_edit.reservation_identifier_hex(value)


def canonical_address(text) -> str:
    """An IPv6 address as its one canonical spelling. ValueError for anything else. (Q278, BZ12) An address with a zone (`fe80::1%eth0`) is
    not one: Python reads it and keeps the zone, Kea stores the address without it, so the same address would be two spellings to the
    check for a client that already holds it. It is refused here, for every caller (the forms, the import, and a reply of Kea's)."""
    spelled = str(text).strip()
    if "%" in spelled:
        raise ValueError("an IPv6 address has no zone")
    return str(ipaddress.IPv6Address(spelled))


#: a prefix length as written: ASCII digits only (`str.isdigit` also says yes to digits `int()` reads differently or not at all)
_LENGTH = re.compile(r"[0-9]{1,3}")


def canonical_prefix(text) -> str:
    """A delegated prefix `address/length` with the address in its canonical spelling, as Kea keeps it (the address is not masked: Kea
    refuses a prefix with bits beyond its length itself). ValueError for anything else."""
    address, slash, length = str(text).strip().partition("/")
    if not slash or not _LENGTH.fullmatch(length) or not 1 <= int(length) <= 128:
        raise ValueError("a delegated prefix is an IPv6 address, a slash and a length from 1 to 128")
    return f"{canonical_address(address)}/{int(length)}"


def _entry(
    address: str, prefix_len: int, kind: int, reservation_id=None, excluded="", excluded_len=0, iaid=None
) -> dict:
    return {
        "reservation_id": reservation_id,
        "address": address,
        "excluded_prefix": excluded or "",
        "excluded_prefix_len": excluded_len or 0,
        "prefix_len": prefix_len,
        "type": kind,
        "type_name": TYPE_NAMES.get(kind, "?"),
        "iaid": iaid,
    }


def _row(key, host_id, subnet_id, id_type, hexed, hostname, entries, classes, source, raw) -> dict:
    addresses = tuple(entry["address"] for entry in entries if entry["type"] == 0)
    prefixes = tuple(f"{entry['address']}/{entry['prefix_len']}" for entry in entries if entry["type"] == 2)
    known = isinstance(id_type, int) and 0 <= id_type < len(IDENTIFIER_TYPES)
    return {
        "key": key,
        "host_id": host_id,
        "subnet_id": subnet_id,
        "id_type": id_type,
        "id_name": IDENTIFIER_TYPES[id_type] if known else "",
        "identifier_hex": hexed,
        "hostname": hostname,
        "addresses": addresses,
        "prefixes": prefixes,
        "classes": classes,
        "source": source,
        "shadowed": False,
        "raw": raw,
        # the names `kea6.get_ipv6_reservations` has always given
        "duid_hex": hexed,
        "dhcp_identifier_type": id_type,
        "client_classes": classes,
        "reservations": entries,
    }


def _key(subnet_id, id_type, hexed):
    if not hexed or not isinstance(id_type, int) or not 0 <= id_type < len(IDENTIFIER_TYPES):
        return None
    try:
        return reservation_key6(int(subnet_id), IDENTIFIER_TYPES[id_type], hexed.lower())
    except (TypeError, ValueError):
        return None


def _excluded_of(raw) -> dict:
    """`{canonical prefix: (excluded address, excluded length)}` of a reservation's `excluded-prefixes`, which Kea gives in the order of
    `prefixes` with "" for a prefix that excludes nothing."""
    prefixes = raw.get("prefixes") if isinstance(raw.get("prefixes"), list) else []
    excluded = raw.get("excluded-prefixes") if isinstance(raw.get("excluded-prefixes"), list) else []
    out = {}
    for prefix, text in zip(prefixes, excluded, strict=False):
        if not text:
            continue
        try:
            address, _slash, length = canonical_prefix(text).partition("/")
            out[canonical_prefix(prefix)] = (address, int(length))
        except ValueError:
            continue
    return out


def row6_of(raw, subnet_id, source) -> dict | None:
    """One reservation kea-dhcp6 gave (`raw`, from `config-get` or a reservation command) as a row, or None for something that is not a
    reservation Jen can show: not a dict, no identifier of a type Kea has, a subnet that is no number, or an address or prefix that is
    not one (Kea would not have loaded it). A reservation whose identifier Jen cannot read as bytes is a row with no key."""
    if not isinstance(raw, dict):
        return None
    id_type = next((index for index, name in enumerate(IDENTIFIER_TYPES) if name in raw), None)
    if id_type is None:
        return None
    hexed = _hex_of(raw.get(IDENTIFIER_TYPES[id_type]))
    found = raw.get("subnet-id", subnet_id)
    if isinstance(found, bool) or not isinstance(found, int):
        return None
    entries = []
    try:
        for address in raw.get("ip-addresses") or []:
            entries.append(_entry(canonical_address(address), 128, 0))
        excluded = _excluded_of(raw)
        for prefix in raw.get("prefixes") or []:
            whole = canonical_prefix(prefix)
            address, _slash, length = whole.partition("/")
            entries.append(_entry(address, int(length), 2, None, *excluded.get(whole, ("", 0))))
    except (TypeError, ValueError):
        return None
    classes = raw.get("client-classes")
    return _row(
        _key(found, id_type, hexed),
        None,
        found,
        id_type,
        hexed or "",
        str(raw.get("hostname") or ""),
        entries,
        ",".join(str(name) for name in classes) if isinstance(classes, list) else "",
        source,
        raw,
    )


def rows_of_config6(dhcp6) -> list:
    """The reservations of kea-dhcp6's configuration: its global `reservations` (subnet 0), then every subnet's, in a shared network or
    not, in the configuration's own order."""
    from jen.services import kea_config_view as _view

    if not isinstance(dhcp6, dict):
        return []
    out = []
    lists = [(0, dhcp6.get("reservations"))]
    lists += [(subnet.get("id"), subnet.get("reservations")) for subnet, _shared in _view.iter_subnet6(dhcp6)]
    for subnet_id, found in lists:
        if not isinstance(found, list) or isinstance(subnet_id, bool) or not isinstance(subnet_id, int):
            continue
        for raw in found:
            # a reservation in the file carries no subnet-id of its own: it is its subnet's
            row = row6_of(
                {k: v for k, v in raw.items() if k != "subnet-id"} if isinstance(raw, dict) else raw, subnet_id, CONFIG
            )
            if row is not None:
                out.append(row)
    return out


#: the keys of a `pd-pools` entry that say how large it is and where: nothing else of it is kept
PD_POOL_KEYS = ("prefix", "prefix-len", "delegated-len")


def pools_of_config6(dhcp6) -> tuple:
    """(Q278) `{"id", "pools": [text, ...], "pd-pools": [{prefix, prefix-len, delegated-len}, ...]}` per `subnet6` of kea-dhcp6's
    configuration that has an integer id, in a shared network or not: what `pools6.capacity6` and `pools6.use6` read, and nothing
    else of the subnet (no option, no relay, no user context)."""
    from jen.services import kea_config_view as _view

    out = []
    for subnet, _shared in _view.iter_subnet6(dhcp6 if isinstance(dhcp6, dict) else {}):
        subnet_id = subnet.get("id")
        if isinstance(subnet_id, bool) or not isinstance(subnet_id, int):
            continue
        pools = subnet.get("pools") if isinstance(subnet.get("pools"), list) else []
        pd_pools = subnet.get("pd-pools") if isinstance(subnet.get("pd-pools"), list) else []
        out.append(
            {
                "id": subnet_id,
                "pools": [str(p.get("pool") or "") if isinstance(p, dict) else str(p or "") for p in pools],
                "pd-pools": [
                    {key: p.get(key) for key in PD_POOL_KEYS} if isinstance(p, dict) else {} for p in pd_pools
                ],
            }
        )
    return tuple(out)


def rows_of_kea6(hosts) -> list:
    """The reservations of a reply of `reservation-get-page`, as rows of a hosts database."""
    out = []
    for raw in hosts:
        row = row6_of(raw, raw.get("subnet-id") if isinstance(raw, dict) else None, DATABASE)
        if row is not None:
            out.append(row)
    return out


#: How many host ids one statement of the table's second read names.
_TABLE_CHUNK = 1000


def rows_of_table6(db) -> list:
    """Every IPv6 reservation of the `hosts` table with its `ipv6_reservations` rows, through the door's own two statements on the
    holder's connection (`db`), in `host_id` order: what `kea6.get_ipv6_reservations` read until Q277, unchanged."""
    db.kea6_get_ipv6_reservations_2(where_str="dhcp6_subnet_id IS NOT NULL", params=[])
    hosts = list(db.fetchall())
    entries: dict = {host["host_id"]: [] for host in hosts}
    ids = list(entries)
    for start in range(0, len(ids), _TABLE_CHUNK):
        chunk = dict.fromkeys(ids[start : start + _TABLE_CHUNK])
        db.kea6_get_ipv6_reservations_1(placeholders=",".join(["%s"] * len(chunk)), hosts_by_id=chunk)
        for found in db.fetchall():
            if found["host_id"] not in entries:
                continue
            entries[found["host_id"]].append(
                _entry(
                    _lease6.addr_text(found["address"]),
                    found["prefix_len"],
                    found["type"],
                    found["reservation_id"],
                    _lease6.addr_text(found["excluded_prefix"]) or "",
                    found["excluded_prefix_len"] or 0,
                    found["dhcp6_iaid"],
                )
            )
    out = []
    for host in hosts:
        hexed = host["duid_hex"] or ""
        id_type = host["dhcp_identifier_type"]
        subnet_id = host["dhcp6_subnet_id"]
        out.append(
            _row(
                _key(subnet_id, id_type, hexed),
                host["host_id"],
                subnet_id,
                id_type,
                hexed,
                host["hostname"] or "",
                entries[host["host_id"]],
                host["dhcp6_client_classes"] or "",
                DATABASE,
                None,
            )
        )
    return out


# ── asking kea-dhcp6 ─────────────────────────────────────────────────────────


def _server() -> dict:
    from jen.services import kea as _kea

    # the server IPv4 is read from: one Kea host runs both daemons (as `api_engine6._server`)
    server = _kea.get_active_kea_server()
    if not server:
        raise StoreUnavailable(NO_SERVER)
    return server


def _name(server: dict) -> str:
    return str(server.get("name") or "the Kea server")


def _server_key(server: dict):
    return server.get("id") if server.get("id") is not None else _name(server)


@dataclass(frozen=True)
class ConfigPart6:
    """What kea-dhcp6's running configuration says about reservations: the ones it holds (`rows`), whether it names a hosts database
    (`has_database`), and its `ip-reservations-unique` (true unless the configuration says `false`). (Q278) `pools`: per subnet the
    address pools and prefix-delegation pools of that configuration (`pools_of_config6`), from the same reading."""

    rows: tuple
    has_database: bool
    ip_unique: bool = True
    pools: tuple = ()


_lock = threading.Lock()
#: {server key: (monotonic time, ConfigPart6 or the StoreUnavailable that was the answer)}. `tests/test_cache_resets.py` knows it.
_config_cache: dict = {}


def drop6() -> None:
    """Forget what was read of kea-dhcp6's configuration: the next read asks it. After every write of an IPv6 reservation."""
    with _lock:
        _config_cache.clear()


def _unanswered(reply, server) -> None:
    """Raise for a reply that is no answer of kea-dhcp6's: nothing came, or Jen made the reply up itself because kea-dhcp6 has no address
    here (its own sentence is shown)."""
    if reply.get("transport"):
        raise StoreUnavailable(NO_ANSWER.format(server=_name(server), text=str(reply.get("text") or "no answer")))
    if reply.get("said_by_jen"):
        raise StoreUnavailable(str(reply.get("text") or NO_SERVER))


def _ask_config(server: dict) -> ConfigPart6:
    from jen.services import kea as _kea
    from jen.services.kea_store import facts

    reply = _kea.kea_command("config-get", "dhcp6", server=server)
    _unanswered(reply, server)
    arguments = reply.get("arguments")
    dhcp6 = arguments.get("Dhcp6") if isinstance(arguments, dict) else None
    if reply.get("result") != 0 or not isinstance(dhcp6, dict):
        logger.error(f"kea-dhcp6 gave no configuration: result {reply.get('result')!r}: {str(reply.get('text'))[:300]}")
        raise StoreUnavailable(NO_CONFIG.format(server=_name(server)))
    found = facts.detect(dhcp6)
    # nothing else of the reply is kept: its database sections carry a password
    return ConfigPart6(
        tuple(rows_of_config6(dhcp6)),
        bool(found and found.hosts),
        dhcp6.get("ip-reservations-unique") is not False,
        pools_of_config6(dhcp6),
    )


def config_part6(fresh: bool = False, whole: bool = False) -> ConfigPart6:
    """`ConfigPart6` of the active server, at most `CONFIG_TTL` seconds old (`fresh`: asked now). A kea-dhcp6 that did not answer is
    remembered for as long. `whole`: a reading that was kept is never the answer (an export, a write's check); a kept REFUSAL still
    answers. Raises `StoreUnavailable`. The rules are `host_set.config_part`'s."""
    server = _server()
    key = _server_key(server)
    now = time.monotonic()
    with _lock:
        held = _config_cache.get(key)
    if whole and held is not None and not isinstance(held[1], StoreUnavailable):
        held = None
    if held is None or fresh or now - held[0] > CONFIG_TTL:
        try:
            answer = _ask_config(server)
        except StoreUnavailable as error:
            answer = error
        held = (time.monotonic(), answer)  # stamped when the answer ARRIVED
        with _lock:
            _config_cache[key] = held
    if isinstance(held[1], StoreUnavailable):
        raise StoreUnavailable(held[1].sentence)
    return held[1]


def database_hosts_from_kea6() -> list:
    """Every reservation of kea-dhcp6's hosts database, asked of kea-dhcp6 itself, in its own order, as the objects
    `reservation-get-page` returned: the one place that command is sent to dhcp6, with the one limit. Kea pages through its sources in
    turn (source 0 is its configuration file, 1 and up its hosts databases) and each reply's `next.source-index` says which source the
    page came from. The walk STARTS at the first database (`from` 0, `source-index` 1: measured on kea-dhcp6 3.0.5, 3.2.1 and 3.3.4,
    `pass/q277/k/FACTS6.md` K1.1b), because the file's reservations are read from `config-get` and `operation-target` does not narrow
    this command (K1.1: it is ignored, so it is not sent). A page of source 0 is left out all the same, and a page that holds
    reservations and does not say its source is an answer Jen cannot read. With no hosts database that cursor answers result 3, as an
    empty database does: the caller has read in `config-get` that kea-dhcp6 names one."""
    from jen.services import kea as _kea

    server = _server()
    command = "reservation-get-page"
    arguments = {"limit": HOST_PAGE_LIMIT, "from": 0, "source-index": 1}
    out = []
    for _ in range(MAX_PAGES):
        reply = _kea.kea_command(command, "dhcp6", dict(arguments), server=server)
        result = reply.get("result")
        _unanswered(reply, server)
        if result == 2:
            raise StoreUnavailable(NO_HOOK.format(server=_name(server)))
        if result == 3:
            return out
        found = reply.get("arguments")
        if result != 0 or isinstance(result, bool):
            logger.error(f"kea-dhcp6 refused {command}: result {result!r}: {str(reply.get('text'))[:300]}")
            raise StoreUnavailable(REFUSED.format(server=_name(server), command=command))
        hosts = found.get("hosts") if isinstance(found, dict) else None
        if not isinstance(hosts, list):
            logger.error(f"kea-dhcp6's answer to {command} has no list of hosts")
            raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command))
        following = found.get("next")
        if not hosts:
            return out
        source = following.get("source-index") if isinstance(following, dict) else None
        if isinstance(source, bool) or not isinstance(source, int) or "from" not in following:
            logger.error(f"a page of kea-dhcp6's answer to {command} does not say which source it came from")
            raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command))
        if source >= 1:
            out.extend(hosts)
        arguments = {**arguments, "from": following["from"], "source-index": source}
    logger.error(f"kea-dhcp6 holds more reservations than Jen reads ({MAX_PAGES * HOST_PAGE_LIMIT})")
    raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command))


# ── the set ──────────────────────────────────────────────────────────────────


def mark_shadowed(database_rows: list, config_rows) -> None:
    in_config = {row["key"] for row in config_rows if row["key"]}
    for row in database_rows:
        row["shadowed"] = bool(row["key"]) and row["key"] in in_config


def copy_row(row: dict) -> dict:
    """A row a caller may add to: its own dict and its own list of entries."""
    return {**row, "reservations": [dict(entry) for entry in row["reservations"]]}


def read6(table_db=None, fresh: bool = False, whole: bool = False) -> tuple:
    """Every IPv6 reservation as kea-dhcp6 is asked for them: database rows first, then the configuration file's. `table_db` is the
    holder's connection on an install whose `[kea6_db]` holds the reservations (its tables are read whole); without it the database
    rows are asked of kea-dhcp6, when it names a hosts database. Each row is a new dict."""
    part = config_part6(fresh=fresh, whole=whole)
    if table_db is not None:
        database_rows = rows_of_table6(table_db)
    elif part.has_database:
        database_rows = rows_of_kea6(database_hosts_from_kea6())
    else:
        database_rows = []
    config_rows = [copy_row(row) for row in part.rows]
    mark_shadowed(database_rows, config_rows)
    return tuple(database_rows + config_rows)


def by_key(rows, key):
    """The reservation a key names: the configuration file's when both stores have it (the one Kea uses), or None."""
    found = [row for row in rows if key and row["key"] == key]
    if not found:
        return None
    return next((row for row in found if row["source"] == CONFIG), found[0])


# ── what both engines do with the rows ───────────────────────────────────────


def matches(row: dict, needle: str) -> bool:
    """THE search predicate of an IPv6 reservation: a case-insensitive part of its hostname, of its identifier's hex (a typed colon is
    ignored), or of any of its addresses or prefixes in the compressed or the expanded spelling."""
    text = (needle or "").strip().lower()
    if not text:
        return False
    bare = text.replace(":", "")
    return (
        text in (row.get("hostname") or "").lower()
        or (bool(bare) and bare in (row.get("duid_hex") or "").lower())
        or any(
            text in spelling
            for entry in row.get("reservations", [])
            for spelling in _lease6.spellings(entry.get("address"))
        )
    )


def _first_number(row) -> int:
    for entry in row["reservations"]:
        try:
            return int(ipaddress.IPv6Address(entry["address"]))
        except (TypeError, ValueError):
            continue
    return 1 << 128  # a reservation of no address sorts after every address


SORT_KEYS = {
    "hostname": lambda row: (not row["hostname"], row["hostname"].upper()),
    "identifier": lambda row: (row["id_type"] if isinstance(row["id_type"], int) else 99, row["identifier_hex"]),
    "address": _first_number,
    "subnet": lambda row: row["subnet_id"] if isinstance(row["subnet_id"], int) else -1,
}


def sort_rows(rows, sort: str, desc: bool) -> list:
    """The rows in the list's order: by `sort` (a key of SORT_KEYS), rows of one key by subnet, identifier type and identifier, in both
    directions."""
    out = sorted(rows, key=lambda row: (SORT_KEYS["subnet"](row), SORT_KEYS["identifier"](row)))
    out.sort(key=SORT_KEYS[sort], reverse=bool(desc))
    return out


def counts(rows) -> list:
    """`{"subnet_id", "rtype", "cnt"}` per subnet and type (0 an address entry, 2 a prefix entry), as the table's own count gave them. A
    shadowed database row is not counted: Kea uses the file's."""
    found: dict = {}
    for row in rows:
        if row["shadowed"]:
            continue
        for entry in row["reservations"]:
            pair = (row["subnet_id"], entry["type"])
            found[pair] = found.get(pair, 0) + 1
    return [{"subnet_id": subnet_id, "rtype": kind, "cnt": count} for (subnet_id, kind), count in sorted(found.items())]


class Taken6Index:
    """(Q278) The rows an IPv6 reservation may not collide with, indexed by `(subnet, client)` and by `(subnet, address or prefix)`, so that one
    question is asked in the time of its own answer and a file of N rows is checked in N such questions (the check of each row against every
    row before it was N squared: 20,000 rows took over a minute). `add` takes the row of a reservation the caller is about to make, so that the
    next row of a file is checked against it. A row is anything with `subnet_id`, `key`, `id_name`, `identifier_hex`, `addresses`, `prefixes`."""

    def __init__(self, rows=()):
        self._clients: dict = {}
        self._items: dict = {}
        self._next = 0
        for row in rows:
            self.add(row)

    def add(self, row) -> None:
        sequence, self._next = self._next, self._next + 1
        subnet_id = row["subnet_id"]
        self._clients.setdefault((subnet_id, row["id_name"], row["identifier_hex"]), []).append(row["key"])
        for position, item in enumerate(tuple(row["addresses"]) + tuple(row["prefixes"])):
            self._items.setdefault((subnet_id, item), []).append(((sequence, position), row["key"]))

    def taken(self, subnet_id, id_name, identifier_hex, addresses, prefixes, ip_unique=True, except_key=None) -> tuple:
        """What `taken6` answers, over the rows added."""
        client = any(
            not (except_key and key == except_key)
            for key in self._clients.get((subnet_id, id_name, str(identifier_hex).upper()), ())
        )
        found = []
        if ip_unique:
            for item in set(addresses) | set(prefixes):
                places = [
                    place
                    for place, key in self._items.get((subnet_id, item), ())
                    if not (except_key and key == except_key)
                ]
                if places:
                    found.append((min(places), item))
        return client, [item for _place, item in sorted(found)]


def taken6(rows, subnet_id, id_name, identifier_hex, addresses, prefixes, ip_unique=True, except_key=None) -> tuple:
    """`(client taken, [each address or prefix another reservation of that subnet holds])` over `rows`, leaving out the reservation
    `except_key` names (the one being edited). An address or prefix is never "taken" where kea-dhcp6's `ip-reservations-unique` is
    false: Kea accepts a second client at it there, and so does Jen. (Q278) One question over the rows is one pass over them
    (`Taken6Index` for a caller that asks many)."""
    return Taken6Index(rows).taken(subnet_id, id_name, identifier_hex, addresses, prefixes, ip_unique, except_key)

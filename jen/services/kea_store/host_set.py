"""
jen/services/kea_store/host_set.py
──────────────────────────────────
Q268 (7.3.0-beta.4) - every reservation Kea has, as rows of ONE shape, wherever Kea keeps it.

Kea reads reservations from two places at once: its configuration file (`Dhcp4.reservations` and each subnet's `reservations`) and a hosts
database, when it has one. Until this release Jen read the second only, and only from MySQL. This module reads all of them:

  - `rows_of_config(dhcp4)`      the configuration file's reservations, from a `config-get` reply. Pure.
  - `rows_of_kea(hosts)`         a hosts database's reservations as Kea itself gives them (`reservation-get-page`). Pure.
  - `rows_of_table(db)`          the `hosts` table read whole through the door's own statements (a MySQL install that ALSO has reservations
                                 in the configuration file)
  - `config_part()`              the first of these for the active server, kept ten seconds, with whether Kea names a hosts database
  - `read(db)`                   `HostSet`: what `host_rows.HostRows` answers its statements from

A row has every column a statement of `sql_engine.Statements` gives for a reservation, with the names those statements give them, so a
caller of the door cannot tell which store answered:

  host_id (the table's row id; None for a row that is not from the table), ip (dotted; "0.0.0.0" for a reservation of no address, as the
  table gives it), ipv4_address (the same as a number), hostname, mac_hex (the WHOLE identifier as hex in capitals, whatever its type),
  id_type (0 to 4, the order of `model.IDENTIFIER_TYPES`), subnet_id (0 is Kea's global reservations; None is an IPv6-only row of the table),
  source ("database" or "config"), key (`model.reservation_key`, None for an identifier that has none), dns_override (the reservation's own
  domain-name-servers option, "" for none), options (each `{code, formatted_value, value_hex}`), classes (comma-separated),
  raw (Kea's own reservation, for a row Kea gave; None for a row of the table), shadowed (a database row whose client the configuration
  file also reserves in that subnet: Kea uses the file's)

A read that could not be made raises `StoreUnavailable` with a sentence a page may show (KEASTORE-017). It is never an empty answer.

Only `jen.services.kea_store` calls this module. `reservation-get-page` is sent from here and from nowhere else.
"""

import ipaddress
import logging
import threading
import time
from dataclasses import dataclass

from jen.services.kea_store.model import IDENTIFIER_TYPES, StoreUnavailable, reservation_key

logger = logging.getLogger(__name__)

CONFIG = "config"
DATABASE = "database"

HOOK = "libdhcp_host_cmds.so"

#: How long Kea's own configuration is kept before it is asked for again.
CONFIG_TTL = 10.0
#: The one `limit` Jen sends with `reservation-get-page`, and the most pages one reading takes (a million reservations).
HOST_PAGE_LIMIT = 1000
MAX_PAGES = 1000

NO_SERVER = "No Kea server is configured, so Jen cannot ask Kea for its reservations."
NO_ANSWER = "Kea ({server}) did not answer when Jen asked it for its reservations: {text}"
NO_CONFIG = "Kea ({server}) did not give its configuration, so Jen cannot read the reservations in it. The details are in Jen's log."
NO_HOOK = (
    "Kea's reservation commands are not loaded on {server}: Kea keeps reservations in a database that Jen reads through Kea, and that "
    "needs the " + HOOK + " hook library in Kea's configuration."
)
REFUSED = (
    "Kea ({server}) refused the command Jen reads its reservations with ({command}). The details are in Jen's log."
)
NOT_READABLE = (
    "Kea ({server}) answered {command} with something Jen cannot read as reservations. The details are in Jen's log."
)


# ── one reservation as a row ─────────────────────────────────────────────────


def _hex_of(value) -> str | None:
    """A reservation's identifier as hex in capitals: `kea_config_edit.reservation_identifier_hex`, the one reading (Q270: the way Kea reads it, so
    `1:2:3:4:5:6` is `010203040506` and `abc` is `0ABC`). None for anything that is no identifier."""
    from jen.services import kea_config_edit

    return kea_config_edit.reservation_identifier_hex(value)


def _is_dns(option) -> bool:
    """(Q291, RT) Option 6 of dhcp4: a vendor's sub-option 6, or one named like it, is another option and an edit keeps it."""
    from jen.services import dhcp_options

    return dhcp_options.is_option(option, 6)


def _dns_entries(options) -> list:
    """(Q291, A5-4) Every option 6 of dhcp4 of a reservation, the ones for named classes too, as `reservation_dns_entries` gives them: `formatted_value`
    and `client_classes` (a list here, the table's text there; `dhcp_options.only_for` reads both)."""
    from jen.services import dhcp_options

    out = []
    for option in options or []:
        if isinstance(option, dict) and _is_dns({k: v for k, v in option.items() if k not in _CLASS_KEYS}):
            value = option["formatted_value"] if "formatted_value" in option else option.get("data")
            out.append({"formatted_value": value, "client_classes": dhcp_options.only_for(option)})
    return out


#: what names the classes an option entry is for, in a configuration and in the table
_CLASS_KEYS = ("client-classes", "client_classes")


def _options_of(raw) -> list:
    from jen.services import dhcp_options

    out = []
    for option in raw.get("option-data") or []:
        if not isinstance(option, dict):
            continue
        code = option.get("code")
        if code is None and _is_dns(option):
            code = 6
        data = option.get("data")
        hexed = option.get("csv-format") is False
        out.append(
            {
                "code": code,
                "formatted_value": None if hexed else data,
                "value_hex": (str(data).replace(":", "").replace(" ", "").upper() if data else "") if hexed else None,
                **dhcp_options.other_space(option),
            }
        )
    return out


def row_of(raw, subnet_id, source) -> dict | None:
    """One reservation Kea gave (`raw`, from `config-get` or a reservation command) as a row, or None for something that is not an IPv4
    reservation Jen can show: not a dict, or no identifier of a type Kea has. A reservation whose identifier Jen cannot read as bytes is a
    row with no key: it is listed and counted, and cannot be edited."""
    if not isinstance(raw, dict):
        return None
    id_type = next((index for index, name in enumerate(IDENTIFIER_TYPES) if name in raw), None)
    if id_type is None:
        return None
    hexed = _hex_of(raw.get(IDENTIFIER_TYPES[id_type]))
    try:
        subnet = int(raw.get("subnet-id", subnet_id))
    except (TypeError, ValueError):
        return None
    number = 0
    if raw.get("ip-address"):
        try:
            number = int(ipaddress.IPv4Address(str(raw["ip-address"])))
        except ValueError:
            return None  # not an IPv4 address: Kea would not have loaded it as an IPv4 reservation
    key = None
    if hexed:
        try:
            key = reservation_key(subnet, IDENTIFIER_TYPES[id_type], hexed.lower())
        except ValueError:
            key = None
    dns = next((option.get("data") for option in raw.get("option-data") or [] if _is_dns(option)), None)
    classes = raw.get("client-classes")
    return {
        "host_id": None,
        "ip": str(ipaddress.IPv4Address(number)),
        "ipv4_address": number,
        "hostname": str(raw.get("hostname") or ""),
        "mac_hex": hexed or "",
        "id_type": id_type,
        "subnet_id": subnet,
        "source": source,
        "key": key,
        "dns_override": str(dns or ""),
        "dns_entries": _dns_entries(raw.get("option-data")),
        "options": _options_of(raw),
        "classes": ",".join(str(name) for name in classes) if isinstance(classes, list) else "",
        "raw": raw,
        "shadowed": False,
    }


def rows_of_config(dhcp4) -> list:
    """The reservations of Kea's configuration: its global `reservations` (subnet 0), then every subnet's, in a shared network or not,
    in the configuration's own order."""
    from jen.services import kea_config_view as _view

    if not isinstance(dhcp4, dict):
        return []
    out = []
    lists = [(0, dhcp4.get("reservations"))]
    lists += [(subnet.get("id"), subnet.get("reservations")) for subnet, _shared in _view.iter_subnet4(dhcp4)]
    for subnet_id, found in lists:
        if not isinstance(found, list) or isinstance(subnet_id, bool) or not isinstance(subnet_id, int):
            continue
        for raw in found:
            # a reservation in the file carries no subnet-id of its own: it is its subnet's
            row = row_of(
                {k: v for k, v in raw.items() if k != "subnet-id"} if isinstance(raw, dict) else raw, subnet_id, CONFIG
            )
            if row is not None:
                out.append(row)
    return out


def rows_of_kea(hosts) -> list:
    """The reservations of a reply of `reservation-get-page`, as rows of a hosts database."""
    out = []
    for raw in hosts:
        row = row_of(raw, raw.get("subnet-id") if isinstance(raw, dict) else None, DATABASE)
        if row is not None:
            out.append(row)
    return out


def rows_of_table(db) -> list:
    """Every row of the `hosts` table, with its options, through the door's own statements on the holder's connection (`db`)."""
    from jen.services import dhcp_options

    db.hosts_whole()
    hosts = list(db.fetchall())
    db.host_options_whole()
    options: dict = {}
    for option in db.fetchall():
        options.setdefault(option["host_id"], []).append(option)
    out = []
    for host in hosts:
        mine = options.get(host["host_id"], [])
        hexed = host["mac_hex"] or ""
        subnet_id = host["subnet_id"]
        key = None
        if hexed and subnet_id is not None and host["id_type"] in range(len(IDENTIFIER_TYPES)):
            try:
                key = reservation_key(int(subnet_id), IDENTIFIER_TYPES[host["id_type"]], hexed.lower())
            except ValueError:
                key = None
        dns = next((option["formatted_value"] for option in mine if _is_dns(option)), None)
        out.append(
            {
                "host_id": host["host_id"],
                "ip": host["ip"],
                "ipv4_address": host["ipv4_address"],
                "hostname": host["hostname"],
                "mac_hex": hexed,
                "id_type": host["id_type"],
                "subnet_id": subnet_id,
                "source": DATABASE,
                "key": key,
                "dns_override": str(dns or ""),
                "dns_entries": _dns_entries(mine),
                "options": [
                    {
                        "code": o["code"],
                        "formatted_value": o["formatted_value"],
                        "value_hex": o["value_hex"],
                        **dhcp_options.other_space(o),
                    }
                    for o in mine
                ],
                "classes": host["classes"],
                "raw": None,
                "shadowed": False,
            }
        )
    return out


# ── asking Kea ───────────────────────────────────────────────────────────────


def _server() -> dict:
    from jen.services import kea as _kea

    server = _kea.get_active_kea_server()
    if not server:
        raise StoreUnavailable(NO_SERVER)
    return server


def unanswering() -> str | None:
    """(Q275, BW7) The store's sentence when the server this store reads from does not answer a `version-get` now, else None. No server
    configured: None. The one asking `kea_store.refuse_if_kea_stopped()` makes after a read; it asks for Kea's liveness, not its configuration."""
    from jen import extensions
    from jen.services import kea as _kea

    if not extensions.KEA_SERVERS:
        return None
    server = _server()
    reply = _kea.kea_command("version-get", server=server, timeout=_kea._PROBE_TIMEOUT_S)
    if reply.get("result") == 0:
        return None
    return NO_ANSWER.format(server=_name(server), text=str(reply.get("text") or "it did not answer a version-get"))


def _name(server: dict) -> str:
    return str(server.get("name") or "the Kea server")


@dataclass(frozen=True)
class ConfigPart:
    """What Kea's running configuration says about reservations: the ones it holds (`rows`), and whether it names a hosts database
    (`has_database`: a new reservation then goes there, and Kea is asked for that database's reservations)."""

    rows: tuple
    has_database: bool
    #: Kea's `ip-reservations-unique` (its default is true): False only when the running configuration says `false`, which lets two clients of
    #: one subnet be reserved the same address
    ip_unique: bool = True


_lock = threading.Lock()
#: {server key: (monotonic time, ConfigPart or the StoreUnavailable that was the answer)}. `tests/test_cache_resets.py` knows it.
_config_cache: dict = {}


def drop() -> None:
    """Forget what was read of Kea's configuration: the next read asks Kea. After every write of a reservation."""
    with _lock:
        _config_cache.clear()


def _server_key(server: dict):
    return server.get("id") if server.get("id") is not None else _name(server)


def _ask_config(server: dict) -> ConfigPart:
    from jen.services import kea as _kea
    from jen.services.kea_store import facts

    reply = _kea.kea_command("config-get", "dhcp4", server=server)
    if reply.get("transport"):
        raise StoreUnavailable(NO_ANSWER.format(server=_name(server), text=str(reply.get("text") or "no answer")))
    arguments = reply.get("arguments")
    dhcp4 = arguments.get("Dhcp4") if isinstance(arguments, dict) else None
    if reply.get("result") != 0 or not isinstance(dhcp4, dict):
        logger.error(f"Kea gave no configuration: result {reply.get('result')!r}: {str(reply.get('text'))[:300]}")
        raise StoreUnavailable(NO_CONFIG.format(server=_name(server)))
    found = facts.detect(dhcp4)
    # nothing else of the reply is kept: its database sections carry a password
    return ConfigPart(
        tuple(rows_of_config(dhcp4)), bool(found and found.hosts), dhcp4.get("ip-reservations-unique") is not False
    )


def config_part(fresh: bool = False, whole: bool = False) -> ConfigPart:
    """`ConfigPart` of the active server, at most `CONFIG_TTL` seconds old (`fresh`: asked now). A Kea that did not answer is remembered
    for as long, so a page does not wait for it once per statement. Raises `StoreUnavailable`.

    (Q274, BV13 of the pass on v7.3.1) `whole`: for an answer that leaves Jen as every reservation Kea has (an export, a reconcile, what a
    plugin is told). A reading that was kept is never the answer there: Kea is asked now, so the file's half is of the same moment as the
    database's half, which is always read now. A reservation moved from Kea's database into its file by hand was missing from both halves for
    up to `CONFIG_TTL` seconds, and DNS sync removed its record with Kea running. A kept REFUSAL still answers (it refuses, and a Kea that
    is stopped is not waited for once per caller)."""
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
        # (Q269, BR2) stamped when the answer ARRIVED: a Kea that took the whole wait to say nothing was stored already `CONFIG_TTL` old,
        # so the next statement of the same page waited for it again
        held = (time.monotonic(), answer)
        with _lock:
            _config_cache[key] = held
    if isinstance(held[1], StoreUnavailable):
        raise StoreUnavailable(held[1].sentence)
    return held[1]


def server_version(server: dict) -> str:
    """(Q269, R37) The version line `version-get` gives for `server` ("" when it did not answer): what an export says of the Kea it asked."""
    from jen.services import kea as _kea

    return _kea.probe_kea_health(server).get("version") or ""


def database_rows_from_kea() -> list:
    """Every reservation of Kea's hosts database as rows (`rows_of_kea`), in Kea's own order. See `database_hosts_from_kea`."""
    return rows_of_kea(database_hosts_from_kea())


def database_hosts_from_kea() -> list:
    """(Q269, R37) Every reservation of Kea's hosts database, asked of Kea itself, in Kea's own order, as the objects `reservation-get-page`
    returned: the one place `reservation-get-page` is sent, with the one limit. The export of such a database is these objects, unread.

    Kea pages through its sources in turn: source 0 is its configuration file, 1 and up are its hosts databases, and each reply's
    `next.source-index` says which source that page came from. kea-dhcp4 3.0.5 does this whatever `operation-target` is named
    (measured with and without a hosts database: `docs/ARCHITECTURE.md` section 3.19), and Kea's own reference does not list that
    argument for this command, so (Q270) it is not sent: a page of source 0 is left out here (the file's reservations are read from
    `config-get`), and a page that holds reservations and does not say its source is an answer Jen cannot read. The caller has read
    that Kea names a hosts database."""
    from jen.services import kea as _kea

    server = _server()
    command = "reservation-get-page"
    arguments = {"limit": HOST_PAGE_LIMIT}
    out = []
    for _ in range(MAX_PAGES):
        reply = _kea.kea_command(command, "dhcp4", dict(arguments), server=server)
        result = reply.get("result")
        if reply.get("transport"):
            raise StoreUnavailable(NO_ANSWER.format(server=_name(server), text=str(reply.get("text") or "no answer")))
        if result == 2:
            raise StoreUnavailable(NO_HOOK.format(server=_name(server)))
        if result == 3:
            return out
        found = reply.get("arguments")
        if result != 0 or isinstance(result, bool):
            logger.error(f"Kea refused {command}: result {result!r}: {str(reply.get('text'))[:300]}")
            raise StoreUnavailable(REFUSED.format(server=_name(server), command=command))
        hosts = found.get("hosts") if isinstance(found, dict) else None
        if not isinstance(hosts, list):
            logger.error(f"Kea's answer to {command} has no list of hosts")
            raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command))
        following = found.get("next")
        if not hosts:
            return out
        source = following.get("source-index") if isinstance(following, dict) else None
        if isinstance(source, bool) or not isinstance(source, int) or "from" not in following:
            logger.error(f"a page of Kea's answer to {command} does not say which source it came from")
            raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command))
        if source >= 1:
            out.extend(hosts)
        arguments = {**arguments, "from": following["from"], "source-index": source}
    logger.error(f"Kea holds more reservations than Jen reads ({MAX_PAGES * HOST_PAGE_LIMIT})")
    raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command))


# ── the set ──────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class HostSet:
    rows: tuple

    def by_key(self, key):
        """The reservation a key names: the configuration file's when both stores have it (the one Kea uses), or None."""
        found = [row for row in self.rows if row["key"] == key and key]
        if not found:
            return None
        return next((row for row in found if row["source"] == CONFIG), found[0])


def _mark_shadowed(database_rows: list, config_rows) -> None:
    in_config = {row["key"] for row in config_rows if row["key"]}
    for row in database_rows:
        row["shadowed"] = bool(row["key"]) and row["key"] in in_config


def read(table_db=None, fresh: bool = False) -> HostSet:
    """Every reservation, database rows first and then the configuration file's. `table_db` is the holder's connection on an install
    whose `[kea_db]` holds Kea's reservations: its `hosts` table is read whole. Without it the database rows are asked of Kea, when
    Kea names a hosts database. Each row is a new dict: a caller may add to its own copy."""
    part = config_part(fresh=fresh)
    if table_db is not None:
        database_rows = rows_of_table(table_db)
    elif part.has_database:
        database_rows = database_rows_from_kea()
    else:
        database_rows = []
    config_rows = [dict(row) for row in part.rows]
    _mark_shadowed(database_rows, config_rows)
    return HostSet(tuple(database_rows + config_rows))

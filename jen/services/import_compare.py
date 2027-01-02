"""(Q288, LJ; Q290) What an import changes on each server, compared object by object, and what a subnet the file brings inherits. Pure: no I/O.

An import is written to every server that takes changes, so the servers have to END with the same import, not only be given the same reservations and
new subnets. This module splits a configuration into the objects an import can touch (client classes, global options, option definitions, shared
networks, subnets wherever they stand, any other setting it changed), and compares each one across every pair of servers: what any server's candidate
changed, and everything the file would write onto an empty configuration (a class or an option a server "already has, kept as it is" is in the file
and is not in that server's change).

(Q290) Three more things a client of an imported subnet meets are compared, whether or not the object that holds them is written: each setting Kea
hands down to a subnet, by its value in force there (`INHERITED4`, `INHERITED6`); the options it is given from the global level, the shared network
and the subnet; and the order of the client classes the file brings. A setting the file does not bring, and
that no imported subnet inherits, is not compared.

(Q291, RL, RM, RN) Each configuration is first read as Kea reads it (`_as_kea_reads`): an option written by name is the option of that code
(`dhcp_options.option_code`, Kea's whole table of standard names and the configuration's own definitions), its value is the bytes Kea sends
(`_wire`: text and the same bytes as hex are one value), Kea's older DDNS key is the one a file parser makes of it, and a class test is compared
without its blanks. And the check is whole against Kea's own list of settings: every key Kea's grammar takes is in `COMPARED` or in `NOT_COMPARED`
(`tests/test_q291_i_tables.py` builds its cases from Kea's list). Compared whether or not the file brings them: every client class and their order,
every option definition (used or not: it also decides which of a client's packets Kea takes), every subnet of a shared network the import writes
into or an imported subnet stands in, and the server-wide settings of `COMPARED`.
"""

import copy
import ipaddress
import itertools
import json
import re

from jen.services import dhcp_options as _opts
from jen.services import kea_api_config as _api
from jen.services import kea_config_edit as _edit
from jen.services import kea_config_view as _view
from jen.services import kea_names as _keys
from jen.services import text as _text
from jen.services.secret_keys import without_credentials

_SECTION = {"dhcp4": ("Dhcp4", "subnet4"), "dhcp6": ("Dhcp6", "subnet6")}
_EMPTY = ([], {}, "", None)
# (Q289, NK) a key one side does not have; (Q290) a value nobody can say, and a setting that has no value anywhere
_ABSENT = object()
_UNKNOWN = object()
_UNSET = object()
# (Q289, NK) a boot field written as "" is not set, and is inherited: `config-get` drops it at a network and a subnet, while it keeps an empty DDNS or
# host-name setting, which turns the one above off (asked of real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4)
# a pool's "" that turns off what its subnet gives it (`_pool_blanks`)
_OFF = "\x00off"
_UNSET_WHEN_EMPTY = ("next-server", "server-hostname", "boot-file-name")
# (Q289, NK) Kea's older names of the class attachments, which a file of 3.0 or 3.2 may hold while `config-get` answers the new ones
_CLASS_NAMES = (_keys.GUARD, _keys.ADDITIONAL, _keys.ONLY)

# (Q290, PG, PH, PJ) The settings Kea hands down from the global level through a shared network to a subnet. Every key was measured on real kea-dhcp4
# and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4; a key is added here only with such a measurement.
# `config-get` writes the global value into every shared network and subnet:
_WRITTEN_BELOW = (
    "valid-lifetime",
    "min-valid-lifetime",
    "max-valid-lifetime",
    "renew-timer",
    "rebind-timer",
    "t1-percent",
    "t2-percent",
    "calculate-tee-times",
    "cache-threshold",
    "cache-max-age",
    "store-extended-info",
    "allocator",
    # (Q291) kea 3.2 and 3.3 only, written below like the others (real kea-dhcp4 and kea-dhcp6 3.2.1 and 3.3.4)
    "adaptive-lease-time-threshold",
)
# not written below, and seen in the DDNS request Kea sends for a client of the subnet, from the global level and from the network, a subnet's own
# value overriding both:
_DDNS = (
    "ddns-send-updates",
    "ddns-override-no-update",
    "ddns-override-client-update",
    "ddns-replace-client-name",
    "ddns-generated-prefix",
    "ddns-qualifying-suffix",
    "ddns-update-on-renew",
    "ddns-conflict-resolution-mode",
    "ddns-ttl",
    "ddns-ttl-percent",
    "ddns-ttl-min",
    "ddns-ttl-max",
    # (Q291) kea 3.3 only: taken at the four levels the others are and not written below (real kea-dhcp4 and kea-dhcp6 3.3.4). What it does to the
    # request D2 gets was not measured; it is compared by its value in force as its family is
    "ddns-reverse-zone",
)
# the same, seen in the name the lease gets:
_HOST_NAMES = ("hostname-char-set", "hostname-char-replacement")
# the same, seen in the address a client with a reservation gets:
_RESERVATION_MODES = ("reservations-global", "reservations-in-subnet", "reservations-out-of-pool")
# DHCPv4, the same, seen in `siaddr`, `sname`, `file`, the lease a client identifier gets and the answer to an address of another network:
_BOOT = ("next-server", "server-hostname", "boot-file-name", "match-client-id", "authoritative")
# `offer-lifetime` is written below like the lifetimes. DHCPv6's preferred lifetimes and `pd-allocator` too; `rapid-commit` is set at a shared network
# or a subnet only (Kea refuses it at the global level) and reaches a subnet of the network.
# (Q291, RN) `relay` is set at a shared network or a subnet only, and Kea writes a network's into each of its subnets that has none of its own
# (`config-get` of real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4), so a file that says it once at the network and Kea's own writing of that
# file are one configuration: it is judged by its value in force at each subnet.
_NETWORK_DOWN = ("relay",)
INHERITED4 = _WRITTEN_BELOW + ("offer-lifetime",) + _DDNS + _HOST_NAMES + _RESERVATION_MODES + _BOOT + _NETWORK_DOWN
INHERITED6 = (
    _WRITTEN_BELOW
    + ("preferred-lifetime", "min-preferred-lifetime", "max-preferred-lifetime", "pd-allocator", "rapid-commit")
    + _DDNS
    + _HOST_NAMES
    + _RESERVATION_MODES
    + _NETWORK_DOWN
)
_INHERITED = {"dhcp4": INHERITED4, "dhcp6": INHERITED6}
_LEVELS = {"global": "the global level", "network": "the shared network", "subnet": "the subnet"}
# Kea's older DDNS key, which its FILE parser still reads on 3.0.5, 3.2.1 and 3.3.4 (both daemons) and turns into the new one: true is
# `check-with-dhcid`, false `no-check-with-dhcid`. `config-set` refuses it, so only a file can hold it; a file with both keys in one map loads only where the
# older one is written last, and that one counts (`kea_names`).
_OLD_DDNS = _keys.OLDER[_keys.CONFLICT_MODE]

# ── (Q291, RM, D-I5) every key of Kea's configuration, in exactly one of two tables ───────────────────────────────────────
#
# Kea's own list is its grammar (`dhcp4_parser.yy`, `dhcp6_parser.yy` at 3.0.5, 3.2.1 and 3.3.4: `tests/vectors/q291_kea_keys.json`) and the
# defaults its daemons write out (`jen/data/kea_defaults*.json`). `tests/test_q291_i_tables.py` fails for a key of that list that is in neither
# table or in both, and gives each COMPARED key another value on one server alone.
OBJECT = "object"  # part of the object it stands in: a difference is named by that object
IN_FORCE = "in force"  # by its value in force at each compared subnet and shared network, wherever it is written
SERVER_WIDE = "server-wide"  # compared whether or not the import touches it
ENTRIES = "entries"  # a list whose entries are objects of their own
IDENTITY = "identity"  # says which object this is

_G_IN_FORCE = dict.fromkeys(
    (
        *_WRITTEN_BELOW,
        "offer-lifetime",
        "preferred-lifetime",
        "min-preferred-lifetime",
        "max-preferred-lifetime",
        "pd-allocator",
    ),
    IN_FORCE,
)
_G_IN_FORCE.update(dict.fromkeys((*_DDNS, _OLD_DDNS, *_HOST_NAMES, *_RESERVATION_MODES, *_BOOT), IN_FORCE))
_BELOW_OBJECT = dict.fromkeys(
    (
        "option-data",
        "client-classes",
        "evaluate-additional-classes",
        "client-class",
        "require-client-classes",
        "user-context",
    ),
    OBJECT,
)
COMPARED = {
    "global": {
        **_G_IN_FORCE,
        # every client class and their order; every option a client of a compared subnet is given; every option definition;
        # each shared network the import writes into or an imported subnet stands in, with every subnet of it; each subnet the
        # file brings
        "client-classes": ENTRIES,
        "option-data": ENTRIES,
        "option-def": ENTRIES,
        "shared-networks": ENTRIES,
        "subnet4": ENTRIES,
        "subnet6": ENTRIES,
        # what a client is answered with, whatever subnet it is in
        "host-reservation-identifiers": SERVER_WIDE,
        "early-global-reservations-lookup": SERVER_WIDE,
        "reservations-lookup-first": SERVER_WIDE,
        "ip-reservations-unique": SERVER_WIDE,
        "echo-client-id": SERVER_WIDE,
        "stash-agent-options": SERVER_WIDE,
        "compatibility": SERVER_WIDE,
        "decline-probation-period": SERVER_WIDE,
        "mac-sources": SERVER_WIDE,
        "relay-supplied-options": SERVER_WIDE,
        "allow-address-registration": SERVER_WIDE,
        # whether names are sent to D2 at all (`enable-updates`); the rest of the block is in NOT_COMPARED's words
        "dhcp-ddns": SERVER_WIDE,
        # the reservations of the global level, where a compared subnet has `reservations-global` in force or a server has
        # `early-global-reservations-lookup` on (`_compared`)
        "reservations": SERVER_WIDE,
    },
    "shared-network": {
        "name": IDENTITY,
        "subnet4": ENTRIES,
        "subnet6": ENTRIES,
        **_BELOW_OBJECT,
        "interface-id": OBJECT,
        **dict.fromkeys((*INHERITED4, *INHERITED6, _OLD_DDNS), IN_FORCE),
    },
    "subnet": {
        "id": IDENTITY,
        "subnet": OBJECT,
        "pools": OBJECT,
        "pd-pools": OBJECT,
        "reservations": OBJECT,
        **_BELOW_OBJECT,
        "interface-id": OBJECT,
        "4o6-interface-id": OBJECT,
        "4o6-subnet": OBJECT,
        **dict.fromkeys((*INHERITED4, *INHERITED6, _OLD_DDNS), IN_FORCE),
    },
    "pool": {
        "pool": IDENTITY,
        "pool-id": OBJECT,
        **_BELOW_OBJECT,
        **dict.fromkeys((*_DDNS, *_HOST_NAMES), OBJECT),
    },
    "pd-pool": {
        "prefix": IDENTITY,
        "prefix-len": IDENTITY,
        "delegated-len": OBJECT,
        "excluded-prefix": OBJECT,
        "excluded-prefix-len": OBJECT,
        "pool-id": OBJECT,
        **_BELOW_OBJECT,
    },
    "class": {
        "name": IDENTITY,
        **dict.fromkeys(
            (
                "test",
                "template-test",
                "only-in-additional-list",
                "only-if-required",
                "option-data",
                "option-def",
                "valid-lifetime",
                "min-valid-lifetime",
                "max-valid-lifetime",
                "preferred-lifetime",
                "min-preferred-lifetime",
                "max-preferred-lifetime",
                "offer-lifetime",
                "next-server",
                "server-hostname",
                "boot-file-name",
                "user-context",
            ),
            OBJECT,
        ),
    },
}
# What the check does not compare, each with its reason. `NOT_COMPARED_LIST` is the ONE list of it in words (D-I8): the review page, the registry
# (IMPORT-001) and the guides carry it word for word, and `tests/test_q291_i_tables.py` holds them to it.
_A_NOTE = "a person's note, which Kea does not act on"
_A_CARD = "names a network card of that host"
NOT_COMPARED = {
    "global": {
        "interfaces-config": "the network cards of each host",
        "lease-database": "each host's own lease store",
        "hosts-database": "each host's own reservation store, with its credentials",
        "hosts-databases": "each host's own reservation store, with its credentials",
        "control-socket": "each host's own control socket",
        "control-sockets": "each host's own control socket",
        "hooks-libraries": "paths and parameters that name the host (the two servers of an HA pair differ here by design)",
        "loggers": "where each host writes its log",
        "server-tag": "the name of the server",
        "server-id": "the identity of the server, which two servers do not share",
        "data-directory": "a path of the host, which Kea 3 ignores",
        "config-control": "where each host gets its configuration from",
        "multi-threading": "how fast a server answers, not what it answers",
        "dhcp-queue-control": "how fast a server answers, not what it answers",
        "parked-packet-limit": "how fast a server answers, not what it answers",
        "expired-leases-processing": "each server's housekeeping of its own lease store",
        "sanity-checks": "each server's housekeeping of its own lease store",
        "statistic-default-sample-age": "how Kea keeps its own statistics, which no client is answered from",
        "statistic-default-sample-count": "how Kea keeps its own statistics, which no client is answered from",
        "dhcp4o6-port": "the port the two daemons of one host talk on",
        "user-context": "a person's notes at the top of the configuration",
        "comment": _A_NOTE,
    },
    "shared-network": {"interface": _A_CARD, "comment": _A_NOTE},
    "subnet": {"interface": _A_CARD, "4o6-interface": _A_CARD, "comment": _A_NOTE},
    "pool": {"comment": _A_NOTE},
    "pd-pool": {"comment": _A_NOTE},
    "class": {"comment": _A_NOTE},
}
# (D-I8) what the check does not compare, in words: ONE list. The review page, the registry (IMPORT-001) and the guides carry it word for word.
NOT_COMPARED_LIST = (
    "the interface of a subnet or shared network (and a subnet's 4o6-interface); a shared network this import does not touch, and a subnet "
    "that is neither in such a network nor in the file; the reservations of the global level while no compared subnet "
    "has reservations-global on and no server has early-global-reservations-lookup on; the hook libraries; the lease "
    "and host databases, so reservations kept in a database; the interfaces, control sockets, loggers, server tag, server identifier and data "
    "directory; the D2 connection of dhcp-ddns apart from enable-updates; multi-threading, dhcp-queue-control, parked-packet-limit, "
    "expired-leases-processing, sanity-checks, the statistics settings, config-control and dhcp4o6-port; comments, and the user-context at the "
    "top of the configuration"
)
# the one sentence the review page says of the check
WHAT_WAS_COMPARED = (
    "Jen compared, on every server this import is written to, every client class and their order, every option definition, every subnet of "
    "each shared network the import touches, the settings and options in force at those subnets and the server-wide settings that decide what a "
    f"client is given; it did not compare {NOT_COMPARED_LIST}."
)


class _Held(dict):
    """A normalized object that remembers the one it was made from."""

    as_sent: dict = {}


class _Found(tuple):
    """`(key, values)` of one thing the servers would not end with the same, `values` one per server. `steps` leads to the first setting of an object
    that differs; `forces` is, per server, `(value, level)` of an inherited setting; `unreported` is, per server, the entries whose bytes its daemon
    does not report; `read_by` names the client classes whose test reads an option of this definition, where no compared option uses it."""

    steps: tuple = ()
    forces: list | None = None
    unreported: list | None = None
    read_by: tuple | list = ()


class _Given:
    """What one server gives a client of a subnet for one option: the entries, the level they come from and the two flags, which Kea takes from any
    level."""

    def __init__(self, entries: list, level: str, always: bool, never: bool):
        self.entries, self.level, self.always, self.never = entries, level, always, never


def _family(service: str) -> str:
    return "v6" if service == "dhcp6" else "v4"


def _section(cfg, service) -> dict:
    found = (cfg or {}).get(_SECTION[service][0])
    return found if isinstance(found, dict) else {}


def _dicts(value) -> list:
    return [item for item in value or [] if isinstance(item, dict)]


def parts(cfg, service: str) -> dict:
    """`{key: value}` of one configuration. A key is `(kind, identity)`: ("class", name), ("option", (space, code or name)), ("option-def", (space, code)),
    ("network", name), ("subnet", id), ("setting", top-level key). A network's value is its own settings without its subnets and without its interface
    (the hosts of a pair name their cards differently, and the import does not write it); a subnet's value is without its interface too (Q289, NK) and
    carries the name of the network it is in. (Q291) What is left out of each is `NOT_COMPARED`'s keys of its kind."""
    family = _family(service)
    subnet_key = _SECTION[service][1]
    section = _section(cfg, service)
    out: dict = {}
    handled = {"client-classes", "option-data", "option-def", "shared-networks", subnet_key}
    for entry in _dicts(section.get("client-classes")):
        out[("class", str(entry.get("name")))] = entry
    for entry in _dicts(section.get("option-data")):
        key = ("option", _opts.entry_key(entry, family))
        # one option written twice is two entries to Kea: keep both, so that neither copy hides the other
        out[key] = dict(out[key], again=[*out[key].get("again", []), _option(entry, family)]) if key in out else entry
    for entry in _dicts(section.get("option-def")):
        out[("option-def", (entry.get("space") or _opts.SPACE[family], entry.get("code")))] = entry
    for network in _dicts(section.get("shared-networks")):
        out[("network", str(network.get("name")))] = {
            k: v for k, v in network.items() if k != subnet_key and k not in NOT_COMPARED["shared-network"]
        }
    walk = _view.iter_subnet6 if service == "dhcp6" else _view.iter_subnet4
    for subnet, network in walk(section):
        out[("subnet", subnet.get("id"))] = dict(
            {k: v for k, v in subnet.items() if k not in NOT_COMPARED["subnet"]}, **{"(network)": network or ""}
        )
    for key, value in section.items():
        if key not in handled:
            out[("setting", key)] = value
    return out


def _context(value):
    """(Q290, PO) What a person keeps under `user-context`, without `comment`: Kea folds an object's `comment` into it. A hook library may act on
    what is there, so the rest is compared as it is written."""
    return {k: v for k, v in value.items() if k != "comment"} if isinstance(value, dict) else value


# (Q290, QN) what Kea takes off a text option's `data`, measured on the wire: these three, at its two ends and after a comma
_KEA_TRIMS = " \t\n"


class _Entry(dict):
    """(Q291) An option-data entry of a configuration read as Kea reads it (`_as_kea_reads`): `kind` is `(type, array, record types)` of the
    definition Kea reads its value with, None where Jen does not know one."""

    kind: tuple | None = None


def _spec(definition: dict) -> tuple:
    record = tuple(t.strip() for t in str(definition.get("record-types") or "").split(",") if t.strip())
    return (str(definition.get("type") or ""), bool(definition.get("array")), record)


def _read_entry(entry: dict, family: str, own: list, wide: list) -> _Entry:
    """One option-data entry with the code its name means (`dhcp_options.option_code`: a client class's own definitions, the section's, Kea's
    table) and the definition Kea reads its value with."""
    out = _Entry(entry)
    space = entry.get("space") or _opts.SPACE[family]
    if out.get("code") is None:
        code = _opts.option_code(entry.get("name"), family, space, own, wide)
        if code is not None:
            out["code"] = code
    code = out.get("code")
    held = next(
        (
            d
            for d in _opts._defined((own, wide))
            if d.get("code") == code and (d.get("space") or _opts.SPACE[family]) == space
        ),
        None,
    )
    if held is not None:
        out.kind = _spec(held)
    elif _opts.standard_name(code, family, space) is not None:
        out.kind = _opts.standard_type(code, family, space)
    return out


# (Q291, reader A2 F3) Where a configuration holds an address or a prefix as text. Kea reads each with a parser and answers it in one form, lower
# case and compressed (the daemon's own `config-get` of each key typed in capitals, with `:0:` and with zeros in front, real kea-dhcp6 3.0.5,
# 3.2.1 and 3.3.4), which is what Python's `ipaddress` writes. IPv4 has one spelling: Kea refuses an octet with a zero in front, and so does
# `ipaddress`. A pool is compared by the addresses it names already (`_same_pool`).
# a delegated-prefix pool's two prefixes; a reservation's addresses and a relay's; a subnet's own prefixes; a reservation's prefixes
_ADDRESS_KEYS = ("prefix", "excluded-prefix")
_ADDRESS_LISTS = ("ip-addresses",)
_PREFIX_KEYS = ("subnet", "4o6-subnet")
_PREFIX_LISTS = ("prefixes",)


def _address(text):
    """An address as Kea answers it; a text that is no address stays as it is written, and equals only itself."""
    if not isinstance(text, str):
        return text
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text


def _prefix(text):
    """A prefix (`address/length`) as Kea answers it. Kea takes every blank out of a subnet and keeps the bits past its length (`2001:DB8:2::1/64`
    is answered `2001:db8:2::1/64`), so a subnet typed with them is not the subnet typed without."""
    if not isinstance(text, str) or "/" not in text:
        return text
    try:
        return str(ipaddress.ip_interface(re.sub(r"[ \t]+", "", text)))
    except ValueError:
        return text


def _cut(text, length):
    """A delegated-prefix pool's excluded prefix as Kea answers it: Kea drops the bits past `excluded-prefix-len` (`2001:db8:8:0:101::` with 72
    is answered `2001:db8:8:0:100::`, real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4). What is no address and length stays as it is written."""
    if not isinstance(text, str) or type(length) is not int:
        return text
    try:
        return str(ipaddress.ip_network(f"{text}/{length}", strict=False).network_address)
    except ValueError:
        return text


def _read_options(value, family: str, own: list, wide: list):
    """`value` with every `option-data` entry under it read (`_read_entry`), a reservation's identifier in Kea's form (`_identifier`) and every
    address and prefix as Kea answers it (`_address`, `_prefix`); what a person keeps under `user-context` is not touched."""
    if isinstance(value, list):
        return [_read_options(item, family, own, wide) for item in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for key, item in value.items():
        if key == "option-data" and isinstance(item, list):
            out[key] = [_read_entry(o, family, own, wide) if isinstance(o, dict) else o for o in item]
        elif key == "user-context":
            out[key] = item
        elif key in _api.RESERVATION_IDENTIFIER_KEYS and isinstance(item, str):
            out[key] = _identifier(key, item)
        elif key in _ADDRESS_KEYS:
            out[key] = _address(item)
        elif key in _PREFIX_KEYS:
            out[key] = _prefix(item)
        elif key in _ADDRESS_LISTS and isinstance(item, list):
            out[key] = [_address(one) for one in item]
        elif key in _PREFIX_LISTS and isinstance(item, list):
            out[key] = [_prefix(one) for one in item]
        else:
            out[key] = _read_options(item, family, own, wide)
    if "excluded-prefix" in out:
        out["excluded-prefix"] = _cut(out["excluded-prefix"], out.get("excluded-prefix-len"))
    return out


def _identifier(key: str, text: str) -> str:
    """(Q291, D-I7) A reservation's identifier as Kea answers it, so that `02:00:00:00:00:AB` in a hand-typed file and `02:00:00:00:00:ab` in a
    file Kea wrote are one client: a hardware address and a DUID in lower case with colons, the others as hex in capitals (`'port1'` in quotes is
    the bytes of that text). The reading is `kea_config_edit.identifier_bytes`, THE one reading of an identifier as Kea reads one; a value Kea
    would not read stays as it is written, and equals only itself."""
    made = _edit.identifier_bytes(text)
    if not made:
        return text
    if key in ("hw-address", "duid"):
        return ":".join(made[at : at + 2] for at in range(0, len(made), 2)).lower()
    return made


def _as_kea_reads(cfg, service: str, old_names: bool = False):
    """(Q291, RL, RN) A copy of one server's configuration as its Kea reads it, so that two ways to type one configuration are one configuration:

    - Kea's older class keys under their new names where that daemon reads them (`_new_names`, Q289);
    - Kea's older DDNS key as the file parser of every supported Kea reads it (`_OLD_DDNS`), at the global level, a shared network and a subnet;
    - every option entry with its code and the definition its value is read with (`_read_entry`);
    - a reservation's identifier in the form Kea answers it in (`_identifier`);
    - an address and a prefix in the form Kea answers them in (`_address`, `_prefix`: a subnet, a reservation's addresses and prefixes, a
      delegated-prefix pool's prefix and excluded prefix, a relay's addresses).

    Nothing here is written anywhere: it is the form two servers are compared in."""
    family = _family(service)
    top, subnet_key = _SECTION[service]
    if not isinstance(cfg, dict) or not isinstance(cfg.get(top), dict):
        return cfg
    section = _new_names(cfg[top]) if old_names else dict(cfg[top])
    wide = section.get("option-def") if isinstance(section.get("option-def"), list) else []
    read = {}
    for key, item in section.items():
        if key == "client-classes" and isinstance(item, list):
            read[key] = [
                _read_options(c, family, c.get("option-def") if isinstance(c.get("option-def"), list) else [], wide)
                if isinstance(c, dict)
                else c
                for c in item
            ]
        elif key == "user-context":
            read[key] = item
        else:
            read[key] = _read_options({key: item}, family, [], wide)[key]
    holders = [read, *_dicts(read.get("shared-networks")), *_dicts(read.get(subnet_key))]
    holders += [x for n in _dicts(read.get("shared-networks")) for x in _dicts(n.get(subnet_key))]
    for holder in holders:
        if _keys.older_held(holder, _keys.CONFLICT_MODE):
            _keys.put(holder, _keys.CONFLICT_MODE, _keys.get(holder, _keys.CONFLICT_MODE))
    return {**cfg, top: read}


# ── the bytes of an option value ──────────────────────────────────────────────────────────────────────────────────────────
#
# Each rule below was read in Kea's source (`str::tokens`, `OptionDataParser::createOption`, `OptionDefinition::writeToBuffer`,
# `util::str::decodeFormattedHexString`) and then held to the wire: for every standard option of both families a value given as text and the bytes
# this makes of it given as hex were served to a client by real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4, and were the same bytes.
# Where this does not know the bytes it says None, and the value is compared as it is written.

_HEX_DIGITS = re.compile(r"[0-9A-Fa-f]*\Z")
_INTEGERS = {
    "uint8": (1, False),
    "uint16": (2, False),
    "uint32": (4, False),
    "int8": (1, True),
    "int16": (2, True),
    "int32": (4, True),
}


def _tokens(text: str) -> list:
    """Kea's `str::tokens(text, ",", true)`: split at commas, a backslash keeps the comma or the backslash after it, empty tokens are dropped."""
    out, token, in_token, escaped = [], "", False, False
    for char in text:
        if char == ",":
            if not in_token:
                continue
            if escaped:
                escaped = False
                token += char
            else:
                if token:
                    out.append(token)
                in_token, token = False, ""
        elif char == "\\":
            in_token = True
            if escaped:
                escaped = False
                token += char
            else:
                escaped = True
        else:
            in_token = True
            if escaped:
                escaped = False
                token += "\\" + char
            else:
                token += char
    if escaped:
        token += "\\"
    if token:
        out.append(token)
    return out


def _from_hex(data: str):
    """The bytes of a value written with `csv-format` false: quoted text, octets with colons or blanks between them, or hex digits (`0x` in
    front is taken, `0X` is not). None for what Kea refuses."""
    text = data.strip(_KEA_TRIMS)
    if len(text) > 1 and text[0] == "'" and text[-1] == "'":
        inner = text[1:-1].strip(_KEA_TRIMS)
        if inner:
            return inner.encode("utf-8")
    for separator in (":", " "):
        if separator in data:
            octets = data.split(separator)
            if any(len(o) > 2 or not o or not _HEX_DIGITS.match(o) for o in octets):
                return None
            return bytes(int(o, 16) for o in octets)
    if data.startswith("0x"):
        data = data[2:]
    if not _HEX_DIGITS.match(data):
        return None
    return bytes.fromhex(("0" if len(data) % 2 else "") + data)


def _field(value: str, kind: str, long_tuple: bool = False):
    """The bytes of one value of a definition's type, None where this does not know them. `long_tuple`: a tuple's length is two octets (DHCPv6,
    and DHCPv4's v4-sztp-redirect), not one."""
    if kind in _INTEGERS:
        # (reader A2, F7) Kea reads a whole number as decimal, and what is no decimal number as hex, with `0x` or `0X` in front or without
        # (`1e1` is 0x1e1); a sign may stand before either (each spelling asked on the wire: `pass/q291/I/cells/r2facts3.py`)
        size, signed = _INTEGERS[kind]
        base = 10 if re.fullmatch(r"[+-]?[0-9]+", value) else 16
        if base == 16 and not re.fullmatch(r"[+-]?(0[xX])?[0-9A-Fa-f]+", value):
            return None
        try:
            return int(value, base).to_bytes(size, "big", signed=signed)
        except OverflowError:
            return None
    if kind == "boolean":
        low = value.lower()
        return b"\x01" if low in ("true", "1") else b"\x00" if low in ("false", "0") else None
    if kind in ("ipv4-address", "ipv6-address"):
        try:
            return (ipaddress.IPv4Address if kind == "ipv4-address" else ipaddress.IPv6Address)(value).packed
        except ValueError:
            return None
    if kind == "string":
        return value.encode("utf-8") if value else None
    if kind == "fqdn":
        if not value or "\\" in value or not value.isascii():
            return None
        labels = [] if value == "." else (value[:-1] if value.endswith(".") else value).split(".")
        if any(not 0 < len(label) < 64 for label in labels):
            return None
        out = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\x00"
        return out if len(out) < 256 else None
    if kind == "binary":
        value = re.sub(r"[ \t\r\n]+", "", value)  # Kea passes over blanks wherever they stand (`A BCD` is `ABCD`)
        return bytes.fromhex(value) if value and len(value) % 2 == 0 and _HEX_DIGITS.match(value) else None
    if kind == "tuple":
        raw = value.encode("utf-8")
        size = 2 if long_tuple else 1
        return len(raw).to_bytes(size, "big") + raw if raw and len(raw) < 256**size else None
    if kind == "ipv6-prefix":
        try:
            prefix = ipaddress.IPv6Network(value)  # one with bits past its length is left to be compared as written
        except ValueError:
            return None
        return bytes([prefix.prefixlen]) + prefix.network_address.packed[: (prefix.prefixlen + 7) // 8]
    if kind == "psid":
        found = re.fullmatch(r"([0-9]+)/([0-9]+)", value)
        if not found or int(found.group(2)) > 16 or int(found.group(1)) >= 1 << int(found.group(2)):
            return None
        psid, length = int(found.group(1)), int(found.group(2))
        return bytes([length]) + ((psid << (16 - length)) & 0xFFFF).to_bytes(2, "big")
    return None  # Kea's internal types


def _routes(data: str):
    """The bytes of DHCPv4's classless-static-route (121), which Kea reads with a parser of its own: `net/len - router` for each route, a comma
    between two. None for what is not that."""
    out = b""
    routes = [r.strip(_KEA_TRIMS) for r in data.split(",")]
    for route in routes:
        net, dash, router = route.partition("-")
        try:
            to = ipaddress.IPv4Network(net.strip(_KEA_TRIMS))
            via = ipaddress.IPv4Address(router.strip(_KEA_TRIMS))
        except ValueError:
            return None
        if not dash:
            return None
        out += bytes([to.prefixlen]) + to.network_address.packed[: (to.prefixlen + 7) // 8] + via.packed
    return out or None


def _encode(data: str, kind: str, array: bool, record: tuple, long_tuple: bool = False):
    """The bytes Kea makes of a `csv-format` value under a definition, None where this does not know them. A text given to an option of type
    `empty` is one of those: real kea-dhcp4 and kea-dhcp6 (3.0.5, 3.3.4) refuse it."""
    values = [v.strip(_KEA_TRIMS) for v in _tokens(data)]
    if kind == "record":
        if not record or len(values) < len(record):
            return None
        if not array:
            values = values[: len(record)]
        kinds = [*record, *[record[-1]] * (len(values) - len(record))]
    elif array:
        kinds = [kind] * len(values)
    else:
        if not values:
            return None
        values, kinds = values[:1], [kind]
    out = b""
    for value, one in zip(values, kinds, strict=True):
        made = _field(value, one, long_tuple)
        if made is None:
            return None
        out += made
    return out


def _wire(entry: dict, family: str):
    """(Q291, RN, D-I4) The bytes Kea sends for an option entry, as upper-case hex: the SAME for a value written as text and for the same bytes
    written as hex with `csv-format` false. None where Jen cannot say them (a type with no encoder here, a value Kea would refuse, an option
    Jen knows no definition of that does not say `csv-format: false`), and then the two entries are compared as they are written."""
    data = entry.get("data")
    if data in (None, ""):
        return ""
    if not isinstance(data, str):
        return None
    space, code = _opts.entry_key(entry, family)
    kind = entry.kind if isinstance(entry, _Entry) else _opts.standard_type(code, family, space)
    if entry.get("csv-format") is False:
        # Only an entry that SAYS `csv-format: false` is hex. One that does not say, of an option Jen knows no definition of (not the
        # configuration's, not Kea's table), is never read as hex: real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 refuse such an entry
        # where they have no definition either, so a configuration that holds one is read by a definition Kea has and Jen lacks, and the
        # value is compared as it is written (`kind` is None below).
        made = _from_hex(data)
        if made is not None and kind is not None and kind[0] == "string":
            made = made.rstrip(b"\x00")  # Kea drops them from a text option, and `config-get` answers without them
    elif kind is not None and kind[0] == "internal":
        made = _routes(data) if (family, space, code) == ("v4", _opts.SPACE["v4"], 121) else None
    else:
        long_tuple = family == "v6" or (space, code) == (_opts.SPACE["v4"], 143)
        made = None if kind is None else _encode(data, *kind, long_tuple)
    return None if made is None else made.hex().upper()


def _option(entry: dict, family: str) -> dict:
    """An option entry without what Kea takes for granted, identified by (space, code) whether it was written by code or by name. (Q291) `(wire)`
    is its value as the bytes Kea sends, where Jen can say them (`_wire`): two entries that both have it are compared by it and not by `data`
    and `csv-format` (`_first`)."""
    out = _Held()
    out.as_sent = entry
    for key, item in entry.items():
        if key == "user-context":
            item = _context(item)
        if key not in ("code", "name", "space", "comment") and item not in _EMPTY:
            out[key] = item
    for key, default in (("csv-format", True), ("always-send", False), ("never-send", False)):
        if out.get(key) == default:
            del out[key]
    if isinstance(out.get("data"), str) and entry.get("csv-format", True):
        # only what Kea itself takes off: it sends a carriage return, a no-break space and every other character Python calls white space
        out["data"] = re.sub(r"(?<!\\),[ \t\n]+", ",", out["data"].strip(_KEA_TRIMS))
    wire = _wire(entry, family)
    if wire is not None:
        out["(wire)"] = wire
    out["(key)"] = "{}:{}".format(*_opts.entry_key(entry, family))
    return out


def _definition(entry: dict, family: str) -> dict:
    """(Q290, PH) An option definition with what Kea writes into each one: its space, and `array` false (`encapsulate` and `record-types` written as ""
    are left out like every empty value). (Q291) The record types in the form `config-get` answers them, one blank after each comma: with any blanks
    Kea loads the same record, and a type in capitals or with a blank is refused (3.0.5, 3.2.1 and 3.3.4)."""
    out = dict(entry)
    if not out.get("space"):
        out["space"] = _opts.SPACE[family]
    if out.get("array") is False:
        del out["array"]
    if isinstance(out.get("record-types"), str):
        out["record-types"] = ", ".join(_spec(out)[2])
    return out


def _normal(value, family: str, name: str = ""):
    """`value` as two servers' copies are compared: no comments, no empty values, options and pools in one order. What stands under `user-context` is
    kept as it is written (`_context`)."""
    if isinstance(value, dict):
        out = _Held()
        out.as_sent = value
        for key, item in value.items():
            if key == "comment" or item in _EMPTY:
                continue
            if key == "user-context":
                item = _context(item)
            else:
                item = _normal(item, family, key)
            if item not in _EMPTY:
                out[key] = item
        return out
    if isinstance(value, list):
        if name == "option-data":
            # by code alone: two entries of one code stay in the order they stand, and Kea's answer depends on it
            return sorted((_option(o, family) for o in _dicts(value)), key=lambda o: o["(key)"])
        if name == "option-def":
            return sorted((_normal(_definition(d, family), family) for d in _dicts(value)), key=_sort_text)
        items = [_normal(item, family) for item in value]
        if name in ("pools", "pd-pools"):
            items.sort(key=_sort_text)
        return items
    return value


def _sort_text(item) -> str:
    key = item.get("(key)", "") if isinstance(item, dict) else ""
    return str(key) + json.dumps(item, sort_keys=True, default=str)


def _reads_old_names(version: str) -> bool:
    """(Q289, NK) Whether a daemon of `version` reads Kea's older class keys as the new ones: kea 3.0 and 3.2 do, and answer `config-get` with the new
    names. 3.3 refuses a file that holds one of them (asked of the real daemons, both services). False when the version is not known."""
    m = _api._VERSION.search(version or "")
    return bool(m) and (int(m.group(1)), int(m.group(2))) < (3, 3)


def _new_names(value):
    """(Q289, NK) `value` with Kea's older class keys under their new names, as `config-get` answers them; what a person keeps under `user-context` is not
    touched."""
    if isinstance(value, list):
        return [_new_names(item) for item in value]
    if not isinstance(value, dict):
        return value
    return {
        key: item if key == "user-context" else _new_names(item)
        for key, item in _keys.renamed(value, _CLASS_NAMES).items()
    }


# a hex literal of a class test (`0xAB`), where it is a token of its own and no part of a name
_HEX_LITERAL = re.compile(r"(?<![\w.\-])0[xX][0-9A-Fa-f]+(?![\w.\-])")


def _expression(text: str) -> str:
    """(Q291, D-I7) A class test without the blanks that say nothing: Kea's lexer skips them between tokens, so `a  ==  b` and `a == b` are one
    test (two classes that differ in it alone match the same clients of a real kea-dhcp4 and kea-dhcp6). What stands between single quotes is
    text and is kept; one blank is kept between two words (`not member`). (Reader A2, F5) A hex literal is the same bytes in capitals, in lower
    case and with `0X` in front (the same client matched each on real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4, and did not match another
    value), so it is compared in lower case."""
    pieces = text.split("'")
    for at in range(0, len(pieces), 2):  # the pieces outside the quotes
        pieces[at] = _HEX_LITERAL.sub(lambda found: found.group(0).lower(), pieces[at])
    text = "'".join(pieces)
    out: list = []
    quoted = gap = False
    for char in text:
        if char == "'":
            quoted = not quoted
        if not quoted and char in " \t\r\n":
            gap = True
            continue
        if gap and out and (out[-1].isalnum() or out[-1] == "_") and (char.isalnum() or char == "_"):
            out.append(" ")
        gap = False
        out.append(char)
    return "".join(out)


def _class_lifetimes(value: dict) -> None:
    """(Q291, D-I7) A client class's lifetime with its two bounds, as Kea holds them (asked of real kea-dhcp4 3.0.5 and 3.2.1 and kea-dhcp6
    3.3.4, each combination typed, the daemon's own `config-get`): a bound nobody typed is the lifetime, and a class that has one bound and no
    lifetime has that bound as its lifetime. So `valid-lifetime: 900` and the same with both bounds typed as 900, which is what the first is, are
    one class. A class with both bounds and no lifetime is refused by Kea and is left as it is written, and so is a lifetime of 0, which no Kea
    writes into a class and which stays the one key `_same` judges (Q288, LJ)."""
    for name in ("valid-lifetime", "preferred-lifetime"):
        low, high = "min-" + name, "max-" + name
        held = value.get(name)
        if held is None and (value.get(low) is None) != (value.get(high) is None):
            held = value.get(low) if value.get(low) is not None else value.get(high)
        if held is None or isinstance(held, bool) or not isinstance(held, int) or held == 0:
            continue
        value[name] = held
        for bound in (low, high):
            if value.get(bound) is None:
                value[bound] = held


def _normal_part(key, value, family: str):
    if value is None:
        return None
    if key[0] == "option":
        return _option(value, family)
    if key[0] == "class":
        sent = value
        value = {k: v for k, v in value.items() if k not in NOT_COMPARED["class"]}
        if value.get(_keys.ONLY) is False:
            del value[_keys.ONLY]  # not set, which is what Kea holds
        for test in ("test", "template-test"):
            if isinstance(value.get(test), str):
                value[test] = _expression(value[test])
        _class_lifetimes(value)
        out = _normal(value, family)
        out.as_sent = sent
        return out
    if key[0] == "option-def":
        value = _definition(value, family)
    return _normal(value, family)


def _same(path: str, key: str, value, defaults: tuple) -> bool:
    """Whether a key only one of two objects has leaves them the same: Kea writes it out by itself, on both servers. `defaults` are the recorded
    defaults of the two servers' Kea versions, and `kea_api_config.is_default`, the one test the file proof uses, must say of each that the key's VALUE
    is that version's default at that path. (Q290) Nothing is taken from a scope above (what a subnet inherits is judged in force), and a server whose
    version is not known passes nothing. A lifetime bound outside a subnet or shared network is one a person wrote."""
    if key in _api._BOUND_OF:
        return False
    return all(held is not None and _api.is_default(path, value, held) for held in defaults)


def _identity(item):
    """What an entry of a list IS, whatever place it stands at (Q290, PR): an option by space and code, an option definition, a pool by its range, a
    reservation by its identifier. None for a plain value."""
    if not isinstance(item, dict):
        return None
    if "(key)" in item:
        return ("option", item["(key)"])
    if "type" in item and "code" in item:
        return ("definition", item.get("space"), item["code"])
    if isinstance(item.get("pool"), str):
        return ("pool", item["pool"])
    if isinstance(item.get("prefix"), str):
        return ("prefix", item["prefix"], item.get("prefix-len"))
    for identifier in _api.RESERVATION_IDENTIFIER_KEYS:
        if identifier in item:
            return ("reservation", identifier, str(item[identifier]))
    return None


def _alike(x: tuple, y: tuple) -> bool:
    if x[0] != y[0]:
        return False
    if x[0] == "pool":
        return _api._same_pool(x[1], y[1])
    if x[0] == "reservation":
        return x[1] == y[1] and x[2].lower() == y[2].lower()
    return x == y


def _matched(a: list, b: list):
    """The entries of two lists paired by what they are (`_identity`), as `[(step, x, y)]`; plain values are paired by place. None when the two lists
    do not hold the same entries."""
    if len(a) != len(b):
        return None
    names = [[_identity(item) for item in side] for side in (a, b)]
    if None in names[0] or None in names[1]:
        return [(at, x, y) for at, (x, y) in enumerate(zip(a, b, strict=True))]
    left = list(range(len(b)))
    out = []
    for item, name in zip(a, names[0], strict=True):
        at = next((i for i in left if _alike(name, names[1][i])), None)
        if at is None:
            return None
        left.remove(at)
        out.append((name, item, b[at]))
    return out


def _order(key: str) -> tuple:
    # a lifetime's bounds follow the lifetime, so the lifetime a person set is named first
    return (key in _api._BOUND_OF, key)


def _first(a, b, path: str, defaults: tuple, steps: tuple = ()):
    """None when two normalized values are the same, else the steps (keys and list entries) to the first setting that differs.

    `defaults` are the recorded defaults of the two servers' versions (`_same`). A list or a value a person set is a difference, whatever its path.

    One address pool has more than one spelling (`a - b` in a file Jen wrote, `a-b` or the prefix from `config-get`), so a `pools[].pool` is compared
    by the addresses it names, by the same rule as the file proof."""
    if isinstance(a, dict) and isinstance(b, dict):
        keys = set(a) | set(b)
        if "(wire)" in a and "(wire)" in b:
            # (Q291, RN) one value typed two ways: the bytes Kea sends decide, not how they are written
            if a["(wire)"] != b["(wire)"]:
                return (*steps, "data")
            keys -= {"data", "csv-format"}
        keys.discard("(wire)")
        for key in sorted(keys, key=_order):
            here = f"{path}.{key}" if path else key
            if key in a and key in b:
                found = _first(a[key], b[key], here, defaults, (*steps, key))
                if found is not None:
                    return found
            elif not _same(here, key, a[key] if key in a else b[key], defaults):
                return (*steps, key)
        return None
    if isinstance(a, list) and isinstance(b, list):
        matched = _matched(a, b)
        if matched is None:
            return steps
        for step, x, y in matched:
            found = _first(x, y, f"{path}[0]", defaults, (*steps, step))
            if found is not None:
                return found
        return None
    if type(a) is type(b) and (a == b or (isinstance(a, str) and _api._is_pool_path(path) and _api._same_pool(a, b))):
        return None
    return steps


_PATHS = {
    "class": ("client-classes[]",),
    "option": ("option-data[]",),
    "option-def": ("option-def[]",),
    "network": ("shared-networks[]",),
    "subnet": ("{subnet}[]", "shared-networks[].{subnet}[]"),
}


def _own_keys(value, service: str):
    """`value` of a shared network or subnet without the settings that are judged by their value in force (`_inherited_difference`)."""
    out = _Held((k, v) for k, v in value.items() if k not in _INHERITED[service])
    out.as_sent = value.as_sent
    return out


def _part_difference(key, a, b, service: str, defaults: tuple):
    """None when two servers' copies of one object are the same, else the steps to the first setting that differs (`()` when one server lacks it)."""
    if a is None or b is None:
        return None if a is b else ()
    if key[0] in ("network", "subnet"):
        a, b = _own_keys(a, service), _own_keys(b, service)
    templates = _PATHS.get(key[0]) or (key[1],)
    subnet_key = _SECTION[service][1]
    found = [_first(a, b, template.format(subnet=subnet_key), defaults) for template in templates]
    if None in found:
        return None
    return found[-1] if isinstance(a, dict) and a.get("(network)") else found[0]


# ── what is inherited ─────────────────────────────────────────────────────────────────────────────────────────────────────


def _scopes(section: dict, key: tuple, service: str):
    """`[(level, object), ...]` of a shared network or a subnet of one server, the object itself first and the section last; None when the server
    does not have it."""
    networks = _dicts(section.get("shared-networks"))
    if key[0] == "network":
        found = next((n for n in networks if str(n.get("name")) == key[1]), None)
        return None if found is None else [("network", found), ("global", section)]
    walk = _view.iter_subnet6 if service == "dhcp6" else _view.iter_subnet4
    for subnet, name in walk(section):
        if subnet.get("id") == key[1]:
            above = [("network", n) for n in networks if name and n.get("name") == name][:1]
            return [("subnet", subnet), *above, ("global", section)]
    return None


def _nearest(scopes: list, key: str):
    for level, holder in scopes:
        value = holder.get(key)
        if key in _NETWORK_DOWN:
            # (Q291, RN) a relay with no address is none (Kea writes `{"ip-addresses": []}` into a subnet that has none), and the global level has none
            value = value.get("ip-addresses") if isinstance(value, dict) and level != "global" else None
            if value:
                return list(value), level
            continue
        if value is not None and not (value == "" and key in _UNSET_WHEN_EMPTY):
            return value, level
    return None


def _default(key: str, service: str, defaults):
    """The recorded scalar default of that server's Kea version, `_UNSET` where Kea has none and `_UNKNOWN` where the version is not known."""
    scalars = getattr(defaults, "scalars", None)
    if scalars is None:
        return _UNKNOWN
    for path in (key, f"{_SECTION[service][1]}[].{key}"):
        if path in scalars:
            return scalars[path]
    return _UNSET


def _in_force(key: str, scopes: list, service: str, defaults) -> tuple:
    """(Q290) `(value, level)` of `key` at the object whose scopes these are: its own, else its shared network's, else the global one, else the
    default ("default"). A lifetime's bound is inherited by itself, and a bound nobody sets is the lifetime in force. A preferred lifetime nobody sets
    is taken from the minimum, else from the maximum."""
    found = _nearest(scopes, key)
    if found:
        return found
    if key in _api._BOUND_OF:
        return _in_force(_api._BOUND_OF[key], scopes, service, defaults)
    if key == "preferred-lifetime":
        found = _nearest(scopes, "min-preferred-lifetime") or _nearest(scopes, "max-preferred-lifetime")
        if found:
            return found
    return _default(key, service, defaults), "default"


def _force_differs(one: tuple, two: tuple) -> bool:
    """Two values in force differ. Where neither configuration says the setting there is nothing of either to compare; a value nobody can say equals
    no value; a setting with no value equals only the same."""
    (a, a_from), (b, b_from) = one, two
    if a is _UNKNOWN or b is _UNKNOWN:
        return not (a_from == "default" and b_from == "default")
    if a is _UNSET or b is _UNSET:
        return a is not b
    return not _api._same_scalar(a, b)


def _inherited_difference(key: tuple, service: str, servers: list, i: int, j: int):
    """`(setting, [(value, level) or None per server])` for the first inherited setting that servers `i` and `j` do not have the same in force at
    `key`, a shared network or a subnet; None when there is none."""
    scopes = [_scopes(section, key, service) for _defaults, section in servers]
    if scopes[i] is None or scopes[j] is None:
        return None
    for name in sorted(_INHERITED[service], key=lambda k: k in _api._BOUND_OF):
        forces = [
            None if at is None else _in_force(name, at, service, defaults)
            for at, (defaults, _section_) in zip(scopes, servers, strict=True)
        ]
        if _force_differs(forces[i], forces[j]):
            return name, forces
    return None


# ── the options a client of a subnet is given ─────────────────────────────────────────────────────────────────────────────


def _given(section: dict, sid, service: str) -> dict:
    """(Q290, PJ, PH) `{(space, code or name): _Given}` of one subnet: what the global level, the shared network and the subnet give a client of it, the
    nearest level that names an option winning (`dhcp_options._levels_for`). Where every entry of the winning level is for some classes only, the
    entries above it are given to the rest and are kept beside them. (Q291, RL) `section` is one `_as_kea_reads` made, so an entry written by name
    alone already carries its code."""
    family = _family(service)
    out: dict = {}
    for source, entries in _opts._levels_for(section, sid, None, family):
        level = "network" if source.startswith("shared-network:") else source
        by_code: dict = {}
        for entry in entries:
            by_code.setdefault(_opts.entry_key(entry, family), []).append(entry)
        for code, group in by_code.items():
            held = out.get(code)
            normal = []
            for entry in group:
                item = _option(entry, family)
                for key in ("always-send", "never-send", "user-context"):
                    item.pop(key, None)
                normal.append(item)
            if held and all(_keys.get(e, _keys.GUARD) for e in group):
                normal += held.entries
            out[code] = _Given(
                normal,
                level,
                bool(held and held.always) or any(e.get("always-send") for e in group),
                bool(held and held.never) or any(e.get("never-send") for e in group),
            )
    return out


def _given_differs(a, b, defaults: tuple) -> bool:
    if a is None or b is None:
        return a is not b
    return (a.always, a.never) != (b.always, b.never) or _first(
        a.entries, b.entries, "option-data", defaults
    ) is not None


def _given_differences(sids: list, servers: list, service: str, reported: set) -> list:
    """The options of the compared subnets that a client would not be given the same on every server, where no object already named says so."""
    out = []
    pairs = list(itertools.combinations(range(len(servers)), 2))
    for sid in sids:
        scopes = [_scopes(section, ("subnet", sid), service) for _defaults, section in servers]
        if None in scopes:
            continue  # a server without the subnet is named for the subnet itself
        given = [_given(section, sid, service) for _defaults, section in servers]
        for code in dict.fromkeys(c for one in given for c in one):
            values = [one.get(code) for one in given]
            if not any(_given_differs(values[i], values[j], (servers[i][0], servers[j][0])) for i, j in pairs):
                continue
            at, first = next((at, value) for at, value in enumerate(values) if value is not None)
            holder = {
                "global": ("option", code),
                "network": ("network", str(dict(scopes[at]).get("network", {}).get("name"))),
                "subnet": ("subnet", sid),
            }[first.level]
            if holder in reported and all(value is None or value.level == first.level for value in values):
                continue
            out.append(_Found((("given", (sid, code)), values)))
    return out


def _option_entries(value):
    """Every option-data entry under `value`, at any depth."""
    if isinstance(value, dict):
        yield from _dicts(value.get("option-data"))
        for key, item in value.items():
            if key not in ("option-data", "user-context"):
                yield from _option_entries(item)
    elif isinstance(value, list):
        for item in value:
            yield from _option_entries(item)


# (Q291, reader A5) What a client class's test reads of a packet: `option[..]`, `relay4[..]`, `relay6[..].option[..]`, each with or without a
# sub-option. What stands in `vendor[..]` and `vendor-class[..]` is read as bytes whatever a definition says.
_READS = re.compile(r"(?<![\w.\-])(option|relay4|relay6)\[([^\]]*)\](?:\.option\[([0-9]+)\])?")
# the options of Kea's own table that hold the options of another space: `(space, code)` -> that space (`tests/test_q291_i_definitions.py` holds this to
# `jen/data/kea_standard_options.json`)
_HOLDS = {
    "v4": {
        ("dhcp4", 43): "vendor-encapsulated-options-space",
        ("dhcp4", 82): "dhcp-agent-options-space",
        ("dhcp4", 122): "cablelabs-client-conf",
    },
    "v6": {
        ("dhcp6", 44): "dhcp6",
        ("dhcp6", 45): "dhcp6",
        ("dhcp6", 56): "v6-ntp-server-suboptions",
        ("dhcp6", 66): "rsoo-opts",
        ("dhcp6", 94): "s46-cont-mape-options",
        ("dhcp6", 95): "s46-cont-mapt-options",
        ("dhcp6", 96): "s46-cont-lw-options",
        ("s46-cont-mape-options", 89): "s46-rule-options",
        ("s46-cont-mapt-options", 89): "s46-rule-options",
        ("s46-cont-lw-options", 92): "s46-v4v6bind-options",
    },
}


def _reads(test, family: str) -> set:
    """(Q291, reader A5) `{(space, code or name)}` of the options one class test reads. Asked of real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4:
    a name is taken in one place only, `option[<name>]`, and means the option the SECTION's definitions or Kea's table give that name in the family's
    own space (the class's own definitions are not asked); every other place takes a number, which the parser says."""
    own, out = _opts.SPACE[family], set()
    if not isinstance(test, str):
        return out
    outside = "''".join(_expression(test).split("'")[::2])  # what stands between single quotes is text
    for what, first, second in _READS.findall(outside):
        if what == "relay4":
            space, code = "dhcp-agent-options-space", first
        elif what == "relay6":
            space, code = own, second
        else:
            space, code = own, first
        if code:
            out.add((space, _text.whole(code, code)))
    return out


def _read_by_tests(after: list, servers: list, family: str) -> dict:
    """(Q291, reader A5) `{(space, code or name): [class, ...]}`: every definition that decides what the test of some server's client class sees.

    A test that names an option reads the option whose code the definition gives. A test that says a code reads the option as its definition says:
    with a definition of another type (or none) the same bytes are another `.text`, another `.hex` (a `uint8` keeps one byte, a `string` loses the
    zero at its end), an option that `.exists` or does not, and sub-options that are there or not, on each of the three versions. So does a
    definition of the space the option holds, whether or not the test asks for that sub-option."""
    out: dict = {}
    for parts_ in after:
        for key, value in parts_.items():
            if key[0] != "class":
                continue
            for test in ("test", "template-test"):
                for read in _reads(value.get(test), family):
                    out.setdefault(read, []).append(key[1])
    definitions = [d for _defaults, section in servers for d in _dicts(section.get("option-def"))]
    queue = list(out)
    while queue:
        space, code = queue.pop()
        inner = {
            d.get("encapsulate")
            for d in definitions
            if (d.get("space") or _opts.SPACE[family]) == space and code in (d.get("code"), d.get("name"))
        }
        known = _opts.option_code(code, family, space) if isinstance(code, str) else code
        inner.add(_HOLDS[family].get((space, known)))
        for d in definitions:
            found = (d.get("space") or _opts.SPACE[family], d.get("code"))
            if found[0] in inner and found not in out:
                out[found] = out[(space, code)]
                queue.append(found)
    return out


def _definition_differences(written: dict, after: list, servers: list, service: str, reported: set) -> list:
    """(Q290, PH; Q291, E17) Every option definition of the global level, in every space, that is not the same on every server, its name too.

    Used or not: a definition is also how Kea reads what a client SENDS. With option 126 defined as `uint16` on one server and not at all on the next,
    a client that sends one byte of it is answered by the second only, though no option and no class of either names 126 (real kea-dhcp4 and
    kea-dhcp6 3.0.5, 3.2.1 and 3.3.4). A client class's own definitions are part of the class and are compared with it. A definition is said once: the
    options that are given or stand in a compared class or subnet first, then what a class test reads (`_read_by_tests`, which the sentence says),
    then a name that is another code on the next server, then the rest."""
    family = _family(service)
    used: dict = {}
    for key in written:
        if key[0] == "class":
            for parts_ in after:
                for entry in _option_entries(parts_.get(key)):
                    used[_opts.entry_key(entry, family)] = None
    for sid in [identity for kind, identity in written if kind == "subnet"]:
        for _defaults, section in servers:
            for code in _given(section, sid, service):
                used[code] = None
            for parts_ in after:
                for entry in _option_entries(parts_.get(("subnet", sid))):
                    used[_opts.entry_key(entry, family)] = None
    tests = _read_by_tests(after, servers, family)
    held: list = []  # per server: a definition by its space and code, and by its space and name
    codes: dict = {}
    for _defaults, section in servers:
        by_key: dict = {}
        for d in _dicts(section.get("option-def")):
            space = d.get("space") or _opts.SPACE[family]
            normal = _normal(_definition(d, family), family)
            for key in {(space, d.get("code")), (space, d.get("name"))}:
                by_key.setdefault(key, []).append(normal)
            codes.setdefault((space, d.get("name")), {})[(space, d.get("code"))] = None
        held.append(by_key)
    renumbered = [name for name, of in codes.items() if len(of) > 1]
    every = [code for of in codes.values() for code in of]
    out: list = []
    named: set = {identity for kind, identity in reported if kind == "option-def"}
    for key in dict.fromkeys([*used, *tests, *renumbered, *every]):
        if key in named:
            continue
        values = [by_key.get(key, []) for by_key in held]
        here = {(key[0], d.get("code")) for value in values for d in value}
        if isinstance(key[1], str) and here & named:
            continue  # said already, by its code
        if any(
            _first(values[i], values[j], "option-def", (servers[i][0], servers[j][0])) is not None
            for i, j in itertools.combinations(range(len(values)), 2)
        ):
            found = _Found((("definition", key), values))
            found.read_by = tests.get(key, []) if key not in used else ()
            named |= here | {key}
            out.append(found)
    return out


# ── the order of the classes ──────────────────────────────────────────────────────────────────────────────────────────────


def _class_order(brought: list, servers: list) -> list:
    """(Q290, PP) `[_Found]` when two servers would not try the classes named in `brought` in the same order; Kea tries classes in the order they
    stand. (Q291, RM) `brought` is every class any server has, not only the file's."""
    orders = [
        [str(c.get("name")) for c in _dicts(section.get("client-classes")) if str(c.get("name")) in brought]
        for _defaults, section in servers
    ]
    for i, j in itertools.combinations(range(len(orders)), 2):
        both = set(orders[i]) & set(orders[j])
        if [n for n in orders[i] if n in both] != [n for n in orders[j] if n in both]:
            return [_Found((("class-order", None), orders))]
    return []


def _pool_blanks(cfg, service: str, defaults):
    """(Q289, NK; Q290) `cfg` with a pool's `""` marked where it turns something off: a DDNS or host name setting a pool writes as `""` where its subnet
    has something in force. `_normal` leaves empty values out, and this one says something."""
    out = copy.deepcopy(cfg)
    section = _section(out, service)
    walk = _view.iter_subnet6 if service == "dhcp6" else _view.iter_subnet4
    for subnet, _network in walk(section):
        scopes = _scopes(section, ("subnet", subnet.get("id")), service)
        for pool in _dicts(subnet.get("pools")) + _dicts(subnet.get("pd-pools")):
            for key in _DDNS + _HOST_NAMES:
                if pool.get(key) == "" and _in_force(key, scopes, service, defaults)[0] not in (_UNSET, _UNKNOWN, ""):
                    pool[key] = _OFF
    return out


def _compared(written: dict, of_the_file: dict, after: list, servers: list, service: str) -> tuple:
    """(Q291, RM, D-I6) `(keys, subnet ids)`: every object the servers are compared in, the file's and the changed ones first, and the subnets whose
    clients' options are compared. Beside what the import writes:

    - every client class any server has (a class the file does not bring decides what a client of an imported subnet is given as much as one it
      brings: its test, its options, its lifetimes, its boot fields, and whether a server has it at all);
    - each shared network the import writes into or an imported subnet stands in, and every subnet any server has in it (Kea may answer a client
      of the network from any of them);
    - the server-wide settings of `COMPARED`, and any top-level key Jen knows from neither table (a Kea newer than the tables: compared as it is
      written, so a difference is refused rather than passed over);
    - the reservations of the global level, where a compared subnet has `reservations-global` in force on some server, or some server has
      `early-global-reservations-lookup` on: with that setting Kea looks a client up among the global reservations before it picks a subnet,
      and the client classes of the reservation it finds are in force whatever `reservations-global` says (real kea-dhcp4 and kea-dhcp6 3.0.5,
      3.2.1 and 3.3.4: a class named in a global reservation gave its option to the client of a subnet with `reservations-global` off)."""
    keys = dict(written)
    for one in after:
        keys.update(dict.fromkeys(key for key in one if key[0] == "class"))
    brought = [identity for kind, identity in of_the_file if kind == "subnet"]
    names = dict.fromkeys(identity for kind, identity in written if kind == "network")
    for one in after:
        for sid in brought:
            name = (one.get(("subnet", sid)) or {}).get("(network)")
            if name:
                names[name] = None
    sids = list(brought)
    for name in names:
        keys[("network", name)] = None
        for one in after:
            for key, value in one.items():
                if key[0] == "subnet" and value.get("(network)") == name:
                    keys[key] = None
                    if key[1] not in sids:
                        sids.append(key[1])
    globally = any(section.get("early-global-reservations-lookup") is True for _defaults, section in servers)
    for defaults, section in servers:
        for sid in sids:
            scopes = _scopes(section, ("subnet", sid), service)
            if scopes and _in_force("reservations-global", scopes, service, defaults)[0] is True:
                globally = True
    for _defaults, section in servers:
        for name in section:
            how = COMPARED["global"].get(name)
            known = how is not None or name in NOT_COMPARED["global"]
            if (how == SERVER_WIDE and (name != "reservations" or globally)) or not known:
                keys[("setting", name)] = None
    return keys, sids


def _wide(name: str, section: dict, family: str):
    """One server's value of a server-wide setting, as it is compared; None where the server does not state it."""
    value = section.get(name)
    if name == "dhcp-ddns":
        # whether names go to D2 at all; where D2 is and how it is reached names the host
        return {"enable-updates": bool(isinstance(value, dict) and value.get("enable-updates"))}
    if name == "compatibility" and isinstance(value, dict):
        value = {k: v for k, v in value.items() if v is not False}  # each of them is off unless it is turned on
    if name == "relay-supplied-options":
        # kea-dhcp6 always takes option 65 from a relay and writes it into the list by itself; the order says nothing
        return sorted({str(code).strip() for code in (value if isinstance(value, list) else [])} | {"65"})
    if value in _EMPTY:
        return None
    return _normal(value, family, name)


def _wide_difference(name: str, a, b, defaults: tuple):
    """None when two servers hold a server-wide setting the same, else the steps to what differs. A setting only one of them states is the same
    when its value is what both servers' Kea does by itself (`_same`).

    Two servers of two Kea versions: a setting the silent server's Kea has no record of at all is one that Kea does not have (Kea writes out
    every default it has: kea-dhcp6 3.0 has no `allow-address-registration`, and 3.2 writes `true` into every file it writes). It is the same
    when its value is the default of the Kea that states it. A server whose version is not known passes nothing."""
    if a is None or b is None:
        if a is b:
            return None
        value, (stating, silent) = (b, defaults[::-1]) if a is None else (a, defaults)
        if stating is None or silent is None:
            return ()
        if _api._vector_path(name, silent) is None:
            return None if _same(name, name, value, (stating,)) else ()
        return None if _same(name, name, value, defaults) else ()
    return _first(a, b, name, defaults)


def differences(
    origs: list, candidates: list, reference, service: str, writes_out: list, versions: list | None = None
) -> list:
    """What the servers would not end with the same, as `[(key, [value on each server, None where it has none])]`, in the order of the file's objects,
    then the options its subnets are given, their definitions and the order of its classes.

    `origs` and `candidates` are each server's configuration before and after the import, in one order; `reference` is what the mapper makes of an
    empty configuration; `writes_out` is, per server, the recorded defaults of its daemon's version (`kea_api_config.defaults_for`: what Kea writes
    into a reply by itself, and into a file it writes), None where they cannot be known; `versions` is each daemon's version text
    (`_reads_old_names`). (Q290, PQ) Every server is compared with every other; the first pair that differs is the one a sentence is made of.

    (Q291) Each configuration is compared as Kea reads it (`_as_kea_reads`). After the file's objects come the ones compared whether or not the file
    brings them (D-I6): every client class, the shared networks the import touches with every subnet of them, and the server-wide settings."""
    family = _family(service)
    reads = [_reads_old_names(v) for v in versions or [""] * len(candidates)]
    origs = [_as_kea_reads(cfg, service, read) for cfg, read in zip(origs, reads, strict=True)]
    candidates = [_as_kea_reads(cfg, service, read) for cfg, read in zip(candidates, reads, strict=True)]
    reference = _as_kea_reads(reference, service)
    before = [parts(_pool_blanks(cfg, service, d), service) for cfg, d in zip(origs, writes_out, strict=True)]
    after = [parts(_pool_blanks(cfg, service, d), service) for cfg, d in zip(candidates, writes_out, strict=True)]
    of_the_file = parts(reference, service)
    written: dict = dict.fromkeys(of_the_file)
    for old, new in zip(before, after, strict=True):
        for key in [*new, *old]:
            if _normal_part(key, old.get(key), family) != _normal_part(key, new.get(key), family):
                written[key] = None
    servers = [(defaults, _section(cfg, service)) for defaults, cfg in zip(writes_out, candidates, strict=True)]
    pairs = list(itertools.combinations(range(len(candidates)), 2))
    compared, sids = _compared(written, of_the_file, after, servers, service)
    out = []
    for key in compared:
        wide = key[0] == "setting" and COMPARED["global"].get(key[1]) == SERVER_WIDE
        if wide:
            values = [_wide(key[1], section, family) for _defaults, section in servers]
        else:
            values = [_normal_part(key, new.get(key), family) for new in after]
        for i, j in pairs:
            if wide:
                steps = _wide_difference(key[1], values[i], values[j], (servers[i][0], servers[j][0]))
            else:
                steps = _part_difference(key, values[i], values[j], service, (servers[i][0], servers[j][0]))
            forced = None
            if steps is None and key[0] in ("network", "subnet") and values[i] is not None:
                forced = _inherited_difference(key, service, servers, i, j)
            if steps is None and forced is None:
                continue
            found = _Found((key, values))
            found.steps = steps if forced is None else (forced[0],)
            found.forces = None if forced is None else forced[1]
            out.append(found)
            break
    reported = {item[0] for item in out}
    out += _given_differences(sids, servers, service, reported)
    out += _definition_differences(
        dict.fromkeys(k for k in compared if k[0] in ("class", "subnet")), after, servers, service, reported
    )
    out += _class_order([identity for kind, identity in compared if kind == "class"], servers)
    unreported = [_opts._shown_empty(section, family) for _defaults, section in servers]
    for item in out:
        item.unreported = unreported
    return out


def replaced(before, after, service: str) -> list:
    """The keys of objects the server had and the candidate changes or drops."""
    family = _family(service)
    new = parts(after, service)
    return [
        key
        for key, value in parts(before, service).items()
        if _normal_part(key, value, family) != _normal_part(key, new.get(key), family)
    ]


# ── the words ─────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _named_option(code_key: tuple, service: str) -> str:
    """(Q291, RL, D-I3) An option, said once: by Kea's name and its code where Kea has a name for it, else by its code (or by the name alone, for a
    name nobody knows a code of)."""
    space, code = code_key
    family = _family(service)
    own = space == _opts.SPACE[family]
    name = _opts.option_name(code, family, space) if isinstance(code, int) else None
    said = f"{name} ({code})" if name else f"{code}"
    return said if own else f"{said} of space {space}"


def label(key, service: str) -> str:
    """The object in words."""
    kind, identity = key
    if kind == "class":
        return f"the class {identity!r}"
    if kind == "option":
        return f"the global option {_named_option(identity, service)}"
    if kind == "option-def":
        return f"the option definition for code {identity[1]}"
    if kind == "network":
        return f"the shared network {identity!r}"
    if kind == "subnet":
        return f"subnet {identity}"
    if kind == "given":
        return f"the option {_named_option(identity[1], service)} given to subnet {identity[0]}"
    if kind == "definition":
        return f"the definition of option {_named_option(identity, service)}"
    if kind == "class-order":
        return "the order of the client classes"
    return f"the setting {identity}"


def _clip(text: str, limit: int = 60) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _shown(name: str, value) -> str:
    """The ONE place a value of a configuration is turned into words (Q290, PR): never a secret, no password that stands inside an address, and never
    blank."""
    if value is _ABSENT or value is _UNSET:
        return "not set"
    if value is _UNKNOWN:
        return "not known"
    if value == _OFF:
        return '""'
    if _api._secret_path(name):
        return "not shown"
    if isinstance(value, str):
        said = without_credentials(value)
        if said != said.strip() or not said.isprintable():
            # (Q290, QN) a character that cannot be seen is written out, so two values never read alike
            return json.dumps(said)
        return said if value else '""'
    if isinstance(value, list):
        return ", ".join(_shown(name, item) for item in value) if value else "none"
    if isinstance(value, dict):
        if "(key)" in value:
            return _option_name(value["(key)"])
        for held in ("pool", "prefix", *_api.RESERVATION_IDENTIFIER_KEYS):
            if held in value:
                return _shown(held, value[held])
        return ", ".join(f"{key} {_shown(f'{name}.{key}', item)}" for key, item in value.items())
    return json.dumps(value, default=str)


def _short(key, value, unreported: frozenset | set = frozenset()) -> str:
    """One object in a few words, to tell the servers' copies apart. `unreported` are the entries of that server whose bytes its daemon does not
    report."""
    kind = key[0]
    if value is None:
        return "not set" if kind == "setting" else "not there"
    if kind == "class":
        sent = getattr(value, "as_sent", value)  # the test as it is written, not as it is compared
        return _clip(_shown("test", sent.get("test") or sent.get("template-test") or "no test"))
    if kind == "option":
        # (Q282, C3) a text option is named by the text Kea sends, and one held as bytes by what the bytes spell, as the Options page shows them
        space, code = key[1]
        family = "v6" if space == _opts.SPACE["v6"] else "v4"
        entry = {
            "code": code,
            "space": space,
            "csv-format": value.get("csv-format", True),
            "data": value.get("data", ""),
        }
        if not entry["data"]:
            return "no value that Kea reports" if id(getattr(value, "as_sent", None)) in unreported else "no value"
        if _opts.is_text_entry(entry, family):
            return _clip(_shown("data", _opts.text_from_kea(entry["data"])))
        return _clip(_shown("data", str(_opts.hex_text(entry, family) or entry["data"])))
    if kind == "subnet":
        where = f" in {value['(network)']}" if value.get("(network)") else ""
        return _clip(f"{value.get('subnet')}{where}")
    if kind == "setting":
        return _clip(_shown(key[1], value))
    return "there"


def _option_name(key: str) -> str:
    space, _sep, code = key.rpartition(":")
    if space in _opts.SPACE.values():
        family = "v6" if space == _opts.SPACE["v6"] else "v4"
        number = _text.whole(code, None)
        name = _opts.option_name(number, family, space) if number is not None else None
        return f"option {name} ({code})" if name else f"option {code}"
    return f"option {code} of space {space}"


def _item_name(step: tuple) -> str:
    """One entry of a list, by what it is rather than by where it stands."""
    if step[0] == "option":
        return _option_name(step[1])
    if step[0] == "definition":
        return f"definition of option {step[2]}"
    if step[0] == "pool":
        return f"pool {step[1]}"
    if step[0] == "prefix":
        return f"prefix pool {step[1]}"
    return f"reservation {step[2]}"


def _setting(steps: tuple) -> str:
    """The steps to a setting in words: `pool 10.0.0.10-10.0.0.20, client-classes`."""
    words: list = []
    for step in steps:
        if isinstance(step, (tuple, int)):
            # an entry of a list takes the place of the list's own name
            name = (
                _item_name(step) if isinstance(step, tuple) else f"{words[-1] if words else 'value'} entry {step + 1}"
            )
            words[-1:] = [name]
        else:
            words.append("shared network" if step == "(network)" else step)
    return ", ".join(words)


def _at(value, steps: tuple):
    for step in steps:
        if isinstance(step, tuple):
            names = [(item, _identity(item)) for item in value] if isinstance(value, list) else []
            value = next((item for item, name in names if name and _alike(step, name)), _ABSENT)
            continue
        try:
            value = value[step]
        except (KeyError, IndexError, TypeError):
            # a value written as "" is left out of the object, and is still what that server holds
            return "" if getattr(value, "as_sent", {}).get(step) == "" else _ABSENT
    return value


def _at_setting(value, steps: tuple, unreported) -> str:
    """The words for one server's value of the setting at `steps`. An option's `data` is printed as the option is, so that bytes the daemon does not
    report are not read as nothing."""
    if steps and steps[-1] == "data":
        holder = _at(value, steps[:-1])
        if isinstance(holder, dict) and "(key)" in holder:
            space, _sep, code = holder["(key)"].rpartition(":")
            return _short(("option", (space, _text.whole(code, code))), holder, unreported)
    return _clip(_shown(".".join(str(s) for s in steps), _at(value, steps)))


def _forced(name: str, force) -> str:
    """One server's value in force and where it comes from."""
    if force is None:
        return "not there"
    value, level = force
    if value is _UNSET or value is _UNKNOWN:
        return _shown(name, value)
    return f"{_clip(_shown(name, value))}, " + ("Kea's default" if level == "default" else f"from {_LEVELS[level]}")


def _given_words(code_key: tuple, given, unreported) -> str:
    if given is None:
        return "not set"
    words = []
    for entry in given.entries:
        text = _short(("option", code_key), entry, unreported)
        classes = _keys.get(entry, _keys.GUARD)
        if classes:
            text += f" for class {_shown('client-classes', classes)} only"
        words.append(text)
    flags = (", always sent" if given.always else "") + (", never sent" if given.never else "")
    return f"{' and '.join(words)}{flags}, from {_LEVELS[given.level]}"


def _said(item, names: list, hidden: list) -> str:
    """What the servers would end with, for one item: its own short form where that tells them apart, else the first setting that differs. `hidden`
    is, per server, the entries whose bytes its daemon does not report."""
    key, values = item

    def each(texts: list) -> str:
        return "; ".join(f"{name}: {text}" for name, text in zip(names, texts, strict=True))

    if key[0] == "class-order":
        return each([", then ".join(order) or "none" for order in values])
    if key[0] == "given":
        texts = [_given_words(key[1][1], value, held) for value, held in zip(values, hidden, strict=True)]
        return each(texts) if len(set(texts)) > 1 else "with different settings: " + each(texts)
    if key[0] == "definition":
        texts = [_clip(_shown("option-def", value)) if value else "no definition" for value in values]
        said = each(texts) if len(set(texts)) > 1 else "with different settings"
        return f"read by the test of the class {item.read_by[0]!r}; {said}" if item.read_by else said
    if item.forces is not None:
        name = item.steps[0]
        return f"{name}: " + each([_forced(name, force) for force in item.forces])
    shown = [_short(key, value, held) for value, held in zip(values, hidden, strict=True)]
    if len(set(shown)) > 1:
        said = each(shown)
        return f"test: {said}" if key[0] == "class" and all(value is not None for value in values) else said
    steps = item.steps
    setting = _setting(steps) or "value"
    texts = [_at_setting(value, steps, held) for value, held in zip(values, hidden, strict=True)]
    if len(set(texts)) == 1:  # the two differ past what is shown
        return f"with a different {setting}"
    return f"{setting}: " + each(texts)


def _together(items: list, service: str) -> str:
    """The label of items that say the same: a setting or an option many subnets take from one place is said once."""
    if len(items) == 1:
        return label(items[0][0], service)
    if items[0][0][0] == "given":
        sids = [str(item[0][1][0]) for item in items]
        more = f" and {len(sids) - 3} more" if len(sids) > 3 else ""
        return f"the option {_named_option(items[0][0][1][1], service)} given to subnets {', '.join(sids[:3])}{more}"
    names = [label(item[0], service) for item in items]
    more = f" and {len(names) - 3} more" if len(names) > 3 else ""
    return ", ".join(names[:3]) + more


def describe(found: list, names: list, service: str, limit: int = 6, over_api: list | None = None) -> str:
    """One clause per thing that differs: what it is and what each server would end with, down to the first setting that differs (Q289, NK). `names`
    are the servers', in the order of the values; `over_api` marks the servers read over Kea's API, whose daemon may not report an option's bytes."""
    groups: dict = {}
    for at, item in enumerate(found):
        hidden = [
            held if over_api and over_api[n] else frozenset()
            for n, held in enumerate(item.unreported or [frozenset()] * len(names))
        ]
        said = _said(item, names, hidden)
        if item.forces is not None:
            group = ("inherited", said)
        elif item[0][0] == "given":
            group = ("given", item[0][1][1], said)
        else:
            group = ("one", at)
        groups.setdefault(group, (said, []))[1].append(item)
    out = [f"{_together(items, service)} ({said})" for said, items in list(groups.values())[:limit]]
    if len(groups) > limit:
        out.append(f"and {len(groups) - limit} more")
    return ", ".join(out)

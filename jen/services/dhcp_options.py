"""
jen/services/dhcp_options.py
────────────────────────────
v5.18.0 (Q12) — the DHCPv4 option catalog, per-type validation, and the
"effective options" walk.

Kea accepts an `option-data` entry keyed by `name` or `code` (plus
`space`, default `dhcp4`) and rejects one whose name and code disagree —
so anything Jen writes takes BOTH from `V4_OPTIONS`, never from the form.
Codes not in the catalog are "custom": written as raw hex with
`csv-format: false`.

Precedence for a lease (most specific wins): pool > subnet >
shared-network > global. Client classes and reservations are out of
scope here (Q13 / the existing DNS-only reservation field).

Pure — no I/O but one read at import: Kea's own table of standard option
names (`jen/data/kea_standard_options.json`, Q291; a file that cannot be read
is logged once and Jen goes on with no table, `_load_standard`). `dhcp4_cfg`
is the inner `Dhcp4` map.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import logging
import pathlib
import re
from typing import NamedTuple

from jen.services.text import whole

logger = logging.getLogger(__name__)

# code -> {name, type, multi}. Names are Kea's canonical dhcp4-space names.
# Lease timers (51/58/59) are NOT option-data in Kea — deliberately absent.
V4_OPTIONS: dict[int, dict] = {
    1: {"name": "subnet-mask", "type": "ip", "multi": False},
    2: {"name": "time-offset", "type": "int32", "multi": False},
    3: {"name": "routers", "type": "ip-list", "multi": True},
    4: {"name": "time-servers", "type": "ip-list", "multi": True},
    6: {"name": "domain-name-servers", "type": "ip-list", "multi": True},
    7: {"name": "log-servers", "type": "ip-list", "multi": True},
    12: {"name": "host-name", "type": "string", "multi": False},
    15: {"name": "domain-name", "type": "fqdn", "multi": False},
    19: {"name": "ip-forwarding", "type": "boolean", "multi": False},
    26: {"name": "interface-mtu", "type": "uint16", "multi": False},
    28: {"name": "broadcast-address", "type": "ip", "multi": False},
    33: {"name": "static-routes", "type": "ip-pair-list", "multi": True},
    40: {"name": "nis-domain", "type": "string", "multi": False},
    41: {"name": "nis-servers", "type": "ip-list", "multi": True},
    42: {"name": "ntp-servers", "type": "ip-list", "multi": True},
    43: {"name": "vendor-encapsulated-options", "type": "hex", "multi": False},
    44: {"name": "netbios-name-servers", "type": "ip-list", "multi": True},
    46: {"name": "netbios-node-type", "type": "uint8", "multi": False},
    47: {"name": "netbios-scope", "type": "string", "multi": False},
    60: {"name": "vendor-class-identifier", "type": "string", "multi": False},
    66: {"name": "tftp-server-name", "type": "string", "multi": False},
    67: {"name": "boot-file-name", "type": "string", "multi": False},
    69: {"name": "smtp-server", "type": "ip-list", "multi": True},
    70: {"name": "pop-server", "type": "ip-list", "multi": True},
    72: {"name": "www-server", "type": "ip-list", "multi": True},
    119: {"name": "domain-search", "type": "fqdn-list", "multi": True},
    121: {"name": "classless-static-route", "type": "classless-routes", "multi": True},
    150: {"name": "tftp-servers", "type": "ip-list", "multi": True},  # RFC 5859; Kea ≥ 2.x dhcp4 space
}

NAME_TO_CODE: dict[str, int] = {v["name"]: k for k, v in V4_OPTIONS.items()}

# (Q281) The DHCPv6 catalog: the standard dhcp6-space options an operator sets by hand (D2), names as Kea spells them. Lease
# timers are not option-data here either. 23 (dns-servers) at SUBNET level belongs to the Edit page (MANAGED_AT_SUBNET6).
V6_OPTIONS: dict[int, dict] = {
    7: {"name": "preference", "type": "uint8", "multi": False},
    12: {"name": "unicast", "type": "ipv6", "multi": False},
    21: {"name": "sip-server-dns", "type": "fqdn-list", "multi": True},
    22: {"name": "sip-server-addr", "type": "ipv6-list", "multi": True},
    23: {"name": "dns-servers", "type": "ipv6-list", "multi": True},
    24: {"name": "domain-search", "type": "fqdn-list", "multi": True},
    27: {"name": "nis-servers", "type": "ipv6-list", "multi": True},
    28: {"name": "nisp-servers", "type": "ipv6-list", "multi": True},
    29: {"name": "nis-domain-name", "type": "fqdn", "multi": False},
    30: {"name": "nisp-domain-name", "type": "fqdn", "multi": False},
    31: {"name": "sntp-servers", "type": "ipv6-list", "multi": True},
    32: {"name": "information-refresh-time", "type": "uint32", "multi": False},
    41: {"name": "new-posix-timezone", "type": "string", "multi": False},
    42: {"name": "new-tzdb-timezone", "type": "string", "multi": False},
    59: {"name": "bootfile-url", "type": "string", "multi": False},
    64: {"name": "aftr-name", "type": "fqdn", "multi": False},
    103: {"name": "v6-captive-portal", "type": "string", "multi": False},
}

NAME_TO_CODE6: dict[str, int] = {v["name"]: k for k, v in V6_OPTIONS.items()}

#: (Q281) the option space of each family; an entry that names no space is in this one
SPACE = {"v4": "dhcp4", "v6": "dhcp6"}


def pool_range(text):
    """(Q281, FACTS A2) `(first, last)` as integers for an address pool written as a range (`a-b`, spaces allowed) or as a prefix (`a/len`), else None.
    Kea holds a range as a prefix when it is one (`2001:db8:5::300-2001:db8:5::3ff` is `2001:db8:5::300/120` in `config-get`), while the FILE keeps what
    the operator wrote: two spellings of one pool are the same pool, so a pool is matched by its range and never by its text."""
    t = "".join(str(text or "").split())  # Kea takes blanks around the dash and around the slash
    try:
        if "/" in t:
            net = ipaddress.ip_network(t, strict=False)
            return int(net.network_address), int(net.broadcast_address)
        if "-" in t:
            a, _, b = t.partition("-")
            return int(ipaddress.ip_address(a)), int(ipaddress.ip_address(b))
    except ValueError:
        return None
    return None


def same_pool(stored, wanted) -> bool:
    """(Q281) Is the pool string `stored` the pool `wanted`: the same text, or the same range in another spelling."""
    if stored == wanted:
        return True
    a, b = pool_range(stored), pool_range(wanted)
    return a is not None and a == b


def _tables(family):
    """(code -> entry, name -> code) of `family` ("v6" or anything else = IPv4)."""
    return (V6_OPTIONS, NAME_TO_CODE6) if family == "v6" else (V4_OPTIONS, NAME_TO_CODE)


# ── Kea's own standard options (Q291, RL) ─────────────────────────────────────
#
# Kea takes an option by its NAME alone, for every option it has a definition of, and answers it with its code. The catalogs above name the
# options Jen's pages offer; this is Kea's whole table (`std_option_defs.h` and `docsis3_option_defs.h` at 3.0.5, 3.2.1 and 3.3.4), kept per Kea
# minor in `jen/data/kea_standard_options.json`: {minor: {"dhcp4" | "dhcp6": {space: {name: [code, type, array, record types, encapsulates]}}}}.
# Every name of it was given ALONE to the real daemons and the code each answered is the table's (`tests/vectors/q291_standard_options.json`,
# `tests/kea_compat/test_q291_standard_options.py`; `tests/test_q291_i_standard_options.py` holds the file to the recording).
# It is for RESOLVING a name. It adds no option to any page's list.
KEA_STANDARD_FILE = pathlib.Path(__file__).resolve().parent.parent / "data" / "kea_standard_options.json"
_SERVICE_OF = {"v4": "dhcp4", "v6": "dhcp6"}


def _standard_tables(path=KEA_STANDARD_FILE) -> dict:
    """`{family: (codes, names, types)}`: `codes[(space, name)]` a code, `names[(space, code)]` a name, `types[(space, code)]` `(type, array,
    record types)`. The three Kea minors agree on every name's code (a test holds it), so one answer serves them all; a TYPE the minors do not
    agree on is left out, and a value of that option is compared as it is written. Raises for a file that is not there, cannot be read or is
    not of this shape (`_load_standard` is what the product calls)."""
    with open(path, encoding="utf-8") as handle:
        recorded = json.load(handle)
    if not isinstance(recorded, dict) or not recorded:
        raise ValueError("the table is not `{minor: {dhcp4, dhcp6}}`")
    out = {}
    for family, service in _SERVICE_OF.items():
        codes: dict = {}
        names: dict = {}
        types: dict = {}
        unsure = set()
        for minor in sorted(recorded):
            for space, table in recorded[minor][service].items():
                for name, (code, kind, array, record, _encapsulates) in table.items():
                    if type(code) is not int or not isinstance(kind, str) or not isinstance(record, list):
                        raise ValueError(
                            f"the entry {space}:{name} is not `[code, type, array, record types, encapsulates]`"
                        )
                    codes.setdefault((space, name), code)
                    names.setdefault((space, code), name)
                    spec = (kind, bool(array), tuple(record))
                    if types.setdefault((space, code), spec) != spec:
                        unsure.add((space, code))
        for key in unsure:
            del types[key]
        out[family] = (codes, names, types)
    return out


def _load_standard(path=KEA_STANDARD_FILE) -> dict:
    """(Q291, reader A2 F6) `_standard_tables(path)`, or NO table where the file is not there, is empty, is cut short or is of another shape:
    Jen starts all the same, as it does on a defaults vector it cannot read (`kea_api_config.load_vector`), and says so once, in the log. With no
    table a name means what it meant until 7.4.3 (Jen's own catalog), and an option value Jen then knows no type for is compared as it is
    written, so an import check that cannot tell refuses."""
    try:
        return _standard_tables(path)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        logger.error(
            "dhcp_options: Kea's table of standard option names (%s) cannot be read (%s: %s). Jen goes on without it: an option written by a "
            "name that is not in Jen's own catalog is not recognized, and an import into more than one server may be refused over it. "
            "Reinstall Jen to put the file back.",
            path,
            type(error).__name__,
            error,
        )
        return {family: ({}, {}, {}) for family in _SERVICE_OF}


KEA_STANDARD = _load_standard()


def _family_of(family) -> str:
    return "v6" if family == "v6" else "v4"


def standard_code(name, family="v4", space=None):
    """The code Kea itself gives the option `name` of `space` (the family's own when None), or None: Kea has no standard option of that name there.
    Names are Kea's, to the letter (it refuses `ROUTERS`)."""
    family = _family_of(family)
    if not isinstance(name, str):
        return None
    return KEA_STANDARD[family][0].get((space or SPACE[family], name))


def standard_name(code, family="v4", space=None):
    """Kea's own name of option `code` in `space`, or None."""
    family = _family_of(family)
    return KEA_STANDARD[family][1].get((space or SPACE[family], code))


def standard_type(code, family="v4", space=None):
    """`(type, array, record types)` of Kea's own definition of option `code` in `space`, or None: Kea has none, or its minors do not agree."""
    family = _family_of(family)
    return KEA_STANDARD[family][2].get((space or SPACE[family], code))


def _defined(definitions) -> list:
    """Every definition of some `option-def` lists, in their order."""
    return [entry for held in definitions if isinstance(held, list) for entry in held if isinstance(entry, dict)]


def option_code(name, family="v4", space=None, *definitions):
    """(Q291, RL, D-I2) THE answer to "what code does this name mean, in this family and space": the configuration's own definitions first (each of
    `definitions` an `option-def` list, a client class's own before the section's, the order Kea reads them in), then Kea's table of standard
    options, then the name Jen's catalog writes for an option Kea has no definition of (`tftp-servers`, 150). None when nobody knows the name.

    Measured on real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4: Kea refuses a definition that takes a standard option's name or code in its
    space, and two definitions of one name in one space, so within one space a name never means two codes and the order here decides nothing."""
    family = _family_of(family)
    space = space or SPACE[family]
    if not isinstance(name, str) or not name:
        return None
    for entry in _defined(definitions):
        if (
            entry.get("name") == name
            and (entry.get("space") or SPACE[family]) == space
            and entry.get("code") is not None
        ):
            return entry["code"]
    found = standard_code(name, family, space)
    if found is None and space == SPACE[family]:
        found = _tables(family)[1].get(name)
    return found


def option_name(code, family="v4", space=None, *definitions):
    """The name of option `code` in `space`: the configuration's own definition's, else Kea's, else the catalog's; None when it has none."""
    family = _family_of(family)
    space = space or SPACE[family]
    for entry in _defined(definitions):
        if entry.get("code") == code and (entry.get("space") or SPACE[family]) == space and entry.get("name"):
            return entry["name"]
    found = standard_name(code, family, space)
    if found is None and space == SPACE[family]:
        found = (_tables(family)[0].get(code) or {}).get("name")
    return found


TYPES = frozenset(
    {
        "ip",
        "ip-list",
        "ip-pair-list",
        "string",
        "fqdn",
        "fqdn-list",
        "boolean",
        "uint8",
        "uint16",
        "uint32",
        "int32",
        "hex",
        "classless-routes",
        "ipv6",
        "ipv6-list",
    }
)

# codes 3 and 6 at SUBNET level are SET on the Edit Subnet form; the Options page removes them (Q291, B2-F13)
MANAGED_AT_SUBNET = frozenset({3, 6})
# (Q281, D4) code 23 (dns-servers) at SUBNET level of an IPv6 subnet is the Edit page's field
MANAGED_AT_SUBNET6 = frozenset({23})

LEVELS = ("global", "shared-network", "subnet", "pool", "class")

_HEX_RE = re.compile(r"^(0x)?[0-9a-fA-F]*$")
_FQDN_RE = re.compile(
    r"^(?=.{1,253}$)[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.?$"
)


def catalog_choices(family="v4") -> list[dict]:
    """[{code, name, type}] sorted by code — for the Add form's select."""
    table, _names = _tables(family)
    return [{"code": c, "name": v["name"], "type": v["type"]} for c, v in sorted(table.items())]


def type_for(code, family="v4") -> str | None:
    entry = _tables(family)[0].get(code)
    return entry["type"] if entry else None


# ── validation ────────────────────────────────────────────────────────────


def _split(data: str) -> list[str]:
    return [p.strip() for p in (data or "").split(",") if p.strip()]


def _ipv4(s: str) -> bool:
    try:
        ipaddress.IPv4Address(s)
        return True
    except ValueError:
        return False


def _uint(data: str, bits: int) -> str | None:
    v = whole((data or "").strip())  # (Q281) the one reading of a whole number
    if v is None:
        return "must be a whole number"
    if not 0 <= v < 2**bits:
        return f"must be between 0 and {2**bits - 1}"
    return None


def _ipv6_problem(text: str) -> str | None:
    """(Q281) None when `text` is one IPv6 address, else why not. An IPv4 address is named as one, and a zone id (`%eth0`) is refused:
    Kea's option data takes neither."""
    if "%" in text:
        return "a zone id such as %eth0 is not allowed"
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return "an IPv4 address is not allowed here" if _ipv4(text) else "not an IPv6 address"
    return None


def _ipv6_list_error(parts: list[str]) -> str | None:
    bad = [(p, _ipv6_problem(p)) for p in parts]
    bad = [(p, why) for p, why in bad if why]
    if not bad:
        return None
    head = f"not {'an IPv6 address' if len(bad) == 1 else 'IPv6 addresses'}: {', '.join(p for p, _w in bad)}"
    reasons = sorted({why for _p, why in bad if why != "not an IPv6 address"})
    return f"{head} ({'; '.join(reasons)})" if reasons else head


def validate(opt_type: str, data: str) -> str | None:
    """Error text for `data` as `opt_type`, or None when valid."""
    data = (data or "").strip()
    if opt_type not in TYPES:
        return f"unknown option type {opt_type!r}"
    if not data:
        return "a value is required"

    if opt_type == "ipv6":
        why = _ipv6_problem(data)
        return (
            None
            if why is None
            else (
                "must be an IPv6 address (" + why + ")" if why != "not an IPv6 address" else "must be an IPv6 address"
            )
        )
    if opt_type == "ipv6-list":
        return _ipv6_list_error(_split(data)) or (None if _split(data) else "a value is required")
    if opt_type == "ip":
        return None if _ipv4(data) else "must be an IPv4 address"
    if opt_type == "ip-list":
        bad = [p for p in _split(data) if not _ipv4(p)]
        return f"not {'an IPv4 address' if len(bad) == 1 else 'IPv4 addresses'}: {', '.join(bad)}" if bad else None
    if opt_type == "ip-pair-list":
        parts = _split(data)
        if not parts or len(parts) % 2:
            return "must be an even number of IPv4 addresses (destination, router, …)"
        bad = [p for p in parts if not _ipv4(p)]
        return f"not {'an IPv4 address' if len(bad) == 1 else 'IPv4 addresses'}: {', '.join(bad)}" if bad else None
    if opt_type == "string":
        return None
    if opt_type == "fqdn":
        return None if _FQDN_RE.match(data) else "must be a valid domain name"
    if opt_type == "fqdn-list":
        if not _split(data):
            return "a value is required"  # (Q281, FACTS A3) Kea holds a list of nothing as an empty option
        bad = [p for p in _split(data) if not _FQDN_RE.match(p)]
        return (
            f"not {'a valid domain name' if len(bad) == 1 else 'valid domain names'}: {', '.join(bad)}" if bad else None
        )
    if opt_type == "boolean":
        return None if data.lower() in ("true", "false") else "must be true or false"
    if opt_type == "uint8":
        return _uint(data, 8)
    if opt_type == "uint16":
        return _uint(data, 16)
    if opt_type == "uint32":
        return _uint(data, 32)
    if opt_type == "int32":
        try:
            v = int(data)
        except ValueError:
            return "must be a whole number"
        return None if -(2**31) <= v < 2**31 else "must fit in a signed 32-bit integer"
    if opt_type == "hex":
        body = data[2:] if data.lower().startswith("0x") else data
        body = body.replace(":", "").replace(" ", "")
        if not body or not _HEX_RE.match(body) or len(body) % 2:
            return "must be an even-length hex string (e.g. 0a1b2c or 0x0a1b2c)"
        return None
    if opt_type == "classless-routes":
        # Kea csv syntax: "192.168.10.0/24 - 10.0.0.1, 10.0.0.0/8 - 10.0.0.2"
        for pair in _split(data):
            if " - " not in pair:
                return f"each route must be 'network/prefix - router': {pair!r}"
            net, _, gw = pair.partition(" - ")
            try:
                ipaddress.IPv4Network(net.strip(), strict=False)
            except ValueError:
                return f"not an IPv4 network: {net.strip()!r}"
            if not _ipv4(gw.strip()):
                return f"not an IPv4 router: {gw.strip()!r}"
        return None
    return None  # pragma: no cover — every TYPES member handled above


#: (Q282, C9) the most bytes of data ONE option may carry: one number for both families (the maintainer's call, from the measurements of `pass/q282/s1/FACTS.md` part E,
#: records `out/<version>/E6.jsonl`, `E4.jsonl`, `E2x4.jsonl`, the same on 3.0.5, 3.2.1 and 3.3.4). Kea refuses no size at `-t`, at a start or at `config-set`: what stops it is
#: the packet. IPv6 never splits an option and 65,491 bytes arrive (`E6-bytes-65491`, 65,492 do not: "Message too long"), a Solicit reply with an IA_NA carries about 40 bytes more;
#: IPv4 splits text, raw bytes and name lists into instances of 253 bytes (RFC 3396) and 64,500 arrive (`E4-bytes-64500`, `E4-bytes-64800` does not). 60,000 is under both.
#: An IPv4 list of addresses, of pairs of addresses (static routes) or of classless routes is NOT split: past 255 bytes the reply is broken (`DHCP4_PACKET_PACK_FAIL`, `E4-list-63`
#: is sent and `E4-list-64` is not): 63 addresses, 31 pairs.
OPTION_BYTES_MAX = 60000
OPTION_BYTES_MAX_V4_UNSPLIT = 255
_V4_UNSPLIT_TYPES = frozenset({"ip-list", "ip-pair-list", "classless-routes"})


#: (Q282, C9) custom codes Kea refuses to hold as the raw hex Jen writes for one, by family (records `EC6`, `EC4`, `EC2x6`, `EC3x4` of `pass/q282/s1/out/<version>/`).
#: Refused whatever the body is or what it is called: IPv6 code 144 (DNR: all seven bodies tried were refused, `EC2-144-*`), IPv4 code 255 (`invalid option code '255': reserved
#: for END`, `EC4-255`). Every other IPv6 code that `-t` refuses with a two-byte body takes a body of the right shape (3 takes 16 bytes, 60 takes 4: `EC2-3-16b`,
#: `EC2-60-4b`), so it is not refused by number: Kea's own sentence answers a body it does not take, at the preflight.
CUSTOM_CODES_REFUSED = {"v4": frozenset({255}), "v6": frozenset({144})}
#: IPv4 codes Kea already defines in the dhcp4 space: written under another name than Kea's own (Jen's `custom-<code>`) Kea refuses them
#: (`specified option name 'custom-N' does not match the option definition: 'dhcp4.<name>'`, `EC4-<code>`: 125 codes, the same on the three versions).
KEA_DEFINED_CODES4 = frozenset(
    {*range(1, 80), 81, 82, *range(85, 95), *range(97, 102), 108, 112, 113, 114, 116, 117, 118, 119, 121, 122, 124, 125}
    | {136, 137, 138, 141, 143, 146, 151, 152, 153, 154, 155, 156, 157, 159, 162, 212, 213}
)


def custom_code_refused(code: int, family="v4", name: str | None = None) -> bool:
    """(Q282, C9) Does Kea refuse `code` as a custom option written the way Jen writes one (raw hex, `csv-format` false)? `name` is the name an IPv4 custom option is
    written under: a code Kea defines is refused under any name but its own, and Jen cannot know Kea's, so it is refused when the name is the default `custom-<code>`
    or empty."""
    v6 = family == "v6"
    if code in CUSTOM_CODES_REFUSED["v6" if v6 else "v4"]:
        return True
    return not v6 and code in KEA_DEFINED_CODES4 and (not name or name == f"custom-{code}")


def _fqdn_bytes(name: str) -> int:
    """The bytes of one domain name in the wire format (RFC 1035): a length octet and the label for each label, and the root."""
    labels = [p for p in name.strip().rstrip(".").split(".") if p]
    return sum(len(p) + 1 for p in labels) + 1


def wire_bytes(opt_type: str, data: str) -> int:
    """(Q282, C9) How many bytes the value `data` of an option of `opt_type` takes in the option itself, as Kea builds it from the text. `validate` has
    passed: an address list is its addresses, a text is its UTF-8 bytes, a domain list is each name in the wire format, a hex value is its bytes."""
    text = (data or "").strip()
    parts = _split(text)
    if opt_type == "ipv6":
        return 16
    if opt_type == "ipv6-list":
        return 16 * len(parts)
    if opt_type == "ip":
        return 4
    if opt_type in ("ip-list", "ip-pair-list"):
        return 4 * len(parts)
    if opt_type == "string":
        return len(text.encode("utf-8"))
    if opt_type == "fqdn":
        return _fqdn_bytes(text)
    if opt_type == "fqdn-list":
        return sum(_fqdn_bytes(p) for p in parts)
    if opt_type in ("boolean", "uint8"):
        return 1
    if opt_type == "uint16":
        return 2
    if opt_type in ("uint32", "int32"):
        return 4
    if opt_type == "hex":
        body = text[2:] if text.lower().startswith("0x") else text
        return len(body.replace(":", "").replace(" ", "")) // 2
    if opt_type == "classless-routes":
        total = 0
        for pair in parts:
            net = pair.partition(" - ")[0].strip()
            try:
                prefix = ipaddress.IPv4Network(net, strict=False).prefixlen
            except ValueError:
                continue
            total += 1 + (prefix + 7) // 8 + 4
        return total
    return len(text)


def length_error(opt_type: str, data: str, family="v4") -> str | None:
    """(Q282, C9) None, or the sentence for a value that is more bytes than one option of `family` may carry (`OPTION_BYTES_MAX`; IPv4 lists of addresses,
    of pairs of addresses and of classless routes are held to 255). Call it after `validate`."""
    limit = OPTION_BYTES_MAX
    if family != "v6" and opt_type in _V4_UNSPLIT_TYPES:
        limit = OPTION_BYTES_MAX_V4_UNSPLIT
    if wire_bytes(opt_type, data) > limit:
        return f"This option is too long: {limit} bytes at most."
    return None


def normalize(opt_type: str, data: str, family="v4") -> str:
    """The canonical form Jen writes: list types joined with ", ", single
    values stripped, booleans lower-cased, hex without 0x/colons, (Q282) a
    text with its comma and backslash escaped as Kea reads them."""
    data = (data or "").strip()
    if opt_type == "ipv6":
        return str(ipaddress.IPv6Address(data))
    if opt_type == "ipv6-list":
        # (Q281, FACTS A3) Kea holds a space after a comma as written: IPv6 lists are written the way Kea's own examples are, with none
        return ",".join(str(ipaddress.IPv6Address(p)) for p in _split(data))
    if opt_type == "fqdn-list" and family == "v6":
        return ",".join(_split(data))
    if opt_type in ("ip-list", "ip-pair-list", "fqdn-list"):
        return ", ".join(_split(data))
    if opt_type == "classless-routes":
        out = []
        for pair in _split(data):
            net, _, gw = pair.partition(" - ")
            out.append(f"{net.strip()} - {gw.strip()}")
        return ", ".join(out)
    if opt_type == "boolean":
        return data.lower()
    if opt_type == "hex":
        body = data[2:] if data.lower().startswith("0x") else data
        return body.replace(":", "").replace(" ", "").lower()
    if opt_type == "string":
        # (Q282, C3) the ONE place a text is turned into the `data` Kea reads (`text_to_kea`, below): every writer of a catalog option, the Options page and both importers,
        # passes through here, so no value is escaped by a second call
        return text_to_kea(data)
    return data


# ── a text option (Q282, C3) ──────────────────────────────────────────────
#
# Kea reads the `data` of a `csv-format` option as a comma separated list and a single-value option takes only the FIRST field, so a text with a comma
# was sent cut at it (`EST5EDT4,M3.2.0/02:00,M11.1.0/02:00` went out as `EST5EDT4`). Kea's own escape is a backslash: `\,` is a comma that does not
# split and `\\` is one backslash; a backslash before any other character is kept. The records (`pass/q282/s1/out/<version>/A6.jsonl` and `A4.jsonl`,
# the bytes of the option in the reply on 3.0.5, 3.2.1 and 3.3.4): `a\,b` sent `a,b`, `a\\b` sent `a\b`, `a\\\,b` sent `a\,b`, `a\b` sent `a\b`, `a"b`
# sent `a"b`; the sweep of every string of up to five characters over a, backslash, quote, comma and space (`A5x6.jsonl`, `A5x4.jsonl`, 5,009 rows each,
# the three versions alike) agrees with this pair on every row. Only a catalog option of type "string" is written this way: an fqdn, an fqdn list, an address list and a custom option (hex, `csv-format`
# false) are untouched.


def text_to_kea(value: str) -> str:
    """(Q282, C3) The `data` that makes Kea send exactly `value`: each backslash doubled and each comma escaped."""
    return (value or "").replace("\\", "\\\\").replace(",", "\\,")


def text_from_kea(data: str) -> str:
    """(Q282, C3) The text Kea sends for held `data`, the inverse of `text_to_kea` over everything it writes: two backslashes are one, a backslash and a
    comma are a comma and any other backslash stays. A bare comma stays too: the text the file holds is shown, and `has_bare_comma` says Kea sends only up to it."""
    text = str(data if data is not None else "")
    out = []
    i = 0
    while i < len(text):
        if text[i] == "\\" and text[i + 1 : i + 2] in ("\\", ","):
            out.append(text[i + 1])
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def has_bare_comma(data: str) -> bool:
    """(Q282, C3) True when held `data` has a comma that is not escaped: Kea sends such a value only up to its first comma."""
    text = str(data if data is not None else "")
    i = 0
    while i < len(text):
        if text[i] == "\\":
            i += 2 if text[i + 1 : i + 2] in ("\\", ",") else 1
        elif text[i] == ",":
            return True
        else:
            i += 1
    return False


def is_text_entry(o: dict, family="v4") -> bool:
    """(Q282, C3) Is the option-data entry `o` a catalog option of type "string" written as `csv-format` text, so that `text_from_kea` is how its value is read."""
    if not isinstance(o, dict) or not o.get("csv-format", True):
        return False
    return _is_text_code(o, family)


def _is_text_code(o: dict, family="v4") -> bool:
    table, _names = _tables(family)
    space, code = entry_key(o, family)
    return (
        space == SPACE["v6" if family == "v6" else "v4"]
        and isinstance(code, int)
        and (table.get(code) or {}).get("type") == "string"
    )


def database_text(data) -> str:
    """(Q286, JV) What Kea sends for a TEXT option value held in its hosts DATABASE: nothing is unescaped and the value is cut at its first
    comma (measured: `pass/q283/e6/FACTS.md` - `a,b` went out as `a`, `a\\,b` as `a\\`, a doubled backslash stayed doubled)."""
    return str(data if data is not None else "").split(",")[0]


def database_differs(o: dict, family="v4") -> bool:
    """(Q286, JV) Is `o` a text option of a hosts database that Kea does not send as it reads: a text held plainly with a comma or a backslash."""
    if not is_text_entry(o, family):
        return False
    data = str(o.get("data") or "")
    return "," in data or "\\" in data


def database_form(entries, family="v4") -> list:
    """(Q283, E6) The option-data entries of a reservation as Kea's hosts DATABASE takes them, from the entries the configuration FILE takes (a text escaped, as
    `normalize` writes it). Kea keeps the `data` of a database host as written and reads it back split on every comma with NO unescape (the wire cells of
    `pass/q283/e6/FACTS.md`, kea-dhcp4 3.0.5, 3.2.1 and 3.3.4 alike: the escaped `boot\\\\x64` went out with both backslashes, `a\\,b` went out as `a\\`), so the
    escape is right only in the file. A text with no comma and no backslash is sent as the plain text; a text with either is sent as `csv-format` false
    with the hex of its UTF-8 bytes, the one form that put the intended bytes on the wire from the database and from the file. Everything that is not a
    catalog text option is returned as it is (options 43 and 150 arrive here already in `kea_form`'s shape). The entries given are not changed."""
    out = []
    for o in entries or []:
        if is_text_entry(o, family):
            text = text_from_kea(o.get("data", ""))
            o = dict(o)
            if "\\" in text or "," in text:
                o["csv-format"], o["data"] = False, text.encode("utf-8").hex()
            else:
                o["data"] = text
        out.append(o)
    return out


# ── options Kea does not take as text (Q288, LM) ──────────────────────────
#
# Two options of the IPv4 catalog are refused by a kea-dhcp4 with no `option-def` for them when written the way Jen writes a catalog option (`csv-format`
# text), by 3.0.5, 3.2.1 and 3.3.4 alike, at the global, subnet, class and reservation level (`kea-dhcp4 -t`; `tests/kea_compat/test_q288_m_importers.py`):
# 43 (`vendor-encapsulated-options`) has no text format of its own, and Kea has no definition of 150 at all. Both are written as bytes (`csv-format` false,
# hex in capitals, as Kea answers it). 150 is written with no `name`, because Kea drops the name of an option it has no definition for. An operator's own
# `option-def` that reads Jen's text keeps the text form, so a configuration Kea accepted before is written the same way.
#
# Bytes alone are not enough for 43. With no `option-def` kea-dhcp4 accepts them, reads them as sub-options and sends only what reads as one (`010203`, `0A` and
# `hello` go out as an empty option 43, a last `FF` is cut off), and `config-get` answers an empty string, so a later write over the API would store nothing.
# With a definition of type binary it sends and answers them as written (checked on the wire with 3.0.5, 3.2.1 and 3.3.4). `add_definition43` writes that one.

_AS_BYTES4 = frozenset({43, 150})
_DEFINITION43 = {"name": "vendor-encapsulated-options", "code": 43, "space": "dhcp4", "type": "binary"}
_SUBSPACE43 = "vendor-encapsulated-options-space"


def _dicts(doc):
    """Every dict of a configuration document, found without recursion."""
    stack = [doc]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            yield item
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _entries43(node: dict, key: str) -> list[dict]:
    """The entries of option 43 in the list `node[key]` (`option-data` or `option-def`)."""
    held = node.get(key)
    return [e for e in held if isinstance(e, dict) and entry_key(e) == ("dhcp4", 43)] if isinstance(held, list) else []


def bytes43(doc) -> int:
    """(Q288, LM) How many `option-data` entries of `doc` hold option 43 as bytes."""
    return sum(1 for node in _dicts(doc) for e in _entries43(node, "option-data") if e.get("csv-format") is False)


def definition43(dhcp4_cfg: dict, apart_from=()) -> str:
    """(Q289, NG) What `add_definition43` would answer, with nothing changed: "added", "defined" or "sub-options". `apart_from` holds the entries that are about to be saved or deleted.

    A client class may define 43 for its own options (Kea's documented form for PXE clients). That definition reads nothing outside the class, so it never answers "defined" here, and the
    class's own entries do not stop the global one: they keep their own definition (kea-dhcp4 3.0.5, 3.2.1 and 3.3.4 on the wire). An entry with no value stops it unless it says
    `csv-format` false, as every answer of `config-get` does, or `never-send`: Kea takes those two beside the definition and refuses any that is neither ("no option value specified")."""
    if _entries43(dhcp4_cfg, "option-def"):
        return "defined"
    apart = [c for c in _named(dhcp4_cfg, "client-classes") if _entries43(c, "option-def")]
    skip = {id(node) for c in apart for node in _dicts(c)} | {id(e) for e in apart_from}
    if apart:
        # the definitions of sub-options are always global: beside a class that defines 43 itself they may be that class's, and they stop nothing
        skip |= {id(d) for d in _named(dhcp4_cfg, "option-def")}
    for node in _dicts(dhcp4_cfg):
        if id(node) in skip:
            continue
        if node.get("space") == _SUBSPACE43 or any(
            not e.get("data") and e.get("csv-format") is not False and not _never_sent(e) and id(e) not in skip
            for e in _entries43(node, "option-data")
        ):
            return "sub-options"
    return "added"


def add_definition43(dhcp4_cfg: dict) -> str:
    """(Q288, LM; Q289, NG) Put a binary `option-def` for option 43 into `dhcp4_cfg`, which is changed: "added"; "defined" when the configuration itself defines 43
    already; "sub-options" when it uses 43 for sub-options or sends it with no value, where a binary definition makes Kea refuse it (`definition43`)."""
    outcome = definition43(dhcp4_cfg)
    if outcome == "added":
        dhcp4_cfg.setdefault("option-def", []).append(dict(_DEFINITION43))
    return outcome


def _never_sent(entry: dict) -> bool:
    """(Q289, NF) Is this a `never-send` entry that has no value? Kea answers such an entry with no `data` at all, and one whose bytes it does not report with `data` "" (kea-dhcp4 and kea-dhcp6
    3.0.5, 3.2.1 and 3.3.4), so the two are told apart by the key."""
    return bool(entry.get("never-send")) and "data" not in entry


def _text_reads(code: int, data: str, option_defs) -> bool:
    """(Q288, LM) Does the configuration's own `option-def` list read `data` written as text for option `code` of the dhcp4 space."""
    for d in option_defs if isinstance(option_defs, list) else []:
        if not isinstance(d, dict) or d.get("code") != code or (d.get("space") or "dhcp4") != "dhcp4":
            continue
        kind = d.get("type")
        if code == 43:
            return kind == "binary"  # under `string` Kea would send the hex digits themselves as text
        # the text of 150 is written under Jen's name for it: a definition by another name is not the one Kea reads it with
        return d.get("name") == V4_OPTIONS[code]["name"] and (
            kind == "string" or (kind == "ipv4-address" and (bool(d.get("array")) or "," not in data))
        )
    return False


def kea_form(entry, option_defs=None):
    """(Q288, LM) The `option-data` entry `entry` as kea-dhcp4 takes it in a configuration whose `option-def` list is `option_defs`: a catalog
    option 43 or 150 written as text comes back as its bytes, every other entry is returned as it is. The entry given is not changed."""
    if not isinstance(entry, dict) or not entry.get("csv-format", True) or (entry.get("space") or "dhcp4") != "dhcp4":
        return entry
    code = entry.get("code")
    if code not in _AS_BYTES4:
        return entry
    data = str(entry.get("data") or "")
    if _text_reads(code, data, option_defs):
        return entry
    out = dict(entry)
    out["csv-format"] = False
    if code == 43:
        out["data"] = normalize("hex", data).upper()
    else:
        out["data"] = b"".join(ipaddress.IPv4Address(p).packed for p in _split(data)).hex().upper()
        out.pop("name", None)
    return out


#: (Q288, CFG-017; measured on kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4) The options that hold sub-options, code -> the space of those. For one written as bytes, Kea's
#: `config-get` answers `data` "" and `config-write` writes that "" into the file; a `config-set` of the answer is accepted and the bytes are gone. Only 43 takes a definition of its
#: own, which makes Kea report it (`add_definition43`); Kea refuses a definition for each of the others.
_HOLDERS = {
    "v4": {43: "vendor-encapsulated-options-space", 82: "dhcp-agent-options-space", 122: "cablelabs-client-conf"},
    "v6": {
        45: "client-data",
        56: "v6-ntp-server-suboptions",
        66: "rsoo-opts",
        94: "s46-cont-mape-options",
        95: "s46-cont-mapt-options",
        96: "s46-cont-lw-options",
    },
}


def _named(node, key) -> list[dict]:
    lst = node.get(key) if isinstance(node, dict) else None
    return [x for x in lst if isinstance(x, dict)] if isinstance(lst, list) else []


def _scopes(section, family):
    """(node, the words for it, its kind, the subnet it is in) for every object of a Dhcp4 or Dhcp6 map that can hold an `option-data` list."""
    subnet_key = "subnet6" if family == "v6" else "subnet4"
    yield section, "the global level", "global", None
    for r in _named(section, "reservations"):
        yield r, _reservation_words(r, None), "reservation", None
    for c in _named(section, "client-classes"):
        yield c, f"client class {c.get('name')}", "class", None
    subnets = _named(section, subnet_key)
    for network in _named(section, "shared-networks"):
        yield network, f"shared network {network.get('name')}", "shared-network", None
        subnets += _named(network, subnet_key)
    for subnet in subnets:
        where = f"subnet {subnet.get('id')}"
        yield subnet, where, "subnet", subnet
        for pool in _named(subnet, "pools"):
            yield pool, f"{where}, pool {pool.get('pool')}", "pool", subnet
        for pool in _named(subnet, "pd-pools"):
            yield pool, f"{where}, prefix pool {pool.get('prefix')}", "pd-pool", subnet
        for r in _named(subnet, "reservations"):
            yield r, _reservation_words(r, subnet.get("id")), "reservation", subnet


#: (Q290, PI) the identifiers a reservation is named by in words, in this order: the first one it has
_NAMED_BY = ("hw-address", "duid", "client-id", "circuit-id", "flex-id")


def _reservation_words(reservation: dict, subnet_id) -> str:
    """(Q290, PI) The words for one reservation: its own identifier, so that two reservations of one subnet never read the same."""
    ident = next((str(reservation[n]) for n in _NAMED_BY if reservation.get(n)), "")
    if subnet_id is None:
        return f"the global reservation {ident}" if ident else "a global reservation"
    return f"the reservation {ident} in subnet {subnet_id}" if ident else f"a reservation of subnet {subnet_id}"


def _place(node, kind, subnet):
    """What names an object of `_scopes` in the daemon's answer and in its file alike, whatever the order of the lists or the spelling of a range or an identifier; None for one that nothing names."""
    from jen.services import kea_config_edit as _edit

    if kind == "global":
        return (kind,)
    if kind in ("class", "shared-network"):
        name = node.get("name")
        return (kind, name) if isinstance(name, str) and name else None
    at = subnet.get("id") if subnet is not None else 0
    if kind == "subnet":
        return (kind, at) if at is not None else None
    if kind == "reservation":
        found = tuple(
            (n, _edit.identifier_bytes(node.get(n))) for n in _edit.RESERVATION_IDENTIFIERS if node.get(n) is not None
        )
        return (kind, at, found) if found and all(v for _n, v in found) else None
    text = node.get("pool") if kind == "pool" else f"{node.get('prefix')}/{node.get('prefix-len')}"
    span = _edit.pool_range(text) if isinstance(text, str) else None
    return (kind, at, span) if span else None


def _definitions(node) -> dict:
    """`{(space, code): the option definition}` of the `option-def` list of a section or a client class."""
    return {(d.get("space"), d.get("code")): d for d in _named(node, "option-def")}


def _in_force(key, own, wide, family):
    """The definition Kea reads option `key` (space, code) with: the client class's own first, then the global one. Kea writes the space out; a file may leave out the family's own."""
    space, code = key
    names = [space] + ([None, ""] if space == SPACE["v6" if family == "v6" else "v4"] else [])
    return next((defs[(n, code)] for defs in (own, wide) for n in names if (n, code) in defs), None)


def _coded(entry, own, wide, family) -> tuple:
    """`entry_key`, with a name that only an option definition of this configuration knows resolved to its code."""
    space, code = entry_key(entry, family)
    if entry.get("code") is None and isinstance(code, str):
        for defs in (own, wide):
            for (found_space, found), d in defs.items():
                if d.get("name") == code and (found_space or SPACE["v6" if family == "v6" else "v4"]) == space:
                    return space, found
    return space, code


def _sub_space(key, definition, family):
    """The option space of the sub-options `key` holds when Kea does NOT report bytes written into it, else None. (Q289, NE) A definition vouches only when it makes Kea report the bytes: one of
    type `empty` that encapsulates a space makes ANY option a holder like 43, in any space (measured with 43, with 224 and with an option inside another option's space). One of type `empty`
    that encapsulates nothing is None: Kea drops the bytes when it loads them, so there is nothing left to lose."""
    if definition is not None:
        return (definition.get("encapsulate") or None) if definition.get("type") == "empty" else None
    if key[0] != SPACE["v6" if family == "v6" else "v4"]:
        return None
    return _HOLDERS["v6" if family == "v6" else "v4"].get(key[1])


class Loss(NamedTuple):
    """One value that sending a configuration would lose, or a later change would."""

    entry: dict
    where: str  # the words for the place
    code: object  # the option's code; "space.code" in an option space that is not the family's own
    kind: str  # "global", "class", "shared-network", "subnet", "pool", "pd-pool" or "reservation"
    why: str  # "held": the file has the bytes; "unknown": nobody could say; "defined-empty", "dropped", "undefined" or "no-definition": the CANDIDATE brings bytes Kea would not report
    empty_type: bool = False  # is the option defined with the type `empty` where it stands: Kea would not report bytes saved there either
    subnet: object = None  # the id of the subnet the place is in, None for one that is in none
    family: str = "v4"  # "v4" or "v6": which numbering `subnet` is in
    with_subs: bool = False  # (Q291, RJ) sub-options of this option stand at the same level: Kea reports those, and they stay whatever becomes of the bytes

    @property
    def prior(self) -> bool:
        """Is it a value the daemon (or its file) may hold already, not one the candidate brings?"""
        return self.why in ("held", "unknown")


def _held_in(places: dict, place, key, own_of, wide, family):
    """Do the daemon's FILE entries for `key` at `place` hold bytes: True, False, or None when the file has no such place or no such entry there."""
    entries = [
        o
        for node in (places.get(place) or [] if place is not None else [])
        for o in _opts(node)
        if _coded(o, own_of(node), wide, family) == key
    ]
    return any(str(o.get("data") or "").strip() for o in entries) if entries else None


def losses(running, candidate, family="v4", file=None) -> list[Loss]:
    """(Q288, CFG-017; Q289, NE and NF; Q290, PN) What sending `candidate` over Kea's API would lose. `running` is the map the daemon answered `config-get` with. `file` is the WITNESS: a
    function that answers the same map as somebody who knows it has it, True when the daemon's own answer is known to be whole (nothing is held anywhere it shows no value), or None when
    nobody knows; it is called at most once, and only when something needs it. Who may be that witness is the
    caller's to decide and is not decided here: for a `config-set` it is a map the daemon is KNOWN to hold (`kea_api_config._Witness`: the file the daemon started from, or the daemon's own
    answer where Jen sent the very document it runs), never a file Kea wrote from the answer that hides the bytes; for a `config-write` it is the file as it stands, whose bytes the write replaces.

    `config-get` answers `data` "" both for an option that has no value and for one whose bytes it does not report, so an empty holder (`_sub_space`) is judged in this order: a `never-send` one
    with no value has none; the witness's own entry at the same place says whether there are bytes; with no witness nobody can say, and it counts as lost. The same when only one of the two
    maps has the definition that makes Kea report it: a definition the candidate only now adds does not bring the bytes back.

    (Q291, RJ) Where the DAEMON shows that option with no value at that place (`running` has such an entry there), sub-options at the same level account for nothing: Kea serves the holder's own
    bytes and its sub-options together (option 43 `0104c0a8010a` beside sub-option 6 reached a client as `0104c0a8010a060108`; 82 and, on kea-dhcp6, 94 the same; real Kea 3.0.5, 3.2.1 and
    3.3.4). Until 7.4.4 such a level was passed where nobody knew, and the bytes were erased by the next change with success reported. Sub-options still account for an empty holder at a place
    where the daemon shows NO such option with no value: the layout is being written there (the Options page, an import), the daemon has nothing at that place to lose, and Kea sends only the
    sub-options of the level the option is taken from. `Loss.with_subs` says that such sub-options stand beside a loss, for the words of a way out and for nothing else."""
    lost: list[Loss] = []
    if not isinstance(candidate, dict):
        return lost
    known = isinstance(running, dict)
    running = running if known else {}
    own_space = SPACE["v6" if family == "v6" else "v4"]
    wide, was_wide = _definitions(candidate), _definitions(running)
    was_class = {c.get("name"): c for c in _named(running, "client-classes")}
    asked: list = []  # [(places, the file's own definitions)] once the file has been asked
    shown: list = []  # [the (place, key) pairs the daemon shows with no value; None when `running` was not read] once it is needed

    def shown_empty(node, kind, subnet, key) -> bool:
        """Does the daemon show option `key` with no value at this place? True where that cannot be said (`running` was not read, or nothing names the place): the witness decides then."""
        if not shown:
            found: set | None = set() if known else None
            for n, _words, k, s in _scopes(running, family) if known else ():
                mine = _definitions(n) if k == "class" else {}
                for entry in _opts(n):
                    if not entry.get("data") and not _never_sent(entry):
                        found.add((_place(n, k, s), _coded(entry, mine, was_wide, family)))
            shown.append(found)
        place = _place(node, kind, subnet)
        return shown[0] is None or place is None or (place, key) in shown[0] or (None, key) in shown[0]

    def in_the_file(node, kind, subnet, key):
        if not asked:
            section = file() if file is not None else None
            places: dict = {}
            for n, _words, k, s in _scopes(section, family) if isinstance(section, dict) else ():
                if _opts(n):
                    places.setdefault(_place(n, k, s), []).append(n)
            asked.append((places, _definitions(section) if isinstance(section, dict) else {}, section is True))
        places, defs, whole = asked[0]
        if whole:
            return False
        return _held_in(places, _place(node, kind, subnet), key, _definitions, defs, family) if places else None

    for node, where, kind, subnet in _scopes(candidate, family):
        here = _opts(node)
        if not here:
            continue
        at = (subnet.get("id") if subnet is not None else None, "v6" if family == "v6" else "v4")
        own = _definitions(node) if kind == "class" else {}
        was_own = _definitions(was_class.get(node.get("name"), node)) if kind == "class" else {}
        for o in here:
            key = _coded(o, own, wide, family)
            definition = _in_force(key, own, wide, family)
            sub = _sub_space(key, definition, family)
            name = key[1] if key[0] == own_space else f"{key[0]}.{key[1]}"
            if o.get("data"):
                if o.get("csv-format", True):
                    continue
                if definition is not None and definition.get("type") == "empty":
                    lost.append(Loss(o, where, name, kind, "defined-empty" if sub else "dropped", False, *at))
                elif sub:
                    lost.append(Loss(o, where, name, kind, "undefined" if name == 43 else "no-definition", False, *at))
                continue
            sub = sub or _sub_space(key, _in_force(key, was_own, was_wide, family), family)
            if sub is None or _never_sent(o):
                continue
            held = in_the_file(node, kind, subnet, key)
            if held is False:
                continue
            with_subs = any(x.get("space") == sub for x in here)
            if held is None and with_subs and not shown_empty(node, kind, subnet, key):
                continue
            lost.append(
                Loss(o, where, name, kind, "held" if held else "unknown", definition is not None, *at, with_subs)
            )
    return lost


def with_what_kea_reports(file_section, running, family="v4"):
    """(Q289, OS) The daemon's FILE as the daemon would report it: where `running` answers an option with no value because Kea does not report its bytes, the bytes of the file's own entry at the
    same place are left out. `file_section` itself when nothing of the kind is in it; it is never changed. Only for the question "has the daemon loaded this file": the bytes are in the daemon."""
    if not isinstance(file_section, dict) or not isinstance(running, dict):
        return file_section
    silent: set = set()
    wide = _definitions(running)
    for node, _where, kind, subnet in _scopes(running, family):
        own = _definitions(node) if kind == "class" and _opts(node) else {}
        for o in _opts(node):
            key = _coded(o, own, wide, family)
            if not o.get("data") and not _never_sent(o) and _sub_space(key, _in_force(key, own, wide, family), family):
                silent.add((_place(node, kind, subnet), key))
    silent = {pair for pair in silent if pair[0] is not None}
    if not silent:
        return file_section
    out = copy.deepcopy(file_section)
    wide = _definitions(out)
    found = False
    for node, _where, kind, subnet in _scopes(out, family):
        if not _opts(node):
            continue
        place, own = _place(node, kind, subnet), _definitions(node) if kind == "class" else {}
        for o in _opts(node):
            if o.get("data") and (place, _coded(o, own, wide, family)) in silent:
                o["data"], found = "", True
    return out if found else file_section


def brings(section, family="v4") -> list[Loss]:
    """(Q290) The bytes a document carries that Kea would take and then not report (`losses` of the document against itself, less what it merely shows with no value). A document with none is one
    whose every empty answer is true once Kea runs it: what Kea shows with no value there has none."""
    return [x for x in losses(section, section, family) if not x.prior]


def asked(section, family="v4") -> list[Loss]:
    """(Q290) The entries of a document that Kea shows with no value and nobody can vouch for from the document alone: the ones a witness is asked about."""
    return [x for x in losses(section, section, family) if x.prior]


def said_by(file_section, section, lost, family="v4") -> dict:
    """(Q290, PV) For each of `lost` (entries of `section` that Kea shows with no value): what `file_section` has at the same place - True for bytes, False for an entry with none, None where
    it has no such entry. Keyed by `(where, code)`. Only for a sentence: what a file SAYS decides nothing unless the daemon is known to run it."""
    if not isinstance(file_section, dict):
        return {(x.where, x.code): None for x in lost}
    there = {(x.where, x.code): x.why for x in losses(section, section, family, lambda: file_section)}
    return {(x.where, x.code): {"held": True, "unknown": None}.get(there.get((x.where, x.code)), False) for x in lost}


def _shown_empty(cfg, family) -> set:
    """The entries the pages mark: Kea answers no value for them, and that can mean two things. An entry whose value is there to be shown carries no mark."""
    return {id(x.entry) for x in losses(cfg, cfg, family) if not x.entry.get("data")}


def _where_for_reader(x: Loss) -> str:
    """(Q290, PI; RBAC-008) The words for a loss's place as the reader of this request may have them. A reservation's identifier is data of its subnet: an account that may not see that subnet (and,
    for a global reservation, any account that does not see every subnet, and a request with no signed-in user, an API key's) reads "a reservation of subnet N" instead. Outside a request the
    words are whole."""
    if x.kind != "reservation":
        return x.where
    from flask import has_request_context

    if not has_request_context():
        return x.where
    from flask_login import current_user

    if getattr(current_user, "is_authenticated", False):
        if current_user.all_subnets:
            return x.where
        if x.subnet is not None:
            from jen.services.access import can_access_subnet6

            if can_access_subnet6(x.subnet) if x.family == "v6" else current_user.can_access_subnet(x.subnet):
                return x.where
    return "a global reservation" if x.subnet is None else f"a reservation of subnet {x.subnet}"


def _by_code(lost: list) -> list:
    """`[(code, the words for its places)]`, the family's own codes first."""
    found: dict = {}
    for x in lost:
        found.setdefault(x.code, []).append(_where_for_reader(x))
    return sorted(found.items(), key=lambda item: (isinstance(item[0], str), item[0]))


def lost_words(lost: list, every: bool = False) -> str:
    """`option 43 at subnet 1 and client class ubnt`, one part per code; of `losses`. A sentence names three places of a code and counts the rest; with `every` (Q290, PI: a consent and what it
    did) each place is named."""
    parts = []
    for code, wheres in _by_code(lost):
        shown = wheres if every else wheres[:3]
        more = f" and {len(wheres) - 3} more places" if len(shown) < len(wheres) else ""
        parts.append(f"option {code} at {', '.join(shown)}{more}")
    return "; ".join(parts)


def lost_places(lost: list) -> list[str]:
    """(Q290, PI) The places `lost_words(every=True)` names, one string each, in its order: for a page that prints them one per line."""
    return [f"option {code} at {where}" for code, wheres in _by_code(lost) for where in wheres]


def held_addresses(o, family="v4") -> str | None:
    """(Q288, LM) The addresses of an option 150 held as bytes (`kea_form`), as `a.b.c.d, e.f.g.h`; None when `o` is not one."""
    if family == "v6" or not isinstance(o, dict) or o.get("csv-format") is not False or entry_key(o) != ("dhcp4", 150):
        return None
    body = str(o.get("data") or "").replace(":", "").replace(" ", "")
    try:
        raw = bytes.fromhex(body[2:] if body.lower().startswith("0x") else body)
    except ValueError:
        return None
    if not raw or len(raw) % 4:
        return None
    return ", ".join(str(ipaddress.IPv4Address(raw[i : i + 4])) for i in range(0, len(raw), 4))


def hex_text(o: dict, family="v4") -> str | None:
    """(Q283, E6) The text of a catalog text option held as `csv-format` false hex (what `database_form` writes and what Kea's `reservation-get` answers for it,
    in upper case), or None when `o` is not one or its bytes are not UTF-8 text: a reader shows the text and a writer re-sends the entry as it was read.
    (Q288, LM) Option 150 held as bytes is its addresses."""
    addresses = held_addresses(o, family)
    if addresses is not None:
        return addresses
    if not isinstance(o, dict) or o.get("csv-format") is not False or not _is_text_code(o, family):
        return None
    body = str(o.get("data") or "").replace(":", "").replace(" ", "")
    try:
        return bytes.fromhex(body[2:] if body.lower().startswith("0x") else body).decode("utf-8")
    except ValueError:
        return None


# ── effective options ─────────────────────────────────────────────────────


def entry_key(o: dict, family="v4") -> tuple:
    """(space, code-or-name) for an option-data entry. Code wins when
    present; a name-only entry resolves through `option_code` (Q291, RL: Kea's own table of standard names, in the entry's own space, then the
    catalog; before it only the catalog was asked, so `root-path` written by name was another option than 17); otherwise
    the bare name is the key. (Q281) `family="v6"` reads the dhcp6 space and catalog. A name only a definition of the configuration knows is
    resolved by the caller that holds the definitions (`option_code` with them, `_coded`)."""
    default_space = SPACE["v6" if family == "v6" else "v4"]
    if not isinstance(o, dict):
        return (default_space, None)
    space = o.get("space") or default_space
    code = o.get("code")
    if code is None:
        code = option_code(o.get("name"), family, space)
    return (space, code if code is not None else o.get("name"))


def only_for(o) -> list[str]:
    """(Q291, E13) The classes an option entry is for, [] for an entry that is for every client. Kea 3 takes `client-classes` (a list) on an entry of
    `option-data` and refuses the older `client-class` there; a row of a hosts database holds the same list as text in `client_classes`. Kea sends such
    an entry to a client in one of the classes whatever stands before or after it, and sends the untagged entry of the same option to every one else
    (measured: kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4, `pass/q291/I/cells/order5.py`)."""
    held = o.get("client-classes") if isinstance(o, dict) else None
    if held is None and isinstance(o, dict):
        held = o.get("client_classes")
    if isinstance(held, str):
        try:
            held = json.loads(held or "[]")
        except ValueError:
            held = [held]
    return [str(name) for name in held] if isinstance(held, list) else []


def is_option(o, code, family="v4", space=None, *definitions) -> bool:
    """(Q291, RT) Is the option-data entry `o` option `code` of option space `space` (left out: the family's own, `dhcp4` or `dhcp6`)? THE one answer
    for everything that looks for an option in a list to read, change or remove it: an entry is its space AND its code, so sub-option 6 of
    `vendor-encapsulated-options-space` is never the DNS servers (6) beside it. An entry with no `space` is in the family's own (measured: Kea
    3.0.5, 3.2.1 and 3.3.4 answer it with the space written out). A name-only entry has the code its name means (`option_code`, with `definitions`).
    (Q291, E13) An entry for the clients of named classes (`only_for`) is never the answer: Jen has no field for it, so it is kept as it is, and what
    Jen sets for the option is an entry of its own beside it."""
    own = SPACE[_family_of(family)]
    space = space or own
    if not isinstance(o, dict) or (o.get("space") or own) != space or only_for(o):
        return False
    held = o.get("code")
    return (option_code(o.get("name"), family, space, *definitions) if held is None else held) == code


def other_space(o, family="v4") -> dict:
    """(Q288, LP) `{"space": ...}` for an entry, or a row of a reservation's option, of another space than the family's own, else nothing."""
    space = o.get("space")
    return {"space": space} if space and space != SPACE[_family_of(family)] else {}


def value_at(container, code, family="v4") -> str:
    """(Q291, RT) The value of the family's own option `code` in the `option-data` of `container`, "" when it is not there. The first entry, the one
    Kea sends when an option is written twice (measured with kea-dhcp4). As written: it is asked for lists of addresses, never for a text option."""
    return next((o.get("data") or "" for o in _opts(container) if is_option(o, code, family)), "")


def with_value(entry: dict, data) -> dict:
    """(Q291, E16) The option-data entry `entry` with the value `data`, typed in a field that takes text: every other key of it is kept (`always-send`,
    `never-send`, `user-context`). The value it has already is no change. `csv-format` says how `data` is written, so an entry that held
    bytes says so no longer when its value is replaced by text."""
    if entry.get("data") == data:
        return entry
    out = {**entry, "data": data}
    if out.get("csv-format") is False:
        out["csv-format"] = True
    return out


def with_dns(options, dns: str) -> list:
    """(Q291, E16) A reservation's `option-data` with the DNS field's value: the list with its option 6 of dhcp4 set to `dns` where it stands
    (`with_value`), added at the end where it has none, and taken out for "". Every other entry is kept as it is, and so is an option 6 that shows no
    value (`never-send` alone) while the field is empty."""
    out = []
    for o in options or []:
        if not is_option(o, 6) or not (dns or o.get("data")):
            out.append(o)
        elif dns:
            out.append(with_value(o, dns))
            dns = ""
    if dns:
        out.append({"name": "domain-name-servers", "data": dns})
    return out


def _display(o: dict, family="v4") -> tuple[int | None, str]:
    """(code, name) for display, filling either from the catalog; (Q291, RL) the code of an option written by name alone is `entry_key`'s, so a
    page never shows one option under two keys. (Q291, RT) The catalog is the family's own space: an entry of another space takes neither a code nor a
    name from it (a sub-option named `routers` is not 3, and sub-option 6 is not `domain-name-servers`)."""
    table, _names = _tables(family)
    space, code = entry_key(o, family)
    code = o.get("code") if o.get("code") is not None or not isinstance(code, int) else code
    name = o.get("name")
    if name is None and space == SPACE[_family_of(family)] and code in table:
        name = table[code]["name"]
    return code, name or (f"code {code}" if code is not None else "?")


def _shown(o: dict, family="v4"):
    """The value a page shows for an entry that is not a text option: (Q288, LM) 150 held as bytes is its addresses."""
    addresses = held_addresses(o, family)
    return o.get("data", "") if addresses is None else addresses


def _opts(container) -> list[dict]:
    lst = container.get("option-data") if isinstance(container, dict) else None
    return [o for o in lst if isinstance(o, dict)] if isinstance(lst, list) else []


def _levels_for(dhcp4_cfg, subnet_id, pool=None, family="v4") -> list[tuple[str, list[dict]]]:
    from jen.services import kea_config_view as _view

    found = (_view.subnet6_by_id if family == "v6" else _view.subnet4_by_id)(dhcp4_cfg, subnet_id)
    if found is None:
        return []
    subnet, sn_name = found
    levels: list[tuple[str, list[dict]]] = [("global", _opts(dhcp4_cfg))]
    if sn_name is not None:
        sn = next(
            (n for n in (dhcp4_cfg.get("shared-networks") or []) if isinstance(n, dict) and n.get("name") == sn_name),
            None,
        )
        levels.append((f"shared-network:{sn_name}", _opts(sn)))
    levels.append(("subnet", _opts(subnet)))
    if pool is not None:
        p = next(
            (p for p in (subnet.get("pools") or []) if isinstance(p, dict) and same_pool(p.get("pool"), pool)),
            None,
        )
        levels.append(("pool", _opts(p)))
    return levels


def effective_options(dhcp4_cfg, subnet_id, pool=None, family="v4") -> list[dict]:
    """Walk global → shared-network → subnet → pool; a later level
    overrides an earlier one for the same (space, code). Each row:
    {code, name, data, source, overridden: [source, …]} — `overridden`
    lists the less-specific sources whose value lost, most-general first."""
    winners: dict[tuple, dict] = {}
    hidden = _shown_empty(dhcp4_cfg, family)
    for source, opts in _levels_for(dhcp4_cfg, subnet_id, pool, family):
        everyone = {entry_key(o, family) for o in opts if not only_for(o)}
        for k in [k for k in winners if k[2:] and k[:2] in everyone]:
            # (Q291, E13) a value for every client at a level hides the class's value of a wider one, for that class too
            del winners[k]
        for o in opts:
            classes = only_for(o)
            k = entry_key(o, family) + ((tuple(classes),) if classes else ())
            code, name = _display(o, family)
            prev = winners.get(k)
            row = {
                "code": code,
                "name": name,
                "data": text_from_kea(o.get("data", "")) if is_text_entry(o, family) else _shown(o, family),
                "source": source,
                "overridden": (prev["overridden"] + [prev["source"]]) if prev else [],
            }
            if id(o) in hidden:
                row["unreported"] = True  # (Q288) the key is there only then
            if k[0] != SPACE[_family_of(family)]:
                row["space"] = k[0]  # (Q291, RT) the key is there only for an entry of another option space
            if classes:
                row["classes"] = classes  # (Q291, E13) the key is there only for an entry of named classes
            winners[k] = row

    def _sort(kv):
        (_space, key, *_classes), _row = kv
        return (0, key) if isinstance(key, int) else (1, str(key))

    return [row for _k, row in sorted(winners.items(), key=_sort)]


def _container_for_level(dhcp4_cfg, level, key, family="v4"):
    """(container_dict, "ok") for `level`/`key` against `dhcp4_cfg` (the
    bare Dhcp4 map), or (None, "notfound"). Read-only counterpart of
    kea_config_edit._container_for_level4, which operates on the outer
    {"Dhcp4": …} shape needed for mutation — kept separate rather than
    imported, so this read-only module has no dependency on the one that
    writes."""
    from jen.services import kea_config_view as _view

    subnet_by_id = _view.subnet6_by_id if family == "v6" else _view.subnet4_by_id
    if level == "global":
        return dhcp4_cfg, "ok"
    if level == "shared-network":
        for sn in dhcp4_cfg.get("shared-networks") or []:
            if isinstance(sn, dict) and sn.get("name") == key:
                return sn, "ok"
        return None, "notfound"
    if level == "subnet":
        found = subnet_by_id(dhcp4_cfg, key)
        return (found[0], "ok") if found else (None, "notfound")
    if level == "pool":
        subnet_id, pool_str = key
        found = subnet_by_id(dhcp4_cfg, subnet_id)
        if found is None:
            return None, "notfound"
        for p in found[0].get("pools") or []:
            if isinstance(p, dict) and same_pool(p.get("pool"), pool_str):
                return p, "ok"
        return None, "notfound"
    if level == "class":
        # v5.19.0 (Q13) — a client-class's own option-data.
        for c in dhcp4_cfg.get("client-classes") or []:
            if isinstance(c, dict) and c.get("name") == key:
                return c, "ok"
        return None, "notfound"
    return None, "notfound"


def options_at(dhcp4_cfg, level, key, family="v4") -> list[dict]:
    """The option-data entries physically stored at `level`/`key` — NOT
    the effective view — as display rows: {code, name, data,
    csv_format}. Empty when the level/key doesn't exist in this config.
    (Q281) For `family="v6"` each row also carries its `space`: an entry in a space other than dhcp6 is shown and never edited. (Q291, RT) For
    `family="v4"` a row carries `space` only when it is another space than dhcp4: the page removes such an entry by its space and code."""
    container, status = _container_for_level(dhcp4_cfg, level, key, family)
    if status != "ok":
        return []
    rows = []
    hidden = _shown_empty(dhcp4_cfg, family)
    for o in _opts(container):
        code, name = _display(o, family)
        text = is_text_entry(o, family)
        row = {
            "code": code,
            "name": name,
            "data": text_from_kea(o.get("data", "")) if text else _shown(o, family),
            "csv_format": bool(o.get("csv-format", True)),
        }
        if text and has_bare_comma(o.get("data", "")):
            # (Q282, C3) a held text with a comma Kea reads as a separator: the page says what is sent and how to fix it (the key is there only then)
            row["bare_comma"] = True
        if id(o) in hidden:
            row["unreported"] = True
        if family == "v6" or (o.get("space") or SPACE["v4"]) != SPACE["v4"]:
            row["space"] = o.get("space") or SPACE["v6"]
        if only_for(o):
            row["classes"] = only_for(
                o
            )  # (Q291, E13) shown with its classes and never changed; the key is there only then
        for flag in ("always-send", "never-send"):
            if o.get(flag) is True:
                row[flag.replace("-", "_")] = (
                    True  # (Q291) read-only on the page, which keeps it; the key is there only then
                )
        rows.append(row)
    return rows


def count_here_and_inherited(dhcp4_cfg, subnet_id, family="v4") -> tuple[int, int]:
    """For the subnet card: (options set on this subnet, options it
    inherits from its shared network / global that it does NOT override)."""
    rows = effective_options(dhcp4_cfg, subnet_id, family=family)
    here = sum(1 for r in rows if r["source"] == "subnet")
    return here, len(rows) - here

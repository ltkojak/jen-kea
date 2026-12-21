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

Pure — no I/O. `dhcp4_cfg` is the inner `Dhcp4` map.
"""

from __future__ import annotations

import ipaddress
import re

from jen.services.text import whole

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
    t = str(text or "").strip()
    try:
        if "/" in t:
            net = ipaddress.ip_network(t, strict=False)
            return int(net.network_address), int(net.broadcast_address)
        if "-" in t:
            a, _, b = t.partition("-")
            return int(ipaddress.ip_address(a.strip())), int(ipaddress.ip_address(b.strip()))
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

# codes 3 and 6 at SUBNET level belong to the Edit Subnet form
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


def normalize(opt_type: str, data: str, family="v4") -> str:
    """The canonical form Jen writes: list types joined with ", ", single
    values stripped, booleans lower-cased, hex without 0x/colons."""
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
    return data


# ── effective options ─────────────────────────────────────────────────────


def entry_key(o: dict, family="v4") -> tuple:
    """(space, code-or-name) for an option-data entry. Code wins when
    present; a name-only entry resolves through the catalog; otherwise
    the bare name is the key. (Q281) `family="v6"` reads the dhcp6 space and catalog."""
    default_space = SPACE["v6" if family == "v6" else "v4"]
    if not isinstance(o, dict):
        return (default_space, None)
    names = _tables(family)[1]
    space = o.get("space") or default_space
    code = o.get("code")
    if code is None and o.get("name") in names:
        code = names[o["name"]]
    return (space, code if code is not None else o.get("name"))


def _display(o: dict, family="v4") -> tuple[int | None, str]:
    """(code, name) for display, filling either from the catalog."""
    table, names = _tables(family)
    code = o.get("code")
    name = o.get("name")
    if code is None and name in names:
        code = names[name]
    if name is None and code in table:
        name = table[code]["name"]
    return code, name or (f"code {code}" if code is not None else "?")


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
            (
                p
                for p in (subnet.get("pools") or [])
                if isinstance(p, dict) and (same_pool(p.get("pool"), pool) if family == "v6" else p.get("pool") == pool)
            ),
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
    for source, opts in _levels_for(dhcp4_cfg, subnet_id, pool, family):
        for o in opts:
            k = entry_key(o, family)
            code, name = _display(o, family)
            prev = winners.get(k)
            row = {
                "code": code,
                "name": name,
                "data": o.get("data", ""),
                "source": source,
                "overridden": (prev["overridden"] + [prev["source"]]) if prev else [],
            }
            winners[k] = row

    def _sort(kv):
        (_space, key), _row = kv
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
            if isinstance(p, dict) and (
                same_pool(p.get("pool"), pool_str) if family == "v6" else p.get("pool") == pool_str
            ):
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
    (Q281) For `family="v6"` each row also carries its `space`: an entry in a space other than dhcp6 is shown and never edited."""
    container, status = _container_for_level(dhcp4_cfg, level, key, family)
    if status != "ok":
        return []
    rows = []
    for o in _opts(container):
        code, name = _display(o, family)
        row = {
            "code": code,
            "name": name,
            "data": o.get("data", ""),
            "csv_format": bool(o.get("csv-format", True)),
        }
        if family == "v6":
            row["space"] = o.get("space") or SPACE["v6"]
        rows.append(row)
    return rows


def count_here_and_inherited(dhcp4_cfg, subnet_id, family="v4") -> tuple[int, int]:
    """For the subnet card: (options set on this subnet, options it
    inherits from its shared network / global that it does NOT override)."""
    rows = effective_options(dhcp4_cfg, subnet_id, family=family)
    here = sum(1 for r in rows if r["source"] == "subnet")
    return here, len(rows) - here

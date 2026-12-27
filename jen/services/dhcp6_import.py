"""
jen/services/dhcp6_import.py
────────────────────────────
(Q285, 7.4.0) The IPv6 half of the import wizard: what an importer of another DHCPv6 server reads its file INTO, and the one function
that turns it into kea-dhcp6's configuration.

`Plan6` stands beside `win_dhcp_import.Plan` and is shaped for DHCPv6 where that one is shaped for DHCPv4: a subnet is a PREFIX, it
has address pools AND prefix-delegation pools, a preferred lifetime beside the valid one, and a reservation is a client's DUID (or its
hardware address) with any number of addresses and delegated prefixes. Two importers fill one: `isc_dhcp6_import.parse_config6` (a
`dhcpd6.conf`) and `win_dhcp6_import.parse_export6` (the `<IPv6>` section of `Export-DhcpServer`).

`to_kea6(plan, existing_cfg, subnet_names, selections)` is `win_dhcp_import.to_kea` for kea-dhcp6. It writes through the IPv6
primitives the pages write through (`kea_config_edit.add_subnet6`, `create_shared_network6`, `upsert_class6`, `set_option6`,
`attach_class6`, `attach_class_pd_pool6`) and hands back the reservations as rows for `kea_store.host6_writes`: where kea-dhcp6 keeps
its reservations (a hosts database or its configuration file) is the route's question, as it is for a reservation made on the page.

Pure: no I/O. Nothing here is reached with Jen's IPv6 switch off (the routes that call it answer 404 then).
"""

from __future__ import annotations

import copy
import ipaddress
import re
from bisect import bisect_right, insort
from dataclasses import dataclass, field

from jen.services import auth as _auth
from jen.services import dhcp_options as _opts
from jen.services import kea_classes as _classes
from jen.services import kea_config_edit as _edit
from jen.services import kea_config_view as _view
from jen.services import win_dhcp_import as _win
from jen.services.reltime import plural as _plural
from jen.services.win_dhcp_import import _sanitize_class_name, _sanitize_subnet_name

#: The lifetime bound of a Kea configuration (a 32-bit number of seconds).
LIFETIME_MAX = 4294967295
#: Kea's own bounds of a DUID, in bytes.
DUID_MIN_BYTES, DUID_MAX_BYTES = 3, 130

DUID = "duid"
HW_ADDRESS = "hw-address"


@dataclass
class Reservation6:
    id_name: str  # "duid" | "hw-address"
    identifier: str  # lowercase hex bytes joined by colons
    addresses: list[str] = field(default_factory=list)
    prefixes: list[str] = field(default_factory=list)  # "address/length"
    hostname: str = ""
    options: dict[int, str] = field(default_factory=dict)  # code -> raw text


@dataclass
class Class6:
    """A client class in `kea_classes`' IPv6 rule model (`FIELDS6`). `requires` names the classes its `member` rules name: they are
    written first. `referenced` is set by the importer when a pool's guard needs the class whatever the review page's box says."""

    name: str
    rules: list[dict] = field(default_factory=list)
    combinator: str = "all"
    negate: bool = False
    options: dict[int, str] = field(default_factory=dict)
    requires: list[str] = field(default_factory=list)
    referenced: bool = False


@dataclass
class Pool6:
    pool: str  # "first-last" or "prefix/length", as Kea takes an address pool
    guard: str | None = None  # a class name


@dataclass
class PdPool6:
    prefix: str
    prefix_len: int
    delegated_len: int
    guard: str | None = None


@dataclass
class Scope6:
    key: str  # the form's name of the row ("s1", "s2", ...): never an address, a prefix has characters a field name should not
    prefix: str  # canonical "address/length"
    name: str
    active: bool = True
    pools: list[Pool6] = field(default_factory=list)
    pd_pools: list[PdPool6] = field(default_factory=list)
    options: dict[int, str] = field(default_factory=dict)
    preferred: int | None = None
    valid: int | None = None
    max_valid: int | None = None
    renew: int | None = None
    rebind: int | None = None
    reservations: list[Reservation6] = field(default_factory=list)
    network: str | None = None
    refusal: str = ""  # (Q286 JR) why kea-dhcp6 refuses this subnet as the file has it; "" when it does not


@dataclass
class Plan6:
    source: str  # "isc6" | "windows6"
    server_options: dict[int, str] = field(default_factory=dict)
    scopes: list[Scope6] = field(default_factory=list)
    networks: dict[str, list[str]] = field(default_factory=dict)  # shared network name -> [Scope6.key, ...]
    classes: list[Class6] = field(default_factory=list)
    registrations: list[dict] = field(default_factory=list)  # Windows class registrations: shown, never applied
    warnings: list[str] = field(default_factory=list)
    family: str = "v6"


# ── identifiers ──────────────────────────────────────────────────────────────

_HEX_BYTES_RE = re.compile(r"^[0-9a-fA-F]{1,2}([:-][0-9a-fA-F]{1,2})*$")
_HEX_RUN_RE = re.compile(r"^(?:[0-9a-fA-F]{2})+$")


def hex_bytes(text: str) -> str | None:
    """`00:01:00:01:...`, `00-01-00-01-...` or `00010001...` as lowercase two-digit bytes joined by colons, or None."""
    text = (text or "").strip()
    if _HEX_RUN_RE.match(text):
        return ":".join(text[i : i + 2] for i in range(0, len(text), 2)).lower()
    if _HEX_BYTES_RE.match(text):
        return ":".join(f"{int(part, 16):02x}" for part in re.split(r"[:-]", text))
    return None


def duid(text: str) -> str | None:
    """A DUID Kea takes (3 to 130 bytes) in the spelling Jen writes, or None."""
    value = hex_bytes(text)
    if value is None:
        return None
    return value if DUID_MIN_BYTES <= value.count(":") + 1 <= DUID_MAX_BYTES else None


def address6(text: str) -> str | None:
    """A plain IPv6 address in its canonical spelling, or None (a zone id names no reservation and no pool)."""
    text = (text or "").strip()
    if "%" in text:
        return None
    try:
        return str(ipaddress.IPv6Address(text))
    except ValueError:
        return None


def network6(text: str) -> ipaddress.IPv6Network | None:
    """`address/length` with no bit set beyond its length, or None."""
    text = (text or "").strip()
    if "%" in text or "/" not in text:
        return None
    try:
        return ipaddress.IPv6Network(text, strict=True)
    except ValueError:
        return None


def pd_pools_of_range(first: str, last: str, delegated_len: int) -> list[tuple[str, int]] | None:
    """The prefixes of length `delegated_len` from `first` to `last` (both the address of one, as a `prefix6 first last /length`
    names them) as the fewest `(prefix, prefix length)` blocks Kea's `pd-pools` can hold, or None when the three do not name such a
    range. Kea delegates from a block; dhcpd from a range that need not be one."""
    low, high = address6(first), address6(last)
    if low is None or high is None or not 1 <= delegated_len <= 128:
        return None
    size = 1 << (128 - delegated_len)
    low_n, high_n = int(ipaddress.IPv6Address(low)), int(ipaddress.IPv6Address(high))
    if low_n % size or high_n % size or low_n > high_n:
        return None
    blocks = ipaddress.summarize_address_range(ipaddress.IPv6Address(low_n), ipaddress.IPv6Address(high_n + size - 1))
    return [(str(block.network_address), block.prefixlen) for block in blocks]


# ── options ──────────────────────────────────────────────────────────────────


def options_to_kea6(raw_options: dict[int, str], context: str) -> tuple[list[dict], list[str]]:
    """Raw option values -> (kea-dhcp6 `option-data` entries, warnings), through the option table of the IPv6 Options page
    (`dhcp_options.V6_OPTIONS`). A code the table does not hold, and a value its own check refuses, is a warning and is never
    written: an importer does not guess the layout of an option Jen cannot show."""
    entries: list[dict] = []
    warnings: list[str] = []
    for code, raw in raw_options.items():
        info = _opts.V6_OPTIONS.get(code)
        if info is None:
            warnings.append(f"{context}: option {code} is not in Jen's IPv6 option table - not imported")
            continue
        opt_type = info["type"]
        held = _win.text_bytes(raw)  # (Q286 JS, JZ) a value only bytes can say
        if held is not None:
            entry, note = _win.hex_entry(opt_type, held, code, info["name"], "v6", context)
            warnings.append(note)
            if entry:
                entries.append(entry)
            continue
        error = _opts.validate(opt_type, raw) or _opts.length_error(opt_type, raw, "v6")
        if error:
            warnings.append(f"{context}: option {code} ({info['name']}) not imported - {error}")
            continue
        entries.append(
            {
                "name": info["name"],
                "code": code,
                "space": "dhcp6",
                "csv-format": True,
                "data": _opts.normalize(opt_type, raw, "v6"),
            }
        )
    return entries, warnings


# ── classes ──────────────────────────────────────────────────────────────────


def class_to_kea6(cls: Class6, context: str) -> tuple[dict | None, list[str]]:
    """A `Class6` -> a kea-dhcp6 client-class dict (`name`, `test`, `option-data` when it has options), or None with the warning
    that says why it cannot be one. Never raises."""
    warnings: list[str] = []
    label = f"{context} class {cls.name!r}"
    if not _auth.valid_class_name(cls.name):
        warnings.append(f"{label}: not a class name Kea takes - not imported")
        return None, warnings
    if _classes.is_builtin(cls.name, "v6"):
        warnings.append(f"{label}: that is one of Kea's own class names - not imported")
        return None, warnings
    try:
        test = _classes.build_expression(cls.rules, combinator=cls.combinator, negate=cls.negate, family="v6")
    except ValueError as error:
        warnings.append(f"{label}: not imported: {error}")
        return None, warnings
    out = {"name": cls.name, "test": test}
    if cls.options:
        entries, option_warnings = options_to_kea6(cls.options, label)
        warnings.extend(option_warnings)
        if entries:
            out["option-data"] = entries
    return out, warnings


# ── one scope -> one subnet6 block ───────────────────────────────────────────


@dataclass
class MappedScope6:
    subnet: dict
    pool_guards: list[tuple[str, str]] = field(default_factory=list)  # (pool string, class name)
    pd_guards: list[tuple[tuple[str, int, int], str]] = field(
        default_factory=list
    )  # ((prefix, length, delegated), class)
    warnings: list[str] = field(default_factory=list)


def _lifetime(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 < value <= LIFETIME_MAX else None


def _overlaps(ranges: list[tuple[int, int]], low: int, high: int) -> bool:
    """Does [low, high] meet one of `ranges`, which are sorted and meet none of each other? (Q286 JZ: not by reading them all.)"""
    at = bisect_right(ranges, (high, 1 << 129))
    return bool(at) and ranges[at - 1][1] >= low


def pool_clash(subnet: dict) -> tuple[str, str] | None:
    """(Q286 JR) `(address pool, delegated-prefix pool)` of one subnet6 block that share an address, or None. kea-dhcp6 (3.0.5, 3.2.1,
    3.3.4) refuses a subnet where they do, however small the part they share; across two subnets it takes it."""
    ranges = []
    for pool in subnet.get("pools") or []:
        bounds = _opts.pool_range(pool.get("pool"))
        if bounds is not None:
            ranges.append((int(bounds[0]), int(bounds[1]), pool.get("pool")))
    ranges.sort()
    spans = [(low, high) for low, high, _text in ranges]
    for pd in subnet.get("pd-pools") or []:
        net = ipaddress.IPv6Network(f"{pd['prefix']}/{pd['prefix-len']}", strict=False)
        low, high = int(net.network_address), int(net.broadcast_address)
        if _overlaps(spans, low, high):
            text = next(t for a, b, t in ranges if a <= high and b >= low)
            return text, str(net)
    return None


def scope_to_subnet6(scope: Scope6, jen_id: int) -> MappedScope6:
    """One `Scope6` as the block `add_subnet6` takes. Its lifetimes are written only in an order Kea takes (preferred no longer than
    valid, valid no longer than the maximum, renew before rebind before valid); one that does not fit is left to Kea's default and
    said."""
    context = f"subnet {scope.name}"
    warnings: list[str] = []
    net = ipaddress.IPv6Network(scope.prefix, strict=True)
    block: dict = {"id": jen_id, "subnet": str(net)}

    pools: list[dict] = []
    pool_guards: list[tuple[str, str]] = []
    seen: list[tuple[int, int]] = []  # sorted: none meets another
    for pool in scope.pools:
        bounds = _opts.pool_range(pool.pool)
        if bounds is None:
            warnings.append(f"{context}: pool {pool.pool} is not an address pool Kea takes - not imported")
            continue
        low, high = int(bounds[0]), int(bounds[1])
        if _overlaps(seen, low, high):
            warnings.append(f"{context}: pool {pool.pool} overlaps a pool of this subnet - not imported")
            continue
        insort(seen, (low, high))
        if high - low + 1 >= 1 << 64:  # (Q286 JY)
            warnings.append(
                f"{context}: pool {pool.pool} is a whole /64 or more: Kea hands out its lowest addresses first (::1, often the "
                'router\'s or the server\'s own), where the other server chose scattered ones. "allocator": "random" on the subnet in '
                "kea-dhcp6's configuration chooses scattered ones too; Jen does not set it."
            )
        pools.append({"pool": pool.pool})
        if pool.guard:
            pool_guards.append((pool.pool, pool.guard))
    if pools:
        block["pools"] = pools

    pd_pools: list[dict] = []
    pd_guards: list[tuple[tuple[str, int, int], str]] = []
    pd_seen: list[tuple[int, int]] = []
    for pd in scope.pd_pools:
        try:
            pd_net = ipaddress.IPv6Network(f"{pd.prefix}/{pd.prefix_len}", strict=True)
        except ValueError:
            warnings.append(
                f"{context}: prefix pool {pd.prefix}/{pd.prefix_len} is not a network address - not imported"
            )
            continue
        if not pd.prefix_len <= pd.delegated_len <= 128:
            warnings.append(
                f"{context}: prefix pool {pd_net} cannot delegate /{pd.delegated_len} prefixes - not imported"
            )
            continue
        low, high = int(pd_net.network_address), int(pd_net.broadcast_address)
        if _overlaps(pd_seen, low, high):
            warnings.append(f"{context}: prefix pool {pd_net} overlaps a prefix pool of this subnet - not imported")
            continue
        insort(pd_seen, (low, high))
        pd_pools.append(
            {"prefix": str(pd_net.network_address), "prefix-len": pd.prefix_len, "delegated-len": pd.delegated_len}
        )
        if pd.guard:
            pd_guards.append(((str(pd_net.network_address), pd.prefix_len, pd.delegated_len), pd.guard))
    if pd_pools:
        block["pd-pools"] = pd_pools

    entries, option_warnings = options_to_kea6(scope.options, context)
    warnings.extend(option_warnings)
    if entries:
        block["option-data"] = entries

    valid, preferred = _lifetime(scope.valid), _lifetime(scope.preferred)
    for label, given, kept in (("valid", scope.valid, valid), ("preferred", scope.preferred, preferred)):
        if given is not None and kept is None:
            warnings.append(f"{context}: {label} lifetime {given} is not one Kea takes - left to Kea's default")
    if preferred is not None and valid is not None and preferred > valid:
        warnings.append(
            f"{context}: preferred lifetime {preferred}s is longer than the valid lifetime {valid}s - written as {valid}s"
        )
        preferred = valid
    if valid is not None:
        block["valid-lifetime"] = valid
    if preferred is not None:
        block["preferred-lifetime"] = preferred
    max_valid = _lifetime(scope.max_valid)
    if max_valid is not None:
        if valid is not None and max_valid >= valid:
            block["max-valid-lifetime"] = max_valid
        else:
            warnings.append(
                f"{context}: maximum lifetime {max_valid}s is not written (Kea takes one only beside a valid lifetime "
                "that is no longer)"
            )
    renew, rebind = _lifetime(scope.renew), _lifetime(scope.rebind)
    if renew is not None or rebind is not None:
        if renew is not None and rebind is not None and renew < rebind and (valid is None or rebind <= valid):
            block["renew-timer"] = renew
            block["rebind-timer"] = rebind
        else:
            warnings.append(
                f"{context}: renew and rebind times ({scope.renew}s, {scope.rebind}s) are not written (Kea takes "
                "renew before rebind, and rebind no later than the valid lifetime) - left to Kea's default"
            )
    return MappedScope6(subnet=block, pool_guards=pool_guards, pd_guards=pd_guards, warnings=warnings)


# ── the whole plan -> a kea-dhcp6 candidate ──────────────────────────────────


def reservation_row(subnet_id: int, res: Reservation6, option_entries: list[dict]) -> dict:
    """One reservation as `host6_writes` takes it with its `subnet-id`: the shape `host6_writes.reservation6` builds for the page."""
    row: dict = {"subnet-id": subnet_id, res.id_name: res.identifier}
    if res.addresses:
        row["ip-addresses"] = list(res.addresses)
    if res.prefixes:
        row["prefixes"] = list(res.prefixes)
    if res.hostname:
        row["hostname"] = res.hostname
    if option_entries:
        row["option-data"] = option_entries
    return row


def _reserved(row: dict) -> set:
    return set(row.get("ip-addresses") or []) | set(row.get("prefixes") or [])


def to_kea6(plan: Plan6, existing_dhcp6_cfg: dict | None, subnet_names: dict, selections: dict):
    """The plan, filtered by the review page's choices, onto a new kea-dhcp6 configuration. Returns
    `(new_cfg, reservations, subnets_to_declare, report)`, the four `win_dhcp_import.to_kea` returns:

      * new_cfg: `existing_dhcp6_cfg` with the included subnets (inside a shared network when at least two included ones share it),
        the classes and their attachments, and the global options that were chosen. The caller's dict is never changed.
      * reservations: rows for `host6_writes` (`subnet-id`, `duid` or `hw-address`, `ip-addresses`, `prefixes`, `hostname`,
        `option-data`), in the IPv6 subnet numbering.
      * subnets_to_declare: `{subnet id: {"name", "cidr"}}`, the new entries of `[subnets6]`.
      * report: every warning in the order met, and one summary line per subnet.

    `subnet_names` is `{Scope6.key: {"id", "name", "interface"}}` (`interface` optional: the subnet's own, written as given); `selections` is `{"scopes": {key: bool}, "server_options": bool,
    "classes": bool}`.
    """
    cfg = copy.deepcopy(existing_dhcp6_cfg) if existing_dhcp6_cfg else {}
    with _edit.editing_in_place(cfg):  # (Q286 JZ) our own copy: no copy per subnet
        return _to_kea6(plan, cfg, subnet_names, selections)


def _to_kea6(plan, cfg: dict, subnet_names: dict, selections: dict):
    section = cfg.setdefault("Dhcp6", {})
    report: list[str] = list(plan.warnings)
    reservations: list[dict] = []
    subnets_to_declare: dict[int, dict] = {}

    existing_nets = _win.NetIndex()  # Kea's subnets, then (Q286 JZ) the file's as they are added; the item says which
    for held, _network in _view.iter_subnet6(section):
        try:
            net = ipaddress.IPv6Network(str(held.get("subnet")), strict=False)
        except ValueError:
            continue
        existing_nets.add(net, False)
    added: list[tuple] = []  # (label, option-data) of the subnets written

    scope_selections = selections.get("scopes", {})
    included = [s for s in plan.scopes if scope_selections.get(s.key, s.active)]

    if selections.get("server_options") and plan.server_options:
        entries, warnings = options_to_kea6(plan.server_options, "server")
        report.extend(warnings)
        held_codes = {
            e.get("code")
            for e in section.get("option-data") or []
            if isinstance(e, dict) and e.get("space", "dhcp6") == "dhcp6"
        }
        held_names = {e.get("name") for e in section.get("option-data") or [] if isinstance(e, dict)}
        for entry in entries:
            if entry["code"] in held_codes or entry["name"] in held_names:
                report.append(f"server option {entry['code']} already present at global level - kept as it is")
                continue
            cfg, _code = _edit.set_option6(cfg, "global", None, entry["code"], entry["name"], entry["data"])
        section = cfg["Dhcp6"]

    # classes: the ones a guard of an included subnet needs (and what those name), always; the rest when the box is ticked
    by_name = {c.name: c for c in plan.classes}
    needed: set[str] = set()

    def need(name: str) -> None:
        if name in needed or name not in by_name:
            return
        needed.add(name)
        for dependency in by_name[name].requires:
            need(dependency)

    for scope in included:
        for guard in [p.guard for p in scope.pools] + [p.guard for p in scope.pd_pools]:
            if guard:
                need(guard)
    if selections.get("classes", True):
        for cls in plan.classes:
            need(cls.name)
    defined = {c.get("name"): c for c in section.get("client-classes") or [] if isinstance(c, dict)}
    usable: set[str] = set()
    for cls in plan.classes:
        if cls.name not in needed:
            continue
        class_dict, warnings = class_to_kea6(cls, "global")
        report.extend(warnings)
        if class_dict is None:
            continue
        if cls.name in defined:
            if defined[cls.name] != class_dict:
                report.append(f"class {cls.name!r} already exists in Kea - kept as it is")
            usable.add(cls.name)
            continue
        if any(dependency not in usable for dependency in cls.requires):
            report.append(f"class {cls.name!r}: a class it names was not imported - not imported")
            continue
        cfg, _code = _edit.upsert_class6(cfg, class_dict)
        usable.add(cls.name)

    included_keys = {s.key for s in included}
    network_for: dict[str, str] = {}
    for net_name, members in plan.networks.items():
        here = [key for key in members if key in included_keys]
        if len(here) >= 2:
            for key in here:
                network_for[key] = net_name
    for net_name in sorted(set(network_for.values())):
        cfg, code = _edit.create_shared_network6(cfg, net_name)
        if code == "exists":
            report.append(f"shared network {net_name!r} already exists in Kea - reusing it")

    for scope in included:
        names = subnet_names.get(scope.key) or {}
        jen_id = names.get("id")
        friendly = names.get("name") or scope.name
        if jen_id is None:
            report.append(f"subnet {scope.name}: no subnet id chosen - skipped")
            continue
        sanitized = _sanitize_subnet_name(friendly, jen_id)
        if sanitized != friendly:
            report.append(f"subnet {scope.name}: name {friendly!r} adjusted to {sanitized!r} for storage")
        friendly = sanitized

        mapped = scope_to_subnet6(scope, jen_id)
        net = ipaddress.IPv6Network(mapped.subnet["subnet"])
        found = existing_nets.overlapping(net)
        if found is not None:
            clash, of_the_file = found
            if of_the_file:
                report.append(f"subnet {scope.name}: {net} overlaps {clash}, another subnet of the file - skipped")
            else:
                report.append(
                    f"subnet {scope.name}: {net} already exists in Kea - skipped"
                    if clash == net
                    else f"subnet {scope.name}: {net} overlaps {clash}, which Kea already has - skipped"
                )
            continue
        report.extend(mapped.warnings)
        interface = str(names.get("interface") or "").strip()
        if interface:
            mapped.subnet["interface"] = interface

        cfg, code = _edit.add_subnet6(cfg, mapped.subnet, shared_network=network_for.get(scope.key))
        if code != "ok":
            report.append(f"subnet {scope.name}: could not add subnet {jen_id} ({code}) - skipped")
            continue
        existing_nets.add(net, True)
        added.append((f"subnet {jen_id}", mapped.subnet.get("option-data")))
        if scope.refusal:
            report.append(scope.refusal)
        if not interface:  # (Q286 JQ)
            report.append(
                f"subnet {scope.name} ({mapped.subnet['subnet']}): no interface is set. kea-dhcp6 picks a subnet for a client that is "
                "not behind a relay by its interface: set it if this Kea host is on the clients' own link."
            )

        guarded = 0
        for pool_text, class_name in mapped.pool_guards:
            cfg, code = _edit.attach_class6(cfg, class_name, "pool", (jen_id, pool_text), mode="guard")
            guarded += code == "ok"
            if code != "ok":
                report.append(
                    f"subnet {scope.name}: class {class_name!r} was not imported, so pool {pool_text} is open to every client"
                )
        for identity, class_name in mapped.pd_guards:
            cfg, code = _edit.attach_class_pd_pool6(cfg, class_name, jen_id, identity, mode="guard")
            guarded += code == "ok"
            if code != "ok":
                report.append(
                    f"subnet {scope.name}: class {class_name!r} was not imported, so prefix pool "
                    f"{identity[0]}/{identity[1]} is open to every client"
                )

        subnets_to_declare[jen_id] = {"name": friendly, "cidr": mapped.subnet["subnet"]}

        kept = 0
        clients: set[tuple[str, str]] = set()
        taken: set[str] = set()
        for res in scope.reservations:
            label = res.hostname or res.identifier
            entries, option_warnings = options_to_kea6(res.options, f"reservation {label}")
            report.extend(option_warnings)
            row = reservation_row(jen_id, res, entries)
            if (res.id_name, res.identifier) in clients:
                report.append(f"subnet {scope.name}: a second reservation of {label} - not imported")
                continue
            if _reserved(row) & taken:
                report.append(
                    f"subnet {scope.name}: reservation {label} holds an address or prefix an earlier one has - not imported"
                )
                continue
            clients.add((res.id_name, res.identifier))
            taken |= _reserved(row)
            reservations.append(row)
            kept += 1

        report.append(
            f"subnet {scope.name}: mapped to subnet {jen_id} ({mapped.subnet['subnet']}), "
            f"{_plural(len(mapped.subnet.get('pools') or []), 'address pool')}, "
            f"{_plural(len(mapped.subnet.get('pd-pools') or []), 'prefix delegation pool')}, "
            f"{_plural(guarded, 'guarded pool')}, {_plural(kept, 'reservation')}"
        )

    with_options = [  # (Q286 JY) every class of the candidate that this import wrote or attached and that carries options
        (name, defined_now.get("option-data"), None)
        for name in sorted(usable)
        for defined_now in [next(c for c in cfg["Dhcp6"].get("client-classes") or [] if c.get("name") == name)]
        if name not in defined
    ]
    report.extend(_win.class_option_notes(with_options, added, "dhcpd" if plan.source == "isc6" else "Windows"))
    return cfg, reservations, subnets_to_declare, report


def safe_class_name(name: str) -> str:
    """A class name Kea takes, made from any text (the IPv4 importers' rule)."""
    return name if _auth.valid_class_name(name) else _sanitize_class_name(name)

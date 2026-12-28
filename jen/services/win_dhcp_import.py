"""
jen/services/win_dhcp_import.py
─────────────────────────────────
v5.24.0 (Q20) — parse a Windows Server `Export-DhcpServer -File x.xml`
export and map it onto Kea's config shape: subnets from scopes, pools
from ranges minus exclusions, options via Q12's catalog, shared
networks from superscopes, and client classes from the subset of
policies Jen can express as a Kea classification expression.

Two pure stages, matching the rest of this codebase's read/mutate
split:
  * `parse_export(data)` — XML bytes -> a `Plan`, a faithful
    representation of what the export actually contains. Never raises
    on a structurally-valid export missing a section it expects
    (records a warning instead); DOES let defusedxml's own exceptions
    propagate for genuinely malicious XML (entity expansion etc.) — the
    route catches those and flashes, rather than this module pretending
    a parse it refused to even attempt "succeeded" with an empty Plan.
  * `to_kea(plan, existing_dhcp4_cfg, subnet_names, selections)` — the
    Plan, filtered by what the review page's checkboxes selected, onto
    a new Dhcp4 config plus the reservation-add rows and `[subnets]`
    entries the route still needs to push separately (reservations live
    in Kea's host DB via the API, not the config file; subnet names are
    Jen's own, not Kea's).

v5.28.0 (Q24, F0-F8) — validated against a real Windows Server 2019/2022
`Export-DhcpServer` file (`tests/fixtures/windows-dhcp-export-real.xml`,
two scopes, 57 reservations, per-reservation options): the v5.24.0
parser read every field via an XML-attribute accessor, but a real
export puts them in child elements, so it read nothing from one.
`_field()`/`_bool_field()`/`_int_field()` read either shape.
`tests/fixtures/windows-dhcp-export.xml` (authored from Microsoft's
documented shape, not a real export) still covers exclusions,
superscopes, policies, and options 121/249 — the real export contains
none of those, so treat that ground as reasoned-through rather than
confirmed against genuine output.
"""

from __future__ import annotations

import copy
import ipaddress
import re
from bisect import bisect_left, insort
from dataclasses import dataclass, field

import defusedxml.ElementTree as _ET

from jen.config import SUBNET_NAME_FORBIDDEN_CHARS, SUBNET_NAME_MAX_LEN
from jen.services import auth as _auth
from jen.services import dhcp_options as _opts
from jen.services import kea_classes as _classes
from jen.services import kea_config_edit as _edit
from jen.services import kea_config_view as _view
from jen.services.reltime import plural as _plural

# ── dataclasses ──────────────────────────────────────────────────────────────


@dataclass
class Policy:
    name: str
    enabled: bool
    processing_order: int
    condition: str  # "AND" | "OR"
    conditions: list[dict] = field(default_factory=list)  # [{"type","operator","value"}]
    ip_ranges: list[tuple[str, str]] = field(default_factory=list)  # [(start, end)]
    options: dict[int, str] = field(default_factory=dict)  # code -> raw joined Value text
    # v5.37.0 (Q36) — the ISC importer hands over rule rows already in
    # kea_classes' model ({"field","op","value"}, ops beyond "equals"),
    # bypassing the Windows condition mapping. Empty for Windows policies.
    rules: list[dict] = field(default_factory=list)
    negate: bool = False


@dataclass
class Scope:
    scope_id: str  # Windows' own dotted network address, e.g. "10.0.1.0"
    subnet_mask: str
    name: str
    state: str  # "Active" | "Inactive"
    start_range: str
    end_range: str
    lease_seconds: int
    exclusions: list[tuple[str, str]] = field(default_factory=list)
    options: dict[int, str] = field(default_factory=dict)
    reservations: list[Reservation] = field(default_factory=list)
    policies: list[Policy] = field(default_factory=list)
    superscope_name: str | None = None
    next_server: str = ""  # v5.37.0 (Q36) — dhcpd `next-server`; Windows has no equivalent
    boot_file: str = ""  # v5.37.0 (Q36) — dhcpd `filename`


@dataclass
class Plan:
    server_options: dict[int, str] = field(default_factory=dict)
    scopes: list[Scope] = field(default_factory=list)
    superscopes: dict[str, list[str]] = field(default_factory=dict)  # name -> [scope_id, ...]
    classes: list[dict] = field(default_factory=list)  # raw <Classes> entries — informational only,
    # see the module docstring / admin-guide: Windows "classes" here are
    # vendor/user-class *registrations*, a different concept from Kea's
    # classification classes (which this module derives from policies
    # instead) — nothing in the pinned spec maps them further, so they're
    # surfaced to the review page as a count + names, not applied.
    warnings: list[str] = field(default_factory=list)
    # v5.37.0 (Q36) — which importer produced this plan ("windows" | "isc");
    # the shared review/preview/apply templates word themselves by it.
    source: str = "windows"
    # v5.37.0 (Q36) — classes declared globally in dhcpd.conf that no
    # pool references (PXE classes carrying their own options, say):
    # upserted by to_kea() when selections["classes"] is not False.
    global_classes: list[Policy] = field(default_factory=list)


# ── text an option holds ─────────────────────────────────────────────────────


class HexValue(str):
    """(Q286 JS) An option value that is BYTES, not text: the string is their hex. An importer makes one for a quoted string with escapes that is not
    plain ASCII; the mappers write it as a `csv-format` false entry. `lossy` is the text with what is not UTF-8 replaced, for a hostname or a label."""

    lossy: str = ""

    def __new__(cls, hex_text: str, lossy: str = ""):
        made = super().__new__(cls, hex_text)
        made.lossy = lossy
        return made


def text_bytes(value: str) -> bytes | None:
    """(Q286 JS, JZ) The bytes `value` must be written as in hex, or None when it can be written as text. kea-dhcp4 and kea-dhcp6 (3.0.5, 3.2.1, 3.3.4)
    read a `\\uXXXX` of their configuration only up to U+00FF: a character above that in an option's text is a configuration they refuse."""
    if isinstance(value, HexValue):
        return bytes.fromhex(value)
    if any(ord(char) > 0xFF for char in value):
        return value.encode("utf-8", errors="replace")
    return None


# ── unique names (Q286 JY) ───────────────────────────────────────────────────


def unique_name(base: str, taken) -> str:
    """`base` cut to a class name's 64 characters, or with `_2`, `_3`, ... (inside the 64) until it is not in `taken`."""
    name, number = base[:64], 2
    while name in taken:
        suffix = f"_{number}"
        name = base[: 64 - len(suffix)] + suffix
        number += 1
    return name


def safe_names(sources, is_valid, sanitize) -> dict[str, str]:
    """(Q286 JY) `{name in the file: name in Kea}`, no two of them one: a name Kea takes as it is keeps it, and then, in the file's order,
    every other gets its sanitized form, numbered where that is taken."""
    out: dict[str, str] = {}
    taken: set[str] = set()
    for source in sources:
        if source not in out and is_valid(source):
            out[source] = source
            taken.add(source)
    for source in sources:
        if source not in out:
            out[source] = unique_name(sanitize(source), taken)
            taken.add(out[source])
    return out


# ── which network holds an address (Q286 JZ) ─────────────────────────────────


class NetIndex:
    """Networks of one family, each with an item, asked which one added FIRST holds an address or overlaps a network, without reading them
    all: a file of thousands of subnets and tens of thousands of hosts held a worker for minutes."""

    def __init__(self, max_prefixlen: int = 128):
        self.bits = max_prefixlen
        self.by_length: dict[int, dict[int, tuple]] = {}
        self.starts: list[tuple[int, int]] = []  # (first address, order)
        self.items: list[tuple] = []  # order -> (network, item)

    def add(self, net, item) -> None:
        order, start = len(self.items), int(net.network_address)
        self.items.append((net, item))
        self.by_length.setdefault(net.prefixlen, {}).setdefault(start, (order, item))
        insort(self.starts, (start, order))

    def _holding(self, address: int, longest: int) -> list[tuple]:
        found = []
        for length, table in self.by_length.items():
            if length <= longest:
                shift = self.bits - length
                hit = table.get(address >> shift << shift)
                if hit is not None:
                    found.append(hit)
        return found

    def holding(self, address: int, longest: int | None = None):
        """The first-added item whose network holds `address` (and is no longer than /`longest`), or None."""
        found = self._holding(address, self.bits if longest is None else longest)
        return min(found, key=lambda hit: hit[0])[1] if found else None

    def overlapping(self, net):
        """`(network, item)` of the first-added network that overlaps `net`, or None. Two networks overlap only when one holds the other."""
        start, end = int(net.network_address), int(net.broadcast_address)
        orders = [order for order, _item in self._holding(start, net.prefixlen)]
        at = bisect_left(self.starts, (start, -1))
        while at < len(self.starts) and self.starts[at][0] <= end:
            orders.append(self.starts[at][1])
            at += 1
        return self.items[min(orders)] if orders else None


# ── XML helpers (namespace-agnostic, attribute-name tolerant) ───────────────


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _children(elem, name: str) -> list:
    if elem is None:
        return []
    name = name.lower()
    return [c for c in elem if _local(c.tag).lower() == name]


def _child(elem, name: str):
    found = _children(elem, name)
    return found[0] if found else None


def _attr(elem, name: str, default: str = "") -> str:
    if elem is None:
        return default
    name = name.lower()
    for k, v in elem.attrib.items():
        if _local(k).lower() == name:
            return v
    return default


def _text(elem) -> str:
    return (elem.text or "").strip() if elem is not None else ""


def _field(elem, name: str, default: str = "") -> str:
    """v5.28.0 (Q24, F1) — the attribute if present (same case/namespace
    tolerance as `_attr`), else the text of the first child element of
    that local name, else `default`. A real `Export-DhcpServer` file
    puts every field in a CHILD ELEMENT (`<Scope><ScopeId>10.10.10.0
    </ScopeId>…`); the hand-authored synthetic fixture used attributes
    (`<Scope ScopeId="…">`) — this reads either shape."""
    if elem is None:
        return default
    attr_val = _attr(elem, name, "")
    if attr_val:
        return attr_val
    child = _child(elem, name)
    if child is not None:
        return _text(child)
    return default


def _bool_field(elem, name: str, default: bool = True) -> bool:
    v = _field(elem, name, "").strip().lower()
    if v in ("true", "1", "yes"):
        return True
    if v in ("false", "0", "no"):
        return False
    return default


def _int_field(elem, name: str, default: int = 0) -> int:
    try:
        return int(_field(elem, name, str(default)))
    except (TypeError, ValueError):
        return default


# ── lease duration ───────────────────────────────────────────────────────────

_DURATION_RE = re.compile(r"^(?:(\d+)\.)?(\d{1,2}):(\d{2}):(\d{2})(?:\.\d+)?$")


def _parse_duration(text: str | None, context: str) -> tuple[int, list[str]]:
    """`d.hh:mm:ss` or `hh:mm:ss` -> total seconds. "Unlimited" or
    absent (and anything else unparsable) -> 86400 with a warning."""
    text = (text or "").strip()
    if not text or text.lower() == "unlimited":
        return 86400, [f"{context}: lease duration unlimited/absent — defaulted to 86400s (1 day)"]
    m = _DURATION_RE.match(text)
    if not m:
        return 86400, [f"{context}: unparsable lease duration {text!r} — defaulted to 86400s (1 day)"]
    days, hh, mm, ss = m.groups()
    total = (int(days) if days else 0) * 86400 + int(hh) * 3600 + int(mm) * 60 + int(ss)
    return total, []


# ── classless-static-route (RFC 3442) decoding ──────────────────────────────


def _decode_classless_routes_hex(hex_text: str, context: str) -> tuple[str, list[str]]:
    """The Windows export stores option 121/249 as a single hex-encoded
    RFC 3442 byte string: repeated {mask_len:1}{dest:ceil(mask_len/8)}
    {router:4} until exhausted. Returns Kea's own csv shape
    ("net/prefix - router, ..." — dhcp_options.py's classless-routes
    type) plus any warnings from a malformed tail."""
    warnings: list[str] = []
    body = re.sub(r"[^0-9a-fA-F]", "", hex_text or "")
    if len(body) % 2:
        warnings.append(f"{context}: classless-static-route hex has an odd digit count — last nibble dropped")
        body = body[:-1]
    try:
        raw = bytes.fromhex(body) if body else b""
    except ValueError:
        return "", [f"{context}: classless-static-route hex could not be decoded"]
    routes = []
    i = 0
    while i < len(raw):
        mask_len = raw[i]
        i += 1
        if mask_len > 32:
            warnings.append(f"{context}: classless-static-route mask length {mask_len} is invalid — stopped decoding")
            break
        needed = (mask_len + 7) // 8
        if i + needed + 4 > len(raw):
            warnings.append(f"{context}: classless-static-route entry is truncated — stopped decoding")
            break
        dest_octets = list(raw[i : i + needed]) + [0] * (4 - needed)
        i += needed
        router_octets = raw[i : i + 4]
        i += 4
        dest = ".".join(str(b) for b in dest_octets)
        router = ".".join(str(b) for b in router_octets)
        routes.append(f"{dest}/{mask_len} - {router}")
    return ", ".join(routes), warnings


# ── option values ────────────────────────────────────────────────────────────


def _parse_option_values(elem, context: str) -> tuple[dict[int, str], list[str]]:
    """<OptionValues><OptionValue OptionId="N"><Value>...</Value>...
    -> {code: raw joined text}. Multiple <Value> children join with
    ", " (Windows' shape for a multi-valued option); 121/249 are
    collapsed to a single <Value> hex string and decoded separately
    below, once the option's actual type is known. v5.28.0 (Q24, F6) —
    an OptionValue scoped to a vendor or user class (a non-empty
    <VendorClass>/<UserClass>) is skipped: Kea models that as a client
    class's own option-data, not a plain per-subnet/global value, and
    silently writing it as one would apply it to every client."""
    out: dict[int, str] = {}
    warnings: list[str] = []
    for ov in _children(elem, "OptionValue"):
        try:
            code = int(_field(ov, "OptionId"))
        except ValueError:
            warnings.append(f"{context}: OptionValue with a non-numeric OptionId — skipped")
            continue
        if _field(ov, "VendorClass") or _field(ov, "UserClass"):
            warnings.append(
                f"{context}: vendor/user-class-scoped option {code} not imported (Kea models these as client classes)"
            )
            continue
        values = [_text(v) for v in _children(ov, "Value")]
        out[code] = ", ".join(v for v in values if v)
    return out, warnings


_OPTION_81_WARNING = "option 81 (client FQDN flags) is DDNS behavior, not option-data — configure it on the DDNS page"

# v5.28.0 (Q24, F6) — codes _options_to_kea handles itself, before the
# catalog lookup: 51/58/59 become lease timers (scope_to_subnet merges
# them into the subnet block), 81 is dropped outright (DDNS behavior,
# not an option). Never reach the generic per-code catalog/validate path.
_TIMER_CODES = {51: "valid-lifetime", 58: "renew-timer", 59: "rebind-timer"}


def _options_to_kea(raw_options: dict[int, str], context: str) -> tuple[list[dict], dict[str, str], list[str]]:
    """Raw Windows option values -> (Kea option-data entries, lease
    timers, warnings), via Q12's catalog. 249 (Microsoft's own
    classless-static-route code) is folded into 121. Unknown codes and
    values that fail Q12's own validate() are skipped with a warning,
    never written unvalidated. `timers` is a subset of {"valid-lifetime",
    "renew-timer", "rebind-timer"} — callers that don't have a lease
    duration to compare against (policies, server/global options,
    reservations) simply ignore it."""
    warnings: list[str] = []
    merged: dict[int, str] = {}
    for code, raw in raw_options.items():
        real_code = code
        if code == 249:
            if 121 in raw_options:
                warnings.append(f"{context}: option 249 present alongside 121 — 249 ignored")
                continue
            real_code = 121
            warnings.append(f"{context}: option 249 (Microsoft classless-static-route) converted to standard 121")
        if real_code in merged:
            warnings.append(f"{context}: duplicate option {real_code} — first value kept")
            continue
        merged[real_code] = raw

    timers: dict[str, str] = {}
    entries = []
    for code, raw in merged.items():
        if code == 81:
            if _OPTION_81_WARNING not in warnings:
                warnings.append(_OPTION_81_WARNING)
            continue
        if code in _TIMER_CODES:
            timers[_TIMER_CODES[code]] = raw
            continue
        opt_type = _opts.type_for(code)
        if opt_type is None:
            warnings.append(f"{context}: skipped option {code} (not in Jen's catalog)")
            continue
        held = text_bytes(raw)
        if held is not None:
            entry, note = hex_entry(opt_type, held, code, _opts.V4_OPTIONS[code]["name"], "v4", context)
            warnings.append(note)
            if entry:
                entries.append(entry)
            continue
        if opt_type == "classless-routes":
            data, decode_warnings = _decode_classless_routes_hex(raw, context)
            warnings.extend(decode_warnings)
            if not data:
                continue
        else:
            data = raw
        err = _opts.validate(opt_type, data)
        if err:
            warnings.append(f"{context}: skipped option {code} ({_opts.V4_OPTIONS[code]['name']}) — {err}")
            continue
        entries.append(
            {
                "name": _opts.V4_OPTIONS[code]["name"],
                "code": code,
                "space": "dhcp4",
                "csv-format": True,
                "data": _opts.normalize(opt_type, data),
            }
        )
    return entries, timers, warnings


def hex_entry(opt_type, held: bytes, code: int, name: str, family: str, context: str) -> tuple[dict | None, str]:
    """(Q286 JS, JZ) The `option-data` entry for an option whose value can only be written as bytes (`text_bytes`), and the line that says
    what was done. Only a text option takes raw bytes: any other kind is left out."""
    label = f"{context}: option {code} ({name})"
    if opt_type != "string":
        return None, f"{label} not imported - its value holds bytes that are not text Jen can write"
    limit = _opts.OPTION_BYTES_MAX
    if len(held) > limit:
        return None, f"{label} not imported - This option is too long: {limit} bytes at most."
    entry = {"name": name, "code": code, "space": _opts.SPACE[family], "csv-format": False, "data": held.hex()}
    return entry, f"{label} holds characters Kea's configuration cannot take as text - written as its bytes (hex)"


# ── reservations ─────────────────────────────────────────────────────────────

_CLIENT_ID_RE = re.compile(r"^[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5}$")


@dataclass
class Reservation:
    mac: str
    ip: str
    hostname: str
    options: dict[int, str] = field(default_factory=dict)  # v5.28.0 (Q24, F5)
    # (Q288, MB) Kea's own reservation fields: dhcpd's `next-server` and `filename` of a host or of the group around it. A Windows export has neither.
    next_server: str = ""
    boot_file: str = ""


def _sanitize_hostname(name: str) -> str:
    """v5.28.0 (Q24, F4) — a Windows reservation name is free text
    ("Smart Plug 7", with a domain suffix or not); turn it into
    something `valid_hostname` can accept before ever calling it,
    rather than only trying the raw text and giving up."""
    sanitized = re.sub(r"[^A-Za-z0-9.-]+", "-", name)
    sanitized = re.sub(r"-{2,}", "-", sanitized)
    return sanitized.strip("-.")


def _sanitize_subnet_name(name: str, fallback_id) -> str:
    """v5.67.0-beta.7 (Q119, item g) — a Windows DHCP scope's own display
    name is free text too, and can carry a comma Jen's subnet-name store
    can't hold (jen.config.invalid_subnet_name_reason would refuse it
    outright). By the time this runs, Kea's real config has already been
    changed — refusing the subnet registration now, mid-import, would be
    worse than an adjusted name the operator can rename later from the
    Subnets page, so this repairs rather than refuses, the same choice
    jen.config._reconcile_subnet_names() makes for an untouched legacy
    name with the same problem."""
    sanitized = "".join(" " if c in SUBNET_NAME_FORBIDDEN_CHARS else c for c in name)
    sanitized = re.sub(r"[\x00-\x1f\x7f]", " ", sanitized)
    sanitized = " ".join(sanitized.split())[:SUBNET_NAME_MAX_LEN].strip()
    return sanitized or f"Subnet{fallback_id}"


def _parse_reservations(elem, context: str) -> tuple[list[Reservation], list[str]]:
    """`Type` `Dhcp` AND `Both` are imported (v5.28.0, Q24, F4) — `Both`
    is "DHCP and BOOTP", Windows' own default, and Kea only speaks
    DHCP, so it's just a reservation to us. Only `Bootp` is skipped."""
    out = []
    warnings = []
    for r in _children(elem, "Reservation"):
        rtype = _field(r, "Type", "Dhcp")
        ip = _field(r, "IPAddress")
        client_id = _field(r, "ClientId")
        name = _field(r, "Name")
        if rtype.lower() == "bootp":
            warnings.append(f"{context}: reservation {ip or '?'}: BOOTP-only — not imported")
            continue
        if not _CLIENT_ID_RE.match(client_id or ""):
            n_bytes = len(re.split(r"[:-]", client_id)) if client_id else 0
            warnings.append(
                f"{context}: reservation {name or ip or '?'} ({ip or '?'}) uses a {n_bytes}-byte client "
                "identifier, not a MAC — Kea needs a `client-id` reservation for it; add it by hand after "
                "the import"
            )
            continue
        mac = client_id.replace("-", ":").lower()
        if not _auth.valid_ip(ip):
            warnings.append(f"{context}: reservation for {mac} has an invalid IP {ip!r} — skipped")
            continue
        if name:
            sanitized = _sanitize_hostname(name)
            if _auth.valid_hostname(sanitized):
                name = sanitized
            else:
                warnings.append(
                    f"{context}: reservation {ip} hostname {name!r} failed validation — imported without it"
                )
                name = ""
        options, opt_warnings = _parse_option_values(_child(r, "OptionValues"), f"{context} reservation {ip}")
        warnings.extend(opt_warnings)
        out.append(Reservation(mac=mac, ip=ip, hostname=name, options=options))
    return out, warnings


# ── policies ─────────────────────────────────────────────────────────────────


def _parse_policies(elem, context: str) -> tuple[list[Policy], list[str]]:
    out = []
    warnings = []
    for p in _children(elem, "Policy"):
        name = _field(p, "Name")
        conditions = []
        for c in _children(_child(p, "Conditions"), "Condition"):
            conditions.append(
                {
                    "type": _field(c, "Type"),
                    "operator": _field(c, "Operator", "Equals"),
                    "value": _field(c, "Value"),
                }
            )
        ip_ranges = []
        for r in _children(_child(p, "IPRanges"), "IPRange"):
            ip_ranges.append((_field(r, "StartRange"), _field(r, "EndRange")))
        options, opt_warnings = _parse_option_values(_child(p, "OptionValues"), f"{context} policy {name}")
        warnings.extend(opt_warnings)
        out.append(
            Policy(
                name=name,
                enabled=_bool_field(p, "Enabled", True),
                processing_order=_int_field(p, "ProcessingOrder", 0),
                condition=_field(p, "Condition", "AND").upper(),
                conditions=conditions,
                ip_ranges=ip_ranges,
                options=options,
            )
        )
    return out, warnings


# ── scopes ───────────────────────────────────────────────────────────────────


def skipped_scope_parts(elem, context: str) -> list[str]:
    """(Q286 JZ) The line for what a scope of the export holds and no importer carries: its leases, and its stateless client inventory."""
    lines = []
    leases = sum(len(_children(box, "Lease")) for box in _children(elem, "Leases"))
    if leases:
        lines.append(
            f"{context}: {_plural(leases, 'lease')} in the export not imported (Kea starts its own lease database)"
        )
    store = _child(elem, "StatelessStore")
    if store is not None and _bool_field(store, "Enabled", False):
        lines.append(
            f"{context}: the scope's stateless client inventory is enabled in Windows - not imported (Kea keeps none)"
        )
    return lines


def _parse_scope(elem) -> tuple[Scope | None, list[str]]:
    scope_id = _field(elem, "ScopeId")
    name = _field(elem, "Name") or scope_id
    context = f"scope {name} ({scope_id})"
    warnings: list[str] = []

    # v5.28.0 (Q24, F3) — never let a scope with a missing/invalid
    # required field reach the pool math (scope_to_subnet's IP
    # arithmetic on an empty string raises AddressValueError, which
    # used to 500 the review page).
    subnet_mask = _field(elem, "SubnetMask")
    start_range = _field(elem, "StartRange")
    end_range = _field(elem, "EndRange")
    for field_name, value, valid in (
        ("ScopeId", scope_id, _auth.valid_ip(scope_id)),
        ("SubnetMask", subnet_mask, _auth.valid_ip(subnet_mask)),
        ("StartRange", start_range, _auth.valid_ip(start_range)),
        ("EndRange", end_range, _auth.valid_ip(end_range)),
    ):
        if not value or not valid:
            warnings.append(f"scope {name}: missing/invalid {field_name} — skipped")
            return None, warnings

    lease_seconds, dur_warnings = _parse_duration(_field(elem, "LeaseDuration"), context)
    warnings.extend(dur_warnings)

    exclusions = []
    for r in _children(_child(elem, "ExclusionRanges"), "IPRange"):
        exclusions.append((_field(r, "StartRange"), _field(r, "EndRange")))

    reservations, res_warnings = _parse_reservations(_child(elem, "Reservations"), context)
    warnings.extend(res_warnings)

    options, opt_warnings = _parse_option_values(_child(elem, "OptionValues"), context)
    warnings.extend(opt_warnings)

    policies, policy_warnings = _parse_policies(_child(elem, "Policies"), context)
    warnings.extend(policy_warnings)

    warnings.extend(skipped_scope_parts(elem, context))

    scope = Scope(
        scope_id=scope_id,
        subnet_mask=subnet_mask,
        name=name,
        state=_field(elem, "State", "Active"),
        start_range=start_range,
        end_range=end_range,
        lease_seconds=lease_seconds,
        exclusions=exclusions,
        options=options,
        reservations=reservations,
        policies=policies,
        superscope_name=_field(elem, "SuperscopeName") or None,
    )
    if scope.state.lower() != "active":
        warnings.append(f"{context}: scope is Inactive in Windows — imported, unticked by default")
    return scope, warnings


def _parse_superscopes(elem) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for sc in _children(elem, "Superscope"):
        name = _field(sc, "Name")
        ids = [_text(s) for s in _children(sc, "ScopeId") if _text(s)]
        if name:
            out[name] = ids
    return out


def _parse_classes(elem) -> list[dict]:
    out = []
    for c in _children(elem, "Class"):
        out.append({"name": _field(c, "Name"), "type": _field(c, "Type")})
    return out


# ── top level ────────────────────────────────────────────────────────────────


def parse_export(data: bytes) -> Plan:
    """`Export-DhcpServer -File x.xml`'s bytes -> a Plan. Raises
    whatever defusedxml raises on genuinely malicious XML (entity
    expansion, external references) — the caller decides how to
    present that; anything else missing or malformed inside an
    otherwise well-formed document is recorded as a warning instead."""
    root = _ET.fromstring(data)
    plan = Plan()

    ipv4 = None
    for child in root:
        if _local(child.tag).lower() == "ipv4":
            ipv4 = child
            break
    if ipv4 is None:
        plan.warnings.append("No <IPv4> section found in the export — nothing to import.")
        return plan

    server_options, opt_warnings = _parse_option_values(_child(ipv4, "OptionValues"), "server")
    plan.server_options = server_options
    plan.warnings.extend(opt_warnings)

    scopes_elem = _child(ipv4, "Scopes")
    for scope_elem in _children(scopes_elem, "Scope"):
        scope, scope_warnings = _parse_scope(scope_elem)
        plan.warnings.extend(scope_warnings)
        if scope is not None:
            plan.scopes.append(scope)

    plan.superscopes = _parse_superscopes(_child(ipv4, "Superscopes"))
    # v5.28.0 (Q24, F2) — the real export carries superscope membership
    # on the SCOPE itself (<SuperScopeName>), not (only) in a top-level
    # <Superscopes> list — keep reading that too, a different server
    # version may still emit it.
    for scope in plan.scopes:
        if scope.superscope_name:
            members = plan.superscopes.setdefault(scope.superscope_name, [])
            if scope.scope_id not in members:
                members.append(scope.scope_id)
    plan.classes = _parse_classes(_child(ipv4, "Classes"))

    if not plan.scopes:
        plan.warnings.append("No scopes found in the export.")

    # v5.28.0 (Q24, F7) — cheap honesty lines for things the real export
    # exposed that this importer has never claimed to handle.
    filters = _child(ipv4, "Filters")
    if filters is not None and (_bool_field(filters, "Allow", False) or _bool_field(filters, "Deny", False)):
        filter_entries = _children(filters, "Filter")
        allow_count = sum(1 for f in filter_entries if _field(f, "List", "").lower() == "allow")
        deny_count = sum(1 for f in filter_entries if _field(f, "List", "").lower() == "deny")
        plan.warnings.append(
            f"MAC allow/deny filtering is enabled in Windows ({allow_count} allow / {deny_count} deny entries) "
            "— not imported; Kea's equivalent is a client class"
        )

    ipv6 = None
    for child in root:
        if _local(child.tag).lower() == "ipv6":
            ipv6 = child
            break
    if ipv6 is not None and _children(_child(ipv6, "Scopes"), "Scope"):
        plan.warnings.append("IPv6 scopes are not imported (IPv4 only)")

    return plan


# ── pool math ────────────────────────────────────────────────────────────────


def _ip2int(s: str) -> int:
    return int(ipaddress.IPv4Address(s))


def _int2ip(i: int) -> str:
    return str(ipaddress.IPv4Address(i))


def split_pool_by_exclusions(start: str, end: str, exclusions: list[tuple[str, str]]) -> list[tuple[int, int]]:
    """[start, end] minus each exclusion, as a list of (start_int, end_int)
    sub-ranges (integers so the pool-carving below can keep splitting
    without repeated string<->int round trips). An exclusion covering
    the whole range legitimately yields an empty list — a
    reservation-only subnet is valid in Kea (Gotcha in PENDING.md)."""
    segments = [(_ip2int(start), _ip2int(end))]
    for exc_start, exc_end in exclusions:
        if not exc_start or not exc_end:
            continue
        es, ee = _ip2int(exc_start), _ip2int(exc_end)
        new_segments = []
        for seg_s, seg_e in segments:
            if ee < seg_s or es > seg_e:
                new_segments.append((seg_s, seg_e))
                continue
            if es > seg_s:
                new_segments.append((seg_s, es - 1))
            if ee < seg_e:
                new_segments.append((ee + 1, seg_e))
        segments = new_segments
    return [(s, e) for s, e in segments if s <= e]


def _carve_pool(segments: list[tuple[int, int]], want_start: int, want_end: int) -> tuple[list[tuple[int, int]], bool]:
    """Remove [want_start, want_end] from whichever segment fully
    contains it, replacing that one segment with up to two remaining
    pieces. Returns (new_segments, carved_ok) — carved_ok is False (segments
    unchanged) when the requested range doesn't sit entirely inside a
    single existing segment (split across exclusions, outside the pool
    entirely, or overlapping two policies)."""
    for i, (seg_s, seg_e) in enumerate(segments):
        if seg_s <= want_start and want_end <= seg_e:
            out = segments[:i] + segments[i + 1 :]
            if seg_s < want_start:
                out.append((seg_s, want_start - 1))
            if want_end < seg_e:
                out.append((want_end + 1, seg_e))
            return out, True
    return segments, False


# ── policies -> Kea client classes ──────────────────────────────────────────

_WINDOWS_CONDITION_FIELDS = {
    "vendorclass": "vendor_class",
    "userclass": "user_class",
    "clientid": "client_id",
    "relayagentinformation": "circuit_id",
}


def _sanitize_class_name(name: str) -> str:
    sanitized = re.sub(r"[^A-Za-z0-9_-]", "_", name or "")
    if not sanitized or not sanitized[0].isalpha():
        sanitized = "policy_" + sanitized
    return sanitized[:64]


def _condition_to_rule(cond: dict, context: str) -> tuple[dict | None, str | None]:
    """(rule, None) or (None, warning). MACAddress with a trailing `*`
    and a 3-byte prefix maps to mac_oui; a full 6-byte value (wildcard
    or not) maps to mac."""
    ctype = (cond.get("type") or "").strip().lower()
    value = cond.get("value") or ""
    if ctype == "macaddress":
        stripped = value.rstrip("*")
        hex_only = re.sub(r"[:\-]", "", stripped)
        field_name = "mac_oui" if value.endswith("*") and len(hex_only) == 6 else "mac"
        return {"field": field_name, "op": "equals", "value": stripped}, None
    field_name = _WINDOWS_CONDITION_FIELDS.get(ctype)
    if field_name is None:
        return None, f"{context}: condition type {cond.get('type')!r} is not supported"
    return {"field": field_name, "op": "equals", "value": value}, None


def _timer_names(timers: dict) -> list[str]:
    """(Q288, MB) `option 58 (renew-timer)` for each lease timer of `timers` (`_options_to_kea`), for the line that says it went nowhere."""
    codes = {key: code for code, key in _TIMER_CODES.items()}
    return [f"option {codes[key]} ({key})" for key in timers]


def policy_to_class(policy: Policy, context: str) -> tuple[dict | None, list[str]]:
    """A Policy -> a Kea client-class dict ({"name", "test", possibly
    "option-data"}), or None with the warning explaining why it can't
    be expressed. Never raises."""
    warnings: list[str] = []
    label = f"{context} policy {policy.name!r}"
    if not policy.enabled:
        warnings.append(f"{label}: disabled in Windows — not imported")
        return None, warnings
    if policy.rules:
        # v5.37.0 (Q36) — rule rows already in kea_classes' model.
        rules = list(policy.rules)
        negate = policy.negate
    else:
        if not policy.conditions:
            warnings.append(f"{label}: has no conditions — not imported")
            return None, warnings

        operators = {(c.get("operator") or "Equals").strip().lower() for c in policy.conditions}
        negate = False
        if operators == {"notequals"}:
            if len(policy.conditions) > 1:
                warnings.append(f"{label}: NotEquals is only supported on a single-condition policy — not imported")
                return None, warnings
            negate = True
        elif "notequals" in operators:
            warnings.append(f"{label}: mixes Equals and NotEquals conditions — not imported")
            return None, warnings

        rules = []
        for cond in policy.conditions:
            rule, warning = _condition_to_rule(cond, label)
            if warning:
                warnings.append(f"{warning} — policy not imported")
                return None, warnings
            rules.append(rule)

    combinator = "any" if policy.condition == "OR" else "all"
    try:
        expr = _classes.build_expression(rules, combinator=combinator, negate=negate)
    except ValueError as e:
        warnings.append(f"{label}: not imported: {e}")
        return None, warnings

    name = policy.name
    if not _auth.valid_class_name(name):
        sanitized = _sanitize_class_name(name)
        warnings.append(f"{label}: name sanitized to {sanitized!r} for Kea")
        name = sanitized

    class_dict = {"name": name, "test": expr}
    if policy.options:
        option_entries, timers, opt_warnings = _options_to_kea(policy.options, label)
        warnings.extend(opt_warnings)
        warnings.extend(
            f"{label}: {what} not imported - Jen writes no lease timer on a client class"
            for what in _timer_names(timers)
        )
        if option_entries:
            class_dict["option-data"] = option_entries
    return class_dict, warnings


# ── scope -> subnet4 ─────────────────────────────────────────────────────────


def _prefix_len(mask: str) -> int:
    try:
        octets = [int(o) for o in mask.split(".")]
        bits = "".join(f"{o:08b}" for o in octets)
        return bits.count("1")
    except Exception:
        return 24


@dataclass
class MappedScope:
    """Everything one scope produced, before it's stitched into a real
    Dhcp4 config: the plain subnet4 block (pools carry no metadata of
    their own — `pool_guards` names which exact pool string, matching
    what's literally in `subnet["pools"]`, guards which class), the
    classes it wants added globally, and which of those guard the whole
    subnet vs. one specific pool."""

    subnet: dict
    classes: list[dict] = field(default_factory=list)
    pool_guards: list[tuple[str, str]] = field(default_factory=list)  # (pool string, class name)
    subnet_guards: list[str] = field(default_factory=list)  # class names
    warnings: list[str] = field(default_factory=list)
    requires: dict[str, list[str]] = field(default_factory=dict)  # class name -> the classes its member() rules name


def scope_to_subnet(scope: Scope, jen_id: int, taken: dict | None = None) -> MappedScope:
    """Map one Scope onto a subnet4 block plus whatever classes its
    policies produce. A policy with IPRanges that fit cleanly inside one
    of the scope's own pool segments gets its own carved-out pool,
    guarded by its class; anything else (no IPRanges, or a range that
    doesn't fit a single segment) guards the whole subnet instead, with
    a warning in the latter case. (Q286 JY) `taken` is `{class name: the
    class without it}` of the classes this import has written so far: a
    second, DIFFERENT class of one name is renamed (Kea keeps one per
    name, so the last one's test would guard both pools) and said."""
    context = f"scope {scope.name}"
    warnings: list[str] = []

    segments = split_pool_by_exclusions(scope.start_range, scope.end_range, scope.exclusions)
    if not segments and scope.exclusions:
        warnings.append(f"{context}: exclusions cover the entire range — no pools (reservation-only subnet)")

    classes: list[dict] = []
    pool_guards: list[tuple[str, str]] = []
    subnet_guards: list[str] = []
    carved_pools: list[tuple[int, int]] = []
    requires: dict[str, list[str]] = {}

    for policy in sorted(scope.policies, key=lambda p: p.processing_order):
        class_dict, class_warnings = policy_to_class(policy, context)
        warnings.extend(class_warnings)
        if class_dict is None:
            if policy.enabled:
                # (Q288, LR) a class dropped here leaves its range in the plain pool: said, range by range
                warnings.extend(
                    f"{context}: pool {r_start} - {r_end} imported unguarded - {policy.name!r} was not imported"
                    for r_start, r_end in policy.ip_ranges
                    if r_start and r_end
                )
            continue
        if taken is not None:
            warnings.extend(_name_class(class_dict, taken, context))
        classes.append(class_dict)
        needs = _member_names(policy)
        if needs:
            requires[class_dict["name"]] = needs

        carved = None
        for r_start, r_end in policy.ip_ranges:
            if not r_start or not r_end:
                continue
            want_s, want_e = _ip2int(r_start), _ip2int(r_end)
            segments, ok = _carve_pool(segments, want_s, want_e)
            if ok:
                carved = (want_s, want_e)
                break
            warnings.append(
                f"{context}: policy {policy.name!r}'s IP range {r_start}-{r_end} doesn't sit inside a single "
                f"existing pool — {class_dict['name']} attached to the whole subnet instead"
            )
        if carved is not None:
            carved_pools.append(carved)
            pool_guards.append((f"{_int2ip(carved[0])} - {_int2ip(carved[1])}", class_dict["name"]))
        else:
            subnet_guards.append(class_dict["name"])

    pools = [{"pool": f"{_int2ip(s)} - {_int2ip(e)}"} for s, e in segments + carved_pools]

    option_entries, timers, opt_warnings = _options_to_kea(scope.options, context)
    warnings.extend(opt_warnings)

    # v5.28.0 (Q24, F6) — 51/58/59 are lease timers, not option-data.
    # Windows enforces option 51 (Lease) as the client-facing lease
    # time even when it disagrees with the scope's own LeaseDuration —
    # so when they differ, 51 wins here too, with a warning explaining
    # why the imported subnet's valid-lifetime isn't what LeaseDuration
    # alone would suggest.
    valid_lifetime = scope.lease_seconds
    opt51 = timers.get("valid-lifetime")
    if opt51 is not None:
        try:
            opt51_seconds = int(opt51)
        except ValueError:
            opt51_seconds = None
        if opt51_seconds is not None and opt51_seconds != scope.lease_seconds:
            warnings.append(
                f"{context}: option 51 ({opt51_seconds}s) differs from LeaseDuration "
                f"({scope.lease_seconds}s) — option 51 wins, matching what Windows actually handed clients"
            )
            valid_lifetime = opt51_seconds

    subnet = {
        "id": jen_id,
        "subnet": f"{scope.scope_id}/{_prefix_len(scope.subnet_mask)}",
        "pools": pools,
        "valid-lifetime": valid_lifetime,
        "option-data": option_entries,
    }
    for timer_key in ("renew-timer", "rebind-timer"):
        if timer_key in timers:
            try:
                subnet[timer_key] = int(timers[timer_key])
            except ValueError:
                warnings.append(
                    f"{context}: option {58 if timer_key == 'renew-timer' else 59} value isn't a number — skipped"
                )
    # v5.37.0 (Q36) — dhcpd `next-server` / `filename` are Kea's own
    # subnet fields, not option-data.
    if scope.next_server:
        subnet["next-server"] = scope.next_server
    if scope.boot_file:
        subnet["boot-file-name"] = scope.boot_file
    return MappedScope(
        subnet=subnet,
        classes=classes,
        pool_guards=pool_guards,
        subnet_guards=subnet_guards,
        warnings=warnings,
        requires=requires,
    )


def _member_names(policy: Policy) -> list[str]:
    """The classes the `member(...)` rules of `policy` name (the guard classes the dhcpd reader makes: `not_X`, `X_or_Y`)."""
    return [rule["value"] for rule in policy.rules or [] if rule.get("field") == "member"]


def _name_class(class_dict: dict, taken: dict, context: str) -> list[str]:
    """Give `class_dict` a name no DIFFERENT class of this import has (`_2`, `_3`, ...), record it in `taken`, and say a rename."""
    name = class_dict["name"]
    body = {key: value for key, value in class_dict.items() if key != "name"}
    new, number = name, 2
    while new in taken and taken[new] != body:
        suffix = f"_{number}"
        new, number = name[: 64 - len(suffix)] + suffix, number + 1
    taken[new] = body
    if new == name:
        return []
    class_dict["name"] = new
    return [f"{context}: a second, different class named {name!r} - this one is imported as {new!r}"]


def class_option_notes(classes: list[tuple], subnets: list[tuple], other: str, what: str = "class") -> list[str]:
    """(Q286 JY) Kea sends a client the subnet's value of an option before its class's; `other` (dhcpd, Windows) sent the class's. One line for
    every class and option code a subnet sets differently. `classes`: `(name, option-data, subnet labels it applies in, or None for all)`;
    `subnets`: `(label, option-data)`."""
    held: dict = {}  # code -> [(label, data)]
    for label, data in subnets:
        for entry in data or []:
            held.setdefault(entry.get("code"), []).append((label, entry))
    lines = []
    for name, data, only in classes:
        for entry in data or []:
            lose = [
                label
                for label, theirs in held.get(entry.get("code"), [])
                if (only is None or label in only)
                and (theirs.get("data"), theirs.get("csv-format")) != (entry.get("data"), entry.get("csv-format"))
            ]
            if not lose:
                continue
            where = ", ".join(lose[:5]) + (f" and {len(lose) - 5} more" if len(lose) > 5 else "")
            lines.append(
                f"{what} {name!r} and {where} set option {entry.get('code')} "
                f"({entry.get('name') or _opts.V4_OPTIONS.get(entry.get('code'), {}).get('name')}) differently: Kea sends a client "
                f"of that class the subnet's value, {other} sent the class's"
            )
    return lines


# ── top-level mapping ────────────────────────────────────────────────────────


#: (Q286) the oldest Kea Jen supports: it reads the new attachment names (`client-classes`), and kea-dhcp4 3.3 refuses the old ones. An importer
#: cannot ask the daemon which it runs; a configuration that already uses the old names keeps them (`kea_classes.attachment_keys`).
OLDEST_KEA = (3, 0, 0)


def to_kea(plan: Plan, existing_dhcp4_cfg: dict | None, subnet_names: dict, selections: dict):
    """The Plan, filtered by the review page's choices, onto a new
    Dhcp4 config. Returns (new_cfg, reservations, subnets_to_declare, report):
      * new_cfg — existing_dhcp4_cfg with the selected scopes' subnets
        (nested under a shared network when their Windows superscope has
        at least one other included member), classes, and guard
        attachments added. Never mutates the caller's dict.
      * reservations — [{"subnet-id","hw-address","ip-address","hostname"}, ...]
        ready for a reservation-add loop — these live in Kea's host DB,
        not the config file, so the route pushes them separately.
      * subnets_to_declare — {jen_id: {"name","cidr"}} for
        app_config.write_subnets_config() — merge with the EXISTING
        SUBNET_MAP yourself; this only carries the new entries.
      * report — every warning, in the order encountered, plus one
        summary line per imported scope.

    `subnet_names` is {scope_id: {"id": <jen subnet id>, "name": <friendly name>}}
    for every scope the caller wants considered (whether or not it ends
    up actually included — `selections["scopes"]` decides that).
    `selections` is {"scopes": {scope_id: bool}, "server_options": bool}.
    """
    cfg = copy.deepcopy(existing_dhcp4_cfg) if existing_dhcp4_cfg else {}
    with _edit.editing_in_place(cfg):  # (Q286 JZ) our own copy: no copy per subnet
        return _to_kea(plan, cfg, subnet_names, selections)


def _to_kea(plan: Plan, cfg: dict, subnet_names: dict, selections: dict):
    cfg.setdefault("Dhcp4", {})
    report: list[str] = list(plan.warnings)
    reservations: list[dict] = []
    subnets_to_declare: dict[int, dict] = {}

    existing_cidrs = {s.get("subnet") for s, _sn in _view.iter_subnet4(cfg["Dhcp4"])}
    # (Q288, MG) Kea's own classes, as they were before this import: one of them is never replaced. (LR) `usable`: the class names a guard may
    # name (written by this import, or Kea's own under a name the file maps). (LM) the configuration's `option-def` list decides how 43 and 150 are written
    held = {c.get("name"): c for c in cfg["Dhcp4"].get("client-classes") or [] if isinstance(c, dict)}
    usable: set[str] = set()
    said: set[str] = set()
    option_defs = cfg["Dhcp4"].get("option-def")
    held43 = _opts.bytes43(cfg)
    file_cidrs: set[str] = set()  # (Q286 JZ) what this import added: a clash with one of these is not a clash with Kea
    taken: dict = {}  # (Q286 JY) class name -> the class this import wrote under it
    with_options: list[tuple] = []  # (class name, option-data, subnet labels it applies in or None)
    added: list[tuple] = []  # (label, option-data)

    scope_selections = selections.get("scopes", {})
    included_scopes = [s for s in plan.scopes if scope_selections.get(s.scope_id, s.state.lower() == "active")]

    def once(line: str) -> None:
        if line not in said:
            said.add(line)
            report.append(line)

    def written(class_dict: dict) -> dict | None:
        """The class as this configuration now holds it for a guard: written, or None when Kea's own class of that name stays."""
        nonlocal cfg
        usable.add(class_dict["name"])
        if class_dict["name"] in held:
            if held[class_dict["name"]] != class_dict:
                once(f"class {class_dict['name']!r} already exists in Kea - kept as it is")
            return None
        cfg, _code = _edit.upsert_class4(cfg, class_dict)
        return class_dict

    def formed(class_dict: dict) -> dict:
        if class_dict.get("option-data"):
            return dict(
                class_dict, **{"option-data": [_opts.kea_form(e, option_defs) for e in class_dict["option-data"]]}
            )
        return class_dict

    if selections.get("server_options") and plan.server_options:
        entries, timers, warnings = _options_to_kea(plan.server_options, "server")
        entries = [_opts.kea_form(e, option_defs) for e in entries]
        report.extend(warnings)
        report.extend(
            f"server {what} not imported - Jen writes no global lease timer; set it on each subnet or in kea-dhcp4's configuration"
            for what in _timer_names(timers)
        )
        existing = cfg["Dhcp4"].setdefault("option-data", [])
        # (Q288, LJ) by space and option, not by code alone: the file may hold the option by NAME, and a vendor space's code is another option
        held_keys = {_opts.entry_key(e) for e in existing if isinstance(e, dict)}
        for e in entries:
            if _opts.entry_key(e) in held_keys:
                report.append(f"server option {e['code']} already present at global level — kept as-is")
                continue
            existing.append(e)

    # v5.37.0 (Q36) — classes declared globally in dhcpd.conf (the pool
    # guards below may reference them via member('…'), so they go first).
    # (Q288, LR) a class a ticked subnet's guard names is written even when "Client classes" is not ticked (the IPv6 rule)
    ticked = selections.get("classes", True)
    needed = {name for scope in included_scopes for policy in scope.policies for name in _member_names(policy)}
    for policy in plan.global_classes:
        if not ticked and policy.name not in needed:
            continue
        class_dict, class_warnings = policy_to_class(policy, "global")
        report.extend(class_warnings)
        if class_dict is None:
            continue
        report.extend(_name_class(class_dict, taken, "global"))
        if any(name not in usable for name in _member_names(policy)):
            report.append(f"class {class_dict['name']!r}: a class it names was not imported - not imported")
            continue
        class_dict = written(formed(class_dict))
        if class_dict is not None:
            with_options.append((class_dict["name"], class_dict.get("option-data"), None))
            if not ticked:
                report.append(
                    f"class {class_dict['name']!r} is written although Client classes is not ticked: a guard names it"
                )

    # Which scope_ids share a superscope with at least one OTHER included
    # scope — a superscope containing only one included member isn't
    # worth a shared network (nothing shares it with).
    network_for_scope: dict[str, str] = {}
    included_ids = {s.scope_id for s in included_scopes}
    for net_name, member_ids in plan.superscopes.items():
        included_members = [sid for sid in member_ids if sid in included_ids]
        if len(included_members) >= 2:
            for sid in included_members:
                network_for_scope[sid] = net_name

    for net_name in sorted(set(network_for_scope.values())):
        cfg, code = _edit.create_shared_network4(cfg, net_name)
        if code == "exists":
            report.append(f"shared network {net_name!r} already exists in Kea — reusing it")

    for scope in included_scopes:
        names = subnet_names.get(scope.scope_id) or {}
        jen_id = names.get("id")
        friendly_name = names.get("name") or scope.name
        if jen_id is None:
            report.append(f"scope {scope.name}: no subnet id chosen — skipped")
            continue
        sanitized_name = _sanitize_subnet_name(friendly_name, jen_id)
        if sanitized_name != friendly_name:
            report.append(f"scope {scope.name}: name {friendly_name!r} adjusted to {sanitized_name!r} for storage")
        friendly_name = sanitized_name

        before = dict(taken)
        mapped = scope_to_subnet(scope, jen_id, taken)
        report.extend(mapped.warnings)

        if mapped.subnet["subnet"] in existing_cidrs:
            taken = before
            where = (
                "is declared twice in the file" if mapped.subnet["subnet"] in file_cidrs else "already exists in Kea"
            )
            report.append(f"scope {scope.name}: CIDR {mapped.subnet['subnet']} {where} — skipped")
            continue
        existing_cidrs.add(mapped.subnet["subnet"])
        file_cidrs.add(mapped.subnet["subnet"])

        mapped.subnet["option-data"] = [_opts.kea_form(e, option_defs) for e in mapped.subnet["option-data"]]
        cfg, code = _edit.add_subnet4(cfg, mapped.subnet, shared_network=network_for_scope.get(scope.scope_id))
        if code != "ok":
            taken = before
            report.append(f"scope {scope.name}: could not add subnet {jen_id} ({code}) — skipped")
            continue

        # (Q288, LR) a class that names a class the file could not give Kea is not written, and what it guarded is said to be open
        dropped = {
            c["name"] for c in mapped.classes if any(n not in usable for n in mapped.requires.get(c["name"], []))
        }
        own = []  # the classes this scope writes (Kea's own of a name is kept: MG)
        for class_dict in mapped.classes:
            if class_dict["name"] not in dropped:
                new = written(formed(class_dict))
                if new is not None:
                    own.append(new)

        for class_name in mapped.subnet_guards:
            if class_name in dropped:
                report.append(
                    f"scope {scope.name}: subnet imported unguarded - class {class_name!r} names a class that was not imported"
                )
                continue
            cfg, code = _edit.attach_class4(cfg, class_name, "subnet", jen_id, mode="guard", version=OLDEST_KEA)
            if code != "ok":
                report.append(f"scope {scope.name}: could not attach class {class_name!r} to the subnet ({code})")

        for pool_str, class_name in mapped.pool_guards:
            if class_name in dropped:
                report.append(
                    f"scope {scope.name}: pool {pool_str} imported unguarded - class {class_name!r} names a class that was not imported"
                )
                continue
            cfg, code = _edit.attach_class4(
                cfg, class_name, "pool", (jen_id, pool_str), mode="guard", version=OLDEST_KEA
            )
            if code != "ok":
                report.append(f"scope {scope.name}: could not attach class {class_name!r} to its pool ({code})")

        subnets_to_declare[jen_id] = {"name": friendly_name, "cidr": mapped.subnet["subnet"]}
        label = f"subnet {jen_id}"
        added.append((label, mapped.subnet["option-data"]))
        for class_dict in own:
            # a Windows policy belongs to its scope; a dhcpd class is a client's in every subnet
            scoped = {label} if plan.source == "windows" else None
            with_options.append((class_dict["name"], class_dict.get("option-data"), scoped))

        # (Q288, LK) Kea takes one reservation per client in a subnet, and one per address unless the configuration says otherwise; a second
        # one would refuse every reservation of the change set, so it is left out and said (the IPv6 rule)
        one_per_address = cfg["Dhcp4"].get("ip-reservations-unique") is not False
        clients: set[str] = set()
        addresses: set[str] = set()
        timed: dict[str, list[str]] = {}  # "option 58 (renew-timer)" -> the reservations that had one
        kept = 0
        for res in scope.reservations:
            label = f"{res.hostname or res.mac} ({res.mac}, {res.ip})"
            if res.mac in clients:
                report.append(f"scope {scope.name}: a second reservation of {label} - not imported")
                continue
            if one_per_address and res.ip in addresses:
                report.append(
                    f"scope {scope.name}: reservation {label} holds an address an earlier one has - not imported"
                )
                continue
            clients.add(res.mac)
            addresses.add(res.ip)
            kept += 1
            # v5.28.0 (Q24, F5) — a reservation's own option overrides, mapped the same way scope-level options are; timers (51/58/59) don't
            # apply to a single reservation
            option_entries, timers, opt_warnings = _options_to_kea(res.options, f"reservation {res.ip}")
            report.extend(opt_warnings)
            for what in _timer_names(timers):
                timed.setdefault(what, []).append(res.ip)
            row = {"subnet-id": jen_id, "hw-address": res.mac, "ip-address": res.ip, "hostname": res.hostname}
            if option_entries:
                row["option-data"] = [_opts.kea_form(e, option_defs) for e in option_entries]
            if res.next_server:
                row["next-server"] = res.next_server
            if res.boot_file:
                row["boot-file-name"] = res.boot_file
            reservations.append(row)
        for what, ips in timed.items():
            where = ", ".join(ips[:5]) + (f" and {len(ips) - 5} more" if len(ips) > 5 else "")
            report.append(
                f"scope {scope.name}: {what} of reservation {where} not imported - a Kea reservation has no lease timers"
            )

        report.append(
            f"scope {scope.name}: mapped to subnet {jen_id} ({mapped.subnet['subnet']}), "
            f"{_plural(len(mapped.subnet['pools']), 'pool')}, "
            f"{_plural(len(mapped.classes) - len(dropped), 'class', 'classes')}, {_plural(kept, 'reservation')}"
        )

    seen_classes: set[str] = set()
    unique = []
    for row in with_options:  # one dhcpd class guarding several pools is one class
        if row[2] is None and row[0] in seen_classes:
            continue
        seen_classes.add(row[0])
        unique.append(row)
    other, what = ("Windows", "policy class") if plan.source == "windows" else ("dhcpd", "class")
    report.extend(class_option_notes(unique, added, other, what))

    # v5.28.0 (Q24, F6) — option 81 is dropped independently by every
    # scope/reservation/server _options_to_kea() call that sees it;
    # keep only the first of what's otherwise the exact same line
    # repeated once per occurrence.
    seen_81 = False
    deduped_report = []
    for line in report:
        if line == _OPTION_81_WARNING:
            if seen_81:
                continue
            seen_81 = True
        deduped_report.append(line)

    # (Q288, LM) option 43 written here as bytes, in the configuration or on a reservation, is sent whole only where Kea has a definition of it
    if _opts.bytes43([cfg, reservations]) > held43:
        outcome = _opts.add_definition43(cfg["Dhcp4"])
        if outcome == "added":
            deduped_report.append(
                "option 43 is written as bytes, and an option definition of type binary is added for it: without one "
                "kea-dhcp4 sends the bytes only where they read as sub-options"
            )
        elif outcome == "sub-options":
            deduped_report.append(
                "option 43 is written as bytes with no definition of its own, because this configuration uses it for "
                "sub-options: kea-dhcp4 sends the bytes only where they read as sub-options"
            )

    return cfg, reservations, subnets_to_declare, deduped_report

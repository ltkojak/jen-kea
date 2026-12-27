"""
jen/services/win_dhcp6_import.py
────────────────────────────────
(Q285, 7.4.0) Read the `<IPv6>` section of a Windows Server `Export-DhcpServer -File x.xml` export into a `dhcp6_import.Plan6`.

NOT CHECKED AGAINST A REAL SERVER'S IPv6 SCOPES. The one real export in the tree (`tests/fixtures/windows-dhcp-export-real.xml`) has
an `<IPv6>` section that holds class registrations, option definitions and the stateless store, and no scope. The scope half below is
built from Microsoft's published format: the properties the DhcpServer module documents for `Get-DhcpServerv6Scope` (Prefix, Name,
State, Preference, PreferredLifetime, ValidLifetime, T1, T2), `Get-DhcpServerv6ExclusionRange` (StartRange, EndRange),
`Get-DhcpServerv6Reservation` (IPAddress, ClientDuid, Iaid, Name) and `Get-DhcpServerv6OptionValue` (OptionId, Value, VendorClass,
UserClass), laid out the way the real export lays out its IPv4 section (every field a child element). The fixture it is tested on,
`tests/fixtures/windows-dhcp-export-ipv6-synthetic.xml`, is written by hand to that shape. `UNCHECKED` is the sentence the upload
page and every plan's notes carry, and the reader below takes a field as an element or as an attribute, and a scope's prefix under
either name the format could give it (`Prefix`, `ScopeId`), so that a real export which differs in those ways is still read.

What maps where:
  a scope (a /64: Windows DHCPv6 scopes always are)  -> Scope6, its pool the whole prefix minus the exclusion ranges
  PreferredLifetime / ValidLifetime / T1 / T2        -> preferred-lifetime / valid-lifetime / renew-timer / rebind-timer
  Preference (when not 0)                            -> option 7 (preference) on the subnet
  OptionValues (server, scope, reservation)          -> option-data, for the codes the IPv6 Options page knows
  a reservation (ClientDuid, IPAddress, Name)        -> Reservation6 by DUID; the IAID is not carried (a Kea reservation has none)
  Classes, OptionDefinitions                         -> counted and named in the notes; never applied
"""

from __future__ import annotations

import ipaddress

import defusedxml.ElementTree as _ET

from jen.services import auth as _auth
from jen.services import dhcp6_import as _d6
from jen.services import win_dhcp_import as _win
from jen.services.dhcp6_import import Plan6, Pool6, Reservation6, Scope6

UNCHECKED = (
    "The DHCPv6 import was built from Microsoft's published format and has not yet been checked against an export of a real "
    "server with IPv6 scopes. Read the preview before you apply."
)

#: A Windows DHCPv6 scope is a /64 (the server takes no prefix length).
SCOPE_PREFIX_LEN = 64


def _duration(text: str, what: str, context: str) -> tuple[int | None, list[str]]:
    """`d.hh:mm:ss` / `hh:mm:ss` -> seconds. Absent, "Infinite" or unreadable -> None with a note: the lifetime is left to Kea."""
    text = (text or "").strip()
    if not text:
        return None, []
    match = _win._DURATION_RE.match(text)
    if not match:
        return None, [f"{context}: {what} {text!r} is not a duration Jen reads - left to Kea's default"]
    days, hh, mm, ss = match.groups()
    return (int(days) if days else 0) * 86400 + int(hh) * 3600 + int(mm) * 60 + int(ss), []


def _option_values(elem, context: str) -> tuple[dict[int, str], list[str]]:
    """`<OptionValues>` -> {code: the values joined by a comma}. A value held for a vendor or a user class is not imported (in
    Kea it belongs to a client class), as in the IPv4 importer."""
    out: dict[int, str] = {}
    warnings: list[str] = []
    for ov in _win._children(elem, "OptionValue"):
        try:
            code = int(_win._field(ov, "OptionId"))
        except ValueError:
            warnings.append(f"{context}: OptionValue with a non-numeric OptionId - skipped")
            continue
        if _win._field(ov, "VendorClass") or _win._field(ov, "UserClass"):
            warnings.append(
                f"{context}: option {code} is held for a vendor or user class - not imported (Kea models these as client classes)"
            )
            continue
        values = [_win._text(v) for v in _win._children(ov, "Value")]
        out[code] = ",".join(v for v in values if v)
    return out, warnings


def _pools(net: ipaddress.IPv6Network, exclusions: list[tuple[str, str]], context: str) -> tuple[list[str], list[str]]:
    """The scope's prefix minus its exclusion ranges, as Kea pool strings: the prefix itself when nothing is excluded."""
    warnings: list[str] = []
    segments = [(int(net.network_address), int(net.broadcast_address))]
    cut = False
    for start, end in exclusions:
        low, high = _d6.address6(start), _d6.address6(end)
        if low is None or high is None:
            warnings.append(f"{context}: exclusion range {start!r} to {end!r} is not two IPv6 addresses - ignored")
            continue
        low_n, high_n = sorted((int(ipaddress.IPv6Address(low)), int(ipaddress.IPv6Address(high))))
        kept = []
        for seg_low, seg_high in segments:
            if high_n < seg_low or low_n > seg_high:
                kept.append((seg_low, seg_high))
                continue
            cut = True
            if low_n > seg_low:
                kept.append((seg_low, low_n - 1))
            if high_n < seg_high:
                kept.append((high_n + 1, seg_high))
        segments = kept
    if not cut:
        return [str(net)], warnings
    if not segments:
        warnings.append(f"{context}: the exclusion ranges cover the whole prefix - no pool (reservations only)")
    return [f"{ipaddress.IPv6Address(a)}-{ipaddress.IPv6Address(b)}" for a, b in sorted(segments)], warnings


def _reservations(elem, net: ipaddress.IPv6Network, context: str) -> tuple[list[Reservation6], list[str], bool]:
    """-> (reservations, warnings, whether any carried an IAID). Two reservations of one DUID (Windows keys them by DUID and IAID)
    become ONE Kea reservation that holds both addresses."""
    out: dict[str, Reservation6] = {}
    warnings: list[str] = []
    saw_iaid = False
    for r in _win._children(elem, "Reservation"):
        ip_text = _win._field(r, "IPAddress")
        name = _win._field(r, "Name")
        duid = _d6.duid(_win._field(r, "ClientDuid"))
        address = _d6.address6(ip_text)
        label = name or ip_text or "?"
        if _win._field(r, "Iaid"):
            saw_iaid = True
        if duid is None:
            warnings.append(f"{context}: reservation {label}: its ClientDuid is not a DUID Kea takes - not imported")
            continue
        if address is None:
            warnings.append(f"{context}: reservation {label}: {ip_text!r} is not an IPv6 address - not imported")
            continue
        if ipaddress.IPv6Address(address) not in net:
            warnings.append(f"{context}: reservation {label}: {address} is outside the scope's prefix - not imported")
            continue
        hostname = ""
        if name:
            safe = _win._sanitize_hostname(name)
            if safe and _auth.valid_hostname(safe):
                hostname = safe
            else:
                warnings.append(
                    f"{context}: reservation {address}: name {name!r} is not a hostname - imported without one"
                )
        options, option_warnings = _option_values(_win._child(r, "OptionValues"), f"{context} reservation {address}")
        warnings.extend(option_warnings)
        if duid in out:
            held = out[duid]
            if address not in held.addresses:
                held.addresses.append(address)
            warnings.append(
                f"{context}: reservation {label}: a second reservation of one DUID (another IAID) - Kea keeps one "
                f"reservation per DUID, so {address} is added to the first"
            )
            continue
        out[duid] = Reservation6(
            id_name=_d6.DUID, identifier=duid, addresses=[address], hostname=hostname, options=options
        )
    return list(out.values()), warnings, saw_iaid


def _scope(elem, key: str) -> tuple[Scope6 | None, list[str], bool]:
    warnings: list[str] = []
    prefix_text = _win._field(elem, "Prefix") or _win._field(elem, "ScopeId")
    name = _win._field(elem, "Name") or prefix_text
    address = _d6.address6(prefix_text.partition("/")[0])
    if address is None:
        return None, [f"scope {name or '?'}: missing or invalid Prefix - skipped"], False
    net = ipaddress.IPv6Network(f"{address}/{SCOPE_PREFIX_LEN}", strict=False)
    if str(net.network_address) != address:
        warnings.append(f"scope {name}: {address} is not the address of a /64 - using {net}")
    context = f"scope {name} ({net})"
    warnings.extend(_win.skipped_scope_parts(elem, context))

    scope = Scope6(key=key, prefix=str(net), name=name, active=_win._field(elem, "State", "Active").lower() == "active")
    if not scope.active:
        warnings.append(f"{context}: the scope is Inactive in Windows - imported, unticked by default")

    for what, attr in (
        ("PreferredLifetime", "preferred"),
        ("ValidLifetime", "valid"),
        ("T1", "renew"),
        ("T2", "rebind"),
    ):
        seconds, duration_warnings = _duration(_win._field(elem, what), what, context)
        warnings.extend(duration_warnings)
        setattr(scope, attr, seconds)

    exclusions = [
        (_win._field(r, "StartRange"), _win._field(r, "EndRange"))
        for r in _win._children(_win._child(elem, "ExclusionRanges"), "IPRange")
    ]
    pools, pool_warnings = _pools(net, exclusions, context)
    warnings.extend(pool_warnings)
    scope.pools = [Pool6(text) for text in pools]

    scope.options, option_warnings = _option_values(_win._child(elem, "OptionValues"), context)
    warnings.extend(option_warnings)
    preference = _win._field(elem, "Preference").strip()
    if preference and preference != "0" and 7 not in scope.options:
        scope.options[7] = preference

    scope.reservations, reservation_warnings, saw_iaid = _reservations(_win._child(elem, "Reservations"), net, context)
    warnings.extend(reservation_warnings)
    return scope, warnings, saw_iaid


def parse_export6(data: bytes) -> Plan6:
    """The export's bytes -> a Plan6 of its `<IPv6>` section. Raises what defusedxml raises on hostile XML (the route says so);
    anything missing inside a well-formed document is a warning. The first note of every plan is `UNCHECKED`."""
    root = _ET.fromstring(data)
    plan = Plan6(source="windows6")
    plan.warnings.append(UNCHECKED)

    ipv6 = next((child for child in root if _win._local(child.tag).lower() == "ipv6"), None)
    if ipv6 is None:
        plan.warnings.append("No <IPv6> section found in the export - nothing to import.")
        return plan

    plan.server_options, option_warnings = _option_values(_win._child(ipv6, "OptionValues"), "server")
    plan.warnings.extend(option_warnings)

    saw_iaid = False
    for scope_elem in _win._children(_win._child(ipv6, "Scopes"), "Scope"):
        scope, warnings, iaid = _scope(scope_elem, f"s{len(plan.scopes) + 1}")
        plan.warnings.extend(warnings)
        saw_iaid = saw_iaid or iaid
        if scope is None:
            continue
        if any(other.prefix == scope.prefix for other in plan.scopes):
            plan.warnings.append(f"scope {scope.name}: {scope.prefix} is in the export twice - the second is skipped")
            continue
        plan.scopes.append(scope)
    if saw_iaid:
        plan.warnings.append(
            "Windows reserves an address for a DUID and an IAID; a Kea reservation is for the DUID alone. The IAIDs are not carried."
        )

    plan.registrations = [
        {"name": _win._field(c, "Name"), "type": _win._field(c, "Type")}
        for c in _win._children(_win._child(ipv6, "Classes"), "Class")
    ]
    if plan.registrations:
        plan.warnings.append(
            f"{len(plan.registrations)} vendor or user class registration(s) in the export are not imported "
            "(a Windows class registration is not a Kea client class): "
            + ", ".join(r["name"] for r in plan.registrations if r["name"])
        )
    stateless = _win._child(ipv6, "StatelessStore")
    if stateless is not None and _win._bool_field(stateless, "Enabled", False):
        plan.warnings.append("The stateless client inventory is enabled in Windows - not imported (Kea keeps none).")

    if not plan.scopes:
        plan.warnings.append("No IPv6 scopes found in the export.")
    return plan

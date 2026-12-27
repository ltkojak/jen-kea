"""
Switch Port Locator plugin for Jen.
Answers the one question Client Investigation can't: which switch
port is this MAC on? Polls managed switches' MAC address tables over
SNMP every 10 minutes, resolves port names/aliases, auto-detects
uplinks by MAC count, and alerts when a known MAC's port changes.
Version lives in manifest.json — not duplicated here.

Verify-first (read 2026-09-24, pinned here per CLAUDE.md's round-5
recipe — every OID below is quoted from the MIB text itself, not a
blog post or a guess): fetched from https://mibs.pysnmp.com/asn1/
{BRIDGE-MIB,Q-BRIDGE-MIB,IF-MIB}.

BRIDGE-MIB (RFC 4188):
  * dot1dTpFdbAddress — SYNTAX MacAddress — { dot1dTpFdbEntry 1 } —
    1.3.6.1.2.1.17.4.3.1.1 (this plugin never walks it directly: it IS
    the table's own index, so its value is recovered from the OID
    suffix of the OTHER columns below instead).
  * dot1dTpFdbPort — SYNTAX INTEGER — { dot1dTpFdbEntry 2 } —
    1.3.6.1.2.1.17.4.3.1.2. Indexed by dot1dTpFdbAddress alone, so a
    walk's OID suffix past the base OID is exactly the MAC's 6 octets
    as decimal sub-identifiers (0-255 each).
  * dot1dBasePortIfIndex — SYNTAX INTEGER — { dot1dBasePortEntry 2 } —
    1.3.6.1.2.1.17.1.4.1.2. Indexed by the single bridge port number;
    value is the ifIndex IF-MIB actually names things by.

Q-BRIDGE-MIB (RFC 4363):
  * dot1qTpFdbPort — SYNTAX Integer32 — { dot1qTpFdbEntry 2 } —
    1.3.6.1.2.1.17.7.1.2.2.1.2. INDEX { dot1qFdbId, dot1qTpFdbAddress }
    — a walk's OID suffix is 7 sub-identifiers: the FDB id (the VLAN id
    itself in the common single-VLAN-per-FDB case this plugin targets)
    then the MAC's 6 octets.

IF-MIB (RFC 2863):
  * ifName — SYNTAX DisplayString — { ifXEntry 1 }, ifXEntry =
    { ifXTable 1 }, ifXTable = { ifMIBObjects 1 }, ifMIBObjects =
    { ifMIB 1 }, ifMIB = { mib-2 31 } — 1.3.6.1.2.1.31.1.1.1.1.
  * ifAlias — SYNTAX DisplayString(SIZE(0..64)) — { ifXEntry 18 } —
    1.3.6.1.2.1.31.1.1.1.18.

Two FDB-reading strategies (manifest `vlan_indexing`), matching how
real switches actually expose per-VLAN forwarding tables over SNMPv2c
(no single walk sees every VLAN's table on a VLAN-aware bridge, since
the community string usually IS the VLAN-selection mechanism):
  * `none` — the switch (HP/Aruba ProCurve and most non-Cisco gear)
    answers Q-BRIDGE-MIB `dot1qTpFdbPort` directly with the plain
    community string, one walk covering every VLAN's table at once.
  * `community` — Cisco's `community@vlan` indexing: BRIDGE-MIB
    `dot1dTpFdbPort` is walked once per VLAN in the switch's own
    `vlans` list, each with community `"<community>@<vlan>"` — each
    walk only ever sees that one VLAN's table, so the VLAN number is
    already known from which walk it came from rather than the OID.

Design notes
────────────
**Located vs. uplink.** A port carrying more than `_UPLINK_THRESHOLD`
MACs is treated as a trunk/uplink and none of the MACs seen through it
are considered "located" there — the same reasoning a human doing this
by hand would use (a port with 40 MACs on it is a link to another
switch, not a desk). An admin can override any port's classification
by hand (`sp_ports.is_uplink`: NULL = auto, 1/0 = pinned); a pinned
non-uplink port stays "located" even past the MAC-count threshold, and
a pinned uplink stays excluded even below it.

**Moves.** `detect_moves()` compares a MAC's GLOBAL most recent
position (any switch, not just the one being polled right now) against
where this poll just found it — a MAC that hops from one access switch
to another is exactly the case this plugin exists to catch, and
per-switch-scoped tracking alone would miss it.

**Uplinks are visible (v1.0.1).** The located-MAC table only ever holds
MACs that were NOT behind an uplink, so counting rows in it showed 0 MACs
on exactly the port the heuristic had just excluded. The poll now stores
each port's real MAC count (`sp_ports.mac_count`, uplinks included) and
the page shows "Auto (uplink, 37 MACs)" — the operator can see the
heuristic fired, and why.

**Who sees what.** A stored port position is a STORED object (the rule is in
plugins/README.md, "Stored data", which is the source - this paragraph only points
at it): it belongs to the subnet of its SWITCH, the one the switch's management
address is in (`derive_subnet_id`), and the page, the search, the JSON API and the
Investigation card all judge it through the one `positions_in_scope` and show the
newest position the caller may see. Where the MAC is now decides nothing. A scoped
account sees, and may change, only switches whose address is in its own subnets; a
switch addressed by hostname, or by an address in no Kea subnet, is for unrestricted
accounts; "no attributable subnet" is for unrestricted callers only, for API keys and
the search provider too (`plugin_api.can_access_subnet` / `api_key_can_access_subnet`).
What a scoped caller is shown is built from the positions it may see alone, so it is
identical with or without a hidden one (v1.1.3). The subnet is derived server-side; a
value the caller types is never the subject of a decision.

**A move is announced in the subnet of the data it carries (v1.1.4).** The alert and the
Timeline event name two switches and two ports; they belong to the subnets of those
switches, not to the one the client's lease happens to be in. Both switches in ONE
attributable subnet: the alert and the event carry that subnet. Switches in different
subnets, or either one unattributable (hostname-addressed, in no Kea subnet): the alert
goes only to channels with no subnet scope (`scoped=True`) and the event is for
unrestricted viewers - there is no per-scope redacted copy.

**A walk that did not finish changes nothing (1.2.0).** A poll stores its result only after every one of its walks finished
(`walk_finished`: `snmpbulkwalk` exited 0; the measurements are in `walk_finished`'s docstring). A walk that gave some rows and
did not finish raises `_WalkCutShort`; the poll stops before it writes a row of any table, so the located MACs, the ports and the
uplink counts stay as the last complete poll left them, and the switch's row says "The walk did not finish; the last complete
result is shown." with the time of that poll. A walk that gave no rows keeps the message it always had (net-snmp's own).

**A walk that exited 0 and gave no table is not an empty switch (1.2.0).** For the walks whose emptiness would delete stored rows
(the bridge-port-to-ifIndex walk and each FDB walk: `_table_walk`) an answer with no table row and only net-snmp's "nothing there"
lines (`table_not_given`: a community whose view excludes the table, an agent without the object) raises `_TableNotGiven`: the
plugin cannot tell that from a switch with no MACs, so nothing is deleted and the switch's row says "The switch did not give its
address table (the community may not be allowed to read it); the last complete result is shown." with the time of the last complete
poll. Rows followed by such a line are a table; output with nothing at all is an empty table, as in 1.1.7.

**An IPv6 management address (1.2.0).** A switch's host may be an IPv6 literal while IPv6 is on in Jen: no zone, not link-local, no
brackets, stored compressed and in lower case (`normalize_switch_host`), given to `snmpbulkwalk` as one list argument
`udp6:[<address>]` (`snmp_target`). Such a switch belongs to the IPv4 subnet its IPv6 subnet is PAIRED with (`_subnet_map` adds the
IPv6 subnets under keys that are not IPv4 ids, with their pair; `derive_subnet_id` returns the pair, never an IPv6 subnet id), and to
no subnet when that IPv6 subnet has no pair or none contains the address, which is for accounts that can see every subnet only. With
IPv6 off none of this runs: the host field refuses an IPv6 literal with the sentence of 1.1.7 and the subnet map is the IPv4 one.

**The community string is an argv.** net-snmp's `snmpbulkwalk -c` takes
the SNMPv2c community on the command line, so it is visible in `ps` on the
Jen host for the few seconds a walk runs. net-snmp has no alternative for
v2c (a config file or the environment would move the same secret, not
protect it), which is one more reason to use a read-only community and
one that opens nothing else.
"""

import ipaddress
import logging
import os as _os
import re
import subprocess

from flask import Blueprint, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from jen.plugin_api import in_placeholders, is_admin_or_above, require_write

logger = logging.getLogger(__name__)

PLUGIN_ID = "switchport"

bp = Blueprint(
    "switchport",
    __name__,
    template_folder="templates",
    root_path=_os.path.dirname(_os.path.abspath(__file__)),
    url_prefix="/network/switchport",
)

# ── Verified OIDs (see module docstring) ────────────────────────────────────────
OID_DOT1D_TP_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
OID_DOT1D_BASE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
OID_DOT1Q_TP_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"
OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"

_VLAN_INDEXING_CHOICES = ("none", "community")
_UPLINK_THRESHOLD = 8
_SNMP_TIMEOUT_S = 20

_WALK_LINE_RE = re.compile(r"^\.?([\d.]+)\s*=\s*[A-Za-z][\w-]*\s*:\s*(.*)$")


class _PollError(Exception):
    pass


class _WalkCutShort(_PollError):
    """(Q279, 1.2.0) A walk that gave some output and was not finished, or whose end cannot be told. Nothing is stored from the poll
    it belongs to."""


_WALK_CUT_SHORT = "The walk did not finish; the last complete result is shown."


class _TableNotGiven(_WalkCutShort):
    """(Q279, 1.2.0) A walk that exited 0 and gave no table row, only a line saying the agent has nothing there for this community."""


_TABLE_NOT_GIVEN = (
    "The switch did not give its address table (the community may not be allowed to read it); "
    "the last complete result is shown."
)
_NOTHING_THERE = (
    "No more variables left in this MIB View",
    "No Such Instance",
    "No Such Object",
)


def table_not_given(text):
    """Pure (Q279, 1.2.0): is `text` (the output of a walk that exited 0) an answer that says the agent has no such table for this
    community? Yes when it holds NO table row (no line `parse_walk_line` reads) and a line of net-snmp's own words for "nothing
    there": `No more variables left in this MIB View` (a community whose view excludes the table; measured on net-snmp 5.9.4,
    pass/q279/f/FACTS.md Q6 (d)), `No Such Instance` (an agent with no such object, measured) or `No Such Object`. The plugin cannot
    tell that from a switch with no MACs, so such a walk is not a finished read. Rows followed by one of these lines (the end of
    the agent's tree, or of the community's view) are a table, and truly empty output (nothing at all) is an empty table, as in 1.1.7."""
    if any(parse_walk_line(line) for line in (text or "").splitlines()):
        return False
    return any(words in (text or "") for words in _NOTHING_THERE)


def walk_finished(returncode):
    """Pure (Q279, 1.2.0): did `snmpbulkwalk` finish its walk? Yes only when it exited with the integer 0. Measured on net-snmp
    5.9.4 against a real snmpd (pass/q279/f/FACTS.md, Q6, and the run of lane S): a walk that ends because the agent was killed,
    stopped or never answered again prints the rows it had and exits 1 with `Timeout: No Response from <host>`; an agent told
    to stop mid-walk answers an error PDU and the walk exits 2 with `Error in packet.`; an agent that repeats an OID makes the
    walk print `Error: OID not increasing` and exit 1; a walk that reached the end of its subtree exits 0. No cut-short walk
    exited 0. What is on stderr decides nothing: a host whose net-snmp prints MIB-loading warnings (`Cannot find module`) on
    every call still exits 0 after a whole walk (24 rows measured), so a rule that asked for an empty stderr would stop every
    poll on such a host. A return code that is not the integer 0 (a signal, None, text) cannot be told finished and is treated
    as cut short: the old rows stay."""
    return type(returncode) is int and returncode == 0


# ── Pure: walk-line parsing, OID-index MAC decoding ─────────────────────────────


def parse_walk_line(line):
    """Pure: one `snmpbulkwalk -On -Oe` output line -> (oid, value) |
    None for a line that doesn't parse (blank, an error line like "No
    Such Object..."). `oid` has its leading dot stripped; a
    STRING-typed value has its surrounding quotes stripped."""
    m = _WALK_LINE_RE.match((line or "").strip())
    if not m:
        return None
    oid, value = m.group(1), m.group(2).strip()
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    return oid, value


def _trailing_subids(oid, base_oid):
    """Pure: the sub-identifiers after `base_oid` in `oid`, or None if
    `oid` doesn't start with `base_oid`."""
    prefix = base_oid + "."
    if not oid.startswith(prefix):
        return None
    return oid[len(prefix) :].split(".")


def decode_mac_from_subids(subids):
    """Pure: 6 decimal sub-identifiers (each 0-255) -> 'aa:bb:cc:dd:ee:ff'."""
    return ":".join(f"{int(b):02x}" for b in subids)


def parse_bridge_fdb(text, base_oid=OID_DOT1D_TP_FDB_PORT):
    """Pure: a BRIDGE-MIB dot1dTpFdbPort walk -> {mac: bridge_port}.
    The OID's trailing 6 sub-ids ARE the MAC's bytes (the table is
    indexed directly by dot1dTpFdbAddress)."""
    out = {}
    for line in (text or "").splitlines():
        parsed = parse_walk_line(line)
        if not parsed:
            continue
        oid, value = parsed
        subids = _trailing_subids(oid, base_oid)
        if subids is None or len(subids) != 6:
            continue
        try:
            mac = decode_mac_from_subids(subids)
            port = int(value)
        except (ValueError, TypeError):
            continue
        out[mac] = port
    return out


def parse_qbridge_fdb(text, base_oid=OID_DOT1Q_TP_FDB_PORT):
    """Pure: a Q-BRIDGE-MIB dot1qTpFdbPort walk -> {mac: (vlan, port)}.
    Indexed by {dot1qFdbId, dot1qTpFdbAddress} — 7 trailing sub-ids:
    the FDB id (VLAN id in the common case) then the MAC's 6 bytes."""
    out = {}
    for line in (text or "").splitlines():
        parsed = parse_walk_line(line)
        if not parsed:
            continue
        oid, value = parsed
        subids = _trailing_subids(oid, base_oid)
        if subids is None or len(subids) != 7:
            continue
        try:
            vlan = int(subids[0])
            mac = decode_mac_from_subids(subids[1:])
            port = int(value)
        except (ValueError, TypeError):
            continue
        out[mac] = (vlan, port)
    return out


def parse_single_index_walk(text, base_oid):
    """Pure: a walk whose OID index is one plain integer (bridge port
    number, or ifIndex) -> {index: raw_value_string}."""
    out = {}
    for line in (text or "").splitlines():
        parsed = parse_walk_line(line)
        if not parsed:
            continue
        oid, value = parsed
        subids = _trailing_subids(oid, base_oid)
        if subids is None or len(subids) != 1:
            continue
        try:
            idx = int(subids[0])
        except ValueError:
            continue
        out[idx] = value
    return out


def parse_base_port_ifindex(text, base_oid=OID_DOT1D_BASE_PORT_IFINDEX):
    """Pure: {bridge_port: ifindex}, both cast to int."""
    out = {}
    for port, value in parse_single_index_walk(text, base_oid).items():
        try:
            out[port] = int(value)
        except ValueError:
            continue
    return out


def parse_vlan_list(raw):
    """Pure: the `vlans` column ('10,20,30') -> [10, 20, 30]; blank or
    non-numeric entries are skipped, never raised on."""
    out = []
    for part in (raw or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            out.append(int(part))
        except ValueError:
            continue
    return out


# ── Pure: resolving bridge ports to ifindex, the uplink heuristic, moves ───────


def resolve_bridge_ports(fdb, port_to_ifindex, vlan):
    """Pure: BRIDGE-MIB (community) mode — {mac: bridge_port} +
    {bridge_port: ifindex} -> {mac: (ifindex, vlan)}; `vlan` is fixed
    for the whole walk (the community string itself selected it). A
    port with no known ifindex mapping is dropped, never guessed."""
    out = {}
    for mac, port in fdb.items():
        ifindex = port_to_ifindex.get(port)
        if ifindex is not None:
            out[mac] = (ifindex, vlan)
    return out


def resolve_qbridge_ports(fdb, port_to_ifindex):
    """Pure: Q-BRIDGE-MIB mode — {mac: (vlan, bridge_port)} +
    {bridge_port: ifindex} -> {mac: (ifindex, vlan)}."""
    out = {}
    for mac, (vlan, port) in fdb.items():
        ifindex = port_to_ifindex.get(port)
        if ifindex is not None:
            out[mac] = (ifindex, vlan)
    return out


def mac_counts_by_ifindex(mac_positions):
    """Pure: {mac: (ifindex, vlan)} -> {ifindex: mac_count}."""
    counts = {}
    for _mac, (ifindex, _vlan) in mac_positions.items():
        counts[ifindex] = counts.get(ifindex, 0) + 1
    return counts


def auto_uplinks(counts, threshold=_UPLINK_THRESHOLD):
    """Pure: {ifindex: count} -> the set of ifindex whose MAC count
    exceeds `threshold` — auto-marked uplink, so MACs seen through one
    are never treated as 'located' there."""
    return {ifindex for ifindex, n in counts.items() if n > threshold}


def located_macs(mac_positions, auto_uplink_ifindexes, manual_uplinks=(), manual_non_uplinks=()):
    """Pure: {mac: (ifindex, vlan)} filtered to exclude any MAC whose
    ifindex is an uplink — auto-detected OR manually pinned — unless
    that ifindex was manually pinned NOT an uplink, which overrides
    the count heuristic either way."""
    effective = (set(auto_uplink_ifindexes) | set(manual_uplinks)) - set(manual_non_uplinks)
    return {mac: pos for mac, pos in mac_positions.items() if pos[0] not in effective}


def detect_moves(old_positions, new_positions):
    """Pure: {mac: (switch_id, ifindex)} old (a MAC's most recent known
    position, from ANY switch) vs new -> [(mac, old_pos, new_pos)] for
    every MAC whose position genuinely changed. A MAC absent from
    `old_positions` (never seen before) is not a move."""
    moves = []
    for mac, new_pos in new_positions.items():
        old_pos = old_positions.get(mac)
        if old_pos is not None and old_pos != new_pos:
            moves.append((mac, old_pos, new_pos))
    return moves


def port_is_uplink(is_uplink, mac_count, threshold=_UPLINK_THRESHOLD):
    """Pure: is a port treated as an uplink? A manual pin (1/0) wins; unpinned
    (None) follows the MAC-count heuristic — strictly more than `threshold`."""
    if is_uplink is None:
        return (mac_count or 0) > threshold
    return bool(is_uplink)


_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,253}[A-Za-z0-9])?$")


def valid_switch_host(host):
    """Pure: a hostname or an IPv4 address, and never anything that could be read as
    an option. `host` becomes an argument of `snmpbulkwalk` (list-args, so no shell),
    and an argument starting with `-` would still be parsed by it as a flag."""
    host = (host or "").strip()
    if not host or host.startswith("-") or len(host) > 255:
        return False
    return bool(_HOST_RE.match(host))


def ipv6_host(host):
    """Pure (Q279, 1.2.0): the `ipaddress.IPv6Address` of a bare IPv6 literal, or None for anything else (a hostname, an IPv4
    address, a bracketed or zoned form, garbage). A zone index (`%eth0`) is refused here whatever the Python version: from 3.9
    `ipaddress` accepts one, and a zone is never a thing an SNMP agent address needs."""
    host = (host or "").strip()
    if ":" not in host or "%" in host or "[" in host or "/" in host or len(host) > 45:
        return None
    try:
        return ipaddress.IPv6Address(host)
    except ValueError:
        return None


def normalize_switch_host(host, ipv6_on=False):
    """Pure (Q279, 1.2.0): the form of `host` to store, or None when it is not acceptable. A hostname or an IPv4 address is stored
    as typed (the rules of 1.1.7, `valid_switch_host`). An IPv6 literal is acceptable only while IPv6 is on in Jen, never
    link-local (it cannot be reached without a zone, and a zone is refused), and is stored compressed and in lower case, so one
    switch is one text. With IPv6 off every IPv6 literal is refused with the answer 1.1.7 gave."""
    host = (host or "").strip()
    if ":" in host:
        addr = ipv6_host(host)
        # 1.2.1 - an IPv4-mapped address is an IPv4 address whose text differs between releases of Python: not stored
        if not ipv6_on or addr is None or addr.is_link_local or addr.ipv4_mapped is not None:
            return None
        return str(addr)
    return host if valid_switch_host(host) else None


def snmp_target(host):
    """Pure (Q279, 1.2.0): the agent address to give `snmpbulkwalk`. An IPv6 literal goes as `udp6:[<address>]`, the form measured
    on net-snmp 5.9.4 against a real snmpd on `::1` (pass/q279/f/FACTS.md, Q5); a hostname or an IPv4 address goes as stored. The
    value is ONE list argument of the subprocess call, never part of a shell string."""
    addr = ipv6_host(host)
    return f"udp6:[{addr}]" if addr is not None else host


def derive_subnet_id(ip, subnet_map):
    """Pure: the Kea subnet id (from `subnet_map`, {id: {"cidr": ...}}) whose CIDR
    contains `ip`, or None — for a hostname, garbage, or an address in no Kea subnet.

    (Q279, 1.2.0) `subnet_map` may also hold IPv6 subnets: an entry whose `cidr` is an IPv6 prefix and that carries
    `paired_subnet4_id` (`_subnet_map` adds them, under keys that cannot collide with an IPv4 id, while IPv6 is on). An IPv6
    address is then attributed to the IPv4 subnet the longest matching IPv6 prefix is PAIRED with, and to None when that subnet
    has no pair or no prefix contains it: an IPv6 subnet id is not an IPv4 subnet id and is never returned. An IPv4 address
    resolves as it always did (the first matching entry)."""
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return None
    best = None
    for sid, info in subnet_map.items():
        try:
            net = ipaddress.ip_network(info["cidr"], strict=False)
        except (KeyError, ValueError):
            continue
        if net.version != addr.version or addr not in net:
            continue
        if addr.version == 4:
            return sid
        if best is None or net.prefixlen > best[0]:
            best = (net.prefixlen, info.get("paired_subnet4_id"))
    return best[1] if best else None


def _normalize_mac(raw):
    """'' for no MAC given or garbled input, the lowercase MAC for a valid one. Delegates to
    plugin_api's normalize_mac() (which returns None for both cases); this wrapper keeps this
    plugin's own '' convention so every existing call site is unchanged."""
    if not raw:
        return ""
    from jen.plugin_api import normalize_mac

    return normalize_mac(raw) or ""


# ── DB helpers (same shape as every other bundled plugin) ──────────────────────


def _get_db():
    from jen.plugin_api import get_jen_db

    return get_jen_db()


def _ipv6_on():
    """(Q279, 1.2.0) Is IPv6 on in Jen? The one question this plugin asks before it does anything IPv6. Jen's own answer fails
    closed (off) when the setting cannot be read."""
    from jen.plugin_api import ipv6_enabled

    return bool(ipv6_enabled())


def _subnet_map():
    """The subnets a switch's address can be attributed to: the IPv4 map, and while IPv6 is on in Jen also its IPv6 subnets
    (Q279, 1.2.0), each under a key that is not an IPv4 id and carrying the IPv4 subnet it is paired with (`derive_subnet_id`).
    With IPv6 off the answer is the IPv4 map alone, as in 1.1.7. A map that could not be read leaves the IPv6 entries out: an
    IPv6-addressed switch then has no attributable subnet, which is for accounts that can see every subnet only (never a
    guess)."""
    from jen.plugin_api import subnet_map

    smap = subnet_map()
    try:
        if not _ipv6_on():
            return smap
        from jen.plugin_api import subnet6_map

        smap = dict(smap)
        for sid, info in subnet6_map().items():
            smap[f"v6:{sid}"] = {"cidr": info.get("cidr"), "paired_subnet4_id": info.get("paired_subnet4_id")}
    except Exception as e:
        logger.error(f"Switch Port Locator: could not read the IPv6 subnets: {type(e).__name__}")
        return subnet_map()
    return smap


def _can(subnet_id):
    """May the session user act on something in `subnet_id`? None ("no attributable
    subnet") is for unrestricted users only — plugin_api decides (v5.65.2)."""
    from jen.plugin_api import can_access_subnet

    return can_access_subnet(subnet_id)


_VIEWER_MESSAGE = "Viewers can look at Switch Ports but not change it."


def _audit(action, target, detail):
    try:
        from jen.plugin_api import audit

        audit(action, target, detail)
    except Exception as e:
        logger.error(f"Switch Port Locator: audit failed: {e}")


# ── The MAC's current subnet: Jen's ONE precedence (plugin_api.client_subnet_for_mac, v5.65.6) ──


def _current_subnet_for_mac(mac):
    """The subnet a MAC is in now: current lease, then reservation, then the device's last known
    subnet, else None. This plugin used to carry its own lookup (device first, then lease, then
    reservation), which disagreed with Wake and Presence about where a client is."""
    from jen.plugin_api import client_subnet_for_mac

    return client_subnet_for_mac(mac)


def _switch_subnet(host):
    """The Kea subnet a switch's management address is in, or None."""
    return derive_subnet_id(host, _subnet_map())


def _load_switch(switch_id):
    """(row, refusal): the sp_switches row when the caller may act on it, else
    (None, why) — a switch in a subnet the caller cannot see reads as one that does
    not exist."""
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT id, host, enabled FROM sp_switches WHERE id=%s", (switch_id,))
            row = cur.fetchone()
    except Exception as e:
        # v1.1.5 - a database failure here used to propagate uncaught: toggle, delete and set_uplink answered with a
        # 500 instead of the refusal every other write route gives a database error. The class name is logged, never
        # the message, and nothing from the exception reaches the page.
        logger.error(f"Switch Port Locator: could not load switch {switch_id}: {type(e).__name__}")
        return None, "Could not load the switch; the details are in Jen's log."
    finally:
        if db:
            db.close()
    if row is None or not _can(_switch_subnet(row["host"])):
        return None, "Switch not found."
    return row, ""


# ── SNMP polling (impure: subprocess) ───────────────────────────────────────────


def _run_snmpbulkwalk(host, community, oid, timeout=_SNMP_TIMEOUT_S):
    """One `snmpbulkwalk` call, list-args (never shell-interpolated).
    Raises _PollError on anything that isn't a usable result, and _WalkCutShort (a _PollError) on a walk that gave output and was not
    finished (Q279, 1.2.0: 1.1.7 took any output of a failing walk for a result, so a switch whose agent went away mid-walk looked
    like a switch that had lost its MACs). `host` may be an IPv6 literal, passed as `udp6:[<address>]` (`snmp_target`)."""
    try:
        proc = subprocess.run(
            ["snmpbulkwalk", "-v2c", "-c", community, "-On", "-Oe", snmp_target(host), oid],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError as e:
        raise _PollError("snmpbulkwalk is not installed") from e
    except subprocess.TimeoutExpired as e:
        raise _PollError(f"timed out after {timeout}s") from e
    if proc.returncode != 0 and not proc.stdout.strip():
        raise _PollError((proc.stderr or "snmpbulkwalk failed").strip()[:200])
    if not walk_finished(proc.returncode):
        logger.warning(
            f"Switch Port Locator: the walk of {oid} on {host} did not finish "
            f"(exit {proc.returncode}): {(proc.stderr or '').strip()[:200]}"
        )
        raise _WalkCutShort(_WALK_CUT_SHORT)
    return proc.stdout


def _table_walk(host, community, oid):
    """(Q279, 1.2.0) A walk whose emptiness decides what is deleted: `_run_snmpbulkwalk`, and a walk that gave no row because the agent
    has nothing there for this community is `_TableNotGiven`, never "the switch is empty". Used for the bridge-port-to-ifIndex walk
    (no ports means no MAC can be located, so every stored MAC would go) and for each FDB walk. NOT used for ifName and ifAlias: an
    empty answer there removes no stored position, it only leaves a port without its name."""
    text = _run_snmpbulkwalk(host, community, oid)
    if table_not_given(text):
        logger.warning(f"Switch Port Locator: the walk of {oid} on {host} gave no table, only: {text.strip()[:200]}")
        raise _TableNotGiven(_TABLE_NOT_GIVEN)
    return text


def _fdb_positions(switch, community, port_to_ifindex):
    """Impure: the switch's chosen FDB-reading strategy -> {mac: (ifindex, vlan)}."""
    if switch["vlan_indexing"] == "community":
        vlans = parse_vlan_list(switch.get("vlans"))
        if not vlans:
            # v1.0.4 — an empty/invalid vlans list made this return {} (no MACs found anywhere), and
            # _poll_switch read that as "every MAC this switch used to have is now gone" and deleted
            # every sp_mac_ports row for it. A configuration mistake must not look like an empty switch.
            raise _PollError("no VLANs configured for community-indexed polling — set them in Settings")
        combined = {}
        for vlan in vlans:
            text = _table_walk(switch["host"], f"{community}@{vlan}", OID_DOT1D_TP_FDB_PORT)
            fdb = parse_bridge_fdb(text)
            combined.update(resolve_bridge_ports(fdb, port_to_ifindex, vlan))
        return combined
    text = _table_walk(switch["host"], community, OID_DOT1Q_TP_FDB_PORT)
    fdb = parse_qbridge_fdb(text)
    return resolve_qbridge_ports(fdb, port_to_ifindex)


def _poll_switch(switch):
    from jen.plugin_api import decrypt_secret

    community = decrypt_secret(switch["community"]) if switch.get("community") else ""
    db = None
    try:
        port_text = _table_walk(switch["host"], community, OID_DOT1D_BASE_PORT_IFINDEX)
        port_to_ifindex = parse_base_port_ifindex(port_text)
        name_text = _run_snmpbulkwalk(switch["host"], community, OID_IF_NAME)
        alias_text = _run_snmpbulkwalk(switch["host"], community, OID_IF_ALIAS)
        ifnames = parse_single_index_walk(name_text, OID_IF_NAME)
        ifaliases = parse_single_index_walk(alias_text, OID_IF_ALIAS)
        positions = _fdb_positions(switch, community, port_to_ifindex)
    except _WalkCutShort as e:
        # (Q279, 1.2.0) Nothing was stored from this poll: the rows stay as the last complete poll left them, and the row of the
        # switch says so, with the time of that poll.
        _record_poll_result(switch["id"], f"{e}{_last_complete_note(switch['id'])}")
        return
    except _PollError as e:
        _record_poll_result(switch["id"], str(e))
        return

    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            counts = mac_counts_by_ifindex(positions)
            for ifindex, name in ifnames.items():
                cur.execute(
                    "INSERT INTO sp_ports (switch_id, ifindex, ifname, ifalias, mac_count) VALUES (%s, %s, %s, %s, %s) "
                    "ON DUPLICATE KEY UPDATE ifname=VALUES(ifname), ifalias=VALUES(ifalias), "
                    "mac_count=VALUES(mac_count)",
                    (switch["id"], ifindex, name, ifaliases.get(ifindex, ""), counts.get(ifindex, 0)),
                )
            cur.execute("SELECT ifindex, is_uplink FROM sp_ports WHERE switch_id=%s", (switch["id"],))
            overrides = {r["ifindex"]: r["is_uplink"] for r in cur.fetchall()}
            manual_up = {ix for ix, v in overrides.items() if v == 1}
            manual_down = {ix for ix, v in overrides.items() if v == 0}

            auto_up = auto_uplinks(counts)
            located = located_macs(positions, auto_up, manual_up, manual_down)
            new_positions = {mac: (switch["id"], ifindex) for mac, (ifindex, _vlan) in located.items()}

            old_positions = {}
            if new_positions:
                cur.execute(
                    f"SELECT mac, switch_id, ifindex, last_seen FROM sp_mac_ports "  # nosec B608 - only `%s` placeholders are interpolated; every value is bound
                    f"WHERE mac IN ({in_placeholders(new_positions)}) ORDER BY last_seen DESC",
                    tuple(new_positions),
                )
                for row in cur.fetchall():
                    old_positions.setdefault(row["mac"], (row["switch_id"], row["ifindex"]))
            moves = detect_moves(old_positions, new_positions)

            cur.execute("SELECT mac FROM sp_mac_ports WHERE switch_id=%s", (switch["id"],))
            previously_here = {r["mac"] for r in cur.fetchall()}
            for mac in previously_here - set(located):
                cur.execute("DELETE FROM sp_mac_ports WHERE switch_id=%s AND mac=%s", (switch["id"], mac))
            for mac, (ifindex, vlan) in located.items():
                cur.execute(
                    "INSERT INTO sp_mac_ports (mac, switch_id, ifindex, vlan, first_seen, last_seen) "
                    "VALUES (%s, %s, %s, %s, UTC_TIMESTAMP(), UTC_TIMESTAMP()) "
                    "ON DUPLICATE KEY UPDATE ifindex=VALUES(ifindex), vlan=VALUES(vlan), last_seen=UTC_TIMESTAMP()",
                    (mac, switch["id"], ifindex, vlan),
                )
        db.commit()
    except Exception as e:
        logger.error(f"Switch Port Locator: recording poll results for {switch['name']!r} failed: {e}")
        # v1.0.4 — the exception's own text used to be stored in sp_switches.last_error, which
        # index.html renders: the raw-exception scanner (Q96) only looks at flash/JSON sites, so this
        # one reached the page unnoticed. Logged above; the column gets a generic sentence instead.
        _record_poll_result(switch["id"], "Could not record poll results; the details are in Jen's log.")
        return
    finally:
        if db:
            db.close()

    _record_poll_result(switch["id"], "")
    for mac, old_pos, new_pos in moves:
        _emit_move(mac, old_pos, new_pos)


def _last_complete_note(switch_id):
    """(Q279, 1.2.0) " It is from <time>." - when the rows this switch shows were last confirmed by a complete poll (every poll that
    finishes stamps `last_seen` on each MAC it locates, and removes the rows of the MACs it no longer sees, so the newest `last_seen`
    of the switch is the time of its last complete poll). "" when the switch has no row, or the time cannot be read."""
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT MAX(last_seen) AS at FROM sp_mac_ports WHERE switch_id=%s", (switch_id,))
            row = cur.fetchone()
        at = (row or {}).get("at")
        return f" It is from {_when(at)}." if at else ""
    except Exception as e:
        logger.error(f"Switch Port Locator: could not read the time of the last complete poll: {type(e).__name__}")
        return ""
    finally:
        if db:
            db.close()


def _record_poll_result(switch_id, error):
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                "UPDATE sp_switches SET last_poll_at=UTC_TIMESTAMP(), last_error=%s WHERE id=%s",
                (error[:300], switch_id),
            )
        db.commit()
    except Exception as e:
        logger.error(f"Switch Port Locator: could not record poll result: {e}")
    finally:
        if db:
            db.close()


def _port_label(switch_id, ifindex):
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT name FROM sp_switches WHERE id=%s", (switch_id,))
            switch = cur.fetchone()
            cur.execute("SELECT ifname FROM sp_ports WHERE switch_id=%s AND ifindex=%s", (switch_id, ifindex))
            port = cur.fetchone()
        sw_name = switch["name"] if switch else f"switch {switch_id}"
        port_name = port["ifname"] if port else f"ifindex {ifindex}"
        return f"{sw_name} {port_name}"
    except Exception:
        return f"switch {switch_id} ifindex {ifindex}"
    finally:
        if db:
            db.close()


_MOVED_ALERT_TYPE = "switchport_moved"
_MOVED_TEMPLATE = "ℹ️ <b>{mac}</b> moved: {old} → {new}"


def _switch_subnet_by_id(switch_id):
    """The subnet the switch with this id is in (its management address), or None - also None for a switch that is gone."""
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT host FROM sp_switches WHERE id=%s", (switch_id,))
            row = cur.fetchone()
        return _switch_subnet(row["host"]) if row else None
    except Exception:
        return None
    finally:
        if db:
            db.close()


def _move_subnet(old_pos, new_pos):
    """The one subnet a move belongs to (v1.1.4): the subnet BOTH switches are in, else None. A move names two switches and two
    ports - data of those switches' subnets, whatever subnet the client's lease is in - so one shared attributable subnet owns it,
    and anything else (different subnets, either switch unattributable) belongs to unrestricted viewers only."""
    old_subnet = _switch_subnet_by_id(old_pos[0])
    new_subnet = _switch_subnet_by_id(new_pos[0])
    return old_subnet if old_subnet is not None and old_subnet == new_subnet else None


def _emit_move(mac, old_pos, new_pos):
    old_label = _port_label(*old_pos)
    new_label = _port_label(*new_pos)
    subnet_id = _move_subnet(old_pos, new_pos)
    try:
        from jen.plugin_api import send_alert

        # scoped=True: with no one subnet the move is told only to channels that are not limited to some subnets
        send_alert(_MOVED_ALERT_TYPE, subnet_id=subnet_id, scoped=True, mac=mac, old=old_label, new=new_label)
    except Exception as e:
        logger.warning(f"Switch Port Locator: could not send move alert for {mac}: {e}")
    try:
        from jen.plugin_api import emit

        emit(
            "plugin.switchport.moved",
            mac=mac,
            subnet_id=subnet_id,
            detail=f"{old_label} → {new_label}",
        )
    except Exception as e:
        logger.warning(f"Switch Port Locator: could not emit move event for {mac}: {e}")


def _tick():
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT * FROM sp_switches WHERE enabled=1")
            switches = cur.fetchall()
    except Exception as e:
        logger.error(f"Switch Port Locator: could not list switches: {e}")
        return
    finally:
        if db:
            db.close()
    for switch in switches:
        try:
            _poll_switch(switch)
        except Exception as e:
            logger.error(f"Switch Port Locator: polling {switch.get('name')!r} failed: {e}")


# ── Locate: the answer to "where is this MAC" ───────────────────────────────────


def _locate_mac(mac, can=None):
    """The newest position of `mac` the CALLER may see, or None (v1.1.2). Every stored position is judged by its own switch's
    subnet (`positions_in_scope`, the one judgement - the page, the API and the search provider all come through it); where the
    MAC is now decides nothing. `can` is the caller's predicate on a subnet id: the session user's `_can` by default, the API
    key's for the API. The position carries `restricted` (v1.1.3): True for a caller who cannot see every subnet, so the page says
    "was last seen on" - a claim made from the visible positions alone, which is the same words with or without a hidden newer one.
    (1.1.2 said "last seen" only when a newer position WAS hidden, which told a scoped caller that one exists.) A MAC whose only
    positions are hidden is simply not located, the same answer as a MAC no switch has reported."""
    try:
        positions = _positions_for_mac(mac)
    except Exception as e:
        logger.error(f"Switch Port Locator: locate failed for {mac}: {e}")
        return None
    visible, restricted = positions_in_scope(positions, _subnet_map(), (), False, can=can or _can)
    if not visible:
        return None
    return {**visible[0], "restricted": restricted}


# ── Search provider ──────────────────────────────────────────────────────────


def _switchport_search(query, accessible_subnet_ids, all_subnets):
    q = (query or "").strip()
    if not q:
        return []
    from jen.plugin_api import like_pattern

    mac = _normalize_mac(q)
    like = like_pattern(q)
    db = None
    out = []
    smap = _subnet_map()
    limit = 5 if mac else 20
    try:
        db = _get_db()
        with db.cursor() as cur:
            if mac:
                # v1.1.2 - 50 candidates, judged, THEN the cap of five (a LIMIT 5 first let five hidden positions hide a
                # visible one)
                cur.execute(
                    "SELECT mp.mac, s.name AS switch_name, s.host AS host, p.ifname FROM sp_mac_ports mp "
                    "JOIN sp_switches s ON s.id = mp.switch_id "
                    "LEFT JOIN sp_ports p ON p.switch_id = mp.switch_id AND p.ifindex = mp.ifindex "
                    "WHERE mp.mac=%s ORDER BY mp.last_seen DESC LIMIT 50",
                    (mac,),
                )
            else:
                # v1.0.4 - a position's subnet isn't a column here (it's derived per row, below), so it
                # can't be filtered in this query the way IPAM/Discovery/Watchdog's own subnet_id can;
                # 200 candidates instead of 20, stopping once 20 have actually PASSED the per-row
                # check, gives a restricted caller a real chance at a full page instead of whatever the
                # newest 20 matches happened to be, most of them possibly in subnets they cannot see.
                cur.execute(
                    "SELECT mp.mac, s.name AS switch_name, s.host AS host, p.ifname FROM sp_mac_ports mp "
                    "JOIN sp_switches s ON s.id = mp.switch_id "
                    "LEFT JOIN sp_ports p ON p.switch_id = mp.switch_id AND p.ifindex = mp.ifindex "
                    "WHERE p.ifname LIKE %s OR p.ifalias LIKE %s ORDER BY mp.last_seen DESC LIMIT 200",
                    (like, like),
                )
            for row in cur.fetchall():
                # v1.1.2 - a row is a stored position and carries the SWITCH's subnet: the subnet whose information the row
                # prints (the switch's name, the port). It used to report the CLIENT's current subnet, so Jen's own
                # defence-in-depth filter passed a row whose text named a switch in a subnet the caller cannot see.
                visible, _restricted = positions_in_scope([row], smap, accessible_subnet_ids, all_subnets)
                if not visible:
                    continue
                out.append(
                    {
                        "title": row["mac"],
                        "subtitle": f"{row['switch_name']} · {row.get('ifname') or '?'}",
                        "href": url_for("switchport.index", mac=row["mac"]),
                        "subnet_id": derive_subnet_id(row.get("host"), smap),
                    }
                )
                if len(out) >= limit:
                    break
    except Exception as e:
        logger.error(f"Switch Port Locator: search provider failed: {e}")
    finally:
        if db:
            db.close()
    return out


# ── Investigation provider (v1.1.0, Jen 5.68.0) ──────────────────────────────


def in_scope(subnet_id, accessible_subnet_ids, all_subnets):
    """Pure: may a caller with this scope see something whose subnet is `subnet_id`? An unrestricted caller may; a
    restricted one only for a subnet in its own set - and a subnet of None ("no attributable subnet") is for unrestricted
    callers only, never read as allow."""
    if all_subnets:
        return True
    return subnet_id is not None and subnet_id in set(accessible_subnet_ids or ())


def _when(value):
    if hasattr(value, "strftime"):
        return value.strftime("%Y-%m-%d %H:%M UTC")
    return str(value) if value else ""


def positions_in_scope(positions, subnet_map, accessible_subnet_ids, all_subnets, can=None):
    """Pure: (visible, restricted) for a MAC's stored positions, newest first. A position is a STORED object whose subnet is
    its SWITCH's - the one its management address is in - so each is judged on that and on nothing about where the client is
    now (v1.1.1). A switch addressed by hostname, or by an address in no Kea subnet, has no subnet and is for an unrestricted
    caller only. `restricted` is whether the CALLER is scoped (cannot see "no attributable subnet"), never a fact about the
    stored positions: 1.1.2 returned `newest_hidden` and the card said "Last seen on" instead of "On" when the newest position was
    hidden, so a scoped caller could tell that a newer position exists. Output for a restricted caller is built from the visible
    positions alone, so it is identical with or without a hidden one. This is the ONE judgement (v1.1.2): the page, the API, the
    search provider and the Investigation card all call it. The caller's scope is `accessible_subnet_ids` / `all_subnets` (a
    provider is handed them) or, for a session user or an API key, `can` - a predicate on a subnet id (None is never allow)."""
    allowed = can or (lambda sid: in_scope(sid, accessible_subnet_ids, all_subnets))
    visible = [pos for pos in positions or [] if allowed(derive_subnet_id(pos.get("host"), subnet_map))]
    return visible, not allowed(None)


def investigation_card(positions, restricted=False):
    """Pure: the Investigation page's card from this MAC's stored positions (newest first, at most a few), or None when it
    was never located. A MAC that has stored positions on more than one switch has moved - the older entry is still there
    only until that switch is next polled; a port that is NOW treated as an uplink (pinned by hand after the MAC was
    stored, or crossed the MAC-count threshold) is a position behind which the real one hides, and says so. For a RESTRICTED
    caller (v1.1.3) the card is built from the positions it is handed - the visible ones - alone and always says "Last seen on
    ... at <time>": it never claims "On", because whether the newest position is theirs is exactly what they must not be able to
    learn, and it makes no claim about a move."""
    if not positions:
        return None
    here = positions[0]
    port = here.get("ifname") or "?"
    alias = here.get("ifalias") or ""
    uplink = port_is_uplink(here.get("is_uplink"), here.get("mac_count"))
    if restricted:
        summary = f"Last seen on {here['switch_name']}, port {port}"
        if here.get("last_seen"):
            summary += f" at {_when(here['last_seen'])}"
    else:
        summary = f"On {here['switch_name']}, port {port}"
    if here.get("vlan"):
        summary += f" (VLAN {here['vlan']})"
    status = "ok"
    rows = [
        {"label": "Switch", "value": here["switch_name"]},
        {"label": "Port", "value": f"{port} - {alias}" if alias else port},
    ]
    if here.get("vlan"):
        rows.append({"label": "VLAN", "value": str(here["vlan"])})
    if here.get("last_seen"):
        rows.append({"label": "Last seen on this port", "value": _when(here["last_seen"])})
    if here.get("first_seen"):
        rows.append({"label": "On this switch since", "value": _when(here["first_seen"])})
    if len(positions) > 1 and not restricted:
        older = positions[1]
        summary += f"; it was also on {older['switch_name']}, port {older.get('ifname') or '?'}, so it has moved"
        rows.append(
            {
                "label": "Also stored on",
                "value": f"{older['switch_name']} port {older.get('ifname') or '?'} (cleared when that switch is next polled)",
            }
        )
    if uplink:
        status = "warn"
        summary += " - that port is now treated as an uplink, so the device is really further out"
        rows.append({"label": "Port role", "value": "uplink"})
    return {"summary": summary, "status": status, "rows": rows}


def _positions_for_mac(mac):
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            # a switch's subnet is derived from its address, not a column, so the scope cannot go in this query: take every
            # stored position (a MAC is on a handful of switches at most; 50 is a ceiling, not a page) and let the caller
            # filter THEN keep the few it shows - a LIMIT 5 here would let five hidden positions hide a visible one
            cur.execute(
                "SELECT s.name AS switch_name, s.host AS host, mp.ifindex, p.ifname, p.ifalias, p.is_uplink, p.mac_count, "
                "mp.vlan, mp.first_seen, mp.last_seen FROM sp_mac_ports mp "
                "JOIN sp_switches s ON s.id = mp.switch_id "
                "LEFT JOIN sp_ports p ON p.switch_id = mp.switch_id AND p.ifindex = mp.ifindex "
                "WHERE mp.mac=%s ORDER BY mp.last_seen DESC LIMIT 50",
                (mac,),
            )
            return list(cur.fetchall())
    finally:
        if db:
            db.close()


def _investigate(subject, accessible_subnet_ids, all_subnets):
    """The Investigation page's card for the client Jen resolved. Every stored position is judged by its OWN switch's subnet
    (v1.1.1), before the card is built: a client whose positions are all on switches the caller may not see gets no card,
    and one with a mix gets only the positions on switches the caller may see. Where the client is now never widens that -
    Jen has already decided the caller may see the client at all."""
    mac = _normalize_mac(getattr(subject, "mac", "") or "")
    if not mac:
        return None
    stored = _positions_for_mac(mac)
    if not stored:
        return None
    visible, restricted = positions_in_scope(stored, _subnet_map(), accessible_subnet_ids, all_subnets)
    if not visible:
        return None
    card = investigation_card(visible[:5], restricted)
    if card is not None:
        card["href"] = f"/network/switchport?mac={mac}"
    return card


# ── Routes: page ────────────────────────────────────────────────────────────


def _switch_rows():
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                "SELECT id, name, host, vlan_indexing, vlans, enabled, last_poll_at, last_error "
                "FROM sp_switches ORDER BY name"
            )
            switches = [s for s in cur.fetchall() if _can(_switch_subnet(s["host"]))]
            for s in switches:
                cur.execute(
                    "SELECT ifindex, ifname, ifalias, is_uplink, mac_count FROM sp_ports "
                    "WHERE switch_id=%s ORDER BY ifname",
                    (s["id"],),
                )
                s["ports"] = cur.fetchall()
                for port in s["ports"]:
                    port["uplink"] = port_is_uplink(port["is_uplink"], port["mac_count"])
    except Exception as e:
        logger.error(f"Switch Port Locator: index error: {e}")
        switches = []
    finally:
        if db:
            db.close()
    return switches


@bp.route("/")
@login_required
def index():
    switches = _switch_rows()

    located = None
    query_mac = (request.args.get("mac") or "").strip()
    if query_mac:
        mac = _normalize_mac(query_mac)
        if mac:
            # v1.1.2 - the newest position the caller may see, each judged by its own switch's subnet; where the MAC is
            # now is no gate (it used to be, and then showed the newest position on ANY switch)
            position = _locate_mac(mac)
            located = {"mac": mac, **position} if position else {"mac": mac}

    return render_template(
        "switchport/index.html",
        switches=switches,
        located=located,
        query_mac=query_mac,
        vlan_indexing_choices=_VLAN_INDEXING_CHOICES,
        uplink_threshold=_UPLINK_THRESHOLD,
        is_admin=is_admin_or_above(),
    )


@bp.route("/switches/add", methods=["POST"])
@login_required
@require_write(_VIEWER_MESSAGE, "switchport.index")
def add_switch():

    name = request.form.get("name", "").strip()[:100]
    host = request.form.get("host", "").strip()[:255]
    if not name or not host:
        flash("Name and host are required.", "error")
        return redirect(url_for("switchport.index"))
    ipv6_on = _ipv6_on()
    stored_host = normalize_switch_host(host, ipv6_on)
    if stored_host is None:
        if ipv6_on:
            flash(
                "Host must be a hostname, an IPv4 address or an IPv6 address (not link-local, no zone, no brackets; "
                "it cannot start with a dash).",
                "error",
            )
        else:
            flash("Host must be a hostname or an IPv4 address (it cannot start with a dash).", "error")
        return redirect(url_for("switchport.index"))
    host = stored_host
    if not _can(_switch_subnet(host)):
        flash("A switch must be addressed by an IP in a subnet you can access.", "error")
        return redirect(url_for("switchport.index"))
    vlan_indexing = request.form.get("vlan_indexing", "none")
    if vlan_indexing not in _VLAN_INDEXING_CHOICES:
        vlan_indexing = "none"
    vlans = request.form.get("vlans", "").strip()[:255]
    community_raw = request.form.get("community", "")
    community = ""
    if community_raw:
        from jen.plugin_api import encrypt_secret

        community = encrypt_secret(community_raw)

    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO sp_switches (name, host, community, vlan_indexing, vlans, created_by) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (name, host, community, vlan_indexing, vlans or None, current_user.username),
            )
        db.commit()
        flash(f"{name} added.", "success")
        _audit("SWITCHPORT_ADD_SWITCH", name, f"host={host}")
    except Exception as e:
        logger.error(f"Switch Port Locator: could not add switch: {e}")
        flash("Could not add switch; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(url_for("switchport.index"))


@bp.route("/switches/<int:switch_id>/toggle", methods=["POST"])
@login_required
@require_write(_VIEWER_MESSAGE, "switchport.index")
def toggle_switch(switch_id):
    row, refusal = _load_switch(switch_id)
    if row is None:
        flash(refusal, "error")
        return redirect(url_for("switchport.index"))
    new_enabled = 0 if row["enabled"] else 1
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("UPDATE sp_switches SET enabled=%s WHERE id=%s", (new_enabled, switch_id))
        db.commit()
        flash("Switch enabled." if new_enabled else "Switch paused.", "success")
    except Exception as e:
        logger.error(f"Switch Port Locator: could not update switch: {e}")
        flash("Could not update switch; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(url_for("switchport.index"))


@bp.route("/switches/<int:switch_id>/delete", methods=["POST"])
@login_required
@require_write(_VIEWER_MESSAGE, "switchport.index")
def delete_switch(switch_id):
    row, refusal = _load_switch(switch_id)
    if row is None:
        flash(refusal, "error")
        return redirect(url_for("switchport.index"))
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("DELETE FROM sp_mac_ports WHERE switch_id=%s", (switch_id,))
            cur.execute("DELETE FROM sp_ports WHERE switch_id=%s", (switch_id,))
            cur.execute("DELETE FROM sp_switches WHERE id=%s", (switch_id,))
        db.commit()
        flash("Switch removed.", "success")
        _audit("SWITCHPORT_DELETE_SWITCH", str(switch_id), "switch removed")
    except Exception as e:
        logger.error(f"Switch Port Locator: could not remove switch: {e}")
        flash("Could not remove switch; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(url_for("switchport.index"))


@bp.route("/ports/<int:switch_id>/<int:ifindex>/uplink", methods=["POST"])
@login_required
@require_write(_VIEWER_MESSAGE, "switchport.index")
def set_uplink(switch_id, ifindex):
    row, refusal = _load_switch(switch_id)
    if row is None:
        flash(refusal, "error")
        return redirect(url_for("switchport.index"))
    value = request.form.get("value", "auto")
    choices = {"auto": None, "up": 1, "down": 0}
    if value not in choices:
        flash("Pick one of the offered uplink settings.", "error")
        return redirect(url_for("switchport.index"))
    is_uplink = choices[value]
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                "UPDATE sp_ports SET is_uplink=%s WHERE switch_id=%s AND ifindex=%s",
                (is_uplink, switch_id, ifindex),
            )
            updated = cur.rowcount
        db.commit()
        if updated:
            flash("Port updated.", "success")
        else:
            # v1.0.4 — a stale or garbled ifindex used to flash "Port updated." on zero rows changed.
            flash("That port was not found on this switch.", "error")
    except Exception as e:
        logger.error(f"Switch Port Locator: could not update port: {e}")
        flash("Could not update port; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(url_for("switchport.index"))


# ── Row action target: "Find switch port" (lease/reservation/device rows) ──────
# The row action itself just points at index() with ?mac= — no separate route.


# ── JSON API (v1.0.0) ────────────────────────────────────────────────────────
# Undecorated on purpose: api_key_required() is applied in register(app), not
# here, as an add_url_rule on the blueprint.

api_bp = Blueprint("switchport_api", __name__, url_prefix="/api/v1/plugins/switchport")


def _api_locate(mac):
    from flask import g

    from jen.plugin_api import api_key_can_access_subnet

    normalized = _normalize_mac(mac)
    if not normalized:
        return jsonify({"error": "invalid mac"}), 400
    # v1.1.2 - the same judgement as the page, with the KEY as the caller: the newest position on a switch whose subnet the
    # key may see. A key that may see none of a MAC's positions gets the answer a MAC no switch has reported gets (a refusal
    # keyed on the MAC's own subnet told a scoped key which MACs exist elsewhere, and judged the wrong thing)
    row = _locate_mac(normalized, lambda sid: api_key_can_access_subnet(g.api_key, sid))
    if not row:
        return jsonify({"mac": normalized, "located": False})
    return jsonify(
        {
            "mac": normalized,
            "located": True,
            "switch": row["switch_name"],
            "ifname": row.get("ifname"),
            "ifalias": row.get("ifalias"),
            "vlan": row.get("vlan"),
            "last_seen": row["last_seen"].isoformat() if row.get("last_seen") else None,
        }
    )


def register(app):
    app.register_blueprint(bp)

    from jen.plugin_api import (
        api_key_required,
        register_alert_type,
        register_investigation_provider,
        register_periodic,
        register_row_action,
        register_search_provider,
    )

    api_bp.add_url_rule("/locate/<mac>", "api_locate", api_key_required(write=False)(_api_locate), methods=["GET"])
    app.register_blueprint(api_bp)

    for surface in ("lease", "reservation", "device"):
        register_row_action(
            PLUGIN_ID,
            surface,
            label="Find switch port",
            icon="cable",
            href="/network/switchport?mac={mac}",
            method="GET",
            roles=("viewer", "admin", "superadmin"),
        )
    register_alert_type(
        PLUGIN_ID,
        _MOVED_ALERT_TYPE,
        label="Switch Port: device moved",
        icon="info",
        default_template=_MOVED_TEMPLATE,
    )
    register_search_provider(PLUGIN_ID, title="Switch Ports", fn=_switchport_search)
    register_investigation_provider(PLUGIN_ID, title="Switch Port Locator", fn=_investigate)
    register_periodic(PLUGIN_ID, "poll", _tick, 10)

    logger.info("Switch Port Locator plugin registered")

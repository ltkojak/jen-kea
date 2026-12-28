"""
jen/services/kea_log_trace6.py
───────────────────────────────
Q283 (lane T) - "what actually happened to this DHCPv6 client": parse kea-dhcp6's own log for the lines that name one DUID,
translate each message id into plain English and group them by packet. Pure, like kea_log_trace.py (its IPv4 twin): the caller
tails the log and hands the lines in.

EVERYTHING here was MEASURED, none of it written from memory: the ids, their severities, loggers and the level each first
appears at are the records of pass/q283/m6/FACTS.md (kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 on a veth pair in a private namespace;
the excerpts are tests/vectors/q283_trace6/). What differs from kea-dhcp4, and why this is a module of its own (D22):

* The client is keyed by its DUID (D21, F14): the label of a line is `duid=[00:03:...], [no hwaddr info], tid=0x283001`. The
  hardware address of the label is never the key - it is `no hwaddr info` on EVERY tid-labeled line of 3.0.5 and 3.2.1 and
  present on only some lines of one packet on 3.3.4. One packet's lines are the lines of one DUID and one `tid`.
* The label does not always open the text (F15): `DHCP6_QUERY_LABEL received query: duid=...`, `ALLOC_ENGINE_V6_HR_ADDR_GRANTED
  reserved address X was assigned to client duid=...`, `DHCP6_DECLINE_LEASE Client duid=...`.
* A packet that does not parse is `duid=[no info], ..., tid=0x0` (F15).
* There is NO NAK (F18, F25): a refusal is a status code inside a normal ADVERTISE or REPLY, visible at INFO only as
  `ALLOC_ENGINE_V6_ALLOC_FAIL*` (WARN) and at debuglevel 55 as `DHCP6_ADD_STATUS_CODE_*`. "No subnet" shows NOTHING at INFO, so
  the trace says that the level cannot show it rather than showing a clean exchange.
* A reply carries one lease line for each IA (an address and a prefix in one packet: two lines, both with `iaid=`), so "the
  address" of an exchange is a set.
* The multi-line messages (F21) have continuation lines that are NOT all indented (`msg_type=`, `options:`, `relay[0]:`).
* A relayed packet's `received from` names the RELAY (F13); the client's link-local address is only in the dump (55).
* One log file may hold both daemons (F36): a line is a kea-dhcp6 line only when its bracket says `[kea-dhcp6.` - a kea-dhcp4
  line is never an event here, and a kea-dhcp6 line is never an event of kea_log_trace's IPv4 trace (its `_LINE_RE` takes
  `DHCP4_` only; Q282, R6).

An id this module does not list is shown as its raw text ("unknown"), never dropped or guessed at.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime

from jen.services.kea_log_trace import CLIENT_TEXT_NOTE, _parse_ts, own_lines

# Gap between consecutive lines of one (DUID, tid) above which a new packet starts: a client that retransmits reuses its tid.
PACKET_GAP_SECONDS = 2.0

# One kea-dhcp6 line. The bracket is `[logger/pid.thread]` and names kea-dhcp6 (F13); the id is any message id (the table decides what it means).
_LINE_RE6 = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+"
    r"(?P<level>[A-Z]+)\s+\[(?P<logger>kea-dhcp6[^\]/]*)/[^\]]*\]\s+"
    r"(?P<id>[A-Z][A-Z0-9_]+)\s*(?P<rest>.*)$"
)
# ANY Kea header line (either daemon): what ends the continuation lines of a multi-line message
_ANY_HEADER_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+[A-Z]+\s+\[")

_DUID_RE = re.compile(r"\bduid=\[(?P<duid>[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2})*|no info)\]")
_TID_RE = re.compile(r"\btid=(0x[0-9a-fA-F]+)")
_ADDR_RE = re.compile(r"\b(?:address|prefix) (?P<ip>[0-9A-Fa-f]*:[0-9A-Fa-f:]*(?:/\d{1,3})?)")
_IAID_RE = re.compile(r"\biaid=(\d+)")
_SECS_RE = re.compile(r"\bfor (\d+) seconds")
_RECV_RE = re.compile(
    r": (?P<type>[A-Z0-9_-]+) \(type \d+\) received from (?P<src>\S+) to (?P<dst>\S+) on interface (?P<if>\S+)"
)
_SEND_RE = re.compile(
    r"packet (?P<type>[A-Z0-9_-]+) \(type \d+\) from \[(?P<src>[^\]]+)\]:\d+ to \[(?P<dst>[^\]]+)\]:\d+"
)
_STATUS_RE = re.compile(r": (?P<name>[A-Za-z]+)\((?P<code>\d+)\) \"(?P<msg>.*)\"\s*$")
_SUBNET_ID_RE = re.compile(r"subnet with ID (\d+)")
_CLASSES_RE = re.compile(r"following classes?: (?P<classes>.+?)\s*$")
_HINT_RE = re.compile(r"hint=(\S+)")
_PROCESS_IA_RE = re.compile(r"^DHCP6_PROCESS_IA_(?P<ia>NA|PD)_(?P<what>[A-Z]+)$")
_RELAY_RE = re.compile(r"link-address=(?P<link>[0-9A-Fa-f:.]+), peer-address=(?P<peer>[0-9A-Fa-f:.]+)")
_QUERY_TYPE_RE = re.compile(r"^msg_type=(?P<type>[A-Z0-9_-]+) \(\d+\)", re.M)
_TRANS_ID_RE = re.compile(r"^msg_type=[A-Z0-9_-]+ \(\d+\), trans_id=(0x[0-9a-fA-F]+)", re.M)
_ATTEMPTS_RE = re.compile(r"after (\d+) attempt")
_SUBNET_FAIL_RE = re.compile(r"in the subnet (?P<net>\S+), subnet-id (?P<id>\d+)")
_TOKEN_IP_RE = re.compile(r"[0-9A-Fa-f]*:[0-9A-Fa-f:]+")

# id -> (log level Kea emits it at, outcome tag, logger, the lowest of the levels at which it was first seen: INFO, D15, D45, D55).
# The first two items are the shape kea_log_trace.MESSAGES has; the outcome tags are its tags, with "refused" where kea-dhcp4 had "nak" and
# "detail" for what only a reader of the whole dump needs (the page folds it away).
MESSAGES6: dict[str, tuple[str, str, str, str]] = {
    "DHCP6_PACKET_RECEIVED": ("INFO", "received", "kea-dhcp6.packets", "INFO"),
    "DHCP6_PACKET_SEND": ("INFO", "sent", "kea-dhcp6.packets", "INFO"),
    "DHCP6_QUERY_LABEL": ("INFO", "detail", "kea-dhcp6.dhcp6", "INFO"),
    "DHCP6_LEASE_ADVERT": ("INFO", "offer", "kea-dhcp6.leases", "INFO"),
    "DHCP6_PD_LEASE_ADVERT": ("INFO", "offer", "kea-dhcp6.leases", "INFO"),
    "DHCP6_LEASE_ALLOC": ("INFO", "ack", "kea-dhcp6.leases", "INFO"),
    "DHCP6_PD_LEASE_ALLOC": ("INFO", "ack", "kea-dhcp6.leases", "INFO"),
    "DHCP6_LEASE_RENEW": ("INFO", "ack", "kea-dhcp6.leases", "INFO"),
    "DHCP6_LEASE_REUSE": ("INFO", "ack", "kea-dhcp6.leases", "INFO"),
    "DHCP6_PD_LEASE_REUSE": ("INFO", "ack", "kea-dhcp6.leases", "INFO"),
    "DHCP6_RELEASE_NA": ("INFO", "release", "kea-dhcp6.leases", "INFO"),
    "DHCP6_RELEASE_PD": ("INFO", "release", "kea-dhcp6.leases", "INFO"),
    "DHCP6_RELEASE_NA_EXPIRED": ("INFO", "release", "kea-dhcp6.leases", "INFO"),
    "DHCP6_RELEASE_PD_EXPIRED": ("INFO", "release", "kea-dhcp6.leases", "INFO"),
    # F25: severities differ from kea-dhcp4's - these three are INFO
    "DHCP6_RELEASE_NA_FAIL_WRONG_DUID": ("INFO", "problem", "kea-dhcp6.leases", "INFO"),
    "DHCP6_DECLINE_LEASE": ("INFO", "decline", "kea-dhcp6.leases", "INFO"),
    "DHCP6_DECLINE_FAIL_DUID_MISMATCH": ("INFO", "problem", "kea-dhcp6.leases", "INFO"),
    "DHCP6_DECLINE_FAIL_NO_LEASE": ("INFO", "problem", "kea-dhcp6.leases", "INFO"),
    "DHCP6_RELEASE_NA_FAIL_NOT_ASSIGNED": (
        "DEBUG",
        "problem",
        "kea-dhcp6.packets",
        "D45",
    ),  # 3.3.4 only (F: version differences, 5)
    "ALLOC_ENGINE_V6_HR_ADDR_GRANTED": ("INFO", "info", "kea-dhcp6.alloc-engine", "INFO"),
    "ALLOC_ENGINE_V6_HR_PREFIX_GRANTED": ("INFO", "info", "kea-dhcp6.alloc-engine", "INFO"),
    # a failed allocation: WARN, visible at INFO - the one refusal INFO shows (F17, F18)
    "ALLOC_ENGINE_V6_ALLOC_FAIL": ("WARN", "refused", "kea-dhcp6.alloc-engine", "INFO"),
    "ALLOC_ENGINE_V6_ALLOC_FAIL_CLASSES": ("WARN", "refused", "kea-dhcp6.alloc-engine", "INFO"),
    "ALLOC_ENGINE_V6_ALLOC_FAIL_NO_POOLS": ("WARN", "refused", "kea-dhcp6.alloc-engine", "INFO"),
    "ALLOC_ENGINE_V6_ALLOC_FAIL_SUBNET": ("WARN", "refused", "kea-dhcp6.alloc-engine", "INFO"),
    # debuglevel 15: the drops (F19)
    "DHCP6_PACKET_DROP_PARSE_FAIL": ("DEBUG", "problem", "kea-dhcp6.bad-packets", "D15"),
    "DHCP6_PACKET_DROP_SERVERID_MISMATCH": ("DEBUG", "problem", "kea-dhcp6.bad-packets", "D15"),
    "DHCP6_PACKET_DROP_UNICAST": ("DEBUG", "problem", "kea-dhcp6.bad-packets", "D15"),
    # (Q284) measured by the pass on Q283 on 3.0.5, 3.2.1 and 3.3.4 at debuglevel 45 and 55, never at INFO: the label has a DUID and NO `tid=`; the
    # transaction id is on the first continuation line (`msg_type=SOLICIT (1), trans_id=0xd2917,`), which `_read_body` reads so the drop is a line of
    # the packet it dropped and not a packet of its own
    "DHCP6_PACKET_DROP_DROP_CLASS": ("DEBUG", "problem", "kea-dhcp6.packets", "D45"),
    # debuglevel 45: subnet, classes, the allocation engine's reasoning (F19)
    "DHCP6_REQUIRED_OPTIONS_CHECK_FAIL": ("DEBUG", "problem", "kea-dhcp6.bad-packets", "D45"),
    "DHCP6_UNKNOWN_MSG_RECEIVED": ("DEBUG", "problem", "kea-dhcp6.bad-packets", "D45"),
    "DHCP6_SUBNET_SELECTED": ("DEBUG", "info", "kea-dhcp6.packets", "D45"),
    "DHCP6_CLASS_ASSIGNED": ("DEBUG", "info", "kea-dhcp6.dhcp6", "D45"),
    "DHCP6_CLASSES_ASSIGNED": ("DEBUG", "info", "kea-dhcp6.dhcp6", "D45"),
    "DHCP6_CLASSES_ASSIGNED_AFTER_SUBNET_SELECTION": ("DEBUG", "info", "kea-dhcp6.dhcp6", "D45"),
    "ALLOC_ENGINE_V6_ALLOC_HR_LEASE_EXISTS": ("DEBUG", "detail", "kea-dhcp6.alloc-engine", "D45"),
    "ALLOC_ENGINE_V6_ALLOC_LEASES_NO_HR": ("DEBUG", "detail", "kea-dhcp6.alloc-engine", "D45"),
    "ALLOC_ENGINE_V6_ALLOC_NO_LEASES_HR": ("DEBUG", "detail", "kea-dhcp6.alloc-engine", "D45"),
    "ALLOC_ENGINE_V6_ALLOC_UNRESERVED": ("DEBUG", "detail", "kea-dhcp6.alloc-engine", "D45"),
    "ALLOC_ENGINE_V6_EXTEND_ALLOC_UNRESERVED": ("DEBUG", "detail", "kea-dhcp6.alloc-engine", "D45"),
    "ALLOC_ENGINE_V6_LEASE_RECLAIM": ("DEBUG", "detail", "kea-dhcp6.alloc-engine", "D45"),
    "ALLOC_ENGINE_V6_RENEW_HR": ("DEBUG", "detail", "kea-dhcp6.alloc-engine", "D45"),
    "ALLOC_ENGINE_V6_RENEW_REMOVE_RESERVED": ("DEBUG", "detail", "kea-dhcp6.alloc-engine", "D45"),
    # debuglevel 55: the packet dump, each IA, every status code (F20)
    "DHCP6_QUERY_DATA": ("DEBUG", "detail", "kea-dhcp6.packets", "D55"),
    "DHCP6_RESPONSE_DATA": ("DEBUG", "detail", "kea-dhcp6.packets", "D55"),
    "DHCP6_LEASE_DATA": ("DEBUG", "detail", "kea-dhcp6.leases", "D55"),
    "DHCP6_SUBNET_DATA": ("DEBUG", "detail", "kea-dhcp6.packets", "D55"),
    "DHCP6_SUBNET_SELECTION_FAILED": ("DEBUG", "problem", "kea-dhcp6.packets", "D55"),
    "DHCP6_PROCESS_IA_NA_SOLICIT": ("DEBUG", "info", "kea-dhcp6.leases", "D55"),
    "DHCP6_PROCESS_IA_NA_REQUEST": ("DEBUG", "info", "kea-dhcp6.leases", "D55"),
    "DHCP6_PROCESS_IA_NA_EXTEND": ("DEBUG", "info", "kea-dhcp6.leases", "D55"),
    "DHCP6_PROCESS_IA_NA_RELEASE": ("DEBUG", "info", "kea-dhcp6.leases", "D55"),
    "DHCP6_PROCESS_IA_PD_SOLICIT": ("DEBUG", "info", "kea-dhcp6.leases", "D55"),
    "DHCP6_PROCESS_IA_PD_REQUEST": ("DEBUG", "info", "kea-dhcp6.leases", "D55"),
    "DHCP6_PROCESS_IA_PD_EXTEND": ("DEBUG", "info", "kea-dhcp6.leases", "D55"),
    "DHCP6_LEASE_ADVERT_FAIL": ("DEBUG", "refused", "kea-dhcp6.leases", "D55"),
    "DHCP6_LEASE_ALLOC_FAIL": ("DEBUG", "refused", "kea-dhcp6.leases", "D55"),
    "DHCP6_PD_LEASE_ADVERT_FAIL": ("DEBUG", "refused", "kea-dhcp6.leases", "D55"),
    "DHCP6_PD_LEASE_ALLOC_FAIL": ("DEBUG", "refused", "kea-dhcp6.leases", "D55"),
    "DHCP6_ADD_STATUS_CODE_FOR_IA": ("DEBUG", "status", "kea-dhcp6.options", "D55"),
    "DHCP6_ADD_GLOBAL_STATUS_CODE": ("DEBUG", "status", "kea-dhcp6.options", "D55"),
    "DHCP6_DECLINE_PROCESS_IA": ("DEBUG", "info", "kea-dhcp6.leases", "D55"),
    "DHCP6_RAPID_COMMIT": ("DEBUG", "info", "kea-dhcp6.options", "D55"),
    "DHCP6_DDNS_RECEIVE_FQDN": ("DEBUG", "info", "kea-dhcp6.ddns", "D55"),
    "DHCP6_DDNS_RESPONSE_FQDN_DATA": ("DEBUG", "info", "kea-dhcp6.ddns", "D55"),
    "ALLOC_ENGINE_V6_EXTEND_LEASE": ("DEBUG", "detail", "kea-dhcp6.alloc-engine", "D55"),
    "ALLOC_ENGINE_V6_EXTEND_LEASE_DATA": ("DEBUG", "detail", "kea-dhcp6.alloc-engine", "D55"),
    "ALLOC_ENGINE_V6_EXTEND_NEW_LEASE_DATA": ("DEBUG", "detail", "kea-dhcp6.alloc-engine", "D55"),
    "DHCPSRV_EVAL_RESULT": ("DEBUG", "info", "kea-dhcp6.dhcpsrv", "D55"),
    "EVAL_DEBUG_EQUAL": ("DEBUG", "detail", "kea-dhcp6.eval", "D55"),
    "EVAL_DEBUG_OPTION": ("DEBUG", "detail", "kea-dhcp6.eval", "D55"),
    "EVAL_DEBUG_STRING": ("DEBUG", "detail", "kea-dhcp6.eval", "D55"),
    # F23: ERROR, no client label (attached by the address on its continuation lines)
    "DHCP6_DDNS_REQUEST_SEND_FAILED": ("ERROR", "problem", "kea-dhcp6.ddns", "INFO"),
}

# In every version's binaries (vectors catalog-ids.txt) and NOT produced by the measured scenario (m6 FACTS "Not run"): their level and text are not
# measured, so no shape is given them. A line with one of these is shown as its raw text, kind "unknown".
KNOWN_UNPARSED6 = (
    "DHCP6_PD_LEASE_RENEW",
    "DHCP6_RELEASE_NA_DELETED",
    "DHCP6_RELEASE_PD_DELETED",
    "DHCP6_RELEASE_NA_FAIL",
    "DHCP6_RELEASE_PD_FAIL",
    "DHCP6_RELEASE_PD_FAIL_NOT_ASSIGNED",
    "DHCP6_RELEASE_NA_FAIL_WRONG_IAID",
    "DHCP6_RELEASE_PD_FAIL_WRONG_DUID",
    "DHCP6_RELEASE_PD_FAIL_WRONG_IAID",
    "DHCP6_DECLINE_FAIL_IAID_MISMATCH",
    "DHCP6_PACKET_DROP_DROP_CLASS2",
    "DHCP6_PACKET_DROP_DROP_CLASS_EARLY",
    "DHCP6_PACKET_DROP_DUPLICATE",
    "DHCP6_PACKET_DROP_DHCP_DISABLED",
    "DHCP6_PACKET_PROCESS_FAIL",
    "DHCP6_SERVER_FAILED",
)

# the levels, in the order a server shows more: what each adds (D24, F16, F19, F20)
LEVEL_RANK = {"INFO": 0, "D15": 1, "D45": 2, "D55": 3}
DEBUG_ONLY_IDS6 = sorted(i for i, (lvl, *_r) in MESSAGES6.items() if lvl == "DEBUG")

_OUTCOME_ORDER = ("refused", "decline", "release", "ack", "offer")
# a request that carries identity associations: an answer with no lease line at INFO is "not shown", not "clean"
_IA_REQUESTS = ("SOLICIT", "REQUEST", "RENEW", "REBIND")


def norm_duid(duid: str) -> str:
    """A DUID as lowercase hex with no separators ("" for anything that is not hex): the form every comparison here uses (D21). The log prints colon hex."""
    body = "".join(ch for ch in (duid or "").lower() if ch in "0123456789abcdef")
    return body if len(body) % 2 == 0 else ""


def colon_hex(duid: str) -> str:
    """A DUID's hex (no separators) as Kea prints it, colon-separated pairs: "" for anything that is not hex."""
    body = norm_duid(duid)
    return ":".join(body[i : i + 2] for i in range(0, len(body), 2))


def canon6(address: ipaddress.IPv6Address) -> str:
    """Pure (Q286, KM): the one spelling of an IPv6 address Jen keeps as text. An IPv4-mapped one is written `::ffff:a.b.c.d` by hand: Python spells it
    `::ffff:a00:1` before 3.10.22 / 3.12.13 / 3.13 and dotted after, so a kept row stopped matching itself after a patch upgrade."""
    mapped = address.ipv4_mapped
    return f"::ffff:{mapped}" if mapped is not None else address.compressed


def norm_addr(text: str) -> str:
    """An IPv6 address or prefix in the compressed form `canon6` gives it, "" when it is neither (a /128 is the address alone)."""
    raw = (text or "").strip().strip("[]")
    try:
        if "/" in raw:
            net = ipaddress.ip_network(raw, strict=False)
            base = canon6(net.network_address) if net.version == 6 else str(net.network_address)
            return base if net.prefixlen == 128 else f"{base}/{net.prefixlen}"
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return ""
    return canon6(addr) if addr.version == 6 else ""


def _label(rest: str) -> tuple[str, str, bool]:
    """(duid hex, tid, has_label) of the first client label in `rest`; the duid is "" for `duid=[no info]`."""
    m = _DUID_RE.search(rest)
    if not m:
        return "", "", False
    tid = _TID_RE.search(rest)
    return (
        (norm_duid(m.group("duid")) if m.group("duid") != "no info" else ""),
        (tid.group(1).lower() if tid else ""),
        True,
    )


def _tail(rest: str) -> str:
    """The text after the label's `tid=0x..:` (the message proper); the whole `rest` when the line has no such colon."""
    m = re.search(r"tid=0x[0-9a-fA-F]+[:,]?\s*", rest)
    return rest[m.end() :].strip() if m else rest.strip()


def _ip_of(rest: str) -> tuple[str, str]:
    """(address or prefix, "address"|"prefix"|"") the message names. "prefix X/128" (the reclaim line's spelling of an address) is an address."""
    m = _ADDR_RE.search(rest)
    if not m:
        return "", ""
    ip = norm_addr(m.group("ip"))
    if not ip:
        return "", ""
    return ip, ("prefix" if "/" in ip else "address")


def _summarize6(msg_id: str, rest: str, level: str) -> tuple[str, str, dict]:
    """(plain-English summary, ip, extras) for one message. `extras` carries the v6 fields the message holds: iaid, lifetime, msg_type, status, subnet_id, classes."""
    ip, ip_kind = _ip_of(rest)
    extras: dict = {}
    iaid = _IAID_RE.search(rest)
    if iaid and msg_id != "DHCP6_DECLINE_PROCESS_IA":
        extras["iaid"] = int(iaid.group(1))
    secs = _SECS_RE.search(rest)
    if secs:
        extras["lifetime"] = int(secs.group(1))
    if ip_kind:
        extras["ip_kind"] = ip_kind
    what = ip if ip else "an address"
    if msg_id == "DHCP6_PACKET_RECEIVED":
        m = _RECV_RE.search(rest)
        if not m:
            return "packet received", "", extras
        extras["msg_type"], extras["source"] = m.group("type"), m.group("src")
        return f"{m.group('type')} received from {m.group('src')}", "", extras
    if msg_id == "DHCP6_PACKET_SEND":
        m = _SEND_RE.search(rest)
        if not m:
            return "packet sent", "", extras
        extras["msg_type"] = m.group("type")
        return f"{m.group('type')} sent", "", extras
    if msg_id == "DHCP6_QUERY_LABEL":
        return "query received", "", extras
    if msg_id in ("DHCP6_LEASE_ADVERT", "DHCP6_PD_LEASE_ADVERT"):
        return f"advertised {ip_kind or 'lease'} {ip}".strip(), ip, extras
    if msg_id in (
        "DHCP6_LEASE_ALLOC",
        "DHCP6_PD_LEASE_ALLOC",
        "DHCP6_LEASE_REUSE",
        "DHCP6_PD_LEASE_REUSE",
        "DHCP6_LEASE_RENEW",
    ):
        verb = (
            "reused"
            if "REUSE" in msg_id
            else ("renewed (the lease was made again)" if msg_id.endswith("RENEW") else "allocated")
        )
        return f"{verb} {ip}" + (f" for {extras['lifetime']} s" if "lifetime" in extras else ""), ip, extras
    if msg_id in ("DHCP6_RELEASE_NA", "DHCP6_RELEASE_PD"):
        return f"released {ip}", ip, extras
    if msg_id in ("DHCP6_RELEASE_NA_EXPIRED", "DHCP6_RELEASE_PD_EXPIRED"):
        return f"released {ip} (its lease was marked expired)", ip, extras
    if msg_id == "DHCP6_RELEASE_NA_FAIL_WRONG_DUID":
        return f"tried to release {what}, which belongs to another client", ip, extras
    if msg_id == "DHCP6_RELEASE_NA_FAIL_NOT_ASSIGNED":
        return f"tried to release {what}, which is not assigned", ip, extras
    if msg_id == "DHCP6_DECLINE_LEASE":
        return f"client declined {ip} (address conflict?) - Kea keeps it out of service for a while", ip, extras
    if msg_id == "DHCP6_DECLINE_FAIL_NO_LEASE":
        return f"declined {what}, which has no lease", ip, extras
    if msg_id == "DHCP6_DECLINE_FAIL_DUID_MISMATCH":
        return f"declined {what}, which belongs to another client", ip, extras
    if msg_id in ("ALLOC_ENGINE_V6_HR_ADDR_GRANTED", "ALLOC_ENGINE_V6_HR_PREFIX_GRANTED"):
        return f"reservation granted: {ip_kind or 'lease'} {ip}".strip(), ip, extras
    if msg_id == "ALLOC_ENGINE_V6_ALLOC_FAIL":
        n = _ATTEMPTS_RE.search(rest)
        return (
            "Kea could not allocate a lease"
            + (f" (after {n.group(1)} {'attempt' if n.group(1) == '1' else 'attempts'})" if n else ""),
            "",
            extras,
        )
    if msg_id == "ALLOC_ENGINE_V6_ALLOC_FAIL_CLASSES":
        c = _CLASSES_RE.search(rest)
        return "no lease: the client's classes allow no pool" + (f" ({c.group('classes')})" if c else ""), "", extras
    if msg_id == "ALLOC_ENGINE_V6_ALLOC_FAIL_NO_POOLS":
        return "no lease: no pool is available to this client", "", extras
    if msg_id == "ALLOC_ENGINE_V6_ALLOC_FAIL_SUBNET":
        s = _SUBNET_FAIL_RE.search(rest)
        extras["subnet_id"] = int(s.group("id")) if s else None
        return (
            "no lease: nothing free in " + (f"subnet {s.group('net')} (id {s.group('id')})" if s else "the subnet"),
            "",
            extras,
        )
    if msg_id == "DHCP6_PACKET_DROP_DROP_CLASS":
        return "packet dropped: the client is a member of the special class DROP", "", extras
    if msg_id.startswith("DHCP6_PACKET_DROP") or msg_id in (
        "DHCP6_REQUIRED_OPTIONS_CHECK_FAIL",
        "DHCP6_UNKNOWN_MSG_RECEIVED",
    ):
        return "packet dropped: " + _tail(rest)[:160], "", extras
    if msg_id == "DHCP6_SUBNET_SELECTED":
        m = _SUBNET_ID_RE.search(rest)
        if m:
            extras["subnet_id"] = int(m.group(1))
        return (f"subnet {m.group(1)} selected" if m else "subnet selected"), "", extras
    if msg_id == "DHCP6_SUBNET_SELECTION_FAILED":
        return "no subnet could be selected for this client (Kea answers NoAddrsAvail)", "", extras
    if msg_id in ("DHCP6_CLASS_ASSIGNED", "DHCP6_CLASSES_ASSIGNED", "DHCP6_CLASSES_ASSIGNED_AFTER_SUBNET_SELECTION"):
        c = _CLASSES_RE.search(rest) or re.search(r"following class: (?P<classes>\S+)", rest)
        if c:
            extras["classes"] = c.group("classes")
        return "classes: " + (c.group("classes") if c else "assigned"), "", extras
    m = _PROCESS_IA_RE.match(msg_id)
    if m:
        h = _HINT_RE.search(rest)
        return (
            f"processing IA_{m.group('ia')} {m.group('what')}"
            + (f" (hint {h.group(1)})" if h and h.group(1) != "(no" else ""),
            "",
            extras,
        )
    if msg_id in (
        "DHCP6_LEASE_ADVERT_FAIL",
        "DHCP6_PD_LEASE_ADVERT_FAIL",
        "DHCP6_LEASE_ALLOC_FAIL",
        "DHCP6_PD_LEASE_ALLOC_FAIL",
    ):
        return (
            "Kea could not "
            + ("advertise" if "ADVERT" in msg_id else "allocate")
            + " a "
            + ("prefix" if "_PD_" in msg_id else "lease"),
            "",
            extras,
        )
    if msg_id in ("DHCP6_ADD_STATUS_CODE_FOR_IA", "DHCP6_ADD_GLOBAL_STATUS_CODE"):
        s = _STATUS_RE.search(rest)
        if s:
            extras["status"] = {"name": s.group("name"), "code": int(s.group("code")), "text": s.group("msg")}
            where = f"IA {extras['iaid']}" if "iaid" in extras else "the whole packet"
            return f'status for {where}: {s.group("name")} ({s.group("code")}) "{s.group("msg")}"', "", extras
        return "status code added", "", extras
    if msg_id == "DHCP6_RAPID_COMMIT":
        return "rapid commit: the SOLICIT is answered with a REPLY in a two-message exchange", "", extras
    if msg_id == "DHCP6_DDNS_REQUEST_SEND_FAILED":
        return "sending a DNS update request to kea-dhcp-ddns failed", "", extras
    if msg_id in ("DHCP6_QUERY_DATA", "DHCP6_RESPONSE_DATA"):
        return ("packet contents received" if msg_id == "DHCP6_QUERY_DATA" else "packet contents sent"), "", extras
    if msg_id.startswith("DHCP6_DDNS"):
        return "client FQDN option processed", "", extras
    return _tail(rest)[:200], ip, extras


def _event(m: re.Match, raw: str) -> dict:
    msg_id, rest = m.group("id"), m.group("rest")
    level_kind = MESSAGES6.get(msg_id)
    duid, tid, labeled = _label(rest)
    summary, ip, extras = _summarize6(msg_id, rest, m.group("level"))
    kind = level_kind[1] if level_kind else "unknown"
    if kind == "status" and extras.get("status"):
        kind = "refused" if extras["status"]["code"] != 0 else "info"
    elif kind == "status":
        kind = "info"
    if not level_kind:
        summary = _tail(rest)[:200]
    ev = {
        "family": "v6",
        "ts": _parse_ts(m.group("ts")),
        "level": m.group("level"),
        "id": msg_id,
        "kind": kind,
        "summary": summary,
        "ip": ip,
        "duid": duid,
        "tid": tid,
        "labeled": labeled,
        "logger": m.group("logger"),
        "raw": raw.rstrip(),
    }
    ev.update(extras)
    return ev


def _read(lines: list[str]) -> list[dict]:
    """Every kea-dhcp6 message of `lines` as an event (no client chosen yet), in log order. A multi-line message keeps its continuation lines in `raw` and `body` (they are
    not all indented, F21); a line after a header of ANOTHER daemon or of an unreadable kind is never a continuation of the last kea-dhcp6 message (F36: a multi-line message is
    written whole), and a continuation with no header before it (the tail began inside a message) is dropped.

    (Q284) Two kinds of line are never an event. T1: a header whose timestamp cannot be read (`2026-13-45 ...`): Kea writes no such line, and nothing here
    sorts or subtracts a None. T3: a header that is not kea-dhcp6's own by its process id (`kea_log_trace.own_lines`): it is text a client put into the
    message above it, and stays a continuation line of that message."""
    out: list[dict] = []
    current: dict | None = None
    for raw in own_lines(lines, "dhcp6"):
        text = raw.rstrip("\r\n")
        m = _LINE_RE6.match(text.strip())
        if m and _parse_ts(m.group("ts")) is None:
            current = None  # a header in shape with a date that is none: not a line, and not the start of anything
        elif m:
            current = _event(m, text)
            current["body"] = []
            out.append(current)
        elif _ANY_HEADER_RE.match(text.strip()):
            current = None  # a line of the other daemon, or of a kind this reader has no use for
        elif current is not None and text.strip():
            current["body"].append(text)
            current["raw"] += "\n" + text
    for ev in out:
        _read_body(ev)
    return out


def _read_body(ev: dict) -> None:
    """What the continuation lines of a multi-line message add: the relays of a packet dump (D55) and the address of a DDNS failure (no label, F23)."""
    body = "\n".join(ev.get("body") or [])
    if not body:
        return
    if ev["id"] in ("DHCP6_QUERY_DATA", "DHCP6_RESPONSE_DATA"):
        relays = [{"link": r.group("link"), "peer": r.group("peer")} for r in _RELAY_RE.finditer(body)]
        ev["relays"] = relays
        t = _QUERY_TYPE_RE.search(body)
        if t:
            ev["msg_type"] = t.group("type")
        if ev["id"] == "DHCP6_QUERY_DATA":
            ev["summary"] = f"packet contents: {ev.get('msg_type', 'packet')}, " + (
                f"relayed through {len(relays)} {'relay' if len(relays) == 1 else 'relays'}, client link-local {relays[-1]['peer']}"
                if relays
                else "no relay"
            )
        else:
            ev["summary"] = f"packet contents sent: {ev.get('msg_type', 'packet')}"
    elif ev["id"] == "DHCP6_PACKET_DROP_DROP_CLASS":
        t = _TRANS_ID_RE.search(body)
        if t and not ev["tid"]:
            ev["tid"] = t.group(1).lower()
    elif ev["id"] == "DHCP6_DDNS_REQUEST_SEND_FAILED":
        m = re.search(r"IP Address: \[\s*([0-9A-Fa-f:]+)\s*\]", body)
        if m:
            ev["ip"] = norm_addr(m.group(1))
        f = re.search(r"FQDN: \[([^\]]*)\]", body)
        if f:
            ev["fqdn"] = f.group(1)
            ev["summary"] += f" (for {f.group(1)})"


def count_lines6(lines: list[str]) -> int:
    """How many lines of `lines` are kea-dhcp6 log lines (a header with the daemon's own bracket). 0 for a log written to stdout with the packaged pattern (F11:
    no timestamp, no bracket), for kea-dhcp4's file and for no lines."""
    return sum(1 for raw in own_lines(lines, "dhcp6") if _LINE_RE6.match(raw.strip()))


def _names_address(ev: dict, wanted: str) -> bool:
    """Does `ev` name the address (or a prefix holding it) `wanted`: its own lease address, or the address it was received from (a direct client's link-local, F13)?"""
    try:
        target = ipaddress.ip_address(wanted)
    except ValueError:
        return False
    for cand in (ev.get("ip"), ev.get("source")):
        norm = norm_addr(cand or "")
        if not norm:
            continue
        try:
            if "/" in norm:
                if target in ipaddress.ip_network(norm, strict=False):
                    return True
            elif ipaddress.ip_address(norm) == target:
                return True
        except ValueError:
            continue
    return False


def parse_lines6(lines: list[str], duid=None, address=None, mac: str | None = None) -> list[dict]:
    """Events for a DHCPv6 client from kea-dhcp6 log `lines`, in log order: `{family, ts, level, id, kind, summary, ip, duid, tid, iaid, lifetime, msg_type, status, raw, ...}`.

    `duid` is one DUID or several (hex, colons or not, any case). `address` (an IPv6 address, or several: Q284, T6 - ONE reading of the lines answers for
    every address asked, so a line is one event however many of a client's addresses were asked for) finds the DUIDs of the lines that name it - a lease line's address, a prefix
    holding it, the address a packet was received from - and the trace is of those DUIDs. A line belongs to a client by its DUID and by nothing else (D21): `mac` is
    ACCEPTED so a caller can hand the whole subject, and is never a key (F14: the label's hardware address is absent on every tid-labeled line of 3.0.5 and 3.2.1 and on
    some lines of one packet on 3.3.4). A line with `duid=[no info]` (a packet that did not parse, F15) is kept only when the trace is of an address and the line names it.
    DHCP6_DDNS_REQUEST_SEND_FAILED has no label at all (F23): it is attached when its own address is one this client was given elsewhere in `lines`."""
    wanted = set()
    for d in [duid] if isinstance(duid, str) else list(duid or []):
        n = norm_duid(d)
        if n:
            wanted.add(n)
    addrs = [
        a for a in (norm_addr(x or "") for x in ([address] if isinstance(address, str) else list(address or []))) if a
    ]
    if not wanted and not addrs:
        return []
    events = _read(lines)
    for addr in addrs:
        wanted |= {e["duid"] for e in events if e["duid"] and _names_address(e, addr)}
    out = []
    own_ips: set[str] = set()
    for e in events:
        if e["id"] == "DHCP6_DDNS_REQUEST_SEND_FAILED":
            continue
        if e["duid"] and e["duid"] in wanted:
            out.append(e)
            if e["ip"]:
                own_ips.add(e["ip"])
        elif (
            e["labeled"]
            and not e["duid"]
            and any(re.search(rf"(?<![0-9A-Fa-f:]){re.escape(addr)}(?![0-9A-Fa-f:])", e["raw"]) for addr in addrs)
        ):
            out.append(e)
    for e in events:
        if e["id"] == "DHCP6_DDNS_REQUEST_SEND_FAILED" and e["ip"] and e["ip"] in own_ips:
            out.append(e)
    out.sort(
        key=lambda e: e["ts"]
    )  # never None (`_read`); the sort is stable, so lines of one millisecond keep the file's order
    return out


def group_packets6(events: list[dict], gap: float = PACKET_GAP_SECONDS) -> list[dict]:
    """Group `events` (already time-ordered) into packets: the lines of one DUID and one `tid`, a new packet when the gap to the packet's last line is >= `gap` seconds (a client
    that retransmits reuses its tid). Lines with no tid (a reclaim, a DDNS failure) group by DUID alone. Each:
    `{family, start, end, events, duid, tid, outcome, ip, request, reply, answered, relays, addresses, status, bare, level_seen}`."""
    open_groups: dict[tuple[str, str], dict] = {}
    groups: list[dict] = []
    for ev in events:
        key = (ev["duid"], ev["tid"])
        g = open_groups.get(key)
        if g is None or (ev["ts"] - g["end"]).total_seconds() >= gap:
            g = {
                "family": "v6",
                "start": ev["ts"],
                "end": ev["ts"],
                "events": [],
                "duid": ev["duid"],
                "duid_text": colon_hex(ev["duid"]),
                "tid": ev["tid"],
                "outcome": "activity",
                "ip": "",
                "request": "",
                "reply": "",
                "answered": False,
                "relays": [],
                "addresses": [],
                "status": [],
                "bare": False,
                "level_seen": "INFO",
            }
            open_groups[key] = g
            groups.append(g)
        g["events"].append(ev)
        g["end"] = max(g["end"], ev["ts"])
        if ev["ip"]:
            g["ip"] = ev["ip"]
        mt = ev.get("msg_type", "")
        if ev["id"] == "DHCP6_PACKET_RECEIVED" and mt:
            g["request"] = mt
        elif ev["id"] == "DHCP6_PACKET_SEND" and mt:
            g["reply"], g["answered"] = mt, True
        if ev.get("relays") and not g["relays"]:
            g["relays"] = ev["relays"]
        if ev["id"] in (
            "DHCP6_LEASE_ADVERT",
            "DHCP6_PD_LEASE_ADVERT",
            "DHCP6_LEASE_ALLOC",
            "DHCP6_PD_LEASE_ALLOC",
            "DHCP6_LEASE_REUSE",
            "DHCP6_PD_LEASE_REUSE",
            "DHCP6_LEASE_RENEW",
        ):
            g["addresses"].append(
                {
                    "ip": ev["ip"],
                    "kind": ev.get("ip_kind", ""),
                    "iaid": ev.get("iaid"),
                    "lifetime": ev.get("lifetime"),
                    "what": ev["summary"].split(" ")[0],
                }
            )
        if ev.get("status"):
            g["status"].append({**ev["status"], "iaid": ev.get("iaid")})
        known = MESSAGES6.get(ev["id"])
        if known and LEVEL_RANK[known[3]] > LEVEL_RANK[g["level_seen"]]:
            g["level_seen"] = known[3]
    for g in groups:
        kinds = {e["kind"] for e in g["events"]}
        g["outcome"] = next((k for k in _OUTCOME_ORDER if k in kinds), "activity")
        g["bare"] = _is_bare(g, kinds)
    return groups


def _is_bare(g: dict, kinds: set) -> bool:
    """D24: Kea answered a request that carries IAs and the lines Trace sees hold no lease, no failure and no status: at this level the log cannot say what the answer carried
    (F18: a client with no subnet gets NoAddrsAvail and nothing at INFO says so). A trace must say that, never show it as a clean exchange."""
    if not g["answered"] or g["request"] not in _IA_REQUESTS:
        return False
    if g["addresses"] or g["status"] or kinds & {"refused", "problem", "release", "decline"}:
        return False
    return not any(e["id"].startswith("ALLOC_ENGINE_V6_HR_") for e in g["events"])


def visibility_note6(events_seen: list[dict], lines_scanned: int, kea6_lines: int | None = None) -> str:
    """One honest sentence about what this trace can and can't see (D24; the IPv4 twin is kea_log_trace.visibility_note). The level is read from the lines themselves:
    a packet dump means debuglevel 55, a subnet or class line means 45 or more, neither means the INFO that Kea logs at by default."""
    ids = {e["id"] for e in events_seen}
    rank = 0
    for i in ids:
        known = MESSAGES6.get(i)
        if known:
            rank = max(rank, LEVEL_RANK[known[3]])
    head = f"Scanned {lines_scanned} log lines"
    if rank >= LEVEL_RANK["D55"]:
        return (
            head
            + " - this server's kea-dhcp6 logs at DEBUG with the packet dump (debuglevel 55): subnet selection, classes, each IA and every status code are included. "
            + CLIENT_TEXT_NOTE
        )
    if rank >= LEVEL_RANK["D45"]:
        return (
            head
            + " - this server's kea-dhcp6 logs at DEBUG below the packet dump (debuglevel 45 to 54): the selected subnet and the client classes are shown. "
            "Packet contents, the status code of each answer and the reason no subnet was found need debuglevel 55. "
            + CLIENT_TEXT_NOTE
        )
    return (
        head
        + ". No DEBUG-level lines for this client were seen: at kea-dhcp6's default INFO level the log shows packets received and sent, leases advertised, "
        "allocated, renewed and released, declines and failed allocations, but not the subnet Kea selected or the classes (those need debuglevel 45) nor the packet "
        "contents, the status code of an answer or a client that had no subnet (those need 55). An answer with no lease line may be a refusal this level cannot show."
    )


def unreadable_note6(lines_scanned: int) -> str:
    """The sentence when lines were scanned and none is a kea-dhcp6 log line: the window holds kea-dhcp4's lines alone, or kea-dhcp6 logs to stdout with the packaged pattern (no timestamp, F11)."""
    return (
        f"None of the {lines_scanned} lines scanned is a kea-dhcp6 log line. A kea-dhcp6 that logs to stdout (the packaged configuration) writes no timestamp and no "
        "logger name that Jen can read; give its logger a file output under /var/log/kea, or, if this file is kea-dhcp4's, set the kea-dhcp6 log path (dhcp6_log_path)."
    )


def newest_ts6(lines: list[str], not_after: datetime | None = None) -> datetime | None:
    """The newest timestamp on any kea-dhcp6 line of `lines`, in the log's own clock (None when there is none). (Q284, T2) A line dated later than
    `not_after` is not counted: a line from the future never becomes a watermark."""
    best = None
    for raw in own_lines(lines, "dhcp6"):
        m = _LINE_RE6.match(raw.strip())
        ts = _parse_ts(m.group("ts")) if m else None
        if ts is not None and (not_after is None or ts <= not_after) and (best is None or ts > best):
            best = ts
    return best


def count_after6(lines: list[str], when: datetime) -> int:
    """(Q284, T2) How many kea-dhcp6 lines of `lines` are dated later than `when` (the log's own clock): the lines from the future a sweep leaves out."""
    count = 0
    for raw in own_lines(lines, "dhcp6"):
        m = _LINE_RE6.match(raw.strip())
        ts = _parse_ts(m.group("ts")) if m else None
        if ts is not None and ts > when:
            count += 1
    return count


def allocations6(lines: list[str]) -> list[dict]:
    """(Q284, T4) The leases kea-dhcp6's log shows being given, in log order: `{ts, ip, seconds}` - the lines that name an address or a prefix and the
    seconds it was given for (`DHCP6_LEASE_ALLOC`, `DHCP6_PD_LEASE_ALLOC`, `DHCP6_LEASE_RENEW`, the two `_REUSE`). `ip` is the address, or a prefix's
    address without its length, in the compressed form. The twin of `kea_log_trace.allocations`: the Problems sweep matches them to the IPv6 leases'
    `expire` to learn the Kea host's clock offset from kea-dhcp6's OWN log (`client_problems.server_clock6`)."""
    out = []
    for ev in _read(lines):
        if ev["kind"] == "ack" and ev["ip"] and ev.get("lifetime") is not None:
            out.append({"ts": ev["ts"], "ip": ev["ip"].split("/")[0], "seconds": ev["lifetime"]})
    return out


# ── The Problems inbox's reading of the same log (Q283, lane P) ──────────────────────────────────────────────────────────────

#: The kinds of trouble kea-dhcp6's log names a client for. Four are kea-dhcp4's kinds (`kea_log_trace.LOG_PROBLEM_KINDS`); "refused" stands
#: where kea-dhcp4 has "nak": DHCPv6 has no NAK (F18), a refusal is a failed allocation or a status code inside a normal answer.
LOG_PROBLEM_KINDS6 = ("refused", "decline", "drop", "subnet-selection-failed", "ddns-failed")

_DROP_IDS6 = ("DHCP6_REQUIRED_OPTIONS_CHECK_FAIL", "DHCP6_UNKNOWN_MSG_RECEIVED")
_DECLINE_IDS6 = ("DHCP6_DECLINE_LEASE", "DHCP6_DECLINE_FAIL_NO_LEASE", "DHCP6_DECLINE_FAIL_DUID_MISMATCH")


def _problem_kind6(ev: dict) -> str | None:
    msg_id = ev["id"]
    if msg_id in _DECLINE_IDS6:
        return "decline"
    if msg_id.startswith("DHCP6_PACKET_DROP") or msg_id in _DROP_IDS6:
        return "drop"
    if msg_id == "DHCP6_SUBNET_SELECTION_FAILED":
        return "subnet-selection-failed"
    if msg_id == "DHCP6_DDNS_REQUEST_SEND_FAILED":
        return "ddns-failed"
    return "refused" if ev["kind"] == "refused" else None


def problem_events6(lines: list[str]) -> list[dict]:
    """Every problem kea-dhcp6's log names a client for, in log order: `{ts, level, id, kind, duid, ip, detail, tid, subnet_id}`, `kind` one of
    LOG_PROBLEM_KINDS6, `duid` lowercase hex with no separator (D21: the DUID is the client; a line whose label is `duid=[no info]` names
    nobody and is not an event). The twin of `kea_log_trace.problem_events`, with what differs in DHCPv6:

    * A refusal is several lines of ONE packet (the failed allocation at WARN, and at debuglevel 55 the `_FAIL` line and the status code):
      one event per DUID and `tid`, keeping the first line's words (the allocation engine's, which say why) and the first address named.
    * A packet for which no subnet could be selected, and a decline Kea did not accept, are answered with a status code too: the refusal of
      a packet that already has an event is the same trouble and is not a second one.
    * DHCP6_DDNS_REQUEST_SEND_FAILED has no label (F23): it is attached to the client the lines BEFORE it show being advertised or given the
      address on its continuation lines, and dropped when none does.
    * `subnet_id` is the IPv6 subnet Kea selected for the very packet (DHCP6_SUBNET_SELECTED, debuglevel 45) or named in the failure line,
      else None: never a later guess. IPv6 subnet ids are a numbering of their own.

    The DEBUG-only kinds (drop, subnet-selection-failed, a refusal that is a status code alone) appear only while kea-dhcp6 logs at DEBUG."""
    ip_to_duid: dict[str, str] = {}
    subnet_of_tx: dict[tuple[str, str], tuple[datetime, int]] = {}
    told: set[tuple[str, str]] = set()  # the packets (DUID, tid) that already have an event of another kind
    refusals: dict[tuple[str, str], dict] = {}
    events: list[dict] = []
    for ev in _read(lines):
        ts = ev["ts"]
        if ts is None:
            continue
        duid, tid = ev["duid"], ev["tid"]
        if ev["kind"] in ("offer", "ack") and duid and ev["ip"]:
            ip_to_duid[ev["ip"]] = duid
        if ev["id"] == "DHCP6_SUBNET_SELECTED" and duid and tid and ev.get("subnet_id") is not None:
            subnet_of_tx[(duid, tid)] = (ts, ev["subnet_id"])
        kind = _problem_kind6(ev)
        if kind is None:
            continue
        ip = ev["ip"]
        if kind == "ddns-failed":
            duid = ip_to_duid.get(ip, "") if ip else ""
        if not duid:
            continue
        if kind == "refused" and tid and (duid, tid) in told:
            continue
        if kind != "refused" and tid:
            told.add((duid, tid))
        selected = subnet_of_tx.get((duid, tid)) if tid else None
        subnet_id = ev.get("subnet_id")
        if subnet_id is None and selected and 0 <= (ts - selected[0]).total_seconds() <= 60:
            subnet_id = selected[1]
        event = {
            "ts": ts,
            "level": ev["level"],
            "id": ev["id"],
            "kind": kind,
            "duid": duid,
            "ip": ip,
            "detail": ev["summary"][:200],
            "tid": tid,
            "subnet_id": subnet_id,
        }
        if kind == "refused" and tid:
            seen = refusals.get((duid, tid))
            if seen is not None and 0 <= (ts - seen["ts"]).total_seconds() < PACKET_GAP_SECONDS:
                seen.setdefault("also", []).append(
                    ts
                )  # (Q288, MC) the event begins here when its first line has left the tail
                if ip and not seen["ip"]:
                    seen["ip"] = ip
                if subnet_id is not None and seen["subnet_id"] is None:
                    seen["subnet_id"] = subnet_id
                continue
            refusals[(duid, tid)] = event
        events.append(event)
    events.sort(key=lambda e: e["ts"])
    return events

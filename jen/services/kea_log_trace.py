"""
jen/services/kea_log_trace.py
──────────────────────────────
v5.48.0 (Q49) — "what actually happened to this client": parse kea-dhcp4's
own log for the lines that name one MAC, translate each message id into
plain English, and group them into DISCOVER/OFFER/REQUEST/ACK exchanges.
Pure — the caller tails the log (helper op `tail-log`) and hands the
lines in. Nothing here captures packets or needs any new privilege.

The message ids below were checked against ISC's own
src/bin/dhcp4/dhcp4_messages.mes and dhcp4_srv.cc at tag Kea-3.0.0
(the log LEVEL of each is noted, because a server at Kea's default INFO
never emits the DEBUG ones), not written from memory. Ids this module
does NOT list simply render as their raw text — an unknown id is shown,
never dropped or guessed at.

Log line shape (Kea's default pattern):
    2026-09-19 10:00:00.123 INFO  [kea-dhcp4.lease4-logger/1234.140] \
DHCP4_LEASE_ALLOC [hwtype=1 aa:bb:cc:dd:ee:ff], cid=[01:aa:..], \
tid=0x1a2b: lease 10.0.0.5 has been allocated for 3600 seconds
"""

from __future__ import annotations

import posixpath
import re
import threading
from datetime import datetime

from jen import extensions
from jen.services import kea_config_edit as _edit
from jen.services import kea_names as _keys

# Gap between consecutive events above which a new exchange starts.
EXCHANGE_GAP_SECONDS = 2.0

# (Q282, R6) kea-dhcp4's lines only, as before Q281: a kea-dhcp6 line (its DUID-LL can carry the client's MAC) is never an event of an IPv4 client's trace, wherever the two
# daemons' logs meet in one file
_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+"
    r"(?P<level>[A-Z]+)\s+\[[^\]]*\]\s+"
    r"(?P<id>DHCP4_[A-Z0-9_]+)\s*(?P<rest>.*)$"
)
_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_LEASE_RE = re.compile(r"lease (\d{1,3}(?:\.\d{1,3}){3})")
_ADDR_RE = re.compile(r"(?:address|addr) (\d{1,3}(?:\.\d{1,3}){3})")
_SUBNET_ID_RE = re.compile(r"subnet with ID (\d+)")
_PKT_RE = re.compile(r": (DHCP[A-Z]+) \(type \d+\) received from (\S+)")
_SEND_RE = re.compile(r"packet (DHCP[A-Z]+) \(type \d+\)")
_SECS_RE = re.compile(r"for (\d+) seconds")
_HINT_RE = re.compile(r"hint=(\S+)")

# id -> (log level Kea emits it at, outcome tag). Outcome drives grouping
# and the badge color; "info" is context that decides nothing.
MESSAGES: dict[str, tuple[str, str]] = {
    "DHCP4_PACKET_RECEIVED": ("INFO", "received"),
    "DHCP4_PACKET_SEND": ("INFO", "sent"),
    "DHCP4_LEASE_OFFER": ("INFO", "offer"),
    "DHCP4_LEASE_ALLOC": ("INFO", "ack"),
    "DHCP4_LEASE_REUSE": ("INFO", "ack"),
    "DHCP4_INIT_REBOOT": ("INFO", "info"),
    "DHCP4_RELEASE": ("INFO", "release"),
    "DHCP4_RELEASE_EXPIRED": ("INFO", "release"),
    "DHCP4_RELEASE_DELETED": ("INFO", "release"),
    "DHCP4_RELEASE_FAIL": ("ERROR", "problem"),
    "DHCP4_RELEASE_FAIL_NO_LEASE": ("DEBUG", "problem"),
    "DHCP4_RELEASE_FAIL_WRONG_CLIENT": ("DEBUG", "problem"),
    "DHCP4_DECLINE_LEASE": ("INFO", "decline"),
    "DHCP4_DECLINE_LEASE_MISMATCH": ("WARN", "problem"),
    "DHCP4_DECLINE_LEASE_NOT_FOUND": ("WARN", "problem"),
    "DHCP4_PACKET_NAK_0001": ("ERROR", "nak"),
    "DHCP4_PACKET_NAK_0002": ("DEBUG", "nak"),
    "DHCP4_PACKET_NAK_0003": ("DEBUG", "nak"),
    "DHCP4_PACKET_NAK_0004": ("DEBUG", "nak"),
    "DHCP4_DISCOVER": ("DEBUG", "info"),
    "DHCP4_REQUEST": ("DEBUG", "info"),
    "DHCP4_SUBNET_SELECTED": ("DEBUG", "info"),
    "DHCP4_SUBNET_SELECTION_FAILED": ("DEBUG", "problem"),
    "DHCP4_CLIENT_FQDN_DATA": ("DEBUG", "info"),
    "DHCP4_CLIENT_FQDN_PROCESS": ("DEBUG", "info"),
    "DHCP4_CLASS_ASSIGNED": ("DEBUG", "info"),
    "DHCP4_CLASSES_ASSIGNED": ("DEBUG", "info"),
    "DHCP4_PACKET_DROP_0007": ("DEBUG", "problem"),
    "DHCP4_PACKET_DROP_0008": ("DEBUG", "problem"),
    "DHCP4_DDNS_REQUEST_SEND_FAILED": ("ERROR", "problem"),
}

# What a server at each log level can and cannot show for this trace.
DEBUG_ONLY_IDS = sorted(i for i, (lvl, _o) in MESSAGES.items() if lvl == "DEBUG")


def norm_mac(mac: str) -> str:
    body = "".join(ch for ch in (mac or "").lower() if ch in "0123456789abcdef")
    return ":".join(body[i : i + 2] for i in range(0, len(body), 2)) if len(body) == 12 else ""


def _parse_ts(text: str) -> datetime | None:
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


# ── Which header lines are the daemon's own (Q284, T3) ─────────────────────────────────────────────────────────────────────
#
# At DEBUG Kea prints text a client chose (a vendor class on 3.0 and 3.2, the text of a status-code option in the packet dump on every
# version) with its line breaks, so a client can make the log hold a line that reads as a whole Kea header naming another client. What it
# cannot know is the process id Kea prints in every bracket (`[kea-dhcp6.leases/1286.135376581166784]`). One daemon is one process at a
# time, so in the lines of one file the ids of a daemon's headers are runs that never come back: a process, then (after a restart) the
# next one. A header whose id sits between two lines of another id of the same daemon is not that daemon's.
# Measured on real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 (a reload keeps the id, a restart by SIGTERM or after SIGKILL appends
# to the same file with a new id and the old one never returns, a rotated file continues with the same id): tests/vectors/q284_pid/.

#: The quoting a line gets when it has a Kea header's shape and is not the daemon's own: it is then a continuation line to every reader.
NOT_KEAS_PREFIX = "> "

# (Q285; the pass on Q284, HH) The judge takes ANY bracket, as the readers do (`_LINE_RE` here, `_LINE_RE6`, `kea_log_inputs._HEADER_RE`). Until this Q it judged only a bracket with digits
# after the slash, so `[kea-dhcp6.leases/x.1]`, `[kea-dhcp6.leases/]`, `[kea-dhcp6x.leases/1.1]` and `[/]` were lines no rule looked at and every reader took: no guess of the process id
# was needed.
_BRACKET_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+[A-Z]+\s+\[(?P<bracket>[^\]]*)\]\s+(?P<id>[A-Z][A-Z0-9_]+)"
)
#: What Kea prints after the slash: the process id, and the thread id after a dot. Anything else there is not a process id.
_PID_RE = re.compile(r"^(?P<pid>\d+)(?:\.[0-9A-Za-z]+)?$")
_DAEMON_OF = {"dhcp4": "kea-dhcp4", "dhcp6": "kea-dhcp6"}
_ID_OF = {"dhcp4": "DHCP4_", "dhcp6": "DHCP6_"}
#: Above this many distinct process ids in one window the exact reading costs too much, and only the id most headers carry is the daemon's (a log holds one id, or one per restart).
OWN_IDS_EXACT = 64


def _judged(bracket: str, msg_id: str, service: str) -> bool:
    """Is a header with this bracket and message id one a reader of `service`'s daemon could take? Its bracket begins with the daemon's name (`kea-dhcp6`, and so `kea-dhcp6x` too: the
    IPv6 reader's own expression), or its message id is the daemon's own family under ANY bracket (the IPv4 reader has always taken those), or its bracket names no Kea program at all
    (`[/]`, `[x]`: Kea writes none such). A bracket that names another Kea program with another program's message is that program's line and is left alone: one file can hold two daemons."""
    daemon = _DAEMON_OF.get(service, service)
    return bracket.startswith(daemon) or msg_id.startswith(_ID_OF.get(service, "\0")) or not bracket.startswith("kea-")


def _process_id(bracket: str) -> str:
    """The process id a bracket carries, as text; `""` for a bracket with no slash, and the text after the slash behind a `?` when that is not a process id (`x.1`, the empty string, `1x`): an
    id of its own, which no Kea process has."""
    _logger, slash, tail = bracket.partition("/")
    if not slash:
        return ""
    m = _PID_RE.match(tail)
    return m.group("pid") if m else "?" + tail


def _kept(ids: list[str]) -> set[int]:
    """The positions of `ids` (the process ids of the judged headers, in file order) that are the daemon's own: the LARGEST set of headers in which every id is one run that never comes
    back - a process, then (after a restart) the next one. (Q285, HI) Until this Q the process that wrote the LAST header was the running one, so one forged line at the end of the window
    made every real line after the first forged one "not Kea's": the sweep stored none of them and its watermark moved past them. A run is a process from its first header on, so the
    question is which id each stretch belongs to, asked from the end: `best(end)` is the most headers kept among the first `end`."""
    where: dict[str, list[int]] = {}
    for k, pid in enumerate(ids):
        where.setdefault(pid, []).append(k)
    if len(where) > OWN_IDS_EXACT:
        most = max(where, key=lambda pid: (len(where[pid]), where[pid][-1]))
        return set(where[most])
    from bisect import bisect_left

    best: dict[int, tuple[int, str]] = {0: (0, "")}

    def solve(end: int) -> int:
        # an explicit stack: a window can hold thousands of headers and the chain of runs is as deep as there are restarts
        stack = [end]
        while stack:
            at = stack[-1]
            if at in best:
                stack.pop()
                continue
            starts = {pid: found[0] for pid, found in where.items() if found[0] < at}
            missing = [first for first in starts.values() if first not in best]
            if missing:
                stack.extend(missing)
                continue
            # most headers kept; on a tie the id whose run reaches furthest toward `at` (the old reading: the last header's process)
            choice = max(
                starts,
                key=lambda pid: (
                    bisect_left(where[pid], at) + best[starts[pid]][0],
                    where[pid][bisect_left(where[pid], at) - 1],
                ),
            )
            best[at] = (bisect_left(where[choice], at) + best[starts[choice]][0], choice)
            stack.pop()
        return best[end][0]

    solve(len(ids))
    kept: set[int] = set()
    end = len(ids)
    while end > 0:
        pid = best[end][1]
        found = where[pid]
        kept.update(found[: bisect_left(found, end)])
        end = found[0]
    return kept


def not_keas_own(lines: list[str], service: str = "dhcp4") -> set[int]:
    """The indexes of the lines of `lines` that have the shape of a header of `service`'s daemon and are NOT its own (Q284, T3; Q285, HH and HI). The headers judged are the ones a reader
    of that daemon could take (`_judged`). One daemon is one process at a time, so its headers' process ids are runs that never come back; the daemon's own headers are the largest set of
    judged headers of which that is true (`_kept`), and every other judged header is refused. A header with no process id counts as an id of its own, and so does one whose text after the
    slash is not a process id; a log whose pattern prints none at all is one run and is left as it is (nothing to judge by).

    What the rule cannot see, by construction: a forged header at the very start or the very end of the window whose id no other line carries reads as the last line of an earlier
    process or the first of a new one; forged headers that outnumber the daemon's own in a window are taken for it; and a client that knows the daemon's process id passes. A daemon
    whose process id returns after two restarts (812, 815, 812) loses the shortest of the three stretches."""
    seq: list[tuple[int, str]] = []
    for i, raw in enumerate(lines):
        m = _BRACKET_RE.match(raw.strip())
        if m and _judged(m.group("bracket"), m.group("id"), service):
            seq.append((i, _process_id(m.group("bracket"))))
    if not seq:
        return set()
    kept = _kept([pid for _i, pid in seq])
    return {i for k, (i, _pid) in enumerate(seq) if k not in kept}


def own_lines(lines: list[str], service: str = "dhcp4") -> list[str]:
    """`lines` with every header that is not the daemon's own (`not_keas_own`) quoted with NOT_KEAS_PREFIX, so that no reader takes it for a
    log line: it is what it was in the file, a line of the message above it. The list itself when there is none (the usual case)."""
    bad = not_keas_own(lines, service)
    if not bad:
        return lines
    return [(NOT_KEAS_PREFIX + raw) if i in bad else raw for i, raw in enumerate(lines)]


def _summarize(msg_id: str, rest: str) -> tuple[str, str]:
    """(plain-English summary, ip or '') for one message. `rest` is the
    text after the id (label + ': ' + the message body)."""
    ip = ""
    if msg_id == "DHCP4_PACKET_RECEIVED":
        m = _PKT_RE.search(rest)
        return (f"{m.group(1)} received from {m.group(2)}" if m else "packet received"), ip
    if msg_id == "DHCP4_PACKET_SEND":
        m = _SEND_RE.search(rest)
        return (f"{m.group(1)} sent" if m else "packet sent"), ip
    if msg_id in ("DHCP4_LEASE_OFFER", "DHCP4_LEASE_ALLOC", "DHCP4_LEASE_REUSE"):
        m = _LEASE_RE.search(rest)
        ip = m.group(1) if m else ""
        secs = _SECS_RE.search(rest)
        if msg_id == "DHCP4_LEASE_OFFER":
            return f"offered {ip}", ip
        verb = "reused" if msg_id == "DHCP4_LEASE_REUSE" else "allocated"
        return f"{verb} {ip}" + (f" for {secs.group(1)} s" if secs else ""), ip
    if msg_id == "DHCP4_INIT_REBOOT":
        m = _ADDR_RE.search(rest)
        ip = m.group(1) if m else ""
        return f"client is rebooting and asks for {ip}".strip(), ip
    if msg_id.startswith("DHCP4_RELEASE"):
        m = _ADDR_RE.search(rest)
        ip = m.group(1) if m else ""
        return {
            "DHCP4_RELEASE": f"released {ip}",
            "DHCP4_RELEASE_EXPIRED": f"released {ip} (already expired)",
            "DHCP4_RELEASE_DELETED": f"released {ip} (lease deleted)",
            "DHCP4_RELEASE_FAIL": f"release of {ip} failed",
            "DHCP4_RELEASE_FAIL_NO_LEASE": f"tried to release {ip}, which has no lease",
            "DHCP4_RELEASE_FAIL_WRONG_CLIENT": f"tried to release {ip}, which belongs to a different client",
        }.get(msg_id, f"release problem for {ip}"), ip
    if msg_id.startswith("DHCP4_DECLINE_LEASE"):
        m = _ADDR_RE.search(rest)
        ip = m.group(1) if m else ""
        if msg_id == "DHCP4_DECLINE_LEASE":
            return f"client declined {ip} (address conflict?) — Kea keeps it out of service for a while", ip
        return (
            f"decline of {ip} did not match the lease" if "MISMATCH" in msg_id else f"decline of {ip}: no such lease",
            ip,
        )
    if msg_id == "DHCP4_PACKET_NAK_0001":
        return "NAK: Kea could not select a subnet for this packet (relay/interface not matching any subnet)", ip
    if msg_id == "DHCP4_PACKET_NAK_0002":
        m = _ADDR_RE.search(rest)
        ip = m.group(1) if m else ""
        return f"NAK: INIT-REBOOT address {ip} is not valid here", ip
    if msg_id in ("DHCP4_PACKET_NAK_0003", "DHCP4_PACKET_NAK_0004"):
        what = "offer" if msg_id.endswith("0003") else "grant"
        return f"NAK: Kea could not {what} a lease (requested address not usable in the selected subnet)", ip
    if msg_id == "DHCP4_DISCOVER":
        h = _HINT_RE.search(rest)
        return "processing DISCOVER" + (f" (hint {h.group(1)})" if h else ""), ip
    if msg_id == "DHCP4_REQUEST":
        h = _HINT_RE.search(rest)
        return "processing REQUEST" + (f" (hint {h.group(1)})" if h else ""), ip
    if msg_id == "DHCP4_SUBNET_SELECTED":
        m = _SUBNET_ID_RE.search(rest)
        return f"subnet {m.group(1)} selected" if m else "subnet selected", ip
    if msg_id == "DHCP4_SUBNET_SELECTION_FAILED":
        return "no subnet could be selected for this client", ip
    if msg_id == "DHCP4_DDNS_REQUEST_SEND_FAILED":
        return "sending a DNS update request to kea-dhcp-ddns failed", ip
    if msg_id.startswith("DHCP4_PACKET_DROP"):
        return "packet dropped", ip
    if msg_id.startswith("DHCP4_CLIENT_FQDN"):
        return "client FQDN option processed", ip
    if msg_id.startswith("DHCP4_CLASS"):
        return "client class assigned", ip
    return rest.split(":", 1)[-1].strip()[:200], ip


def parse_lines(lines: list[str], mac: str, client_id: str = "") -> list[dict]:
    """Events for `mac` (and/or `client_id`, hex with or without colons)
    from kea-dhcp4 log `lines`, in log order:
    `{ts, level, id, kind, summary, ip, raw}`. `kind` is the outcome tag
    from MESSAGES ("unknown" for an id this module doesn't list).

    Lines that name the MAC are kept. One exception: a
    DHCP4_DDNS_REQUEST_SEND_FAILED line carries no client label at all,
    so it is attached only when it mentions an IP this client was
    offered/allocated elsewhere in the same lines."""
    needle_mac = norm_mac(mac)
    needle_cid = "".join(ch for ch in (client_id or "").lower() if ch in "0123456789abcdef")
    if not needle_mac and not needle_cid:
        return []

    parsed: list[dict] = []
    for raw in own_lines(lines):
        m = _LINE_RE.match(raw.strip())
        # (Q284, T1) a timestamp that cannot be read is no event: a line dated `2026-13-45` is not a line Kea wrote
        if not m or _parse_ts(m.group("ts")) is None:
            continue
        parsed.append({"m": m, "raw": raw.rstrip(), "low": raw.lower()})

    def _names_client(low: str) -> bool:
        if needle_mac and needle_mac in low:
            return True
        return bool(needle_cid) and needle_cid in low.replace(":", "").replace(" ", "")

    events: list[dict] = []
    own_ips: set[str] = set()
    for p in parsed:
        if not _names_client(p["low"]):
            continue
        msg_id = p["m"].group("id")
        level, kind = MESSAGES.get(msg_id, (p["m"].group("level"), "unknown"))
        summary, ip = _summarize(msg_id, p["m"].group("rest"))
        if ip:
            own_ips.add(ip)
        events.append(
            {
                "ts": _parse_ts(p["m"].group("ts")),
                "level": p["m"].group("level"),
                "id": msg_id,
                "kind": kind,
                "summary": summary,
                "ip": ip,
                "raw": p["raw"],
            }
        )
    for p in parsed:
        if p["m"].group("id") != "DHCP4_DDNS_REQUEST_SEND_FAILED" or _names_client(p["low"]):
            continue
        if own_ips & set(_IP_RE.findall(p["m"].group("rest"))):
            summary, ip = _summarize("DHCP4_DDNS_REQUEST_SEND_FAILED", p["m"].group("rest"))
            events.append(
                {
                    "ts": _parse_ts(p["m"].group("ts")),
                    "level": p["m"].group("level"),
                    "id": "DHCP4_DDNS_REQUEST_SEND_FAILED",
                    "kind": "problem",
                    "summary": summary,
                    "ip": ip,
                    "raw": p["raw"],
                }
            )
    events.sort(key=lambda e: e["ts"])  # never None: see above
    return events


_OUTCOME_ORDER = ("nak", "decline", "release", "ack", "offer")


def group_exchanges(events: list[dict], gap: float = EXCHANGE_GAP_SECONDS) -> list[dict]:
    """Group `events` (already time-ordered) into exchanges: a new one
    starts when the gap to the previous event is >= `gap` seconds.
    Each: `{start, end, events, outcome, ip}`. `outcome` is the most
    decisive tag present (nak > decline > release > ack > offer), else
    "activity"; `ip` is the last address any event named."""
    groups: list[dict] = []
    for ev in events:
        last = groups[-1] if groups else None
        if last is None or ev["ts"] is None or last["end"] is None or (ev["ts"] - last["end"]).total_seconds() >= gap:
            groups.append({"start": ev["ts"], "end": ev["ts"], "events": [], "outcome": "activity", "ip": ""})
            last = groups[-1]
        last["events"].append(ev)
        last["end"] = ev["ts"] or last["end"]
        if ev["ip"]:
            last["ip"] = ev["ip"]
    for g in groups:
        kinds = {e["kind"] for e in g["events"]}
        g["outcome"] = next((k for k in _OUTCOME_ORDER if k in kinds), "activity")
    return groups


#: (Q284, T3) what every page that shows DEBUG lines says once: Kea prints what the client sent, as the client sent it
CLIENT_TEXT_NOTE = (
    "At DEBUG a line carries text the client chose (a vendor class, the text of an option), printed as the client sent it: "
    "read what a line quotes as the client's word, not as Kea's. A line that has the shape of a log line and not the "
    "daemon's own process id is not taken as one."
)


def visibility_note(events_seen: list[dict], lines_scanned: int) -> str:
    """One honest sentence about what this trace can and can't see."""
    debug_seen = any(e["level"] == "DEBUG" for e in events_seen)
    if debug_seen:
        return (
            f"Scanned {lines_scanned} log lines — this server logs at DEBUG, so DISCOVER/REQUEST detail is included. "
            + CLIENT_TEXT_NOTE
        )
    return (
        f"Scanned {lines_scanned} log lines. No DEBUG-level lines for this client were seen: at Kea's default INFO level "
        "the log shows packets received/sent, offers, allocations, releases, declines and errors, but not "
        "DISCOVER/REQUEST processing, subnet selection or most NAK reasons (those are DEBUG)."
    )


# ── Problems across every client (v5.68.0-beta.5, Q140) ───────────────────────────────────────────────────────────────────
#
# parse_lines() above answers "what happened to THIS client". The Problems inbox asks the opposite question of the same lines -
# "which clients had trouble?" - so the extractor below reads the problem messages and takes the client from each line's own
# label ("[hwtype=1 aa:bb:cc:dd:ee:ff]") instead of from a MAC it was handed. Pure, like everything here.

_LABEL_MAC_RE = re.compile(r"\[hwtype=\d+ (?P<mac>[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\]")
_TID_RE = re.compile(r"\btid=(0x[0-9a-fA-F]+)")
_REQ_IP_RE = re.compile(r"requested-ip-address (\d{1,3}(?:\.\d{1,3}){3})")

# the five kinds Kea's own log can name a client for (the two database-derived kinds need no log)
LOG_PROBLEM_KINDS = ("nak", "decline", "drop", "subnet-selection-failed", "ddns-failed")

_PROBLEM_KIND_OF_ID = {
    "DHCP4_PACKET_NAK_0001": "nak",
    "DHCP4_PACKET_NAK_0002": "nak",
    "DHCP4_PACKET_NAK_0003": "nak",
    "DHCP4_PACKET_NAK_0004": "nak",
    "DHCP4_DECLINE_LEASE": "decline",
    "DHCP4_DECLINE_LEASE_MISMATCH": "decline",
    "DHCP4_DECLINE_LEASE_NOT_FOUND": "decline",
    "DHCP4_PACKET_DROP_0007": "drop",
    "DHCP4_PACKET_DROP_0008": "drop",
    "DHCP4_SUBNET_SELECTION_FAILED": "subnet-selection-failed",
    "DHCP4_DDNS_REQUEST_SEND_FAILED": "ddns-failed",
}


def _client_ip(msg_id: str, rest: str) -> str:
    """The CLIENT's address when the line names one (a requested or declined or allocated address) - never one of the
    addresses on a "from 10.1.0.218:67 to 10.99.0.1:67" line, which are Kea's and its relay's."""
    if msg_id == "DHCP4_PACKET_SEND":
        return ""
    for rx in (_REQ_IP_RE, _ADDR_RE, _LEASE_RE):
        m = rx.search(rest)
        if m:
            return m.group(1)
    return ""


def newest_ts(lines: list[str], not_after: datetime | None = None) -> datetime | None:
    """The newest timestamp on any DHCP4_ line of `lines`, in the log's own clock (None when there is none). (Q284, T2) A line dated later
    than `not_after` is not counted: a line from the future never becomes a watermark."""
    best = None
    for raw in own_lines(lines):
        m = _LINE_RE.match(raw.strip())
        ts = _parse_ts(m.group("ts")) if m else None
        if ts is not None and (not_after is None or ts <= not_after) and (best is None or ts > best):
            best = ts
    return best


def count_after(lines: list[str], when: datetime) -> int:
    """(Q284, T2) How many DHCP4_ lines of `lines` are dated later than `when` (the log's own clock): the lines from the future a sweep leaves out."""
    count = 0
    for raw in own_lines(lines):
        m = _LINE_RE.match(raw.strip())
        ts = _parse_ts(m.group("ts")) if m else None
        if ts is not None and ts > when:
            count += 1
    return count


def allocations(lines: list[str]) -> list[dict]:
    """The lease allocations the log shows, in log order: `{ts, ip, seconds}` - `DHCP4_LEASE_ALLOC` / `DHCP4_LEASE_REUSE` lines
    ("lease 10.0.0.5 has been allocated for 3600 seconds"). The Problems sweep matches them to the lease database's `expire` to
    learn the Kea host's clock offset (jen.services.client_problems.clock_offset)."""
    out = []
    for raw in own_lines(lines):
        m = _LINE_RE.match(raw.strip())
        if not m or m.group("id") not in ("DHCP4_LEASE_ALLOC", "DHCP4_LEASE_REUSE"):
            continue
        ts, lease, secs = _parse_ts(m.group("ts")), _LEASE_RE.search(m.group("rest")), _SECS_RE.search(m.group("rest"))
        if ts is not None and lease and secs:
            out.append({"ts": ts, "ip": lease.group(1), "seconds": int(secs.group(1))})
    return out


def problem_events(lines: list[str]) -> list[dict]:
    """Every problem the log names a client for, in log order: `{ts, level, id, kind, mac, ip, detail, tid, subnet_id}`, `kind` one of
    LOG_PROBLEM_KINDS. A NAK is visible at INFO as the DHCPNAK Kea sends (DHCP4_PACKET_SEND) and, at DEBUG, as its own
    DHCP4_PACKET_NAK_000x line too - both carry the same transaction id, so a NAK is one event, keeping whichever line
    named the requested address. A DHCP4_DDNS_REQUEST_SEND_FAILED line has no client label at all, so it is attached to the
    client the same lines show being offered or allocated an address it mentions, and dropped when none does. The DEBUG-only
    kinds (drop, subnet-selection-failed, the other NAK reasons) appear only while the server logs at DEBUG."""
    parsed = []
    for raw in own_lines(lines):
        m = _LINE_RE.match(raw.strip())
        if m:
            parsed.append((m, raw))
    # v5.68.0-beta.9 (Q144): the walk is IN ORDER and keeps two maps as it goes - who was last given each address, and (for a
    # transaction) which subnet Kea selected - so an event is attributed to what the log showed BEFORE it, never to whoever
    # held the address or the client's subnet at the end of the tail.
    ip_to_mac: dict[str, str] = {}
    ip_tid_to_mac: dict[tuple[str, str], str] = {}
    subnet_of_tx: dict[tuple[str, str], tuple[datetime, int]] = {}
    events: list[dict] = []
    naks: dict[tuple[str, str], dict] = {}
    for m, _raw in parsed:
        msg_id, rest = m.group("id"), m.group("rest")
        if msg_id in ("DHCP4_LEASE_OFFER", "DHCP4_LEASE_ALLOC", "DHCP4_LEASE_REUSE"):
            label = _LABEL_MAC_RE.search(rest)
            lease = _LEASE_RE.search(rest)
            if label and lease:
                owner = norm_mac(label.group("mac"))
                ip_to_mac[lease.group(1)] = owner
                tid_here = _TID_RE.search(rest)
                if tid_here:
                    ip_tid_to_mac[(lease.group(1), tid_here.group(1))] = owner
        if msg_id == "DHCP4_SUBNET_SELECTED":
            label, tid_here, sel = _LABEL_MAC_RE.search(rest), _TID_RE.search(rest), _SUBNET_ID_RE.search(rest)
            sel_ts = _parse_ts(m.group("ts"))
            if label and tid_here and sel and sel_ts is not None:
                subnet_of_tx[(norm_mac(label.group("mac")), tid_here.group(1))] = (sel_ts, int(sel.group(1)))
        kind = _PROBLEM_KIND_OF_ID.get(msg_id)
        if msg_id.startswith("DHCP4_PACKET_DROP") and kind is None:
            kind = "drop"
        if msg_id == "DHCP4_PACKET_SEND" and "DHCPNAK" in rest:
            kind = "nak"
        if kind is None:
            continue
        ts = _parse_ts(m.group("ts"))
        if ts is None:
            continue
        label = _LABEL_MAC_RE.search(rest)
        mac = norm_mac(label.group("mac")) if label else ""
        ip = _client_ip(msg_id, rest)
        tid_m = _TID_RE.search(rest)
        if kind == "ddns-failed":
            # the nearest allocation BEFORE the failure (ip_to_mac is as of this line), preferring the one in the same transaction
            # when the failure line names a transaction at all
            named = [a for a in _IP_RE.findall(rest) if a in ip_to_mac]
            if tid_m:
                named.sort(key=lambda a: (a, tid_m.group(1)) not in ip_tid_to_mac)
            ip = named[0] if named else ""
            mac = (ip_tid_to_mac.get((ip, tid_m.group(1))) if tid_m else None) or (ip_to_mac.get(ip, "") if ip else "")
        if not mac:
            continue
        if msg_id == "DHCP4_PACKET_SEND":
            detail = "Kea sent a DHCPNAK"
        else:
            detail = _summarize(msg_id, rest)[0]
        selected = subnet_of_tx.get((mac, tid_m.group(1))) if tid_m else None
        event = {
            "ts": ts,
            "level": m.group("level"),
            "id": msg_id,
            "kind": kind,
            "mac": mac,
            "ip": ip,
            "detail": detail[:200],
            "tid": tid_m.group(1) if tid_m else "",
            # the subnet Kea itself selected for this very transaction (DEBUG logging only), else None: never a later guess
            "subnet_id": selected[1] if selected and 0 <= (ts - selected[0]).total_seconds() <= 60 else None,
        }
        if kind == "nak" and event["tid"]:
            seen = naks.get((mac, event["tid"]))
            if seen is not None:
                seen.setdefault("also", []).append(
                    ts
                )  # (Q288, MC) the event begins here when its first line has left the tail
                if ip and not seen["ip"]:
                    seen["ip"] = ip
                if event["subnet_id"] is not None and seen.get("subnet_id") is None:
                    seen["subnet_id"] = event["subnet_id"]
                if msg_id != "DHCP4_PACKET_SEND":
                    seen["detail"] = detail[:200]  # the NAK's own line says why; the send line only says that
                continue
            naks[(mac, event["tid"])] = event
        events.append(event)
    events.sort(key=lambda e: e["ts"])
    return events


# ── where the log is: ONE definition (v5.69.0-beta.6, Q175) ─────────────────────────────────────────────────────────


def host_log_path(path) -> str:
    """`path` when the Kea host's helper would accept it as a log to read - an absolute, normalized `*.log` under /var/log (the helper's `_allowed_log_path`, without the symlink
    resolution only the host can do) - else "" (v5.69.0-beta.1, Q170). Anything else made the arm refuse with `bad-log-path` even where the control socket could answer on its own."""
    if (
        isinstance(path, str)
        and path.startswith("/var/log/")
        and path.endswith(".log")
        and posixpath.normpath(path) == path
        and ".." not in path.split("/")
    ):
        return path
    return ""


def logger_file_outputs(cfg, service: str = "dhcp4") -> list[str]:
    """Every `output` of the `kea-dhcp4` (`service="dhcp6"`: `kea-dhcp6`) logger in `cfg` (a whole `{"Dhcp4": ...}` / `{"Dhcp6": ...}` config) that starts with "/" - the files the
    daemon says it writes, in order. Empty for stdout, stderr, syslog and a config with no such logger. Not judged: `host_log_path` decides whether the host would read one."""
    section = cfg.get(_edit._SERVICE_SECTION[service]) if isinstance(cfg, dict) else None
    loggers = section.get("loggers") if isinstance(section, dict) else None
    out = []
    for logger_entry in loggers if isinstance(loggers, list) else []:
        if isinstance(logger_entry, dict) and logger_entry.get("name") == _edit.investigation_logger(service):
            for option in _keys.get(logger_entry, _keys.OUTPUTS) or []:
                path = option.get("output") if isinstance(option, dict) else None
                if isinstance(path, str) and path.startswith("/"):
                    out.append(path)
    return out


def log_path_for(cfg, service: str = "dhcp4") -> str:
    """Where kea-dhcp4 writes the log Jen reads: the `kea-dhcp4` logger's first file output in `cfg` that the host's helper would read (`host_log_path`), else the
    configured `[kea] dhcp4_log_path` when it would, else "". For `service="dhcp6"` (Q283, D14) the same rule with the `kea-dhcp6` logger of a `Dhcp6` config and `[kea6] dhcp6_log_path`. EVERY reader of the daemon's log goes through here - the Problems inbox sweep, Trace, Explain's log
    evidence and the investigation arm (v5.68.0-beta.30 Q167 / beta.1 Q170 had the rule for the arm alone; the sweep read the configured path for 1447 sweeps of a host
    whose logger wrote to stdout). `cfg` None (the config could not be read) is the configured path."""
    for path in logger_file_outputs(cfg, service):
        accepted = host_log_path(path)
        if accepted:
            return accepted
    return host_log_path(extensions.DHCP6_LOG if service == "dhcp6" else extensions.DHCP4_LOG)


# ── changing where the log is (Q249, INV-017) ───────────────────────────────────────────────────────────────────────
#
# Settings → Kea → Kea logging. Measured on kea-dhcp4 3.0.5: `config-set` moves the logger's output live and Kea makes the file itself; a path that is not directly in
# /var/log/kea is Kea's own refusal; and a file the daemon may not write is ACCEPTED ("Configuration successful.") and Kea then logs nothing anywhere. So an accepted change
# proves nothing: `change_log_output` asks the running daemon to write ONE line that carries a value only Jen and that daemon know, sent after the change, and puts the
# previous logger back when the line is not in the new file (Q252). The imports of the services it drives are inside the functions: this module stays importable by the
# pure ones (`config_doctor`).

LOG_OUTPUT_PATH = re.compile(r"^/var/log/kea/[A-Za-z0-9._-]+\.log$")
LOG_OUTPUT_MB = (1, 1024)  # "Rotate at (MB)"
LOG_OUTPUT_KEPT = (1, 50)  # "Old files kept"
LOG_OUTPUT_TRIES = 5  # times the daemon is asked for the line and the new file read, one second apart
# lines of the file read each time: the most the Kea host's helper returns (`tail-log`), so a busy server's own lines between the ask and the read do not push the
# asked line out of what Jen reads (Q253: at 60, a server writing about 150 lines a second was put back every time)
LOG_OUTPUT_TAIL = 1000
_MB = 1024 * 1024


def _proof_sleep(seconds: float) -> None:  # a name the tests replace
    import time

    time.sleep(seconds)


def _server_name(server: dict) -> str:
    return server.get("name") or server.get("ssh_host") or f"Server {server.get('id')}"


# One change of ONE server's log output at a time (Q250). A change is three steps - the write, the proof, the put-back - with seconds between them, and each write is its
# own change set: a second save of the same server inside that window took the first one's unproven file for "what was there before" and put THAT back, and investigation
# logging turned on inside it armed the Kea host on the unproven file. So the whole of `change_log_output` from its first read to its last write, and the whole of
# `investigation_logging.turn_on`, hold the server here, and neither WAITS for the other: the second one is refused with `busy_sentence` and has changed nothing. Jen serves
# from one process (`run.py`: gunicorn `--workers 1`), so a set in memory is the whole of it; turning logging OFF, the sweep and the Kea host's own restore never ask.
_OUTPUT_GUARD = threading.Lock()
_OUTPUT_HELD: set = set()  # str(server id) of every server whose log output is being changed, or whose investigation logging is being turned on, right now


def hold_log_output(server: dict) -> bool:
    """Take `server` for one change of its logger (the card's change, or a turn-on of investigation logging). False when it is already held: the caller refuses and changes
    nothing. Never waits. Every True is followed by `release_log_output` in a `finally`."""
    sid = str(server.get("id"))
    with _OUTPUT_GUARD:
        if sid in _OUTPUT_HELD:
            return False
        _OUTPUT_HELD.add(sid)
        return True


def release_log_output(server: dict) -> None:
    with _OUTPUT_GUARD:
        _OUTPUT_HELD.discard(str(server.get("id")))


def busy_sentence(name: str) -> str:
    return f"The logging of {name} is being changed right now (Settings → Kea → Kea logging, or investigation logging being turned on). Nothing was changed; try again in a few seconds."


def no_write_path_sentence(name: str) -> str:
    return (
        f"Jen has no way to change {name}: its write mode is Read-only, or it is File over SSH and no SSH is configured. "
        "Choose how changes reach it in the Write mode card on this page first. Nothing was changed."
    )


def investigation_sentence(name: str) -> str:
    return (
        f"Investigation logging is on for {name} (or its last session is not resolved). Turn it off or resolve it on the Kea Servers page first; "
        "a restore would undo this change."
    )


def no_ssh_sentence(name: str) -> str:
    return f"Jen reads Kea's log over SSH, and {name} has no SSH configured (or no helper). Set that up first; without it a file would be written that Jen cannot read."


def running_logger_config(server: dict, timeout: int = 10) -> tuple[dict | None, str]:
    """What the RUNNING kea-dhcp4 on `server` says its configuration is (`config-get`): `({"Dhcp4": ...}, "")`, or `(None, <reason>)`. Only the Dhcp4 section is kept and
    nothing of the reply is ever logged or printed: it carries the Kea database password."""
    from jen.services import kea as _kea

    reply = _kea.kea_command("config-get", server=server, timeout=timeout)
    if not isinstance(reply, dict) or reply.get("result") != 0:
        text = str((reply or {}).get("text") or "").strip()[:200] if isinstance(reply, dict) else ""
        return None, text or "Kea did not answer"
    arguments = reply.get("arguments")
    section = arguments.get("Dhcp4") if isinstance(arguments, dict) else None
    if not isinstance(section, dict):
        return None, "the answer carries no Dhcp4 configuration"
    return {"Dhcp4": section}, ""


def investigation_blocks_log_output(server: dict, cfg) -> bool:
    """Is investigation logging on for `server`, or its last session unresolved? The running config carries the marker (readable or damaged), Jen's own record has an entry
    for the server (`investigation_logging.blocking_removal`, the reading the settings routes already refuse on), or the Kea host holds an unresolved session
    (`investigation_logging.host_session_refusal`, the predicate a turn-on refuses on). The restore of a session that CREATED the logger entry removes the whole entry."""
    from jen.services import investigation_logging as _inv

    if _edit.logger_marker_present(cfg):
        return True
    if _inv.blocking_removal([server.get("id")]):
        return True
    return bool(server.get("ssh_host") and _inv.host_session_refusal(server))


NOT_THERE = "not-there"  # `_log_tail`'s second value for a file that does not exist on the Kea host


def _log_tail(server: dict, path: str) -> tuple[list | None, str]:
    """The last lines of `path` on the Kea host through the helper's log read: `(lines, "")` for a file that is there (it may be empty), `([], NOT_THERE)` for one that is
    not, or `(None, code)` when the read itself failed (`no-helper`, or the read's own detail)."""
    from jen.services import kea_host as _host

    res = _host.tail_log(server, path, lines=LOG_OUTPUT_TAIL, timeout=20, helper_only=True)
    if res.get("ok"):
        return [str(line) for line in res.get("lines") or []], ""
    if res.get("code") == "missing":
        return [], NOT_THERE
    return None, "no-helper" if res.get("code") == "no-helper" else str(res.get("detail") or res.get("code") or "error")


#: Kea's default line, WHOLE (Q252): `<date> <time> <LEVEL> [kea-dhcp4.<part>/<pid>.<tid>] <message>`, matched from its first character to its last; group 1 is the
#: message. The file output this card writes carries no `pattern`, so every line Kea writes there has this shape
_KEA_LINE = re.compile(
    r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3} +[A-Z]+ +\[kea-dhcp4(?:\.[A-Za-z0-9_.-]+)?/\d+(?:\.[0-9A-Fa-fx]+)?\] (.*)$"
)
PROOF_PREFIX = "jen-log-proof-"  # what every value of the proof starts with: an operator who meets one in Kea's log can look it up (docs/admin-guide.md)


def _proof_value() -> str:
    """One value for one change of one server's log output. Nothing on the Kea host holds it before Jen sends it to the running daemon, so a line that carries it was
    written after the change by the process that received it."""
    import secrets

    return PROOF_PREFIX + secrets.token_hex(16)


def _ask_for_a_line(server: dict, value: str, ask: str) -> bool:
    """Ask the RUNNING kea-dhcp4 on `server` to write ONE line that carries `value`, with the logger it has now; `ask` is one of
    `kea_config_edit.logger_proof_asks`' answers for its configuration. Returns whether the DAEMON answered (Q253, Q256): False for a reply `kea_command` made up for a transport fault (its
    `transport` key), and False for a reply that does not carry `value` - both of kea-dhcp4's own answers below do, and a Control Agent that could not reach the daemon answers HTTP 200 for itself
    ("unable to forward command to the dhcp4 service: ... The server is likely to be offline") without it. So the caller says "kea-dhcp4 did not answer" and never "the file is not writable" of a
    daemon that was not there. Measured on kea-dhcp4 3.0.5 and
    3.2.1 through this very client, over the HTTP control channel (Q252):

    - `ask` "command": a command Kea does not know, named `value`, is answered `result 2` ("'<value>' command not supported.") and Kea writes
      `INFO  [kea-dhcp4.commands/<pid>.<tid>] COMMAND_RECEIVED Received command '<value>'`.
    - `ask` "config-test": a `config-test` of `{"Dhcp4": {<value>: 1}}` is sent. Kea refuses it (`result 1`, "unsupported
      global configuration parameter: <value> ...") and writes `ERROR [kea-dhcp4.dhcp4/<pid>.<tid>] DHCP4_PARSER_FAIL failed to create or run parser for configuration
      element <value>: ...`. The refused `config-test` applies NOTHING: the daemon's configuration digest (`config-hash-get`), its `status-get` answer (the two clocks
      aside) and its whole `config-get` answer were the same before and after it, and the next command was answered.

    At FATAL and NONE the caller has no line to ask for and does not call this. The `transport` key and whether the answer's text carries `value` are all that is
    read, and nothing is raised (`kea_command` never raises; neither answer is one it logs as an error)."""
    from jen.services import kea as _kea

    if ask == "config-test":
        reply = _kea.kea_command("config-test", arguments={"Dhcp4": {value: 1}}, server=server)
    else:
        reply = _kea.kea_command(value, server=server)
    return "transport" not in reply and value in str(reply.get("text") or "")


def _kea_wrote(tail: list, value: str) -> bool:
    """Did the running kea-dhcp4 write the line it was asked for (`_ask_for_a_line`)? True when a line of `tail` is WHOLLY a line of Kea's default shape (`_KEA_LINE`) and
    its message is exactly `COMMAND_RECEIVED Received command '<value>'`, or starts with `DHCP4_PARSER_FAIL ` and contains `value`. Nothing else is a proof (Q252): not a
    line that holds the value outside that shape (an imitation), not a line of the shape without the value (a line Kea wrote before the change, a line of another
    kea-dhcp4: Q249 to Q251 each asked WHO wrote a line, which a file cannot answer). What it does NOT tell apart (Q253, measured on 3.0.5 and 3.2.1): when the
    change keeps the journal beside the file, the asked line is in the journal too, and a program that reads the journal, rewrites that line into Kea's default
    shape and appends it to the file satisfies this; Kea then still logs to the journal. INV-017 states it."""
    if not value:
        return False
    asked = f"COMMAND_RECEIVED Received command '{value}'"
    for line in tail:
        found = _KEA_LINE.fullmatch(line.rstrip("\r\n")) if isinstance(line, str) else None
        if found is None:
            continue
        message = found.group(1)
        if message == asked or (message.startswith("DHCP4_PARSER_FAIL ") and value in message):
            return True
    return False


def _record_read(server: dict, path: str) -> None:
    """A change that stands on a file Jen just read is a successful read of that server's log: say so in the Problems sweep's own record, so Health's row and the
    dashboard's banner follow at once and not at the next sweep (Q251). Never raises (`client_problems.note_read` does its own catching)."""
    from jen.services import client_problems as _problems

    _problems.note_read(server, path)


def _write_path(server: dict) -> str:
    """`"api" | "file" | "off"`: how a change reaches THIS server - the transport the Write mode card prints (`kea_changeset._transport`, the one reading)."""
    from jen.services import kea_changeset as _cs

    return _cs._transport(server, "dhcp4")


def _applies_words(server: dict) -> str:
    """How a change reaches THIS server, for the confirm."""
    return "Kea applies it at once." if _write_path(server) == "api" else "Kea is restarted to apply it."


def log_output_card(server: dict, timeout: int = 3) -> dict:
    """One server's block of the Kea logging card, from what the RUNNING daemon says (never Jen's memory): what it writes to, what Jen reads and where that came from,
    its severity, and the form's starting values. `readable` False (with `reason`) when `config-get` gave nothing: the block then shows no form."""
    name = _server_name(server)
    card = {
        "id": server.get("id"),
        "name": name,
        "readable": False,
        "reason": "",
        "has_ssh": bool(server.get("ssh_host")),
        "can_change": _write_path(server) != "off",
        "no_write_path": no_write_path_sentence(name).replace(" Nothing was changed.", ""),
    }
    cfg, why = running_logger_config(server, timeout=timeout)
    if cfg is None:
        card["reason"] = why
        return card
    described = _edit.describe_logger_output(cfg)
    reads = log_path_for(cfg)
    from_logger = bool(reads) and reads in [host_log_path(p) for p in logger_file_outputs(cfg)]
    choice = described["choice"]
    default = _edit.LOGGER_OUTPUT_FILE_DEFAULT
    size = described["maxsize"] if isinstance(described["maxsize"], int) else default["maxsize"]
    kept = described["maxver"] if isinstance(described["maxver"], int) else default["maxver"]
    replaces = choice == "custom"
    card.update(
        readable=True,
        writes=_edit.logger_output_words(described),
        reads=reads,
        reads_from=("from Kea's logger" if from_logger else "from the Kea Log Path setting") if reads else "",
        severity=_edit.logger_severity_words(cfg),
        investigation=_edit.logger_marker_present(cfg),
        choice=choice,
        checked={"none": "journal", "custom": ""}.get(choice, choice),
        file=described["file"] or default["output"],
        mb=min(LOG_OUTPUT_MB[1], max(LOG_OUTPUT_MB[0], round(size / _MB))),
        kept=min(LOG_OUTPUT_KEPT[1], max(LOG_OUTPUT_KEPT[0], kept)),
        replaces=replaces,
        confirm=f"Change where {name} writes its log? {_applies_words(server)}"
        + (" The outputs it has now are replaced." if replaces else ""),
    )
    return card


def log_path_field_needed(cards: list) -> bool:
    """Q251 - is the SSH card's "Kea log path" a field on this render? It is the fallback for a server whose `kea-dhcp4` logger names no file Jen may read
    (`log_path_for`). False only when there is at least one server Jen reads a log from (SSH configured) and EVERY such server's running daemon answered and names
    its own file: then the setting decides nothing and the page names the Kea logging card instead. `cards` is `log_output_card`'s answers; a daemon that did not
    answer, a logger with no file and an empty list all keep the field."""
    reading = [c for c in cards if c.get("has_ssh")]
    return not reading or not all(c.get("readable") and c.get("reads_from") == "from Kea's logger" for c in reading)


def log6_path_field_needed(servers: list, timeout: int = 3) -> bool:
    """Q284 (FP) - is the SSH card's "kea-dhcp6 log path" a field on this render? It is asked of kea-dhcp6 ITSELF, whatever kea-dhcp4's logger says: until Q284 the
    field was drawn inside the kea-dhcp4 one, so it left the page the moment kea-dhcp4 named its own log file - the state the Doctor leads every operator to - while
    the packaged kea-dhcp6 writes to the journal and Trace, Explain and both guides send the operator to this very field. The rule is `log_path_field_needed`'s:
    False only when there is at least one server Jen reads a log from (SSH configured) and EVERY such server's running kea-dhcp6 answered `config-get` and its
    `kea-dhcp6` logger names a file the Kea host would read (`logger_file_outputs`, `host_log_path`). A kea-dhcp6 that did not answer, one with no file output and an
    empty list all keep the field. The caller asks only with Jen's IPv6 switch on. Nothing of a reply is logged: it carries the Kea database password."""
    from jen.services import kea as _kea

    reading = [s for s in servers if s.get("ssh_host")]
    if not reading:
        return True
    for server in reading:
        reply = _kea.kea_command("config-get", service="dhcp6", server=server, timeout=timeout)
        arguments = reply.get("arguments") if isinstance(reply, dict) and reply.get("result") == 0 else None
        section = arguments.get("Dhcp6") if isinstance(arguments, dict) else None
        if not isinstance(section, dict):
            return True
        if not any(host_log_path(path) for path in logger_file_outputs({"Dhcp6": section}, "dhcp6")):
            return True
    return False


def _result(ok: bool, code: str, level: str, lines: list, **extra) -> dict:
    return {"ok": ok, "code": code, "level": level, "lines": lines, **extra}


def change_log_output(server: dict, choice: str, path: str = "", maxsize: int = 0, maxver: int = 0) -> dict:
    """Make kea-dhcp4 on ONE server write its log to the journal (`journal`), to a file Jen can read (`file`) or to both (`both`) - THE choke point of INV-017: a change of
    Kea's log output to a file is proven by a line the running daemon wrote there because Jen asked it to, after the change, or put back.

    Returns `{"ok", "code", "level", "lines", "old", "new"}`; `ok` only when the change stands. Refused before anything is sent: a choice, path or number outside the form's
    rules, a server Jen has no way to change (`no-write-path`), a server whose logging is being changed right now (`busy`, `hold_log_output`), a daemon whose configuration
    cannot be read, investigation logging on or unresolved (`investigation_blocks_log_output`), a file choice for a server Jen cannot read a log from. The write is one
    change set for that one server (`kea_changeset.apply_change`: its transport, preflight, config history and revert). For a file choice the new file is read through the
    helper BEFORE the change (may Jen read it at all, and was it there), and after it the proof (Q252) is one of:

    - a line Jen can ask for (`kea_config_edit.logger_proof_asks`: severity INFO, DEBUG, WARN or ERROR): the daemon is asked to write a line that carries a one-time
      value (`_proof_value`, `_ask_for_a_line`) and the last `LOG_OUTPUT_TAIL` lines of the file are read, up to `LOG_OUTPUT_TRIES` times one second apart; the
      change stands when a line it asked for is there (`_kea_wrote`). At INFO and DEBUG there are two such lines: the first try asks for the command's alone,
      every later try for both, and either one is the proof (Q255). Nothing else stands then, unless the configuration has logger entries besides `kea-dhcp4`;
    - no line to go by (severity FATAL or NONE; or no asked line arrived and the configuration has other logger entries, which may send or filter every line
      Jen asks for - Jen does not read what they do): a file the logger already named, when the change takes no output away (it stands `unchecked`, and says
      so), or a file that was not there before and is there now (`created`: Kea made it, so Kea may write it).

    Anything else puts the previous logger back through the same change path, and the sentence says what Jen did and read, never what Kea did. From the first read to the
    last write the server is held (`hold_log_output`), so no second change and no turn-on of investigation logging can land between the write and its proof or put-back
    (Q250)."""
    name = _server_name(server)
    if choice not in _edit.LOGGER_OUTPUT_CHOICES:
        return _result(False, "bad-choice", "error", ["Choose where Kea writes its log."])
    wants_file = choice != "journal"
    if wants_file:
        if not (isinstance(path, str) and LOG_OUTPUT_PATH.fullmatch(path) and host_log_path(path)):
            return _result(
                False,
                "bad-path",
                "error",
                ["The file must be a .log file directly in /var/log/kea, for example /var/log/kea/kea-dhcp4.log."],
            )
        if (
            isinstance(maxsize, bool)
            or not isinstance(maxsize, int)
            or not LOG_OUTPUT_MB[0] * _MB <= maxsize <= LOG_OUTPUT_MB[1] * _MB
        ):
            return _result(
                False,
                "bad-size",
                "error",
                [f"Rotate at (MB) is a whole number from {LOG_OUTPUT_MB[0]} to {LOG_OUTPUT_MB[1]}."],
            )
        if (
            isinstance(maxver, bool)
            or not isinstance(maxver, int)
            or not LOG_OUTPUT_KEPT[0] <= maxver <= LOG_OUTPUT_KEPT[1]
        ):
            return _result(
                False,
                "bad-kept",
                "error",
                [f"Old files kept is a whole number from {LOG_OUTPUT_KEPT[0]} to {LOG_OUTPUT_KEPT[1]}."],
            )
    else:
        path, maxsize, maxver = "", 0, 0
    if _write_path(server) == "off":
        return _result(False, "no-write-path", "error", [no_write_path_sentence(name)])
    if not hold_log_output(server):
        return _result(False, "busy", "error", [busy_sentence(name)])
    try:
        return _change_held(server, name, choice, path, maxsize, maxver)
    finally:
        release_log_output(server)


def _forget_reader_paths() -> None:
    """Problems, Trace and Explain keep where each server's log is for `log_tail.PATH_TTL_S`; a change of the output is the moment that answer goes stale (Q250)."""
    from jen.services import log_tail as _log_tail_cache

    _log_tail_cache.clear()


def _change_held(server: dict, name: str, choice: str, path: str, maxsize: int, maxver: int) -> dict:
    """`change_log_output` after its fields were judged, with the server held: every read and write of the change."""
    from jen.services import kea_changeset as _cs

    wants_file = choice != "journal"
    cfg, why = running_logger_config(server)
    if cfg is None:
        return _result(
            False,
            "unreadable",
            "error",
            [f"{name}: Kea's configuration could not be read: {why}. Nothing was changed."],
        )
    if investigation_blocks_log_output(server, cfg):
        return _result(False, "investigation", "error", [investigation_sentence(name)])
    named = path in logger_file_outputs(cfg)  # the logger already names this file: nothing about the file is new
    described_now = _edit.describe_logger_output(cfg)
    had = {o.get("output") for o in described_now["options"] if isinstance(o, dict)} or {"stdout"}
    keeps = {o["output"] for o in _edit.logger_output_options(choice, path, maxsize, maxver)}
    takes_away = bool(
        had - keeps
    )  # an output Kea writes to now is dropped: after the change the file is all that is left of it
    old = _edit.logger_output_words(_edit.describe_logger_output(cfg))
    new = _edit.logger_output_words({"options": _edit.logger_output_options(choice, path, maxsize, maxver)})
    _after, code = _edit.set_logger_output(cfg, choice, path, maxsize, maxver)
    if code == "nochange":
        return _result(False, "nochange", "info", ["Nothing to change."], old=old, new=new)
    unsupported = f"{name}: the loggers of this configuration are not a list Jen can change. Nothing was changed."
    if code != "ok":
        return _result(False, "unsupported", "error", [unsupported])

    was_there = True
    if wants_file:
        if not server.get("ssh_host"):
            return _result(False, "no-ssh", "error", [no_ssh_sentence(name)])
        # the read BEFORE the change says two things only (Q252): may Jen read this file at all, and was it there
        tail, failed = _log_tail(server, path)
        was_there = failed != NOT_THERE
        if tail is None:
            if failed == "no-helper":
                return _result(False, "no-ssh", "error", [no_ssh_sentence(name)])
            return _result(
                False,
                "no-read",
                "error",
                [f"Jen could not read {path} on {name} over SSH ({failed}). Nothing was changed."],
            )

    captured: dict = {}

    def mutate(current):
        captured.setdefault("snapshot", _edit.logger_output_snapshot(current))
        return _edit.set_logger_output(current, choice, path, maxsize, maxver)

    messages = {
        "nochange": "its configuration already has this output",
        "unsupported": "the loggers of this configuration are not a list Jen can change",
        "investigation": investigation_sentence(name),
    }
    result = _cs.apply_change("dhcp4", mutate, f"Kea logging: {new}", servers=[server], code_messages=messages)
    lines = [text for _level, text in result.lines]
    if result.status != "ok":
        if result.status == "nothing" and result.last_code == "nochange":
            return _result(False, "nochange", "info", ["Nothing to change."], old=old, new=new)
        if result.last_code == "investigation":
            return _result(False, "investigation", "error", [investigation_sentence(name)])
        if result.status == "rollback_failed":
            # (Q251) the change set could not undo its own change: the new output may stand in the file or in the daemon, unproven. Nothing more is sent (the change set
            # already tried, and recorded its own incident); the answer says what Kea runs now, and the route writes the audit row INV-017 promises.
            _forget_reader_paths()
            runs, now_sentence = _writes_now(server, name)
            return _result(
                False,
                "change-failed",
                "error",
                lines
                + [
                    f"The change on {name} failed part way and could not be undone, so nothing was proven.{now_sentence} See the Kea Servers page, then choose again."
                ],
                old=old,
                new=new,
                now=runs or NOT_KNOWN,
            )
        return _result(False, "refused", "error", lines or [f"{name}: the change was not applied."], old=old, new=new)
    _forget_reader_paths()
    if not wants_file:
        return _result(True, "ok", "success", lines, old=old, new=new)

    severity = _edit.logger_severity_above_info(cfg)
    asks = _edit.logger_proof_asks(cfg)
    unasked = ""  # why the change is judged without a line: "severity", "entries", or "" when it is not
    if asks:
        # Kea can be asked (Q252): one value for this change, sent again on every try; the proof is a line that carries it, in the file Jen reads. Every line that
        # can be written at this severity is asked for and either one is the proof (Q255): a logger entry of its own may send or filter one of them, and Jen holds
        # no model of such entries. The first try asks for the first line alone, so a server with no such entry gets no ERROR line in its log
        value = _proof_value()
        answered = False
        reads = []  # (Q256) what each read returned: "" a file that was read, NOT_THERE, or the read's own failure
        for attempt in range(LOG_OUTPUT_TRIES):
            for ask in asks[:1] if attempt == 0 else asks:
                answered = _ask_for_a_line(server, value, ask) or answered
            tail, _state = _log_tail(server, path)
            reads.append(_state)
            if tail and _kea_wrote(tail, value):
                _record_read(server, path)
                return _result(
                    True, "ok", "success", lines + [f"Kea is writing to {path} on {name}."], old=old, new=new
                )
            if attempt < LOG_OUTPUT_TRIES - 1:
                _proof_sleep(1)
        if not answered:
            cause = (
                f"Jen asked kea-dhcp4 on {name} to write a line to {path} and kea-dhcp4 did not answer on any of {LOG_OUTPUT_TRIES} tries, so nothing could "
                "be proven. See the Kea Servers page."
            )
        elif all(state not in ("", NOT_THERE) for state in reads):
            # (Q256) no read returned a file or its absence: Jen read no line, so it does not say that a line was not found
            cause = (
                f"Jen asked kea-dhcp4 on {name} to write a line to {path} and could not read that file over SSH on any of {LOG_OUTPUT_TRIES} tries "
                f"({reads[-1]}), so nothing could be proven. See the Kea Servers page."
            )
        elif not _edit.logger_has_other_entries(cfg):
            if all(state == NOT_THERE for state in reads):
                # (Q256) every read found no file: there were no lines to look in
                cause = (
                    f"Jen asked kea-dhcp4 on {name} to write a line to {path} and the file was not there on any of {LOG_OUTPUT_TRIES} reads: kea-dhcp4 did "
                    "not create it. Check that the account kea-dhcp4 runs as may write that directory."
                )
            else:
                # (Q253) what Jen did and read, then the two things that leave the line out of what it read: a file Kea cannot write, and more lines than Jen reads
                cause = (
                    f"Jen asked kea-dhcp4 on {name} to write a line to {path} and did not find that line in the last {LOG_OUTPUT_TAIL} lines of the file, on any "
                    f"of {LOG_OUTPUT_TRIES} reads. Check that the file is writable by the account kea-dhcp4 runs as, and that nothing moved or replaced it "
                    "meanwhile. A server that logs more lines than that between the ask and the read gives the same result."
                )
        else:
            # (Q255) no line arrived and the configuration has logger entries besides `kea-dhcp4`: one of them may send or filter every line Jen asked for
            # (measured: an entry for each of the two loggers, with outputs or a severity of its own). Jen does not read what those entries do; the change
            # is judged as where no line can be asked for
            unasked = "entries"
    else:
        unasked = "severity"
    if unasked:
        # No line to go by: at FATAL and NONE no command makes Kea write one, and (Q255) with other logger entries in the configuration no line Jen asked for
        # arrived. Two things stand: a file the logger already NAMED while the change takes no output away (Kea writes everywhere it wrote before; the answer
        # says what was not checked), and a file that was not there and now is (Kea made it). A file that was already there proves nothing, whatever it holds
        # (Q252: a line of Kea's shape in it can be anyone's) - measured: Kea accepts a file it may not write and then logs nowhere - so a change that takes
        # an output away onto such a file is put back, also when Kea really writes it. The cause names the ways on.
        if unasked == "severity":
            why = f"Its severity is {severity}"
            noted = f"severity {severity}"
            no_line = "so there is no line Jen can ask kea-dhcp4 to write"
            unseen = "so it wrote no line Jen could check"
            unwritten = "so it has written no line yet; " + (
                "the file stays empty until the severity is changed."
                if severity == "NONE"
                else "the file fills when Kea next logs at that level."
            )
            way_on = ", or set the severity to ERROR or lower first"
        else:
            why = f"Its configuration has logger entries besides kea-dhcp4, and no line Jen asked for was found in the last {LOG_OUTPUT_TAIL} lines of the file"
            noted = "other logger entries"
            no_line = "so Jen has no line to go by"
            unseen = "so nothing Jen read shows that kea-dhcp4 writes it"
            unwritten = "so the file Kea made is the proof; it fills as Kea logs."
            way_on = ""
        tail, state = _log_tail(server, path)
        is_there = tail is not None and state != NOT_THERE
        if named and not takes_away:
            if is_there:  # (Q253) a read of the log is recorded only when this read found the file
                _record_read(server, path)
            return _result(
                True,
                "unchecked",
                "warning",
                lines
                + [
                    f"Kea accepted the change on {name}. {why}, {unseen}; "
                    f"{path} is a file its logger already named, and this change takes no output away."
                    # (Q256) the one fact Jen read: the file was not there, or could not be read, a moment ago
                    + (
                        ""
                        if is_there
                        else f" Jen did not find {path} when it read it just now."
                        if state == NOT_THERE
                        else f" Jen could not read {path} just now."
                    )
                ],
                old=old,
                new=new,
                note=f" (not checked: {noted})",
            )
        if not was_there and is_there:
            _record_read(server, path)
            return _result(
                True,
                "created",
                "success",
                lines + [f"Kea created {path} on {name}. {why}, {unwritten}"],
                old=old,
                new=new,
                note=f" (proven by the file Kea created: {noted})",
            )
        if was_there:
            cause = (
                f"{why}, {no_line}, and {path} was already there, so Jen could not tell whether "
                f"kea-dhcp4 may write it. Choose a file name that does not exist yet (Kea creates it, and that is the proof){way_on}."
            )
        else:
            cause = (
                f"{why}, {no_line}, and {path} was not created, so Jen could not tell whether "
                "kea-dhcp4 may write there."
            )

    def put_back(current):
        return _edit.restore_logger_output(current, captured["snapshot"])

    undone = _cs.apply_change("dhcp4", put_back, "Kea logging put back", servers=[server], code_messages=messages)
    _forget_reader_paths()
    unproven = f"Kea accepted the change on {name} but Jen could not prove that it writes to {path}"
    if undone.status == "ok":
        return _result(
            False,
            "put-back",
            "error",
            [f"{unproven}, so the previous logging was put back. {cause}"],
            old=old,
            new=new,
        )
    if undone.status == "nothing":
        # (Q253) the put-back found the previous logging already in the configuration: say that, and not that Jen put it back
        return _result(
            False,
            "put-back",
            "error",
            [f"{unproven}. The previous logging was already in place when Jen went to put it back. {cause}"],
            old=old,
            new=new,
            already=True,  # (Q256) the audit row does not say "put back" of a put-back that wrote nothing
        )
    runs, now_sentence = _writes_now(server, name)
    return _result(
        False,
        "put-back-failed",
        "error",
        [
            f"{unproven}, and putting the previous logging back failed"
            + (": " + " ".join(_as_sentence(text) for _level, text in undone.lines) if undone.lines else ".")
            + f"{now_sentence} {cause} Then choose again."
        ],
        old=old,
        new=new,
        now=runs or NOT_KNOWN,
    )


def _as_sentence(text: str) -> str:
    """A line of the change set, ended as a sentence, so the next sentence does not run into it (Q253: "... at http://192.0.2.1:8004 Jen could not ask ...")."""
    text = str(text).rstrip()
    return text if not text or text[-1] in ".!?" else text + "."


NOT_KNOWN = (
    "not known (kea-dhcp4 did not answer)"  # the `now` of a result whose daemon could not be asked what it writes to
)


def _writes_now(server: dict, name: str) -> tuple[str, str]:
    """What the running daemon says it writes to after a change that could not be undone or put back: `(words, " <name> now writes its log to <words>.")`. When the
    daemon does not answer (it may be stopped), `("", " Jen could not ask <name> what it writes to now: kea-dhcp4 did not answer.")`: the sentence does not say what a
    daemon writes to when it was not asked (Q252)."""
    now_cfg, _why = running_logger_config(server)
    if now_cfg is None:
        return "", f" Jen could not ask {name} what it writes to now: kea-dhcp4 did not answer."
    runs = _edit.logger_output_words(_edit.describe_logger_output(now_cfg))
    return runs, f" {name} now writes its log to {runs}."

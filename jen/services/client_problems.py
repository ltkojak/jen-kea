"""
jen/services/client_problems.py
────────────────────────────────
v5.68.0-beta.5 (Q140) — the Problems inbox: "which clients had DHCP trouble lately?", answered without anyone starting from a MAC.

A scheduler job (every five minutes, jen.services.scheduler) does two things:

  * for every SSH-configured Kea server it tails kea-dhcp4's log through `kea_host.tail_log` (the helper's bounded `tail-log`, the
    last 1000 lines) and reads the problem lines with `kea_log_trace.problem_events` - nak, decline, drop, subnet-selection-failed,
    ddns-failed. Only lines NEWER than the last one counted for that server are added (a watermark in the settings table), so the
    same line read by two sweeps is one event. The DEBUG-only ids appear only while the server logs at DEBUG (Q138's investigation
    logging); at Kea's default INFO the NAK Kea sends is still there, as a DHCP4_PACKET_SEND line.
  * from the lease database, with no log at all: `declined-lease` (a lease4 row in state 1 that has not expired - Kea clears the
    declining client's hardware address, so this row is about an ADDRESS) and `reservation-held` (a reservation whose fixed address
    is leased to a different hardware address - Explain's "held" verdict, fleet-wide in one query over hosts x lease4). These are
    STATES, not events: a row's count stays 1 and it resolves at the first sweep that no longer finds it.

One row per (server, kind, client, address) in `client_problems` (migration 30). A row whose kind has not recurred for 24 hours is
marked resolved and leaves the inbox; resolved rows are kept 30 days. A sweep that cannot read a server records nothing for it
(Health Center's server rows already say why); log rotation between sweeps loses nothing already counted, but a server that writes
more than the tail's 1000 lines between two sweeps drops the oldest of them - the inbox is a lead, not a ledger.

The alert: when one client has had the same kind of trouble at least `[alerts] client_problem_threshold` times (3 by default) within
the last hour, the `client_problems` alert fires - once per client and kind per 24 hours, whatever the count, so a chattering client is
one alert and not sixty. The alert carries the subnet id so a channel scoped to subnets filters it; one with NO subnet (a client Jen
could not place) fails closed for a scoped channel (jen.services.alerts.SCOPED_ALERT_TYPES).

A row's `subnet_id` is where the event itself says: the subnet its ADDRESS is in, else the subnet Kea selected for the very transaction
(DEBUG logging only), else none - NEVER where the client is now, which would show a NAK from subnet B to a user of subnet A once
the client moved there. A row with no subnet is, like every unattributed row, for callers who may see every subnet
(docs/ARCHITECTURE.md §2). The newest event of a row decides its subnet.

TIME (v5.68.0-beta.9, Q144). `first_seen` / `last_seen` are the events' OWN timestamps, not the sweep's clock, so a first sweep that
reads a six-hour-old tail records six-hour-old problems. Kea writes its log in the HOST's local time; the sweep converts it to UTC with
an offset it measures from the lease database (the newest allocation lines of the tail against the lease rows' `expire`, to the nearest
quarter hour), remembers per server, and assumes zero for a server that has shown it nothing yet - the Problems page says which. The
alert window is judged against NOW, never against the newest line, and the first sweep on a server sets its watermark and records what
it reads but never alerts: a backlog is not news. The watermark stays in the log's own clock.
(Q286, JL, JM) A host whose clock is ahead writes lines later than Jen's clock allows (`future_limit`): those within AHEAD_BAND_S are counted, never move
the watermark, and are remembered by identity until the watermark passes them or they leave the tail, so each is counted once; a first read that holds
nothing dated before the limit writes a mark that hides nothing, so the next read is not a first one.
(Q288, LY, MC) A host whose clock or zone steps BACK (every autumn, or its zone set to UTC) writes lines EARLIER than the watermark. The watermark is kept
with the offset it was written under (`client_problems_seen:<id>`, `seen6`: the mark, the offset, and the identities of the events still in the tail that
have been counted), and when the offset measured now is lower, the mark moves back by the difference before it is compared: the lines written since the step
are counted, and the ones counted before it, which now stand above the mark, are told by their identity. No watermark is written past `future_limit`
of a MEASURED offset (while the offset is only assumed, past Jen's clock and the tolerance), and a stored watermark that is past it and was written before the
offset was ever measured is read as none: a line forged far ahead hides nothing. A host whose offset Jen has never measured cannot be told to have
stepped back.

DELIVERED vs ATTEMPTED. `alerted_at` is set only when a channel actually took the alert; `alert_attempted_at` (migration 31) records
every try, and a failing alert is retried once per 30 minutes until it lands.

ONE TRANSACTION, THEN THE SEND (v5.69.0-beta.3, Q172). A server's events, the qualification decisions, `alert_attempted_at` of every key that is due and the
watermark are ONE transaction, committed BEFORE any network I/O. The send follows; only a DELIVERED alert writes again (`alerted_at`, the qualification cleared). So a
database failure after the send is "attempted, outcome unknown": the attempt and the watermark are already on disk, the same lines are never counted twice, and the
alert is retried no sooner than the 30-minute rule says - never a second alert at once and never a count of the same lines again. TIME: the sweep's `now` is in whole
seconds (the columns are DATETIME(0)).

IPv6 (Q283, D18; migration 47). While IPv6 is on (`kea6.is_ipv6_enabled()`), and only then, each server gets a SECOND pass over kea-dhcp6's own log
(`log_tail.path_for(server, service="dhcp6")`, `kea_log_trace6.problem_events6`) and the lease half reads declined IPv6 leases and reservations by DUID whose
address or prefix a different DUID holds, through the door's IPv6 readers. A DHCPv6 client is its DUID (D21), never a MAC: such a row has `mac` '' and `duid` the
DUID as lowercase hex ('' for a row about an address alone); a DHCPv4 row has `duid` NULL, which is how the two families are told apart everywhere - in the
unique key (`duid_key`), in every statement of the sweep (`(duid IS NOT NULL) = %s`) and in what a reader may see (`scope_clause`). A row's `subnet_id` is an
IPv6 subnet id for a DHCPv6 row (a numbering of its own), so a reader's IPv4 subnets never admit it: it is shown to an account that may see that IPv6 subnet
(`access.accessible_subnet6_map`, the rule of Q280). The kea-dhcp6 pass has its own watermark (`client_problems_wm6:<id>`), converts times with the offset the
host's kea-dhcp4 log was measured at (one host, one clock; zero until then) and records nothing in the per-server read status Health shows, which stays
kea-dhcp4's: a kea-dhcp6 that logs to stdout (the packaged configuration) is not a missed read. With IPv6 off none of this runs and no DHCPv6 row is shown.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from datetime import datetime, timedelta, timezone

import pymysql

from jen import extensions
from jen.services import kea_host as _host
from jen.services import kea_log_trace as _klt
from jen.services import kea_log_trace6 as _klt6
from jen.services import kea_store as __store
from jen.services import log_tail as _log_tail
from jen.services.text import is_whole

logger = logging.getLogger(__name__)

LOG_KINDS = _klt.LOG_PROBLEM_KINDS
DB_KINDS = ("declined-lease", "reservation-held")
ALL_KINDS = LOG_KINDS + DB_KINDS
DB_SERVER_ID = 0  # the two database kinds belong to no one server's log
#: (Q283) the kinds kea-dhcp6's log gives a client, and the ones among them that kea-dhcp4 has no row for ("refused": DHCPv6 has no NAK)
LOG_KINDS6 = _klt6.LOG_PROBLEM_KINDS6
KINDS6_ONLY = tuple(k for k in LOG_KINDS6 if k not in LOG_KINDS)

KIND_LABELS = {
    "nak": "NAK",
    "refused": "Request refused",
    "decline": "Declined an address",
    "drop": "Packet dropped",
    "subnet-selection-failed": "No subnet matched",
    "ddns-failed": "DNS update failed",
    "declined-lease": "Declined lease",
    "reservation-held": "Reservation held by another client",
}
KIND_HELP = {
    "nak": "Kea answered the client's request with a DHCPNAK - it asked for an address it may not have.",
    "refused": "kea-dhcp6 gave the client no address or prefix. DHCPv6 has no NAK: a refusal is a failed allocation or a status code in the answer.",
    "decline": "The client told Kea the address it was offered is already in use (DHCPDECLINE).",
    "drop": "Kea dropped the client's packet (DEBUG logging only).",
    "subnet-selection-failed": "Kea could not choose a subnet for the client's packet (DEBUG logging only).",
    "ddns-failed": "Kea could not hand the client's DNS update to kea-dhcp-ddns.",
    "declined-lease": "A lease Kea is holding out of service because a client declined it. Kea clears the client's hardware address, so this is about the address.",
    "reservation-held": "The client has a reservation for an address that is leased to a different client right now.",
}

TAIL_LINES = 1000
TAIL_TIMEOUT_S = 20
THRESHOLD_WINDOW = timedelta(hours=1)
ALERT_EVERY = timedelta(hours=24)
ALERT_RETRY_EVERY = timedelta(minutes=30)  # a failing alert is tried again this often, not every sweep
QUALIFICATION_KEEP = timedelta(
    hours=24
)  # an undelivered alert's persisted qualification is dropped after this (v5.68.0-beta.13, Q148)
CLOCK_STEP_S = 900  # a host's timezone offset is a multiple of a quarter hour
RESOLVE_AFTER = timedelta(hours=24)
KEEP_FOR = timedelta(days=30)
MAX_CLOCK_LEASES = 20  # lease rows read per sweep to learn a host's clock offset
MAX_DB_ROWS = 500
#: v5.68.0-beta.21 (Q156): at most this many NEW (kind, client, address, subnet) keys are recorded per server per sweep. A group is keyed by all four, so
#: a thousand-line tail of NAKs from spoofed MACs and requested addresses added up to a thousand rows every five minutes, kept for 30 days;
#: `MAX_DB_ROWS` bounds only the two lease-database kinds. Keys that already exist always update; the newest new ones are kept and the rest are COUNTED
#: (`summary["dropped_keys"]`, logged once per sweep, shown by the Problems sweep Health row).
MAX_NEW_KEYS_PER_SWEEP = 200

_lock = threading.Lock()
#: (Q284, T2) A line dated later than Jen's own clock (UTC) by more than this is from the future: it is left out, counted, and never becomes a watermark
FUTURE_TOLERANCE_S = 300
#: ...and while a host's clock offset is only ASSUMED (zero), by more than this on top: the largest zone east of UTC is fourteen hours, and a host there whose
#: offset is not measured yet writes honest lines that far ahead of UTC
MAX_ZONE_S = 14 * 3600
#: (Q285, HG) A line dated later than `future_limit` and no later than this much beyond the MEASURED limit is a host whose clock is ahead, or whose zone
#: stepped (spring) before the offset was measured again: a real event, counted with its time clamped to now. Later than that is no clock: left out and
#: counted, as before.
#: (Q286, JL and JM) There is ONE watermark per log, and a line of this band never moves it (one line dated ahead must not hide the honest ones after it).
#: A band line is remembered instead by its identity (`event_identity`, `client_problems_ahead:<id>`, `ahead6`), so that it is counted once whichever side
#: of `future_limit` it is met on: the sweep drops an identity once the watermark has passed its time or the line has left the tail.
AHEAD_BAND_S = MAX_ZONE_S + 3600
#: (Q285, HH) an offset no time zone has (UTC-12 .. UTC+14) is not a measurement: two forged allocation lines once set it to minus 61 days
MIN_OFFSET_S, MAX_OFFSET_S = -12 * 3600, 14 * 3600
#: (Q286, JM) the watermark of a log whose first read held nothing dated before `future_limit` (a host that is ahead): it hides nothing and ends the
#: "first read", which never alerts
NOTHING_BEFORE = datetime(1970, 1, 1)
#: (Q257) how long `note_read` waits for a running sweep before it writes its read anyway
NOTE_READ_WAIT_S = 20


def _now() -> datetime:
    """Naive UTC, in WHOLE SECONDS, the way every datetime column of this table is stored (DATETIME(0)). A `now` with microseconds compared against a column that has
    none is later than what was just written to it: the two database kinds were resolved in the very sweep that recorded them (v5.69.0-beta.3, Q172)."""
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


# ── Pure ─────────────────────────────────────────────────────────────────────────────────────────────────────────────


def kinds(ipv6: bool) -> tuple:
    """The kinds a reader is offered: kea-dhcp4's and the lease database's, and kea-dhcp6's own while IPv6 is on."""
    return ALL_KINDS + KINDS6_ONLY if ipv6 else ALL_KINDS


def _ipv6_on() -> bool:
    from jen.services import kea6

    return bool(kea6.is_ipv6_enabled())


def threshold() -> int:
    try:
        return max(1, int(extensions.CLIENT_PROBLEM_THRESHOLD))
    except (TypeError, ValueError):
        return 3


def collect(
    events: list[dict],
    watermark: datetime | None,
    window: timedelta = THRESHOLD_WINDOW,
    now: datetime | None = None,
    subnet_of=None,
    client_of=None,
    not_after: datetime | None = None,
    mark_until: datetime | None = None,
    counted: dict | None = None,
    taken: list | None = None,
):
    """Pure: what a sweep adds from one server's `problem_events`. Returns `(groups, recent, new_watermark)`. The client of an event is its `mac`;
    `client_of(event)` names it otherwise (Q283: the kea-dhcp6 pass passes the event's DUID, and "mac" below then reads "DUID"):

      groups  {(kind, mac, ip, subnet_id): {"new": events newer than the watermark, "first_ts", "last_ts", "detail", "subnet_id"}}  - only
              groups with something new; the timestamps are the events' OWN (`uts`, UTC, when the sweep converted them; else `ts`). The
              subnet is part of the key (v5.68.0-beta.14, Q149): it is part of a stored row's identity, so events in different subnets are
              different groups even when the client and the address (often none) are the same, and a row never changes subnet
      recent  {(kind, mac, subnet_id): events within `window` of `now`}  - the count the alert threshold is judged on, per client AND
              subnet (None is a key of its own: "no attributable subnet"), across every address the client asked for in that subnet,
              and including lines an earlier sweep already counted. The page shows a user only the rows in subnets they may see, so
              the count an alert reports for them must be made of those rows alone (v5.68.0-beta.13, Q148: it used to be
              per client across every subnet, so two NAKs in a hidden subnet plus one in the caller's read as three). `subnet_of(event)`
              says where an event happened (the sweep passes `event_subnet`); the default is the event's own `subnet_id`.
              `now=None` anchors the window at the newest event instead (the pure tests); the sweep always passes the real now
      new_watermark  the newest LOG timestamp seen (never moves backwards): the watermark is in the log's own clock, `ts`

    The watermark makes the same line, read by two sweeps, one event. A line with exactly the watermark's timestamp counts as
    already seen: the log's resolution is a millisecond and a sweep reads a finished file.

    (Q284, T2) `not_after` (the log's own clock, `future_limit`) bounds both: an event dated later is no event here - not counted, not grouped,
    never the watermark - and a watermark handed in that is later is read as none. One line dated 2999 used to end the inbox for that log for good.

    (Q286, JL) `mark_until`: an event dated later is counted and never moves the watermark (a clock that is ahead). `counted` is `{event_identity: n}`,
    the events already counted that the watermark does not cover: that many of each identity are not counted again (they are still in `recent`), and
    they never move the watermark either, not even once `mark_until` has passed them: a line that was ahead would carry the mark to the edge of the bound,
    and the honest lines a corrected clock writes next would fall behind it.

    (Q288) `taken`, a list the caller gives, receives the events this call counts (the ones in `groups`)."""
    if not_after is not None:
        events = [e for e in events if e["ts"] <= not_after]
        if watermark is not None and watermark > not_after:
            watermark = None
    if not events:
        return {}, {}, watermark
    skip = dict(counted or {})
    newest = None

    def when(e):
        return e.get("uts", e["ts"])

    anchor = now if now is not None else max(when(e) for e in events)
    where = subnet_of or (lambda event: event.get("subnet_id"))
    who = client_of or (lambda event: event["mac"])
    groups: dict = {}
    recent: dict = {}
    for e in events:
        if when(e) >= anchor - window:
            key = (e["kind"], who(e), where(e))
            recent[key] = recent.get(key, 0) + 1
        if watermark is not None and e["ts"] <= watermark:
            continue
        if skip and skip.get(event_identity(e)):
            for identity in event_identities(e):
                if skip.get(identity):
                    skip[identity] -= 1
            continue
        if taken is not None:
            taken.append(e)
        if (mark_until is None or e["ts"] <= mark_until) and (newest is None or e["ts"] > newest):
            newest = e["ts"]
        subnet = where(e)
        g = groups.setdefault(
            (e["kind"], who(e), e["ip"], subnet),
            {"new": 0, "first_ts": when(e), "last_ts": when(e), "detail": e["detail"], "subnet_id": subnet},
        )
        g["new"] += 1
        g["first_ts"] = min(g["first_ts"], when(e))
        if when(e) >= g["last_ts"]:
            g["last_ts"], g["detail"] = when(e), e["detail"]
    new_watermark = newest if newest is not None and (watermark is None or newest > watermark) else watermark
    return groups, recent, new_watermark


def future_limit(now: datetime, offset_s: float, assumed: bool = False) -> datetime:
    """Pure (Q284, T2): the latest time, in a Kea host's LOG clock, that a line can honestly carry at `now` (Jen's clock, UTC): now, plus the host's
    offset, plus FUTURE_TOLERANCE_S for two clocks that disagree a little - and plus MAX_ZONE_S while the offset is only assumed, since a host east
    of UTC that has not been measured yet is not a host in the future."""
    return now + timedelta(seconds=offset_s + FUTURE_TOLERANCE_S + (MAX_ZONE_S if assumed else 0))


def ahead_limit(now: datetime, offset_s: float) -> datetime:
    """Pure (Q285, HG): the latest time a line can carry and still be a clock that is ahead (see AHEAD_BAND_S). Never earlier than `future_limit`."""
    return now + timedelta(seconds=offset_s + FUTURE_TOLERANCE_S + AHEAD_BAND_S)


def event_identity(event: dict, ts: datetime | None = None) -> str:
    """Pure (Q286, JL): what makes two readings of one log line the same event: its own time, kind, client and transaction (the address and the subnet may
    be filled in by a later line of the same packet; an event with no transaction is told apart by its address too). `ts` asks for the identity the event
    would have if it began at another of its lines (`event_identities`)."""
    who = event.get("duid") if event.get("duid") is not None else event.get("mac")
    tid = event.get("tid") or ""
    parts = ((ts or event["ts"]).isoformat(), event["kind"], who or "", tid, "" if tid else event.get("ip") or "")
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


def event_identities(event: dict) -> list[str]:
    """Pure (Q288, MC): the identity of an event and, for one the parser merged from several lines (`also`, the later lines' times), the identity it has
    when its first lines have left the tail and it begins at a later one. The first is the event's own."""
    out = [event_identity(event)]
    for ts in event.get("also") or ():
        if ts != event["ts"]:
            other = event_identity(event, ts)
            if other not in out:
                out.append(other)
    return out


def identity_counts(events: list[dict]) -> dict:
    """Pure (Q286): `{identity: how many of `events` have it}` - two identical lines are two events, as they were under the watermark alone. (Q288, MC)
    An event of several lines is counted under each of their identities."""
    out: dict = {}
    for event in events:
        for key in event_identities(event):
            out[key] = out.get(key, 0) + 1
    return out


def shift_events(events: list[dict], offset_s: float, now: datetime) -> list[dict]:
    """Pure: each event gains `uts`, its log timestamp converted to UTC (`ts` minus the host's clock offset, never later than `now`:
    a timestamp from the future is a clock the offset has not caught up with, not an event that has not happened yet)."""
    delta = timedelta(seconds=offset_s)
    return [{**e, "uts": min(e["ts"] - delta, now)} for e in events]


def clock_offset(allocs: list[dict], expiries: dict) -> float | None:
    """Pure: the Kea host's log-clock offset from UTC, in seconds, to the nearest quarter hour - or None when the evidence does not
    settle it. `allocs` are `kea_log_trace.allocations()` ({ts, ip, seconds}, log order); `expiries` maps an address to the lease row's
    `expire` as a naive UTC datetime. A lease allocated at log time T for N seconds expires at T + N in UTC, so `T - (expire - N)` IS the
    offset - as long as the row was not renewed after the tail ended, which is why only the NEWEST allocation of each address counts and
    why one measurement alone is trusted only when it lands within 90 s of a quarter hour; two that agree are enough."""
    newest: dict = {}
    for a in allocs:
        newest[a["ip"]] = a
    steps: dict[float, int] = {}
    singles: list[tuple[float, float]] = []
    for ip, a in newest.items():
        expire = expiries.get(ip)
        if expire is None:
            continue
        d = (a["ts"] - (expire - timedelta(seconds=a["seconds"]))).total_seconds()
        step = float(round(d / CLOCK_STEP_S) * CLOCK_STEP_S)
        steps[step] = steps.get(step, 0) + 1
        singles.append((step, abs(d - step)))
    if not steps:
        return None
    best, count = max(steps.items(), key=lambda kv: (kv[1], -abs(kv[0])))
    if not MIN_OFFSET_S <= best <= MAX_OFFSET_S:
        return None  # (Q285, HH) no zone: the evidence is not a clock
    if count >= 2:
        return best
    return best if len(singles) == 1 and singles[0][1] <= 90 else None


def describe_offset(offset_s: float | None, source: str) -> str:
    """Pure: "UTC-5 (from the lease records)" / "assumed UTC" for the page's hover."""
    if offset_s is None or (source == "assumed" and not offset_s):
        return "assumed UTC (no lease records to measure it against yet)"
    sign = "+" if offset_s >= 0 else "-"
    minutes = int(abs(offset_s) // 60)
    hhmm = f"{minutes // 60}" + (f":{minutes % 60:02d}" if minutes % 60 else "")
    return f"UTC{sign}{hhmm} (from the lease records)"


def should_alert(recent: int, alerted_at: datetime | None, now: datetime, limit: int | None = None) -> bool:
    """Pure: the threshold is reached in the window, and this (client, kind) has not alerted in the last 24 hours."""
    if recent < (limit if limit is not None else threshold()):
        return False
    return alerted_at is None or (now - alerted_at) >= ALERT_EVERY


def from_declined(rows: list[dict]) -> list[dict]:
    """Pure: `lease4` rows in state 1 -> problem entries. The hardware address is usually empty (Kea clears it on a decline), in
    which case the entry is about the address alone."""
    out = []
    for r in rows:
        ip = (r.get("ip") or "").strip()
        if not ip:
            continue
        out.append(
            {
                "kind": "declined-lease",
                "mac": _klt.norm_mac(r.get("mac_hex") or ""),
                "ip": ip,
                "subnet_id": r.get("subnet_id") or None,
                "detail": f"{ip} was declined by a client and Kea is holding it out of service",
            }
        )
    return out


def from_held(rows: list[dict]) -> list[dict]:
    """Pure: reservation x lease rows -> problem entries, about the client the reservation is FOR (the one being kept out)."""
    out = []
    for r in rows:
        mac = _klt.norm_mac(r.get("res_mac_hex") or "")
        ip = (r.get("ip") or "").strip()
        if not mac or not ip:
            continue
        holder = _klt.norm_mac(r.get("holder_hex") or "")
        out.append(
            {
                "kind": "reservation-held",
                "mac": mac,
                "ip": ip,
                "subnet_id": r.get("subnet_id") or None,
                "detail": f"its reserved {ip} is leased to {holder or 'a different client'}",
            }
        )
    return out


def _spelled6(address: str) -> str:
    """Pure (Q286, KM): the text a DHCPv6 row keeps of an address or `address/length` (`kea_log_trace6.canon6`); what is neither is left as it is."""
    return _klt6.norm_addr(address) or address


def from_declined6(rows: list[dict], now: datetime) -> list[dict]:
    """Pure (Q283): IPv6 lease rows of the door (`kea_store/lease6.py`) -> problem entries for the ones in state 1 that have not ended. Kea clears the
    declining client, so the entry is about the ADDRESS alone: its `duid` is ''."""
    out = []
    for r in rows:
        ip = _spelled6((r.get("address") or "").strip())
        if r.get("state") != 1 or not ip:
            continue
        if r.get("expire") is not None and r["expire"] <= now:
            continue
        out.append(
            {
                "kind": "declined-lease",
                "duid": "",
                "ip": ip,
                "subnet_id": r.get("subnet_id") or None,
                "detail": f"{ip} was declined by a client and Kea is holding it out of service",
            }
        )
    return out


def from_held6(reservations: list[dict], leases: list[dict]) -> list[dict]:
    """Pure (Q283): IPv6 reservation rows (`kea_store/host6.py`) and IPv6 lease rows -> problem entries, about the client a reservation by DUID is FOR
    when an address or a prefix it names is currently leased to a different DUID. A reservation by another identifier is not judged (its client's DUID
    is not known from the reservation). The subnet is the lease's own when the reservation is global (subnet 0)."""
    current = {(r.get("lease_type") == 2, r.get("address")): r for r in leases if not r.get("expired")}
    out = []
    for h in reservations:
        duid = (h.get("identifier_hex") or "").lower()
        if h.get("id_name") != "duid" or not duid:
            continue
        for entry in h.get("reservations") or []:
            is_prefix = entry.get("type") == 2
            lease = current.get((is_prefix, entry.get("address")))
            holder = (lease.get("duid_hex") or "").lower() if lease else ""
            if lease is None or holder == duid:
                continue
            ip = _spelled6(
                entry["address"] + (f"/{entry['prefix_len']}" if is_prefix and entry.get("prefix_len") else "")
            )
            out.append(
                {
                    "kind": "reservation-held",
                    "duid": duid,
                    "ip": ip,
                    "subnet_id": h.get("subnet_id") or lease.get("subnet_id") or None,
                    "detail": f"its reserved {ip} is leased to {('DUID ' + holder) if holder else 'a different client'}",
                }
            )
    return out


def client_who(mac: str, duid, ip: str) -> str:
    """Pure: what `/client?q=` is given for a row: the MAC, else `duid:<hex>` (the spelling `client_subject.detect_kind` takes for any DUID), else the address."""
    return mac or (f"duid:{duid}" if duid else "") or ip or ""


def group_by_client(rows: list[dict]) -> list[dict]:
    """Pure: open problem rows (newest `last_seen` first) -> one entry per client, newest first:
    {who, mac, duid, family, ip, kinds: [{kind, label, count, server_id, ip, detail, last_seen}], total, last_seen, first_seen, server_ids}.
    A client is its MAC; a row with no MAC (a declined lease) is its address. (Q283) A DHCPv6 client is its DUID (`who` is `duid:<hex>`), and a DHCPv6
    row with no DUID is its address; `family` is "v6" for a row whose `duid` is not NULL."""
    clients: dict[str, dict] = {}
    for r in rows:
        who = client_who(r.get("mac") or "", r.get("duid"), r.get("ip") or "")
        if not who:
            continue
        c = clients.setdefault(
            who,
            {
                "who": who,
                "mac": r.get("mac") or "",
                "duid": r.get("duid") or "",
                "family": "v6" if r.get("duid") is not None else "v4",
                "ip": r.get("ip") or "",
                "kinds": [],
                "total": 0,
                "last_seen": r["last_seen"],
                "first_seen": r["first_seen"],
                "server_ids": [],
            },
        )
        c["kinds"].append(
            {
                "kind": r["kind"],
                "label": KIND_LABELS.get(r["kind"], r["kind"]),
                "count": r["count"],
                "server_id": r["server_id"],
                "ip": r.get("ip") or "",
                "detail": r.get("detail") or "",
                "last_seen": r["last_seen"],
                "earlier": r.get("current_generation") is not None and r.get("generation", 0) < r["current_generation"],
                "resolved_at": r.get("resolved_at"),
            }
        )
        c["total"] += r["count"]
        c["last_seen"] = max(c["last_seen"], r["last_seen"])
        c["first_seen"] = min(c["first_seen"], r["first_seen"])
        if r["server_id"] not in c["server_ids"]:
            c["server_ids"].append(r["server_id"])
        if not c["ip"] and r.get("ip"):
            c["ip"] = r["ip"]
    for c in clients.values():
        # a server counts as "earlier host" for this client only when EVERY row it has here is of an earlier generation
        c["earlier_server_ids"] = [
            sid for sid in c["server_ids"] if all(k["earlier"] for k in c["kinds"] if k["server_id"] == sid)
        ]
        # when the earlier host's rows were closed (the replacement), for the label "earlier host · resolved <time>" (Q179, T4): the latest close among that server's rows here
        c["earlier_resolved"] = {
            sid: max((k["resolved_at"] for k in c["kinds"] if k["server_id"] == sid and k["resolved_at"]), default=None)
            for sid in c["earlier_server_ids"]
        }
    return sorted(clients.values(), key=lambda c: c["last_seen"], reverse=True)


def server_name(server_id) -> str:
    if server_id == DB_SERVER_ID:
        return "lease database"
    for s in extensions.KEA_SERVERS or []:
        if s.get("id") == server_id:
            return s.get("name") or s.get("ssh_host") or f"Server {server_id}"
    return f"Server {server_id}"


# ── Impure: the settings-table watermark and the two databases ─────────────────────────────────────────────────────────────


def _wm_key(server_id, v6: bool = False) -> str:
    """(Q283) kea-dhcp6's log has a watermark of its own: it is another file with another newest line."""
    return f"client_problems_wm{'6' if v6 else ''}:{server_id}"


def _wm_get(server_id, v6: bool = False, key: str | None = None) -> datetime | None:
    from jen.models import db as __db

    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute("SELECT setting_value FROM settings WHERE setting_key=%s", (key or _wm_key(server_id, v6),))
        row = cur.fetchone()
    if not row or not row.get("setting_value"):
        return None
    try:
        return datetime.fromisoformat(str(row["setting_value"]))
    except ValueError:
        return None


def _wm_set_on(cur, server_id, value: datetime, v6: bool = False) -> None:
    """The watermark, written on the CALLER's cursor so it is part of the caller's transaction (the sweep's, Q172)."""
    cur.execute(
        "INSERT INTO settings (setting_key, setting_value) VALUES (%s, %s) ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)",
        (_wm_key(server_id, v6), value.isoformat()),
    )


def _ahead_key(server_id, v6: bool = False) -> str:
    """(Q286, JL) the identities of the lines of a clock that is ahead that were counted and the watermark does not cover, `identity:count,...`."""
    return f"client_problems_ahead{'6' if v6 else ''}:{server_id}"


def _old_ahead_key(server_id, v6: bool = False) -> str:
    """The mark beta.4 kept for those lines; read once, to count none of them again, then removed."""
    return f"client_problems_wma{'6' if v6 else ''}:{server_id}"


def _ahead_get(server_id, v6: bool = False) -> dict:
    from jen.models import db as __db

    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute("SELECT setting_value FROM settings WHERE setting_key=%s", (_ahead_key(server_id, v6),))
        row = cur.fetchone()
    out: dict = {}
    for item in str((row or {}).get("setting_value") or "").split(","):
        identity, _, count = item.partition(":")
        if identity and is_whole(count):
            out[identity] = int(count)
    return out


def _seen_key(server_id, v6: bool = False) -> str:
    """(Q288, LY) the watermark as this release wrote it, the offset it was written under and the identities counted: `mark|offset|identity:count,...`."""
    return f"client_problems_seen{'6' if v6 else ''}:{server_id}"


def _seen_text(mark: datetime, offset_s: float | None, counts: dict) -> str:
    """Pure (Q288, LY). `offset_s` None is an offset that was only assumed."""
    offset = "" if offset_s is None else str(offset_s)
    return f"{mark.isoformat()}|{offset}|" + ",".join(f"{identity}:{n}" for identity, n in counts.items())


def _seen_parse(text) -> tuple[datetime, float | None, dict] | None:
    """Pure (Q288, LY): the record `_seen_text` writes, or None for anything else (an older release wrote no such key)."""
    parts = str(text or "").split("|")
    if len(parts) != 3:
        return None
    try:
        mark = datetime.fromisoformat(parts[0])
        offset = float(parts[1]) if parts[1] else None
    except ValueError:
        return None
    counts: dict = {}
    for item in parts[2].split(","):
        identity, _, count = item.partition(":")
        if identity and is_whole(count):
            counts[identity] = int(count)
    return mark, offset, counts


def _seen_get(server_id, v6: bool = False) -> tuple[datetime, float | None, dict] | None:
    from jen.models import db as __db

    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute("SELECT setting_value FROM settings WHERE setting_key=%s", (_seen_key(server_id, v6),))
        row = cur.fetchone()
    return _seen_parse((row or {}).get("setting_value"))


def _offset_known(server_id, v6: bool = False) -> bool:
    """(Q288, MC) Has an offset of this server's log ever been measured? kea-dhcp6's own, or kea-dhcp4's of the same host, stands for its."""
    if _clock_get(server_id) is not None:
        return True
    return v6 and _clock_get(server_id, f"client_problems_clock6:{server_id}") is not None


def _wm_set(server_id, value: datetime) -> None:
    from jen.models import db as __db

    with __db.jen_db() as db, db.cursor() as cur:
        _wm_set_on(cur, server_id, value)


# ── The sweep's own record of whether it is reading each server (v5.68.0-beta.17, Q152) ──────────────────────────────────────
# A server whose log could not be read added a line to the sweep's summary, which the scheduler logged and nobody reads: the inbox
# stayed quiet because it was blind, indistinguishable from a quiet network. The sweep now keeps, per SSH-configured server, the time
# of its last successful read, the text of its last error and the number of reads missed in a row, and the time the sweep last ran -
# all in the settings table beside the watermark - and the Health Center's "Problems inbox sweep" row reads them (never SSH).

SWEEP_INTERVAL_S = 300  # scheduler.py runs the sweep every five minutes
MISS_LIMIT = 6  # six misses in a row = thirty minutes without reading a server's log: the Health row goes red
_SWEPT_KEY = "client_problems_swept"
_DROPPED_KEY = "client_problems_dropped"


def _cap_new_keys(
    cur, server_id, groups: dict, limit: int = MAX_NEW_KEYS_PER_SWEEP, generation: int = 0, v6: bool = False
) -> tuple[dict, int]:
    """(groups to record, number of NEW groups dropped). A group whose (kind, mac, ip, subnet) already has a row for this server is never dropped; of
    the new ones the `limit` with the newest `last_ts` are kept. (Q283) `v6`: the groups are kea-dhcp6's, their client a DUID, looked up among the DHCPv6 rows."""
    # the empty MAC is a key like any other (a NAK with no client address): it was left out of the lookup, so every such group read as NEW each sweep (v5.69.0-beta.5, Q174)
    macs = sorted({key[1] or "" for key in groups})
    existing = set()
    for i in range(0, len(macs), 500):
        chunk = macs[i : i + 500]
        marks = ",".join(["%s"] * len(chunk))
        cur.execute(
            "SELECT kind, mac, duid_key, ip, scope_key FROM client_problems WHERE server_id=%s AND generation=%s AND (duid IS NOT NULL) = %s "  # nosec B608 - %s placeholders only
            f"AND {'duid_key' if v6 else 'mac'} IN ({marks})",
            (server_id, generation, int(v6), *chunk),
        )
        existing |= {
            (r["kind"], (r["duid_key"] if v6 else r["mac"]) or "", r["ip"], r["scope_key"]) for r in cur.fetchall()
        }
    new = [k for k in groups if (k[0], k[1] or "", k[2], -1 if k[3] is None else k[3]) not in existing]
    if len(new) <= limit:
        return groups, 0
    new.sort(key=lambda k: groups[k]["last_ts"], reverse=True)
    dropped = set(new[limit:])
    return {k: g for k, g in groups.items() if k not in dropped}, len(dropped)


_SERVER_KEY_PREFIXES = (
    "client_problems_wm:",
    "client_problems_wma:",  # (Q285) beta.4's mark of the lines of a clock that is ahead: removed with the server, converted by the sweep
    "client_problems_wma6:",
    "client_problems_ahead:",  # (Q286, JL) the counted lines of a clock that is ahead, kea-dhcp4's log
    "client_problems_ahead6:",  # ...and kea-dhcp6's
    "client_problems_seen:",  # (Q288, LY) the mark, its offset and the counted identities, kea-dhcp4's log
    "client_problems_seen6:",  # ...and kea-dhcp6's
    "client_problems_wm6:",  # (Q283) kea-dhcp6's log: removed with a removed server, and started afresh with a replaced host, as the rest
    "client_problems_read:",
    "client_problems_err:",
    "client_problems_miss:",
    "client_problems_clock:",
    "client_problems_clock6:",  # (Q284, T4) the offset measured from kea-dhcp6's own log and leases
    "client_problems_clock6_assumed:",  # ...and the mark that kea-dhcp6's problems were dated with no measured offset at all
    "client_problems_future:",  # (Q284, T2) lines dated in the future that the last sweep left out, kea-dhcp4's log
    "client_problems_future6:",  # ...and kea-dhcp6's
    "client_problems_path:",
    "client_problems_gen:",
    "client_problems_ident:",
)


def forget_subnet4(cur, subnet_id: int) -> None:
    """(Q288, LL) The DHCPv4 rows of a deleted IPv4 `subnet_id`, on the caller's cursor: every server's and every generation's, open or closed, so
    that a new subnet with this id shows none of them. A DHCPv6 row (it has a DUID) carries an IPv6 subnet id and is left alone. The one caller is
    `access.forget_subnet4_rows`."""
    cur.execute("DELETE FROM client_problems WHERE subnet_id=%s AND duid IS NULL", (subnet_id,))


def _clear_orphan_server_keys() -> int:
    """Delete the per-server settings keys (watermark, last read, last error, misses, clock offset) of a server id that is no longer in `KEA_SERVERS`
    (v5.68.0-beta.21, Q156): a removed server left them behind for ever, loaded on every settings reload. v5.68.0-beta.22 (Q157): the guard that
    cleared nothing for an EMPTY server list is gone - `KEA_SERVERS` is the last APPLIED config, so empty means the last server was removed; the
    gate is whether a config has been applied at all (`extensions.cfg`). Never raises."""
    from jen.models import db as __db

    if getattr(extensions, "cfg", None) is None:
        return 0
    live = {str(srv.get("id")) for srv in extensions.KEA_SERVERS or []}
    removed = 0
    gone_ids: set[int] = set()
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            for prefix in _SERVER_KEY_PREFIXES:
                cur.execute("SELECT setting_key FROM settings WHERE setting_key LIKE %s", (prefix + "%",))
                stale = [
                    r["setting_key"]
                    for r in cur.fetchall()
                    if r["setting_key"].startswith(prefix) and r["setting_key"][len(prefix) :] not in live
                ]
                for key in stale:
                    cur.execute("DELETE FROM settings WHERE setting_key=%s", (key,))
                    tail = key[len(prefix) :]
                    if is_whole(tail) and int(tail) != DB_SERVER_ID:
                        gone_ids.add(int(tail))
                removed += len(stale)
            # (Q178, PROBLEMS-IDENTITY-002) The generation counter went with the rest, and a server number can be given to a NEW server later (a save assigns the next free one):
            # that server would start at generation 0 beside the removed one's still-open rows and inherit their alert state and counts. So the removed servers' open rows are
            # closed here - a resolved row is revived by an upsert with a fresh count and no alert history, which is what a new server needs.
            for gone in sorted(gone_ids):
                cur.execute(
                    "UPDATE client_problems SET resolved_at=%s, qualified_at=NULL, qualified_count=NULL, alert_attempted_at=NULL "
                    "WHERE server_id=%s AND resolved_at IS NULL",
                    (_now(), gone),
                )
        if removed:
            from jen.models.user import _invalidate_settings_cache

            _invalidate_settings_cache()
            logger.info(f"client_problems: cleared {removed} setting key(s) of servers that are no longer configured")
    except Exception as e:
        logger.error(f"client_problems: orphan key cleanup failed: {type(e).__name__}: {e}")
    return removed


def _note_dropped(now: datetime, dropped: int) -> None:
    """Record how many new keys the LAST sweep refused (0 clears it). Never raises."""
    from jen.models import db as __db

    try:
        with __db.jen_db() as db, db.cursor() as cur:
            cur.execute(
                "INSERT INTO settings (setting_key, setting_value) VALUES (%s, %s) "
                "ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)",
                (_DROPPED_KEY, str(int(dropped))),
            )
    except Exception as e:
        logger.error(f"client_problems: could not record the dropped-key count: {type(e).__name__}: {e}")


# Kept across a reset: the identity it compares against, and the generation counter it increments
_KEPT_ACROSS_A_RESET = ("client_problems_gen:", "client_problems_ident:")


def _generation(server_id) -> int:
    """The current generation of one server's Problems rows (`client_problems_gen:<id>`; 0 when absent, always 0 for the lease-database kinds). A replaced Kea host is a
    new generation (v5.69.0-beta.9, Q178, PROBLEMS-IDENTITY-002)."""
    if server_id == DB_SERVER_ID:
        return 0
    from jen.models import db as __db

    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute("SELECT setting_value FROM settings WHERE setting_key=%s", (f"client_problems_gen:{server_id}",))
        row = cur.fetchone()
    try:
        return int(row["setting_value"]) if row and row.get("setting_value") not in (None, "") else 0
    except (TypeError, ValueError):
        return 0


def _reset_if_endpoint_changed(server: dict, now: datetime | None = None) -> bool:
    """Persisted progress belongs to the endpoint that produced it (v5.69.0-beta.8, Q177, PROBLEMS-IDENTITY-001). The watermark, last read, last error, misses, clock offset and
    log path are keyed by server id; a host replaced under the same id inherited a watermark that could be LATER than its own log, and the sweep then ignored every event the new
    host wrote. The sweep records the server's identity (host, user, config path - never its display name) under `client_problems_ident:<id>`; when the stored one exists and
    differs, every progress key of that id is deleted in one transaction, the new identity is written, and the sweep starts the server afresh (first-sweep baseline, fresh clock
    offset). A first sight of a server only records its identity. Returns True when progress was reset.

    v5.69.0-beta.9 (Q178, PROBLEMS-IDENTITY-002): the rows are a GENERATION too. In the same transaction the server's generation counter is incremented and every open row of the
    older generations is CLOSED - resolved, with its pending qualification and failed-attempt marker cleared - so the old host's `alerted_at` can neither suppress the new host's
    first alert on the same client, nor its failed delivery be retried as the new host's, nor its open row absorb the new host's counts (the unique key carries the generation).
    The closed rows stay as history, and the inbox says "(earlier host)" beside them."""
    from jen.models import db as __db

    now = now or _now()
    sid = server.get("id")
    ident = json.dumps(list(_log_tail.identity(server)))
    key = f"client_problems_ident:{sid}"
    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute("SELECT setting_value FROM settings WHERE setting_key=%s", (key,))
        row = cur.fetchone()
        stored = row.get("setting_value") if row else None
        if stored == ident:
            return False
        reset = stored is not None
        if reset:
            for prefix in _SERVER_KEY_PREFIXES:
                if prefix not in _KEPT_ACROSS_A_RESET:
                    cur.execute("DELETE FROM settings WHERE setting_key=%s", (f"{prefix}{sid}",))
            cur.execute(
                "INSERT INTO settings (setting_key, setting_value) VALUES (%s, '1') "
                "ON DUPLICATE KEY UPDATE setting_value=CAST(setting_value AS UNSIGNED)+1",
                (f"client_problems_gen:{sid}",),
            )
            cur.execute("SELECT setting_value FROM settings WHERE setting_key=%s", (f"client_problems_gen:{sid}",))
            new_generation = int(cur.fetchone()["setting_value"])
            cur.execute(
                "UPDATE client_problems SET resolved_at=%s, qualified_at=NULL, qualified_count=NULL, alert_attempted_at=NULL "
                "WHERE server_id=%s AND generation < %s AND resolved_at IS NULL",
                (now, sid, new_generation),
            )
            logger.info(
                f"client_problems: server {sid} now answers at {ident} (was {stored}); its sweep progress starts afresh"
            )
        cur.execute(
            "INSERT INTO settings (setting_key, setting_value) VALUES (%s, %s) ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)",
            (key, ident),
        )
    if reset:
        from jen.models.user import _invalidate_settings_cache

        _invalidate_settings_cache()
    return reset


def _note_server(server_id, ok: bool, error: str, now: datetime, path: str | None = None) -> None:
    """Record one read attempt. `path` (v5.69.0-beta.6, Q175) is the log file it tried ("" when there was none to try; None leaves the last one), kept beside the error so the
    Health row can say WHICH file was missing. Never raises: bookkeeping must not break the sweep it describes."""
    from jen.models import db as __db

    try:
        with __db.jen_db() as db, db.cursor() as cur:
            upsert = (
                "INSERT INTO settings (setting_key, setting_value) VALUES (%s, %s) "
                "ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)"
            )
            if path is not None:
                cur.execute(upsert, (f"client_problems_path:{server_id}", path[:255]))
            if ok:
                cur.execute(upsert, (f"client_problems_read:{server_id}", now.isoformat()))
                cur.execute(upsert, (f"client_problems_err:{server_id}", ""))
                cur.execute(upsert, (f"client_problems_miss:{server_id}", "0"))
            else:
                cur.execute(upsert, (f"client_problems_err:{server_id}", (error or "error")[:200]))
                cur.execute(
                    "INSERT INTO settings (setting_key, setting_value) VALUES (%s, '1') "
                    "ON DUPLICATE KEY UPDATE setting_value=CAST(setting_value AS UNSIGNED)+1",
                    (f"client_problems_miss:{server_id}",),
                )
    except Exception as e:
        logger.error(f"client_problems: could not record the read of server {server_id}: {type(e).__name__}: {e}")


def note_read(server: dict, path: str) -> None:
    """Q251 - a successful read of `server`'s log at `path` that the sweep did not make: the Kea logging card's proof (`kea_log_trace.change_log_output`) has just read
    that file through the same helper op the sweep uses. Recorded exactly as a sweep's own good read (the time, no error, no misses, the path), so Health's "Problems
    inbox sweep" row and the dashboard's banner stop saying the log is missing at once and not at the next sweep. Only the read is recorded: the watermark, the events
    and the alerts stay the sweep's. A server with no SSH has no row to correct. Never raises (`_note_server`).
    (Q257) Written under the sweep's lock: a sweep that chose the OLD path before the change wrote its failure for that path after this read, and the row said the
    log was missing until the next sweep. It waits for a running sweep at most `NOTE_READ_WAIT_S` and then writes anyway, so a slow host never holds the card."""
    if server.get("ssh_host") and server.get("id") is not None:
        held = _lock.acquire(timeout=NOTE_READ_WAIT_S)
        try:
            _note_server(server.get("id"), True, "", _now().replace(microsecond=0), path)
        finally:
            if held:
                _lock.release()


def _note_swept(now: datetime) -> None:
    from jen.models import db as __db

    try:
        with __db.jen_db() as db, db.cursor() as cur:
            cur.execute(
                "INSERT INTO settings (setting_key, setting_value) VALUES (%s, %s) "
                "ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)",
                (_SWEPT_KEY, now.isoformat()),
            )
    except Exception as e:
        logger.error(f"client_problems: could not record the sweep time: {type(e).__name__}: {e}")


def read_status(servers: list[dict] | None = None) -> dict:
    """What the sweep has recorded: {"swept_at": datetime | None, "servers": [{"id", "name", "last_read": datetime | None,
    "last_error": str, "last_path": str, "misses": int}]} for every SSH-configured server (or the given list). Reads the settings table directly (the
    cached reader could be 30 s behind). The Health Center's row is built from this."""
    from jen.models import db as __db

    if servers is None:
        servers = [s for s in extensions.KEA_SERVERS or [] if s.get("ssh_host")]
    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute("SELECT setting_key, setting_value FROM settings WHERE setting_key LIKE %s", ("client_problems_%",))
        values = {r["setting_key"]: r["setting_value"] for r in cur.fetchall()}

    def when(raw):
        try:
            return datetime.fromisoformat(str(raw)) if raw else None
        except ValueError:
            return None

    out = []
    for s in servers:
        sid = s.get("id")
        try:
            misses = int(values.get(f"client_problems_miss:{sid}") or 0)
        except ValueError:
            misses = 0
        out.append(
            {
                "id": sid,
                "name": s.get("name") or s.get("ssh_host") or f"Server {sid}",
                "last_read": when(values.get(f"client_problems_read:{sid}")),
                "last_error": values.get(f"client_problems_err:{sid}") or "",
                "last_path": values.get(f"client_problems_path:{sid}") or "",
                "misses": misses,
                # (Q284, T4) kea-dhcp6's problems of this server were dated with no measured clock offset (read as UTC)
                "clock6_assumed": bool(values.get(f"client_problems_clock6_assumed:{sid}")),
            }
        )
    try:
        dropped = int(values.get(_DROPPED_KEY) or 0)
    except ValueError:
        dropped = 0
    return {"swept_at": when(values.get(_SWEPT_KEY)), "servers": out, "dropped": dropped}


def _declined_rows() -> list[dict]:
    from jen.services import kea_store

    # every subnet: the sweep is background work for the whole install; a reader of `client_problems` is restricted where it reads
    return kea_store.declined_leases(MAX_DB_ROWS, scope=kea_store.Scope.ALL)


def _held_rows() -> list[dict]:

    with __store.statements(beside_leases=True) as db, db.cursor() as cur:
        return __store.held_rows_on(cur, MAX_DB_ROWS)


def event_subnet(ip: str, selected: int | None) -> int | None:
    """Where a problem EVENT happened, by the event's own evidence only: the subnet its address is in, else the subnet Kea selected for
    the very transaction (DEBUG logging), else None. Never where the client is now (v5.68.0-beta.9, Q144): a NAK from subnet B must not
    follow the client into subnet A."""
    from jen.services import client_subject as _cs

    if ip:
        sid = _cs.subnet_for_ip(ip)
        if sid is not None:
            return sid
    return selected if selected is not None else None


def event_subnet6(ip: str, selected: int | None) -> int | None:
    """(Q283) `event_subnet` for a DHCPv6 event: the IPv6 subnet (of the unfiltered map) whose prefix holds its address or delegated prefix - the longest
    where two do - else the subnet kea-dhcp6 selected for the very packet, else None. An IPv6 subnet id, a numbering of its own."""
    import ipaddress

    if ip:
        try:
            addr = ipaddress.IPv6Network(str(ip).strip(), strict=False).network_address
        except ValueError:
            addr = None
        best = None
        for sid, info in (extensions.SUBNET6_MAP or {}).items() if addr is not None else ():
            try:
                net = ipaddress.IPv6Network((info or {}).get("cidr") or "", strict=False)
            except ValueError:
                continue
            if addr in net and (best is None or net.prefixlen > best[0]):
                best = (net.prefixlen, int(sid))
        if best is not None:
            return best[1]
    return selected if selected is not None else None


def _all_leases6(cache: dict | None = None) -> list[dict]:
    """Every IPv6 lease, in any state, through the door - read once a sweep when `cache` is the sweep's own dict (the clock measurement of each server and
    the two lease kinds ask the same question). A read that is refused raises and is not remembered."""
    from jen.services import kea_store

    if cache is not None and "rows" in cache:
        return cache["rows"]
    # every subnet: the sweep is background work for the whole install; a reader of `client_problems` is restricted where it reads
    rows = kea_store.lease6_page(kea_store.Lease6Query(show_expired=True), scope=kea_store.Scope.ALL).rows
    if cache is not None:
        cache["rows"] = rows
    return rows


def _state6(now: datetime, cache: dict | None = None) -> tuple[list[dict], tuple]:
    """(Q283) The two lease-database kinds for IPv6, through the door: (entries, the kinds whose evidence was READ). One read of every IPv6 lease, in any
    state, answers both. A lease read that is refused raises (nothing is opened or resolved); reservations that could not be read leave
    held-by-another as it was, as for IPv4 (Q270, BS22)."""
    from jen.services import kea_store

    leases = _all_leases6(cache)
    entries = from_declined6(leases, now)[:MAX_DB_ROWS]
    read = ["declined-lease"]
    try:
        reservations = kea_store.reservations6(scope=kea_store.Scope.ALL, complete=True).rows
    except kea_store.StoreUnavailable as e:
        logger.warning(
            f"client_problems: IPv6 reservations could not be read, so held-by-another is left as it was: {e.sentence}"
        )
    else:
        entries += from_held6(list(reservations), leases)[:MAX_DB_ROWS]
        read.append("reservation-held")
    return entries, tuple(read)


def _lease_expiries(ips: list[str]) -> dict:
    """{ip: lease row's `expire` as naive UTC} for up to MAX_CLOCK_LEASES addresses (the clock-offset measurement)."""
    import ipaddress

    from jen.services import kea_store

    wanted = []
    for ip in ips[:MAX_CLOCK_LEASES]:
        try:
            wanted.append(int(ipaddress.IPv4Address(ip)))
        except ValueError:
            continue
    if not wanted:
        return {}
    # every subnet: a clock measurement of the sweep, from addresses Kea's own log named; no row of it is shown
    return {
        r["ip"]: datetime.fromtimestamp(float(r["ts"]), timezone.utc).replace(tzinfo=None)
        for r in kea_store.lease_expiries(tuple(wanted), scope=kea_store.Scope.ALL)
        if r.get("ts") is not None
    }


def _clock_key(server_id) -> str:
    return f"client_problems_clock:{server_id}"


def _clock_get(server_id, key: str | None = None) -> float | None:
    from jen.models import db as __db

    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute("SELECT setting_value FROM settings WHERE setting_key=%s", (key or _clock_key(server_id),))
        row = cur.fetchone()
    try:
        return float(row["setting_value"]) if row and row.get("setting_value") not in (None, "") else None
    except ValueError:
        return None


def _clock_set(server_id, value: float, key: str | None = None) -> None:
    from jen.models import db as __db

    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute(
            "INSERT INTO settings (setting_key, setting_value) VALUES (%s, %s) "
            "ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)",
            (key or _clock_key(server_id), str(value)),
        )


def server_clock(server_id, lines: list[str]) -> tuple[float, str]:
    """(offset in seconds, source) for one server this sweep: measured from the lease records when the tail settles it (and then
    remembered), else the last measurement, else zero - "assumed". Never raises: a failed measurement is zero or the last good one."""
    from jen.services import kea_log_trace as _k

    stored = None
    try:
        stored = _clock_get(server_id)
        allocs = _k.allocations(lines)[-200:]
        ips = list(dict.fromkeys(a["ip"] for a in reversed(allocs)))[:MAX_CLOCK_LEASES]
        measured = clock_offset(allocs, _lease_expiries(ips)) if ips else None
    except Exception as e:
        logger.warning(f"client_problems: could not measure the clock of server {server_id}: {type(e).__name__}")
        measured = None
    if measured is not None:
        if measured != stored:
            try:
                _clock_set(server_id, measured)
            except Exception as e:
                logger.warning(
                    f"client_problems: could not remember the clock of server {server_id}: {type(e).__name__}"
                )
        return measured, "measured"
    if stored is not None:
        return stored, "measured"
    return 0.0, "assumed"


def _lease6_expiries(ips: list[str], cache: dict | None = None) -> dict:
    """(Q284, T4) {address: the IPv6 lease's `expire` as naive UTC} for up to MAX_CLOCK_LEASES addresses or prefixes kea-dhcp6's log named (a prefix by its
    address): the clock-offset measurement of kea-dhcp6's own log. Every subnet: no row of it is shown."""
    import ipaddress

    wanted = set()
    for ip in ips[:MAX_CLOCK_LEASES]:
        try:
            wanted.add(_klt6.canon6(ipaddress.IPv6Address(ip)))
        except ValueError:
            continue
    if not wanted:
        return {}
    out = {}
    for r in _all_leases6(cache):
        try:
            address = _klt6.canon6(ipaddress.IPv6Address((r.get("address") or "").strip()))
        except ValueError:
            continue
        if address in wanted and isinstance(r.get("expire"), datetime):
            out[address] = r["expire"].replace(tzinfo=None)
    return out


def server_clock6(server_id, lines: list[str], cache: dict | None = None) -> tuple[float, str]:
    """(Q284, T4) (offset in seconds, source) for the kea-dhcp6 log of one server this sweep. In order: measured from kea-dhcp6's OWN evidence - the leases its
    log shows being given against the IPv6 leases' `expire`, the way `server_clock` measures kea-dhcp4's - and then remembered ("measured"); else the last
    such measurement ("measured"); else the offset measured from kea-dhcp4's log of the same server, one host having one clock ("dhcp4"); else zero
    ("assumed"). Never raises. Before this an IPv6-only server, or one whose kea-dhcp4 logs to stdout, stayed at zero for good: west of UTC its
    problems were dated hours old and their alerts were never sent."""
    from jen.services import kea_log_trace6 as _k6

    key = f"client_problems_clock6:{server_id}"
    stored = None
    measured = None
    try:
        stored = _clock_get(server_id, key)
        allocs = _k6.allocations6(lines)[-200:]
        ips = list(dict.fromkeys(a["ip"] for a in reversed(allocs)))[:MAX_CLOCK_LEASES]
        measured = clock_offset(allocs, _lease6_expiries(ips, cache)) if ips else None
    except Exception as e:
        logger.warning(
            f"client_problems: could not measure the kea-dhcp6 clock of server {server_id}: {type(e).__name__}"
        )
    if measured is not None:
        if measured != stored:
            try:
                _clock_set(server_id, measured, key)
            except Exception as e:
                logger.warning(
                    f"client_problems: could not remember the kea-dhcp6 clock of server {server_id}: {type(e).__name__}"
                )
        return measured, "measured"
    if stored is not None:
        return stored, "measured"
    try:
        from_dhcp4 = _clock_get(server_id)
    except Exception:
        from_dhcp4 = None
    if from_dhcp4 is not None:
        return from_dhcp4, "dhcp4"
    return 0.0, "assumed"


#: (Q284, T4) what Health and the Problems page say of a server whose kea-dhcp6 problems were dated with no measured clock
CLOCK6_ASSUMED = (
    "the clock of its kea-dhcp6 log is not measured yet (no lease in that log matched an IPv6 lease, and kea-dhcp4's log gave no offset), so "
    "kea-dhcp6's times are read as UTC: on a Kea host that is not on UTC a DHCPv6 problem is dated hours off, and west of UTC its alert is not sent, "
    "until kea-dhcp6 logs a lease it gives"
)


def _mark_set_on(cur, key: str, value: str) -> None:
    """A per-server mark of the sweep on the CALLER's cursor: written when it says something, deleted when it does not (no row is the usual state)."""
    if value:
        cur.execute(
            "INSERT INTO settings (setting_key, setting_value) VALUES (%s, %s) ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)",
            (key, value),
        )
    else:
        cur.execute("DELETE FROM settings WHERE setting_key=%s", (key,))


def future_notes() -> list[dict]:
    """(Q284, T2) For the Problems page: [{name, daemon, count}] for each server log whose LAST sweep left out lines dated in the future. Reads the settings
    table directly; a server that is no longer configured is not named.

    (Q285, HB, IA) The mark is written by the sweep alone, so a mark the sweep no longer visits would be shown for good: kea-dhcp6's with
    IPv6 switched off, and either daemon's on a server that has no SSH any more. Neither is shown."""
    from jen.models import db as __db

    try:
        v6_on = _ipv6_on()
    except Exception:
        v6_on = False
    names = {
        str(s.get("id")): s.get("name") or s.get("ssh_host") or f"Server {s.get('id')}"
        for s in extensions.KEA_SERVERS or []
        if s.get("ssh_host")
    }
    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute(
            "SELECT setting_key, setting_value FROM settings WHERE setting_key LIKE %s ORDER BY setting_key",
            ("client_problems_future%",),
        )
        rows = cur.fetchall()
    out = []
    for r in rows:
        head, _, sid = r["setting_key"].partition(":")
        if head not in ("client_problems_future", "client_problems_future6") or sid not in names:
            continue
        if head.endswith("6") and not v6_on:
            continue
        try:
            count = int(r["setting_value"] or 0)
        except ValueError:
            continue
        if count > 0:
            out.append(
                {"name": names[sid], "daemon": "kea-dhcp6" if head.endswith("6") else "kea-dhcp4", "count": count}
            )
    # (Q285) by server, kea-dhcp4 before kea-dhcp6: `ORDER BY setting_key` puts `future6:1` before or after `future:1` by the table's collation
    out.sort(key=lambda note: (note["name"], note["daemon"]))
    return out


def clock_notes() -> list[dict]:
    """For the Problems page's hover: [{name, text}] per SSH server - what offset its log times were converted with. (Q284, T4) While IPv6 is on, a
    server whose kea-dhcp6 log has an offset of its own, or none from anywhere, has a second entry that says so."""
    out = []
    try:
        v6_on = _ipv6_on()
    except Exception:
        v6_on = False
    for s in extensions.KEA_SERVERS or []:
        if not s.get("ssh_host"):
            continue
        try:
            stored = _clock_get(s.get("id"))
        except Exception:
            stored = None
        name = s.get("name") or s.get("ssh_host")
        out.append({"name": name, "text": describe_offset(stored, "measured" if stored is not None else "assumed")})
        if not v6_on:
            continue
        try:
            stored6 = _clock_get(s.get("id"), f"client_problems_clock6:{s.get('id')}")
            assumed6 = _clock_get(s.get("id"), f"client_problems_clock6_assumed:{s.get('id')}")
        except Exception:
            continue
        if stored6 is not None:
            out.append({"name": f"{name} (kea-dhcp6)", "text": describe_offset(stored6, "measured")})
        elif assumed6:
            out.append({"name": f"{name} (kea-dhcp6)", "text": describe_offset(None, "assumed")})
    return out


# The first read of a server that has no watermark - a first sight, or a server started afresh after its endpoint changed (PROBLEMS-IDENTITY-001) - sees the same recent lines
# the rows already count; the baseline upsert never adds to an unresolved row, so a harmless edit to a server's SSH settings does not double every count
_UPSERT_LOG_BASELINE = None  # (built below, from _UPSERT_LOG)

# (Q283) `duid` is NULL for a DHCPv4 row and the DUID ('' for an address alone) for a DHCPv6 one; `duid_key` = COALESCE(duid, '') is the unique key's part
_UPSERT_LOG = (
    "INSERT INTO client_problems (server_id, generation, kind, mac, duid, duid_key, ip, subnet_id, scope_key, first_seen, last_seen, `count`, detail) "
    "VALUES (%s, %s, %s, %s, %s, COALESCE(%s, ''), %s, %s, COALESCE(%s, -1), %s, %s, %s, %s) "
    "ON DUPLICATE KEY UPDATE "
    "`count` = IF(resolved_at IS NULL, `count` + VALUES(`count`), VALUES(`count`)), "
    "first_seen = IF(resolved_at IS NULL, first_seen, VALUES(first_seen)), "
    "alerted_at = IF(resolved_at IS NULL, alerted_at, NULL), "
    "alert_attempted_at = IF(resolved_at IS NULL, alert_attempted_at, NULL), "
    "qualified_at = IF(resolved_at IS NULL, qualified_at, NULL), "
    "qualified_count = IF(resolved_at IS NULL, qualified_count, NULL), "
    "detail = VALUES(detail), last_seen = GREATEST(last_seen, VALUES(last_seen)), resolved_at = NULL"
)  # resolved_at LAST: the assignments above read its old value, and MySQL applies them left to right
_UPSERT_LOG_BASELINE = _UPSERT_LOG.replace(
    "`count` = IF(resolved_at IS NULL, `count` + VALUES(`count`), VALUES(`count`))",
    "`count` = IF(resolved_at IS NULL, GREATEST(`count`, VALUES(`count`)), VALUES(`count`))",
)
assert _UPSERT_LOG_BASELINE != _UPSERT_LOG
# The subnet is NOT assigned on duplicate (v5.68.0-beta.14, Q149): it is part of the unique key (`scope_key` = COALESCE(subnet_id, -1)), so a
# row's subnet never changes and an event in another subnet - or none - is another row, with its own count, times and alert state.
# (Q144 had the newest event reassign it, which carried one subnet's history and qualification onto another subnet's row.)

_UPSERT_STATE = (
    "INSERT INTO client_problems (server_id, generation, kind, mac, duid, duid_key, ip, subnet_id, scope_key, first_seen, last_seen, `count`, detail) "
    "VALUES (%s, 0, %s, %s, %s, COALESCE(%s, ''), %s, %s, COALESCE(%s, -1), %s, %s, 1, %s) "  # the lease-database kinds (server 0) are always generation 0
    "ON DUPLICATE KEY UPDATE "
    "first_seen = IF(resolved_at IS NULL, first_seen, VALUES(first_seen)), "
    "alerted_at = IF(resolved_at IS NULL, alerted_at, NULL), "
    "alert_attempted_at = IF(resolved_at IS NULL, alert_attempted_at, NULL), "
    "qualified_at = IF(resolved_at IS NULL, qualified_at, NULL), "
    "qualified_count = IF(resolved_at IS NULL, qualified_count, NULL), "
    "detail = VALUES(detail), last_seen = VALUES(last_seen), `count` = 1, resolved_at = NULL"
)


def _send_alert(server_id, kind, mac, ip, subnet_id, recent, qualified_at=None, duid=None) -> list:
    """Send the alert and return what each ELIGIBLE channel answered: [(channel_type, ok, error)] - empty when no channel was eligible.
    `recent` and `qualified_at` are the PERSISTED qualification (the count when the key first crossed the threshold, and when), so a
    retry says what the first attempt would have said.

    (Q283) `duid` not None: the client is a DHCPv6 one and `subnet_id` an IPv6 subnet id. The message names the DUID and the family (the default
    template's text is `body`, as every alert about IPv6 since Q278; a template the operator wrote is rendered with the DUID where the MAC goes), and a
    channel limited to some subnets receives it only through the IPv4 subnet the IPv6 one is paired with (`access.paired_v4_id`), never by the IPv6
    subnet's own number, which is no IPv4 subnet's."""
    from jen.services import alerts as _alerts

    if duid is not None:
        from jen.services import access as _access

        who = client_who("", duid, ip)
        label = KIND_LABELS.get(kind, kind)
        at = (qualified_at or _now()).strftime("%Y-%m-%d %H:%M")
        server = _alerts.safe_text(server_name(server_id))
        name = f"duid:{duid}" if duid else ""
        return _alerts.send_alert(
            "client_problems",
            subnet_id=_access.paired_v4_id(subnet_id) if subnet_id is not None else None,
            body=(
                f"Client (DHCPv6): {(name + ' ' + ip).strip()}\nWhat: {label}, {recent} in the last hour (as of {at} UTC)\n"
                f"Server: {server} (kea-dhcp6)\nInvestigate: /client?q={who}"
            ),
            mac=name,
            ip=ip,
            kind=label,
            count=recent,
            at=at,
            server=server,
            investigate=f"/client?q={who}",
        )
    who = mac or ip
    return _alerts.send_alert(
        "client_problems",
        subnet_id=subnet_id,
        mac=mac,
        ip=ip,
        kind=KIND_LABELS.get(kind, kind),
        count=recent,
        at=(qualified_at or _now()).strftime("%Y-%m-%d %H:%M"),
        server=_alerts.safe_text(server_name(server_id)),
        investigate=f"/client?q={who}",
    )


def sweep(now: datetime | None = None, servers: list[dict] | None = None) -> dict:
    """One pass. Returns {"servers": scanned, "events": new events upserted, "state_rows": database-kind rows seen, "alerts": DELIVERED,
    "alerts_attempted": tried, "alerts_failed": tried and not delivered, "resolved": rows resolved, "pruned": rows deleted,
    "errors": [text]}. A server that cannot be read adds an error and nothing else; one server's failure never stops the next."""
    from jen.models import db as __db

    now = (now or _now()).replace(microsecond=0)
    summary = {
        "servers": 0,
        "events": 0,
        "state_rows": 0,
        "alerts": 0,
        "alerts_attempted": 0,
        "alerts_failed": 0,
        "resolved": 0,
        "pruned": 0,
        "dropped_keys": 0,
        "errors": [],
    }
    with _lock:
        if servers is None:
            servers = [s for s in extensions.KEA_SERVERS or [] if s.get("ssh_host")]
        v6_on = _ipv6_on()
        leases6: dict = {}  # (Q284, T4) the IPv6 leases, read at most once this sweep (`_all_leases6`)
        measured_before: dict = {}  # (Q288, MC) {(server id, v6): was an offset known before this sweep measured one}
        # (Q283) kea-dhcp4's log of each server, and after it kea-dhcp6's while IPv6 is on. In a kea-dhcp6 pass (`v6`) the client of an event, a group and a
        # row is a DUID (`who`), stored in `duid` / `duid_key` with `mac` ''; in a kea-dhcp4 pass it is the MAC, with `duid` NULL and `duid_key` ''
        passes = [(srv, v6) for srv in servers for v6 in ((False, True) if v6_on else (False,))]
        for server, v6 in passes:
            sid = server.get("id")
            log_read = (
                False  # the miss counter is about the LOG: a database failure after a good read is not a missed read
            )
            try:
                _reset_if_endpoint_changed(
                    server, now
                )  # before anything of this server's progress is read: a replaced host starts afresh (Q177) and is a new generation (Q178)
                gen = _generation(sid)
                # v5.69.0-beta.6 (Q175): the file the server's own logger writes, else the configured one - the one definition every reader of this log shares. "" (no
                # file the host would read) is a missing log without asking the host, and the path tried is recorded either way, for the Health row to name
                log_path = _log_tail.path_for(server, service="dhcp6") if v6 else _log_tail.path_for(server)
                res = (
                    _host.tail_log(server, log_path, TAIL_LINES, timeout=TAIL_TIMEOUT_S, helper_only=True)
                    if log_path
                    else {"ok": False, "code": "missing"}
                )
                if not res.get("ok"):
                    # a failure to open SSH at all is `transport`, whatever code the tail wrapper gave it: Health keeps its SSH advice for exactly that
                    code = "transport" if res.get("transport") else str(res.get("code") or "error")
                    if v6:
                        # a kea-dhcp6 that logs to stdout (the packaged configuration), or a host that runs none, is not a failure of the sweep; and the
                        # read status Health shows for this server stays kea-dhcp4's
                        if code != "missing":
                            summary["errors"].append(f"{server.get('name')} (kea-dhcp6): {code}")
                        continue
                    summary["errors"].append(f"{server.get('name')}: {code}")
                    _note_server(sid, False, code, now, log_path or "-")
                    continue
                log_read = True
                wm = _wm_get(sid, v6)
                # (Q288, LY) what this release kept with that mark; a mark another release wrote since has none, and nothing is moved for it
                record = _seen_get(sid, v6) if wm is not None else None
                if record is not None and record[0] != wm:
                    record = None
                if (sid, v6) not in measured_before:
                    # read for both families before the first pass of this server measures anything
                    measured_before[(sid, False)] = _offset_known(sid)
                    measured_before[(sid, True)] = _offset_known(sid, True)
                lines = res.get("lines", [])
                # (Q284, T4) each log's offset from its OWN evidence: kea-dhcp6's from the leases its log gives against the IPv6 leases, then kea-dhcp4's of
                # the same server (one host, one clock), then zero - which is then said (the hover, and Health once a problem was dated that way)
                offset_s, clock_src = server_clock6(sid, lines, leases6) if v6 else server_clock(sid, lines)
                measured = clock_src != "assumed"
                # (Q284, T2) nothing dated later than this, in the log's own clock, is an event or a watermark; a stored watermark that is later is read as none
                limit = future_limit(now, offset_s, not measured)
                # (Q285, HG) a line later than `limit` and within AHEAD_BAND_S is a clock that is ahead: counted below; only a line later than `top` is left out
                top = max(limit, ahead_limit(now, offset_s))
                # (Q288, MC) a line beyond this never moves the watermark: the same bound without the allowance for an offset not measured yet, so that a line
                # forged hours ahead before the first measurement cannot become the mark (a real host that far east is counted by identity, once)
                mark_until = future_limit(now, offset_s)
                if (
                    wm is not None
                    and measured
                    and record is not None
                    and record[1] is not None
                    and offset_s < record[1]
                ):
                    # (Q288, LY) the host's clock or zone stepped back: the mark is in the old clock, and every line written since stands below it
                    wm -= timedelta(seconds=record[1] - offset_s)
                future = (_klt6.count_after6 if v6 else _klt.count_after)(lines, top)
                if wm is not None and wm > top:
                    logger.warning(
                        f"client_problems: the watermark of server {server.get('name')!r}{' (kea-dhcp6)' if v6 else ''} was in the future ({wm.isoformat()}); "
                        "the log is read afresh"
                    )
                    wm = None
                elif wm is not None and wm > mark_until and not measured_before[(sid, v6)]:
                    # (Q288, MC) written while no offset had ever been measured, and hours ahead of what the measurement (or Jen's clock) allows: a forged
                    # line's time would hide every honest one until the log passed it. A sweep with no watermark adds nothing to a count it already made
                    wm = None
                # the events' OWN times, in UTC; anything older than a day is history the inbox would resolve at once. A line that is ahead is dated NOW by
                # `shift_events`: when the event happened is not known, that it happened is
                read = _klt6.problem_events6(lines) if v6 else _klt.problem_events(lines)
                everything = shift_events([e for e in read if e["ts"] <= top], offset_s, now)
                events = [e for e in everything if e["uts"] >= now - RESOLVE_AFTER]
                subnets: dict = {}

                def subnet_of(e, subnets=subnets, v6=v6):
                    k = (e["ip"], e.get("subnet_id"))
                    if k not in subnets:
                        subnets[k] = event_subnet6(*k) if v6 else event_subnet(*k)
                    return subnets[k]

                remembered = _ahead_get(sid, v6)
                counted = dict(remembered)
                if wm is not None:
                    # (Q288, LY) the events already counted that are still in the tail, so that a mark moved back counts none of them twice. A mark another
                    # release wrote: what is at or below it was counted
                    known = record[2] if record is not None else identity_counts([e for e in events if e["ts"] <= wm])
                    for identity, n in known.items():
                        counted[identity] = max(counted.get(identity, 0), n)
                old_ahead = _wm_get(sid, key=_old_ahead_key(sid, v6))
                if old_ahead is not None and old_ahead <= top:
                    # (Q286) an upgrade from beta.4: the lines up to its mark were counted
                    for identity, n in identity_counts([e for e in events if e["ts"] <= old_ahead]).items():
                        counted[identity] = max(counted.get(identity, 0), n)
                taken: list = []
                groups, recent, new_wm = collect(
                    events,
                    wm,
                    now=now,
                    subnet_of=subnet_of,
                    client_of=(lambda e: e["duid"]) if v6 else None,
                    not_after=top,
                    mark_until=mark_until,
                    counted=counted,
                    taken=taken,
                )
                if wm is None:
                    # the first read sets the watermark from EVERYTHING it saw (old events and ordinary lines too), so the sweep after it
                    # is a normal one and its alerts are not suppressed for want of a mark. (Q286, JM) A host that is ahead may have nothing
                    # dated before `limit`: the mark is written all the same, or every sweep is a first one and none ever alerts
                    seen = [e["ts"] for e in everything if e["ts"] <= mark_until]
                    newest_line = _klt6.newest_ts6(lines, mark_until) if v6 else _klt.newest_ts(lines, mark_until)
                    if newest_line is not None:
                        seen.append(newest_line)
                    if seen:
                        new_wm = max([*seen, *([new_wm] if new_wm is not None else [])])
                    elif (_klt6.newest_ts6(lines, top) if v6 else _klt.newest_ts(lines, top)) is not None:
                        new_wm = new_wm or NOTHING_BEFORE
                # the counted lines the new mark does not cover, while they are still in the tail
                ahead_now = identity_counts([e for e in events if new_wm is None or e["ts"] > new_wm])
                ahead_text = ",".join(f"{identity}:{n}" for identity, n in ahead_now.items())
                # (Q288, LY) every identity still in the tail that has been counted, now or before
                new_ones = identity_counts(taken)
                seen_now = {
                    identity: min(n, counted.get(identity, 0) + new_ones.get(identity, 0))
                    for identity, n in identity_counts(events).items()
                    if counted.get(identity, 0) + new_ones.get(identity, 0)
                }
                first_sweep = wm is None  # a server's first read sets the watermark and records; a backlog is not news
                alerts_due = []
                with __db.jen_db() as db, db.cursor() as cur:
                    # (the family is named only for the kea-dhcp6 pass: the kea-dhcp4 pass calls it exactly as it did)
                    groups, dropped = _cap_new_keys(cur, sid, groups, generation=gen, **({"v6": True} if v6 else {}))
                    summary["dropped_keys"] += dropped
                    for (kind, who, ip, subnet_id), g in groups.items():
                        cur.execute(
                            _UPSERT_LOG_BASELINE if first_sweep else _UPSERT_LOG,
                            (
                                sid,
                                gen,
                                kind,
                                "" if v6 else who,
                                who if v6 else None,
                                who if v6 else None,
                                ip,
                                subnet_id,
                                subnet_id,
                                g["first_ts"],
                                g["last_ts"],
                                g["new"],
                                (g["detail"] or "")[:255],
                            ),
                        )
                        summary["events"] += g["new"]
                    # The alert is decided per (kind, client, SUBNET) - None is a subnet of its own - from the rows in that subnet
                    # alone (v5.68.0-beta.13, Q148), because a channel scoped to a subnet is only ever told about rows it could see on the
                    # page. A key with something new is considered, and so is one whose alert FAILED to land or whose qualification is
                    # still waiting for delivery: it is retried (bounded below) from the PERSISTED qualification, without waiting for the
                    # client to have more trouble and without needing the qualifying lines to still be in the 1000-line tail.
                    keys = {(k, m, s) for (k, m, _ip, s) in groups}
                    cur.execute(
                        "SELECT kind, mac, duid_key, subnet_id FROM client_problems WHERE server_id=%s AND generation=%s AND resolved_at IS NULL "
                        "AND (duid IS NOT NULL) = %s "
                        "AND alerted_at IS NULL AND (alert_attempted_at IS NOT NULL OR qualified_at IS NOT NULL)",
                        (sid, gen, int(v6)),
                    )
                    keys |= {(r["kind"], r["duid_key"] if v6 else r["mac"], r["subnet_id"]) for r in cur.fetchall()}
                    for kind, who, subnet in keys:
                        # the row's two client columns: a DHCPv6 row is (mac '', duid_key the DUID), a DHCPv4 row (the MAC, duid_key '')
                        mac, dkey = ("", who) if v6 else (who, "")
                        cur.execute(
                            "SELECT ip, alerted_at, alert_attempted_at, qualified_at, qualified_count FROM client_problems "
                            "WHERE server_id=%s AND generation=%s AND kind=%s AND mac=%s AND duid_key=%s AND (duid IS NOT NULL) = %s "
                            "AND subnet_id <=> %s AND resolved_at IS NULL "
                            "ORDER BY last_seen DESC",
                            (sid, gen, kind, mac, dkey, int(v6), subnet),
                        )
                        rows = cur.fetchall()
                        if not rows or any(
                            r["alerted_at"] is not None and (now - r["alerted_at"]) < ALERT_EVERY for r in rows
                        ):
                            continue
                        qualified = max(
                            (r for r in rows if r["qualified_at"] is not None),
                            key=lambda r: r["qualified_at"],
                            default=None,
                        )
                        if qualified is not None and now - qualified["qualified_at"] >= QUALIFICATION_KEEP:
                            # 24 hours undelivered: the qualification is dropped, and the key must earn it again from the tail
                            cur.execute(
                                "UPDATE client_problems SET qualified_at=NULL, qualified_count=NULL WHERE server_id=%s AND generation=%s AND kind=%s "
                                "AND mac=%s AND duid_key=%s AND (duid IS NOT NULL) = %s AND subnet_id <=> %s AND resolved_at IS NULL",
                                (sid, gen, kind, mac, dkey, int(v6), subnet),
                            )
                            qualified = None
                        if qualified is not None:
                            q_at, q_count = qualified["qualified_at"], qualified["qualified_count"]
                        else:
                            current = recent.get((kind, who, subnet), 0)
                            if first_sweep or current < threshold():
                                continue
                            q_at, q_count = now, current
                            cur.execute(
                                "UPDATE client_problems SET qualified_at=%s, qualified_count=%s WHERE server_id=%s AND generation=%s AND kind=%s "
                                "AND mac=%s AND duid_key=%s AND (duid IS NOT NULL) = %s AND subnet_id <=> %s AND resolved_at IS NULL",
                                (q_at, q_count, sid, gen, kind, mac, dkey, int(v6), subnet),
                            )
                        # a delivery that keeps failing is retried, but not every sweep (a row that DID deliver is the 24-hour rule's)
                        if any(
                            r["alerted_at"] is None
                            and r["alert_attempted_at"] is not None
                            and (now - r["alert_attempted_at"]) < ALERT_RETRY_EVERY
                            for r in rows
                        ):
                            continue
                        alerts_due.append((kind, who, rows[0]["ip"], subnet, q_count, q_at))
                    # still the SAME transaction (Q172): every key that is due is marked attempted BEFORE its send, and the watermark moves with the events it
                    # covers - so nothing below can make the next sweep count these lines again or alert for them at once
                    for kind, who, _ip, subnet_id, _count, _q_at in alerts_due:
                        mac, dkey = ("", who) if v6 else (who, "")
                        cur.execute(
                            "UPDATE client_problems SET alert_attempted_at=%s "
                            "WHERE server_id=%s AND generation=%s AND kind=%s AND mac=%s AND duid_key=%s AND (duid IS NOT NULL) = %s "
                            "AND subnet_id <=> %s AND resolved_at IS NULL",
                            (now, sid, gen, kind, mac, dkey, int(v6), subnet_id),
                        )
                    if new_wm is not None:
                        _wm_set_on(cur, sid, new_wm, v6)
                        _mark_set_on(
                            cur, _seen_key(sid, v6), _seen_text(new_wm, offset_s if measured else None, seen_now)
                        )
                    if ahead_now != remembered:
                        _mark_set_on(cur, _ahead_key(sid, v6), ahead_text)
                    if old_ahead is not None:
                        _mark_set_on(cur, _old_ahead_key(sid, v6), "")
                    # (Q284, T2) what this read left out, for the Problems page to say once; no row when it left out nothing
                    _mark_set_on(cur, f"client_problems_future{'6' if v6 else ''}:{sid}", str(future) if future else "")
                    if v6:
                        # (Q284, T4) a DHCPv6 problem dated with no measured clock: Health says so until a measurement, or a pass with nothing dated that way
                        _mark_set_on(
                            cur,
                            f"client_problems_clock6_assumed:{sid}",
                            "1" if (clock_src == "assumed" and everything) else "",
                        )
                for (
                    kind,
                    who,
                    ip,
                    subnet_id,
                    count,
                    qualified_at,
                ) in alerts_due:  # the network I/O after the connection is back in the pool
                    mac, dkey = ("", who) if v6 else (who, "")
                    try:
                        results = _send_alert(
                            sid, kind, mac, ip, subnet_id, count, qualified_at, duid=who if v6 else None
                        )
                    except Exception as e:
                        logger.error(f"client_problems: alert failed: {type(e).__name__}: {e}")
                        results = []
                    delivered = any(ok for _ctype, ok, _err in results)
                    summary["alerts_attempted"] += 1
                    summary["alerts" if delivered else "alerts_failed"] += 1
                    if not delivered:
                        continue  # the attempt is already on disk (above); a failed one keeps its qualification for the next try
                    try:
                        with __db.jen_db() as db, db.cursor() as cur:
                            # `alerted_at` ONLY for a delivered alert: it is what the once-a-day rule reads, so a failed delivery no longer silences the client for
                            # 24 hours. A delivered alert leaves NO pending qualification behind (Q149): `qualified_at` / `qualified_count` are what a retry reads.
                            cur.execute(
                                "UPDATE client_problems SET alerted_at=%s, qualified_at=NULL, qualified_count=NULL "
                                "WHERE server_id=%s AND generation=%s AND kind=%s AND mac=%s AND duid_key=%s AND (duid IS NOT NULL) = %s "
                                "AND subnet_id <=> %s AND resolved_at IS NULL",
                                (now, sid, gen, kind, mac, dkey, int(v6), subnet_id),
                            )
                    except Exception as e:
                        # delivered, but not recorded: "attempted, outcome unknown" - the 30-minute retry rule is what stands between this and a second alert
                        logger.error(
                            f"client_problems: an alert was delivered but not recorded: {type(e).__name__}: {e}"
                        )
                        summary["errors"].append(f"{server.get('name')}: alert delivered, not recorded")
                if v6:
                    continue  # the count of servers scanned and the read status are kea-dhcp4's pass
                summary["servers"] += 1
                _note_server(sid, True, "", now, log_path or "-")
            except Exception as e:
                if v6:
                    logger.error(
                        f"client_problems: kea-dhcp6 log of server {server.get('name')!r}: {type(e).__name__}: {e}"
                    )
                    summary["errors"].append(f"{server.get('name')} (kea-dhcp6): {type(e).__name__}")
                    continue
                logger.error(f"client_problems: server {server.get('name')!r}: {type(e).__name__}: {e}")
                summary["errors"].append(f"{server.get('name')}: {type(e).__name__}")
                # a database blip after a good read is not a missed read (the log WAS read); anything else - a deterministic error in the sweep itself, a row that can
                # never be inserted - is counted, or Health would stay green for a server whose sweep never completes (the second pass, Q172, finding 4)
                if not (log_read and isinstance(e, (pymysql.err.OperationalError, pymysql.err.InterfaceError))):
                    _note_server(sid, False, type(e).__name__, now)
        held_kinds = DB_KINDS
        try:
            # (Q270, BS22) a pass that could not read the reservations opens nothing from them and resolves nothing whose evidence is one: the
            # "held by another client" problem keeps its first_seen until a pass that can tell
            try:
                __store.require_config_rows()
                held = from_held(_held_rows())
            except __store.StoreUnavailable as e:
                held = []
                held_kinds = tuple(k for k in DB_KINDS if k != "reservation-held")
                logger.warning(
                    f"client_problems: reservations could not be read, so held-by-another is left as it was: {e.sentence}"
                )
            state = from_declined(_declined_rows()) + held
            with __db.jen_db() as db, db.cursor() as cur:
                for p in state:
                    subnet_id = p["subnet_id"] or event_subnet(p["ip"], None)
                    cur.execute(
                        _UPSERT_STATE,
                        (
                            DB_SERVER_ID,
                            p["kind"],
                            p["mac"],
                            None,
                            None,
                            p["ip"],
                            subnet_id,
                            subnet_id,
                            now,
                            now,
                            p["detail"][:255],
                        ),
                    )
                # a state that is no longer there is resolved at once - it is a fact about now, not an event that may recur
                marks = ",".join(["%s"] * len(held_kinds))
                cur.execute(
                    f"UPDATE client_problems SET resolved_at=%s WHERE server_id=%s AND generation=0 AND kind IN ({marks}) "  # nosec B608 - %s placeholders only
                    "AND duid IS NULL AND resolved_at IS NULL AND last_seen < %s",  # (Q283) the IPv4 rows: an IPv6 state is resolved by the pass that read IPv6
                    (now, DB_SERVER_ID, *held_kinds, now),
                )
            summary["state_rows"] = len(state)
        except Exception as e:
            logger.error(f"client_problems: lease database kinds: {type(e).__name__}: {e}")
            summary["errors"].append(f"lease database: {type(e).__name__}")
        if v6_on:
            # (Q283) the same two kinds for IPv6, read through the door. A read that was refused opens nothing and resolves nothing
            try:
                state6, read6 = _state6(now, leases6)
                with __db.jen_db() as db, db.cursor() as cur:
                    for p in state6:
                        subnet_id = p["subnet_id"] or event_subnet6(p["ip"], None)
                        cur.execute(
                            _UPSERT_STATE,
                            (
                                DB_SERVER_ID,
                                p["kind"],
                                "",
                                p["duid"],
                                p["duid"],
                                p["ip"],
                                subnet_id,
                                subnet_id,
                                now,
                                now,
                                p["detail"][:255],
                            ),
                        )
                    marks = ",".join(["%s"] * len(read6))
                    cur.execute(
                        f"UPDATE client_problems SET resolved_at=%s WHERE server_id=%s AND generation=0 AND kind IN ({marks}) "  # nosec B608 - %s placeholders only
                        "AND duid IS NOT NULL AND resolved_at IS NULL AND last_seen < %s",
                        (now, DB_SERVER_ID, *read6, now),
                    )
                summary["state_rows"] += len(state6)
            except Exception as e:
                logger.error(f"client_problems: IPv6 lease kinds: {type(e).__name__}: {e}")
                summary["errors"].append(f"IPv6 leases: {type(e).__name__}")
        try:
            with __db.jen_db() as db, db.cursor() as cur:
                # (Q270, BS22) the age rule does not close a held-by-another problem on a sweep that could not read the reservations either
                keep_open = "" if "reservation-held" in held_kinds else " AND kind <> 'reservation-held'"
                cur.execute(
                    "UPDATE client_problems SET resolved_at=%s WHERE resolved_at IS NULL AND last_seen < %s"
                    + keep_open,  # nosec B608 - fixed text
                    (now, now - RESOLVE_AFTER),
                )
                summary["resolved"] = cur.rowcount
        except Exception as e:
            logger.error(f"client_problems: resolve: {type(e).__name__}: {e}")
        if summary["dropped_keys"]:
            logger.warning(
                f"client_problems: {summary['dropped_keys']} new problem keys were not recorded this sweep "
                f"(the cap is {MAX_NEW_KEYS_PER_SWEEP} new keys per server) - a NAK storm?"
            )
        _note_dropped(now, summary["dropped_keys"])
        _clear_orphan_server_keys()
        _note_swept(now)
    return summary


def prune(now: datetime | None = None) -> int:
    """Delete rows not seen for 30 days (resolved or not). Called from the daily audit cleanup, whatever its retention."""
    from jen.models import db as __db

    now = now or _now()
    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute("DELETE FROM client_problems WHERE last_seen < %s", (now - KEEP_FOR,))
        return cur.rowcount


def run_sweep_job() -> dict:
    return sweep()


# ── Reads for the page and the dashboard widget ─────────────────────────────────────────────────────────────────────────────


_CURRENT_GENERATION = "COALESCE(CAST(g.setting_value AS UNSIGNED), 0)"  # a server's current generation, joined from its settings key (0 when absent)


def scope_clause(all_subnets: bool, subnet_ids, subnet6_ids=(), ipv6: bool = False) -> tuple[str, list]:
    """(Q283) The ONE clause on alias `p` that says which rows a reader may see, and its parameters; every reader of the table passes it to `fetch_open`.
    A DHCPv4 row (`duid` NULL) is judged on the reader's IPv4 subnets and a DHCPv6 row on the IPv6 subnets the reader may see
    (`access.accessible_subnet6_map`): the two numberings are never compared with each other. A row with no subnet matches only a reader of every subnet,
    in both families. With IPv6 off no DHCPv6 row matches, for anyone."""

    def half(ids) -> tuple[str, list]:
        if all_subnets:
            return "1=1", []
        ids = sorted({int(i) for i in (ids or [])})
        if not ids:
            return "1=0", []
        return f"p.subnet_id IN ({','.join(['%s'] * len(ids))})", ids

    v4, params4 = half(subnet_ids)
    if not ipv6:
        return f"(p.duid IS NULL AND {v4})", params4
    v6, params6 = half(subnet6_ids)
    return f"((p.duid IS NULL AND {v4}) OR (p.duid IS NOT NULL AND {v6}))", params4 + params6


def fetch_open(
    where: list[str], params: list, limit: int = 500, include_earlier: bool = False, now: datetime | None = None
) -> list[dict]:
    """Open (unresolved) rows of each server's CURRENT generation, newest `last_seen` first, restricted by the caller's own clauses on alias `p`
    (`scope_clause` first - an unattributed row never matches a restricted caller). `include_earlier` (the Problems page; v5.69.0-beta.9,
    Q178) adds the rows of an EARLIER generation - closed when their Kea host was replaced - each flagged by `generation` < `current_generation`; the dashboard's count never does."""
    from jen.models import db as __db

    current = f"(p.resolved_at IS NULL AND p.generation = {_CURRENT_GENERATION})"
    lead: list = []
    if include_earlier:
        # only the replacement's recent past: an earlier generation's row that was still active in the last RESOLVE_AFTER (it was open when its host was replaced). Rows the
        # old host's own sweeps had resolved long before are history the page does not need and the 500-row limit must not spend on
        current = f"({current} OR (p.generation < {_CURRENT_GENERATION} AND p.last_seen >= %s))"
        lead = [(now or _now()) - RESOLVE_AFTER]
    clauses = [current, *where]
    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute(
            "SELECT p.id, p.server_id, p.generation, p.kind, p.mac, p.duid, p.ip, p.subnet_id, p.first_seen, p.last_seen, p.`count`, p.detail, p.resolved_at, "  # nosec B608 - fixed clauses; values bound
            f"{_CURRENT_GENERATION} AS current_generation "
            "FROM client_problems p LEFT JOIN settings g ON g.setting_key = CONCAT('client_problems_gen:', p.server_id) "
            f"WHERE {' AND '.join(clauses)} ORDER BY p.last_seen DESC LIMIT %s",
            (*lead, *params, limit),
        )
        return list(cur.fetchall())


def widget(
    accessible_subnet_ids, all_subnets: bool, now: datetime | None = None, *, subnet6_ids=(), ipv6: bool = False
) -> dict:
    """The dashboard's "Clients with problems": distinct clients that had trouble in the last hour, counted by kind, and the five
    most recent. A restricted caller sees only rows in their own subnets; an unattributed row is for callers who see every one.
    (Q283) `ipv6` and `subnet6_ids` (the IPv6 subnets the caller may see) admit the DHCPv6 rows, by `scope_clause`; without them none is counted."""
    now = now or _now()
    scope, scope_params = scope_clause(all_subnets, accessible_subnet_ids, subnet6_ids, ipv6)
    where: list[str] = ["p.last_seen >= %s", scope]
    params: list = [now - timedelta(hours=1), *scope_params]
    rows = fetch_open(where, params, limit=500)
    clients = group_by_client(rows)
    counts: dict[str, int] = {}
    for c in clients:
        for kind in {k["kind"] for k in c["kinds"]}:
            counts[kind] = counts.get(kind, 0) + 1
    top = [
        {
            "who": c["who"],
            "mac": c["mac"],
            "duid": c["duid"],
            "ip": c["ip"],
            "kinds": sorted({k["label"] for k in c["kinds"]}),
            "count": c["total"],
            "last_seen": c["last_seen"].isoformat() if hasattr(c["last_seen"], "isoformat") else str(c["last_seen"]),
        }
        for c in clients[:5]
    ]
    return {
        "hours": 1,
        "total": len(clients),
        "counts": {KIND_LABELS.get(k, k): n for k, n in sorted(counts.items(), key=lambda kv: -kv[1])},
        "top": top,
    }

"""
jen/services/client_subject.py
───────────────────────────────
v5.63.0 (Q82) — ClientSubject: one identity, one way to answer "which
client is this" and "what may THIS caller see about them".

Five features used to resolve "which client is this" independently before
this module existed — jen/services/timeline.py::build_timeline,
jen/routes/explain.py's `_load_lease`/`_load_reservations`,
jen/routes/trace.py's subnet gate, and the client-shaped REST API
(api_v1_device_by_mac / api_v1_timeline, the latter via build_timeline) —
and every Q54-Q56 cross-subnet leak was two of them disagreeing about the
answer. `resolve()` is now the one place that turns a typed identifier
into device + lease(s) + reservation(s) + v6 addresses; `authorize()` is
the one place that applies one of the three subnet policies
docs/ARCHITECTURE.md §2 names.

`detect_kind()` and `authorize()` are pure — no I/O — and unit-tested
without a database. `resolve()` is DB-backed: real queries against
jen_db/kea_db, the same tables and shapes timeline.py/explain.py already
used, each moved here as its own small public function (`load_device`,
`load_leases4`, `load_reservations4`, ...) so a caller with its own
identifier shape (Explain's separate mac + client-id fields) can call the
loader it needs directly instead of going through `resolve()`'s
single-identifier convenience wrapper.
"""

import ipaddress
import logging
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone

import jen.models.db as __db
from jen.services import device_duids as _duids
from jen.services import kea_store as _store
from jen.services import leases_sql as _leases_sql
from jen.services.kea_log_trace6 import canon6

logger = logging.getLogger(__name__)

#: v5.68.0-beta.10 (Q145) - what "this lease is current" means, once. Kea keeps a state-0 row past its `expire` until reclamation
#: removes it, so `state = 0` alone calls an expired lease "the current lease" - who holds an IP, whose hostname resolves, what
#: Explain's inputs are read from. Every query that asks for the CURRENT lease of a client, an address or a hostname uses this
#: (the historical views - the Leases page with "show expired" - keep the rows). The IPv6 twin is `kea6.ACTIVE_LEASE6`;
#: tests/test_active_lease.py refuses a "current lease" query that spells it any other way.
ACTIVE_LEASE4 = (
    _leases_sql.ACTIVE_LEASE4
)  # the one definition (jen/services/leases_sql.py); kept here for the callers that import it from this module

# ── Identifier kind detection (pure) ────────────────────────────────────────────

_SEPARATORS_RE = re.compile(r"[:\-. ]")
_HOST_RE = re.compile(
    r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$"
)


#: (Q284, E10, T6) Eight colon-separated hex pairs: a legal 8-byte DUID and an IPv6 address at once. A DHCPv6 field refuses it and names both spellings.
EIGHT_PAIRS = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){7}$")
#: (Q284, T6) Text WRITTEN as a DUID: hex, or hex pairs joined by `:` or `-`. A word of hex letters in other groups (`decade-face`) is a hostname.
DUID_WRITTEN = re.compile(r"^(?:[0-9a-fA-F]+|[0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2})+)$")


def _hex_body(raw: str) -> str:
    """`raw` with any of `:-. ` separators stripped, or "" if what's left
    isn't purely hex digits (so a hostname like "printer-1" never reads as
    hex just because "1" is a hex digit)."""
    body = _SEPARATORS_RE.sub("", raw)
    return body if body and all(c in "0123456789abcdefABCDEF" for c in body) else ""


def detect_kind(identifier: str) -> tuple[str, str]:
    """(kind, normalized) for a raw, user-typed identifier. `kind` is one
    of "mac" / "ipv4" / "ipv6" / "duid" / "hostname" / "unknown".

    MAC: any separator (colon, hyphen, dot-grouped, or none) over exactly
    12 hex digits, normalized to `aa:bb:cc:dd:ee:ff`. DUID: an explicit
    `duid:` prefix, or bare/separated hex longer than a MAC's 12 digits
    (a MAC is exactly 6 bytes; every real DUID type is longer). IPv4/IPv6:
    `ipaddress.ip_address`. Anything else that looks like a hostname
    (RFC 1123 label shape) falls back to "hostname"; otherwise "unknown".
    """
    raw = (identifier or "").strip()
    if not raw:
        return "unknown", ""

    if raw.lower().startswith("duid:"):
        body = _hex_body(raw[5:])
        return ("duid", body.lower()) if body else ("unknown", raw)

    try:
        addr = ipaddress.ip_address(raw)
        return ("ipv6", raw) if addr.version == 6 else ("ipv4", raw)
    except ValueError:
        pass

    body = _hex_body(raw)
    if body and len(body) == 12:
        return "mac", ":".join(body[i : i + 2] for i in range(0, 12, 2)).lower()
    if body and len(body) > 12 and len(body) % 2 == 0:
        return "duid", body.lower()

    if len(raw) <= 253 and _HOST_RE.match(raw):
        return "hostname", raw.lower()
    return "unknown", raw


# A MAC (colon or hyphen separated, one separator throughout) and a dotted IPv4 address as they appear in free text -
# an alert message, an event's detail. The boundaries are what keep `10.0.0.5` from matching inside `10.0.0.50`, a
# CIDR (`10.0.0.0/24`) from reading as an address, and a MAC from matching inside a longer hex string.
_MAC_IN_TEXT = re.compile(
    r"(?<![0-9A-Fa-f:\-])[0-9A-Fa-f]{2}([:\-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:\-])"
)
_IPV4_IN_TEXT = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d|/\d)")


# (Q283) A DUID as an alert or an event names it: the word, a colon, then the hex (`DUID: 000300...` in the IPv6 new-lease alert, `duid:0003...` in the Problems
# alert and wherever Jen prints the identifier `/client` takes), bare or with one separator between octets. Seven octets at least: a MAC is six. And an IPv6
# address: a run of hex groups and colons that `ipaddress` accepts. The boundaries keep a prefix (`2001:db8::/32`) and a subnet from reading as an address.
_DUID_IN_TEXT = re.compile(
    r"(?<![A-Za-z0-9])duid:[ \t]?((?:[0-9A-Fa-f]{2}[:\-]?){6,129}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:\-])", re.IGNORECASE
)
_IPV6_IN_TEXT = re.compile(
    r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{1,4})?(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Za-z:]|\.\d|/\d)"
)


def identifier_in_text(text: str) -> str:
    """The client a piece of free text names, as an identifier `/client?q=` accepts: the first MAC in it (normalized to
    `aa:bb:cc:dd:ee:ff`), else the first DUID it names as one (`duid:<lowercase hex>`: a DHCPv6 client IS its DUID), else the
    first valid IPv4 address, else the first IPv6 address, else "". Pure. (v5.68.0-beta.1, Q134 - the rule the Alerts
    log and the dashboard's alert strip use to offer an Investigate link: an alert row carries no client column, only the
    message Jen rendered, so the message is where the client is named. Q283: the DUID and the IPv6 address, so an alert about
    a DHCPv6 client carries the link too. Eight groups of two hex digits are octets - an identifier somebody printed with
    colons - and are not read as an address.)"""
    text = text or ""
    for m in _MAC_IN_TEXT.finditer(text):
        body = _SEPARATORS_RE.sub("", m.group(0))
        return ":".join(body[i : i + 2] for i in range(0, 12, 2)).lower()
    for m in _DUID_IN_TEXT.finditer(text):
        body = _hex_body(m.group(1))
        if body and len(body) % 2 == 0:
            return "duid:" + body.lower()
    for m in _IPV4_IN_TEXT.finditer(text):
        try:
            ipaddress.IPv4Address(m.group(0))
        except ValueError:
            continue
        return m.group(0)
    for m in _IPV6_IN_TEXT.finditer(text):
        found = m.group(0)
        groups = found.split(":")
        if "::" not in found and all(len(g) == 2 for g in groups):
            continue
        try:
            address = ipaddress.IPv6Address(found)
        except ValueError:
            continue
        if address.is_unspecified:
            continue
        return found.lower()
    return ""


def mac_hex(mac: str) -> str:
    return mac.replace(":", "").upper()


def hex_to_mac(hexed: str) -> str:
    return ":".join(hexed[i : i + 2] for i in range(0, 12, 2)).lower() if hexed and len(hexed) == 12 else ""


_hex_to_mac = hex_to_mac  # internal alias used throughout this module


# ── ClientSubject ────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ClientSubject:
    kind: str  # "mac" | "ipv4" | "ipv6" | "duid" | "hostname" | "unknown"
    identifier: str = ""  # the raw, as-typed identifier
    mac: str = ""
    ip: str = ""
    duid: str = ""
    hostname: str = ""
    leases4: list = field(default_factory=list)
    leases6: list = field(default_factory=list)
    reservations: list = field(default_factory=list)
    reservations6: list = field(default_factory=list)
    # (Q269, BR17) the store's sentence when the v4 reservations could not be read ("" when they were): `reservations` is then what could be
    # read, and no page says "none" for it
    reservations_unread: str = ""
    # (Q277, BY6) the store's sentence when the IPv6 leases could not be read ("" when they were): `leases6` is then empty, and the page says
    # Not read. with this sentence where it would say that there is no IPv6 lease, or that no client matched
    leases6_not_read: str = ""
    # (Q278) the store's sentence when the IPv6 reservations are not all here ("" when they are): none could be read, or kea-dhcp6
    # did not answer for the ones in its configuration file and `reservations6` is the database's alone
    reservations6_not_read: str = ""
    device: dict | None = None
    subnet_ids: frozenset = field(default_factory=frozenset)
    holder_mac: str = ""
    previous_holders: list = field(default_factory=list)
    candidates: list = field(default_factory=list)  # ambiguous hostname lookups
    fetched_at: dict = field(default_factory=dict)
    config_sha: str = ""
    # where `mac` came from for an IPv6 or DUID subject (v5.68.0-beta.1, Q134): "hwaddr" = the hardware address Kea
    # itself captured on a lease, "duid" = read out of a DUID-LL/DUID-LLT by Jen (an inference, labeled as one),
    # "" = the MAC was typed or there is none
    mac_source: str = ""
    # (Q278) for an IPv6 or DUID subject: the MAC the DUID is linked to (`device_duids`) when the caller may see that device, "" when
    # there is none. `mac` is this when it is set, and `mac_source` is then "link".
    link_mac: str = ""
    # (Q278) for a MAC subject: the DUIDs linked to the MAC, `{"duid", "source"}` each (their current leases are in `leases6`, with a
    # `duid_hex`). A caller who does not have every subnet is told only of a DUID one of whose leases it may see.
    duid_links: list = field(default_factory=list)

    @property
    def lease(self) -> dict | None:
        """The newest active v4 lease, or None — the single-object shape
        every pre-Q82 caller (Timeline, Explain, the API) used."""
        return self.leases4[0] if self.leases4 else None

    @property
    def reservation(self) -> dict | None:
        """The first v4 reservation, or None — same single-object shape."""
        return self.reservations[0] if self.reservations else None

    @property
    def found(self) -> bool:
        return bool(
            self.device or self.leases4 or self.reservations or self.candidates or self.leases6 or self.reservations6
        )

    def with_fetched(self, **stamps) -> "ClientSubject":
        """A copy with `fetched_at` merged (frozen dataclass — callers
        that do their own separate lookup, e.g. the Kea config for the
        Config tab, stamp it in after the fact)."""
        merged = dict(self.fetched_at)
        merged.update(stamps)
        return replace(self, fetched_at=merged)


class ClientNotAuthorized(Exception):
    """Raised by `authorize()` for the two whole-subject policies
    (`all_known`, `unrestricted`) when the caller doesn't qualify. Routes
    catch it and abort(403) with `.reason` as the message."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


# ── DB-backed loaders (timeline.py's/explain.py's own queries, moved here
#    so every caller uses exactly the same SQL — public: Explain and
#    Trace call these directly for their own dual-identifier lookups
#    rather than going through resolve()'s single-identifier model) ─────────


def load_device(mac: str) -> dict | None:
    if not mac:
        return None
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            cur.execute(
                "SELECT mac, device_name, owner, notes, first_seen, last_seen, last_ip, last_hostname, "
                "last_subnet_id FROM devices WHERE mac=%s",
                (mac,),
            )
            return cur.fetchone()
    except Exception as e:
        logger.error(f"client_subject: device lookup failed for mac={mac!r}: {e}")
        return None


def client_subnet_for_mac(mac: str) -> int | None:
    """The subnet a client is in RIGHT NOW, by the ONE precedence Jen uses everywhere a plugin (or a
    core surface) has to attribute a MAC to a subnet: its current lease, then its reservation, then
    the device table's last known subnet, else None. (v5.65.6, Q95.)

    "Current lease" is Jen's own definition of active: state 0 and not past its expiry. A reservation
    with no subnet (a global one) says nothing about where the client is, so it is skipped. None means
    "no attributable subnet", which the callers must treat as unrestricted-only (`can_access_subnet`).
    Wake, Presence and Switch Port each carried a private variant with a slightly different order; this
    is the single place the order is decided. Never raises: an unreadable table is a missing source."""
    mac = (mac or "").strip().lower()
    if not mac:
        return None
    hexed = mac_hex(mac)
    try:
        # every subnet: this function ANSWERS which subnet the client is in, and its callers judge that subnet (`can_access_subnet`)
        row = _store.active_subnet_of_mac(hexed, scope=_store.Scope.ALL)
        if row and row["subnet_id"]:
            return int(row["subnet_id"])
        with _store.statements(beside_leases=True) as db, db.cursor() as cur:
            cur.client_subject_client_subnet_for_mac_1(hexed=hexed)
            row = cur.fetchone()
            if row and row["subnet_id"]:
                return int(row["subnet_id"])
    except Exception as e:
        logger.error(f"client_subject: subnet lookup failed for mac={mac!r}: {e}")
    device = load_device(mac)
    if device and device.get("last_subnet_id"):
        return int(device["last_subnet_id"])
    return None


def subnet_for_ip(ip) -> int | None:
    """The id of the Kea subnet (from the unfiltered map) whose CIDR contains `ip`, or None: an
    unparseable address, or one in no Kea subnet. Derive a row's subnet from where the address IS,
    never from a `subnet_id` the caller typed (docs/ARCHITECTURE.md §2); None means "no attributable
    subnet", which is for unrestricted callers only (`can_access_subnet`).

    v5.66.0-beta.8 (Q110) — moved here from jen.services.plugin_helpers (which now just calls this)
    so a core route (add_reservation) can use the same CIDR walk a plugin's own copy already did,
    without importing a plugin-facing module for it."""
    from jen import extensions

    try:
        addr = ipaddress.IPv4Address(str(ip).strip())
    except ValueError:
        return None
    for sid, info in extensions.SUBNET_MAP.items():
        try:
            if addr in ipaddress.IPv4Network(info["cidr"], strict=False):
                return sid
        except (KeyError, ValueError):
            continue
    return None


def load_leases4(mac: str, ip: str = "") -> list[dict]:
    """Every ACTIVE (`ACTIVE_LEASE4`: state 0 and not past its expiry) v4 lease for this identifier — MAC first, or
    the single lease at this address when only an IP is known — newest
    first. Each row also carries `client_id` (hex, '' when the client sent none) and `user_context` (the JSON text Kea
    stores - with store-extended-info, the relay agent's options) for Explain's inputs (v5.68.0-beta.2, Q135)."""
    try:
        # every subnet: the subject built from these rows is judged whole by `authorize()`, by the subnets the rows name
        if mac:
            return _store.active_leases_of_mac(mac_hex(mac), scope=_store.Scope.ALL)
        return _store.active_leases_at(ip, scope=_store.Scope.ALL)
    except Exception as e:
        logger.error(f"client_subject: lease4 lookup failed for mac={mac!r} ip={ip!r}: {e}")
        return []


class ReservationList(list):
    """(Q269, BR17) The rows `load_reservations4` read, as the list every caller has always had, plus `unread`: the sentence of a read that
    could not be made ("" for one that was). An empty list with an `unread` is "could not be read", never "none"."""

    unread = ""


def unread_of(reservations) -> str:
    """The `unread` sentence of what `load_reservations4` returned ("" for a plain list), for the ones that say so beside it."""
    return getattr(reservations, "unread", "")


def _unread(sentence: str) -> ReservationList:
    out = ReservationList()
    out.unread = sentence
    return out


class FileOptions(list):
    """(Q286, JV) The options of a reservation Kea's configuration FILE holds. Kea reads such a text by the file's rule, not by the hosts
    database's (`dhcp_explain.explain`). An ordinary list to everything else."""

    from_file = True


def load_reservations4(hw_hex: str = "", cid_hex: str = "") -> list[dict]:
    """Host-DB reservations matching either identifier — Explain's own
    dual match (hw-address OR client-id), moved here verbatim so it isn't
    duplicated between Explain and this module. (Q269, BR17) A read that could not be made returns an empty `ReservationList` whose `unread`
    is the sentence; all seven uses (the three of `resolve`, Explain, Trace, Timeline) say it where they would say "none"."""
    if not hw_hex and not cid_hex:
        return ReservationList()
    try:
        _store.require_config_rows()  # the table alone is not "every reservation" while Kea's file cannot be read
        with _store.statements(beside_leases=True) as db, db.cursor() as cur:
            cur.client_subject_load_reservations4_2(hw_hex=hw_hex, cid_hex=cid_hex)
            rows = ReservationList()
            for r in cur.fetchall():
                classes = [c.strip() for c in str(r.get("dhcp4_client_classes") or "").split(",") if c.strip()]
                cur.client_subject_load_reservations4_1(r=r)
                # (Q286, JV) a row the DATABASE holds is read by the database's rule; one of Kea's configuration file by the file's
                from_file = r.get("source") == "config"
                options = [
                    # (Q283, E6) a value Kea holds as bytes is marked as one (`csv-format` false), so `_merge_options` shows a text held that way as the text
                    {"code": o["code"], "data": o["formatted_value"]}
                    if o["formatted_value"]
                    else {
                        "code": o["code"],
                        "data": o["value_hex"] or "",
                        **({"csv-format": False} if o["value_hex"] else {}),
                    }
                    for o in cur.fetchall()
                ]
                if from_file:
                    # (Q286, JV) the list itself says it, so the row is answered as it always was (q263, q268)
                    options = FileOptions(options)
                rows.append(
                    {
                        "subnet_id": r["subnet_id"] or 0,
                        "identifier_type": int(r["identifier_type"] or 0),
                        "identifier": (r["identifier"] or "").lower(),
                        "ip": r["ip"],
                        "hostname": r["hostname"] or "",
                        "classes": classes,
                        "options": options,
                        "source": "host database",
                    }
                )
            return rows
    except _store.SAID_WHY as e:
        logger.error(f"client_subject: reservation lookup failed for hw_hex={hw_hex!r}: {e}")
        return _unread(e.sentence)
    except Exception as e:
        logger.error(f"client_subject: reservation lookup failed for hw_hex={hw_hex!r}: {e}")
        return _unread("Jen could not ask for them. The details are in Jen's log.")


def load_leases6(mac: str, accessible_v4_ids=None) -> list[dict]:
    """This client's v6 addresses — only ones Kea captured a real hwaddr
    for (never Jen's own DUID guess), same rule as Devices/Timeline. When
    `accessible_v4_ids` is given, an address is kept only when its v6
    subnet is paired to one of them (the Devices-page rule).
    (Q277, BY6) A read the store refused (`kea_store.SAID_WHY`: kea-dhcp6 did not answer, or has no lease hook) is raised, not turned into
    `[]`: the caller says Not read. with the sentence. Anything else is logged and stays `[]`."""
    if not mac:
        return []
    try:
        from jen.services import kea6 as __kea6

        if not __kea6.is_ipv6_enabled():
            return []
        from jen.services import kea_store as __store6

        # every subnet: the caller's subnets are applied to the answer just below (`subnet6_visible`), or by `authorize`
        addrs = list(__kea6.lease6_by_hwaddr_mac(scope=__store6.Scope.ALL).get(mac, []))
        addrs += _linked_leases6(mac, addrs)
        if accessible_v4_ids is not None:
            from jen.services.access import subnet6_visible

            addrs = [a for a in addrs if subnet6_visible(a.get("subnet_id"), accessible_v4_ids)]
        return addrs
    except _store.SAID_WHY:
        raise
    except Exception as e:
        logger.error(f"client_subject: v6 lease lookup failed for mac={mac!r}: {e}")
        return []


def _linked_leases6(mac: str, have) -> list[dict]:
    """(Q278) The current IPv6 leases of the DUIDs linked to `mac` that `have` (the leases Kea captured the MAC on) does not hold, in the shape of
    `lease6_by_hwaddr_mac`'s entries plus the `duid_hex`. A link that cannot be read is logged and adds nothing; a refused lease read is
    raised, as the caller's own read is."""
    try:
        duids = _duids.duids_of(mac)
    except Exception as e:
        logger.error(f"client_subject: the DUIDs linked to mac={mac!r} could not be read: {e}")
        return []
    from jen.services import kea6 as __kea6

    seen = {(a.get("address"), a.get("type_name")) for a in have}
    out = []
    for duid in duids:
        for lease in __kea6.list_lease6(show_expired=False, duid_hex=duid, scope=_store.Scope.ALL):
            key = (lease["address"], lease["lease_type_name"])
            if key in seen:
                continue
            seen.add(key)
            out.append(
                {
                    "address": lease["address"],
                    "type_name": lease["lease_type_name"],
                    "prefix_len": lease["prefix_len"],
                    "subnet_id": lease["subnet_id"],
                    "duid_hex": duid,
                }
            )
    return out


def load_duid_links(mac: str) -> list[dict]:
    """(Q278) The DUIDs linked to `mac`: `{"duid", "source"}` each, oldest first. [] when there is none or the table cannot be read (logged)."""
    if not mac:
        return []
    try:
        return [{"duid": link["duid"], "source": link["source"]} for link in _duids.links_of(mac)]
    except Exception as e:
        logger.error(f"client_subject: the DUIDs linked to mac={mac!r} could not be read: {e}")
        return []


def load_link_mac(duid_hex: str, accessible_ids=None) -> str:
    """(Q278) The MAC a DUID is linked to (`device_duids`), or "". A caller who does not have every subnet (`accessible_ids` is not None) is
    given it only when the device of that MAC is placed in one of its subnets: the MAC of a device it may not see is not told through a DUID."""
    if not duid_hex:
        return ""
    try:
        mac = _duids.macs_for([duid_hex]).get(_duids.normalize(duid_hex), "")
    except Exception as e:
        logger.error(f"client_subject: the device of DUID {duid_hex!r} could not be read: {e}")
        return ""
    if mac and accessible_ids is not None:
        device = load_device(mac)
        if not device or not _subnet_ok(device.get("last_subnet_id"), {int(i) for i in accessible_ids}):
            return ""
    return mac


def _canonical_v6(text: str) -> str:
    """The compressed lowercase text of an IPv6 address, or "" when `text` is not one. (Q286, KM) `kea_log_trace6.canon6`: a mapped address is
    spelled the same whatever Python runs Jen, and the same way as the rows of the Problems inbox."""
    try:
        return canon6(ipaddress.IPv6Address((text or "").strip()))
    except ValueError:
        return ""


def _v6_enabled() -> bool:
    """IPv6 management is on (the `ipv6_enabled` setting) - every v6 path checks it before it touches anything."""
    try:
        from jen.services import kea6 as __kea6

        return __kea6.is_ipv6_enabled()
    except Exception:
        return False


def _paired_v4_subnet(subnet6_id):
    """The v4 subnet id a v6 subnet is paired to, or None (an unpaired v6 subnet has no v4 subnet to inherit access from)."""
    from jen.services.access import paired_v4_id

    return paired_v4_id(subnet6_id)


def _ids_as_given(accessible_ids) -> frozenset:
    """(Q280) `accessible_ids` as a set of whole v4 subnet ids, KEEPING the IPv6 subnet ids a `CallerSubnets` carries (`own6`): a plain
    `{int(i) for i in ...}` is a copy that drops them, and the answer falls back to the pair rule."""
    from jen.services.access import CallerSubnets

    return CallerSubnets.of(accessible_ids, getattr(accessible_ids, "own6", ()))


def _v6_visible(subnet6_id, ids) -> bool:
    """May a caller whose v4 subnet ids are `ids` see something in this v6 subnet? The one v6 rule (access.subnet6_visible,
    v5.68.0-beta.8 / Q143, Q280): through the v4 subnet it is paired to, or by the v6 subnet's own id when `ids` carries it (`CallerSubnets`);
    any other v6 subnet is for unrestricted callers only."""
    from jen.services.access import subnet6_visible

    return subnet6_visible(subnet6_id, ids)


def load_leases6_for(duid_hex: str = "", address: str = "") -> list[dict]:
    """The ACTIVE v6 leases of one DUID or one address (exact, any spelling), in the shape the Investigation page shows -
    address, type_name (IA_NA/IA_PD), prefix_len, subnet_id, hostname, expire - plus the DUID and the MAC Kea or the DUID
    gave (`mac`, `mac_source`). Empty when IPv6 is off. (v5.68.0-beta.1, Q134.)
    (Q277, BY6) A read the store refused (`kea_store.SAID_WHY`) is raised, not turned into `[]`; any other failure is logged and stays `[]`."""
    if not (duid_hex or address) or not _v6_enabled():
        return []
    try:
        from jen.services import kea6 as __kea6
        from jen.services import kea_store as __store6

        # every subnet: `authorize` judges each lease of the answer against the caller's subnets
        rows = __kea6.list_lease6(
            show_expired=False, duid_hex=duid_hex or None, address=address or None, scope=__store6.Scope.ALL
        )
    except _store.SAID_WHY:
        raise
    except Exception as e:
        logger.error(f"client_subject: v6 lease lookup failed for duid={duid_hex!r} address={address!r}: {e}")
        return []
    return [
        {
            "address": r["address"],
            "type_name": r["lease_type_name"],
            "prefix_len": r["prefix_len"],
            "subnet_id": r["subnet_id"],
            "duid_hex": (r["duid_hex"] or "").lower(),
            "hostname": r["hostname"],
            "mac": r["mac"],
            "mac_source": r["mac_source"],
            "expire": r["expire"],
            "valid_lifetime": r["valid_lifetime"],
            "iaid": r["iaid"],
        }
        for r in rows
    ]


def load_reservations6(duid_hex: str = "", mac: str = "", addresses=()) -> list[dict]:
    """Every v6 reservation (the door's `reservations6` rows, excluded prefixes included) that is this client's: by
    DUID, by hw-address (a v6 reservation may be keyed by the MAC), or because it reserves one of `addresses`. Empty when
    IPv6 is off. (v5.68.0-beta.1, Q134.) (Q277) Read through the door from wherever kea-dhcp6 keeps them, every subnet (the caller
    judges each row's subnet, as it always did); a database reservation the configuration file also holds is given once, as the file's.
    (Q278) A read the store refused (`kea_store.SAID_WHY`) is raised, not turned into `[]`, as `load_leases6_for` does; any other
    failure is logged and stays `[]`. Where kea-dhcp6 did not answer for its configuration file's reservations the database's are
    given, and `reservations6_unread()` is the sentence the page shows beside them."""
    want_duid = (duid_hex or "").replace(":", "").lower()
    want_mac = mac_hex(mac).lower() if mac else ""
    want_addrs = set()
    for a in addresses or ():
        try:
            want_addrs.add(canon6(ipaddress.IPv6Address(a)))
        except ValueError:
            continue
    if not (want_duid or want_mac or want_addrs) or not _v6_enabled():
        return []
    try:
        from jen.services import kea_store as __store

        found = __store.reservations6(scope=__store.Scope.ALL)
        if not found.config_read:
            logger.warning(f"client_subject: {found.config_sentence}")
        hosts = [dict(row) for row in found.rows if not row["shadowed"]]
    except _store.SAID_WHY:
        raise
    except Exception as e:
        logger.error(f"client_subject: v6 reservation lookup failed for duid={duid_hex!r} mac={mac!r}: {e}")
        return []
    out = []
    for h in hosts:
        identifier = (h.get("duid_hex") or "").lower()
        kind = h.get("dhcp_identifier_type")  # Kea's host identifier types: 0 hw-address, 1 duid
        by_identifier = (kind == 1 and want_duid and identifier == want_duid) or (
            kind == 0 and want_mac and identifier == want_mac
        )
        if by_identifier or any(
            _canonical_v6(str(r.get("address") or "")) in want_addrs for r in h.get("reservations", [])
        ):
            out.append(h)
    return out


def reservations6_unread() -> str:
    """(Q278) The door's sentence while the reservations of kea-dhcp6's configuration file are missing from `load_reservations6`'s
    answer, else "". It never raises: the list beside it was already read."""
    try:
        return _store.config6_reservations_unread() or ""
    except Exception as e:
        logger.error(f"client_subject: could not tell whether kea-dhcp6's configuration file was read: {e}")
        return ""


def mac_from_v6(leases6, duid_hex: str, link_mac: str = "") -> tuple[str, str]:
    """(mac, source) for an IPv6 or DUID subject: the hardware address Kea captured on one of its leases ("hwaddr"),
    else the link-layer address inside a DUID-LL/DUID-LLT ("duid" - Jen's own reading, which the page labels as such),
    else ("", ""). Pure; the one rule resolve() and authorize() share, so a caller who may see only some of the leases is
    never handed a MAC that came from one they may not.
    (Q278) The device the DUID is linked to (`link_mac`, which `load_link_mac` judged for the caller) comes FIRST ("link"): it is what the
    Devices page does."""
    if link_mac:
        return link_mac, "link"
    for lease in leases6:
        if lease.get("mac_source") == "hwaddr" and lease.get("mac"):
            return lease["mac"], "hwaddr"
    from jen.services import kea6 as __kea6

    mac = __kea6.extract_mac_from_duid(duid_hex) if duid_hex else None
    return (mac, "duid") if mac else ("", "")


def mac_from_ip(ip: str) -> str:
    """The active lease's MAC for this IP, or '' — who currently holds
    this address (an IP subject's `holder_mac`). An expired lease holds nothing (`ACTIVE_LEASE4`)."""
    try:
        # every subnet: the holder found here becomes the subject, and `authorize()` judges the subject
        row = _store.active_holder_hex(ip, scope=_store.Scope.ALL)
    except Exception:
        return ""
    return _hex_to_mac(row["mac_hex"]) if row and row.get("mac_hex") else ""


def previous_holders_for_ip(ip: str, exclude_mac: str) -> list[str]:
    """Every OTHER MAC the `events` table has ever recorded at this
    address — an IP subject's history, excluding whoever holds it now."""
    if not ip:
        return []
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            cur.execute(
                "SELECT DISTINCT mac FROM events WHERE ip=%s AND mac IS NOT NULL AND mac != '' ORDER BY mac",
                (ip,),
            )
            return sorted({(r["mac"] or "").lower() for r in cur.fetchall()} - {exclude_mac.lower()})
    except Exception as e:
        logger.error(f"client_subject: previous-holder lookup failed for ip={ip!r}: {e}")
        return []


def macs_for_hostname(hostname: str, accessible_ids=None) -> set[str]:
    """Every distinct MAC currently associated with `hostname`, across the
    three places a hostname can live: an active lease, a reservation, or
    Jen's own device tracking.

    v5.65.2 (Q91) - `accessible_ids` is `None` for an unrestricted caller, else
    the set of v4 subnet ids they may see, and EVERY source is filtered by it: a
    row in a subnet the caller cannot see contributes no MAC (a row with no
    subnet at all is for unrestricted callers only). This used to be unfiltered,
    so `/client?q=printer` handed a subnet-scoped admin the MACs of every
    `printer` in the fleet. Each statement is fixed SQL and the subnet is judged in
    Python, so no query text is built from the id list."""
    ids = None if accessible_ids is None else {int(i) for i in accessible_ids}

    def keep(subnet_id) -> bool:
        if ids is None:
            return True
        try:
            return subnet_id is not None and int(subnet_id) in ids
        except (TypeError, ValueError):
            return False

    macs: set[str] = set()
    try:
        # every subnet: `keep` below judges each row's subnet in Python, as it did (Q91)
        leased = _store.active_leases_named(hostname, scope=_store.Scope.ALL)
        macs |= {_hex_to_mac(r["h"]) for r in leased if r["h"] and keep(r["subnet_id"])}
        with _store.statements(beside_leases=True) as db, db.cursor() as cur:
            cur.client_subject_macs_for_hostname_2(hostname=hostname)
            # A GLOBAL reservation (dhcp4_subnet_id 0) belongs to no subnet a caller can be scoped out of, and
            # `authorize()` keeps it for everyone, so its client is found by name as it is by MAC. A row whose
            # dhcp4_subnet_id is NULL is an IPv6 reservation, not a global one (Q251), and it names no client this
            # page can show: a hardware address is resolved through IPv4 leases and reservations and the device
            # (Q257: the statement leaves it out for every caller. Kept for an unrestricted one, it made "More than
            # one client uses that hostname" with a candidate whose own page answered that no client matched.)
            macs |= {
                _hex_to_mac(r["h"]) for r in cur.fetchall() if r["h"] and (r["subnet_id"] == 0 or keep(r["subnet_id"]))
            }
    except Exception as e:
        logger.error(f"client_subject: hostname lease/reservation lookup failed for {hostname!r}: {e}")
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            cur.execute(
                "SELECT mac, last_subnet_id FROM devices WHERE last_hostname=%s OR device_name=%s",
                (hostname, hostname),
            )
            macs |= {r["mac"].lower() for r in cur.fetchall() if r["mac"] and keep(r["last_subnet_id"])}
    except Exception as e:
        logger.error(f"client_subject: hostname device lookup failed for {hostname!r}: {e}")
    return {m for m in macs if m}


# ── resolve() ────────────────────────────────────────────────────────────────


def _leases6_or_why(read, *args, **kwargs):
    """(Q277, BY6) `(rows, "")` of a v6 lease read that was made, `([], sentence)` of one the store refused. (Q278) The IPv6
    reservations are read through it too."""
    try:
        return read(*args, **kwargs), ""
    except _store.SAID_WHY as e:
        return [], str(e)


def _resolve_v6(kind: str, normalized: str, identifier: str, now, accessible_ids=None) -> ClientSubject:
    """An IPv6 address or a DUID (v5.68.0-beta.1, Q134). An address is resolved through lease6 (or a v6 reservation of it)
    to the DUID that holds it; a DUID goes straight to its leases and its reservation. The MAC (the hardware address Kea
    captured, else the one a DUID-LL/LLT embeds) then carries the subject on into everything keyed by MAC - the device,
    the v4 leases and reservations - so Overview, Timeline and the Dhcp4 tabs work for the same client. With IPv6 off the
    subject is honestly empty (the page says why). Visibility is `authorize()`'s job, as for every kind."""
    stamps = {"device": now, "leases": now, "reservations": now}
    typed_v6 = _canonical_v6(normalized) if kind == "ipv6" else ""
    empty = ClientSubject(
        kind=kind,
        identifier=identifier,
        ip=typed_v6,
        duid=normalized if kind == "duid" else "",
        fetched_at=stamps,
    )
    if not _v6_enabled():
        return empty

    duid = normalized.lower() if kind == "duid" else ""
    not_read = ""
    res6_why = ""
    if kind == "ipv6":
        holders, why = _leases6_or_why(load_leases6_for, address=typed_v6)
        not_read = not_read or why
        duid = holders[0]["duid_hex"] if holders else ""
        if not duid:
            # a reserved address nobody holds: the reservation names the DUID
            by_address, why = _leases6_or_why(load_reservations6, addresses=(typed_v6,))
            res6_why = res6_why or why
            for host in by_address:
                if host.get("dhcp_identifier_type") == 1 and host.get("duid_hex"):
                    duid = host["duid_hex"].lower()
                    break
    t_leases = datetime.now(timezone.utc)
    leases6, why = _leases6_or_why(load_leases6_for, duid_hex=duid) if duid else ([], "")
    not_read = not_read or why
    link_mac = load_link_mac(duid, accessible_ids) if duid else ""
    mac, mac_source = mac_from_v6(leases6, duid, link_mac)
    reservations6, why = _leases6_or_why(
        load_reservations6, duid_hex=duid, mac=mac, addresses=(typed_v6,) if typed_v6 else ()
    )
    res6_why = res6_why or why or reservations6_unread()
    t_res6 = datetime.now(timezone.utc)

    device = load_device(mac) if mac else None
    t_device = datetime.now(timezone.utc)
    leases4 = load_leases4(mac) if mac else []
    reservations = load_reservations4(mac_hex(mac)) if mac else []
    unread = unread_of(reservations)
    subnet_ids = {
        *([device["last_subnet_id"]] if device and device.get("last_subnet_id") else []),
        *(row["subnet_id"] for row in leases4 if row.get("subnet_id")),
        *(row["subnet_id"] for row in reservations if row.get("subnet_id")),
        *(
            paired
            for paired in (_paired_v4_subnet(row.get("subnet_id")) for row in [*leases6, *reservations6])
            if paired is not None
        ),
    }
    hostname = (
        (leases4[0]["hostname"] if leases4 else "")
        or ((device or {}).get("last_hostname") or "")
        or next((row["hostname"] for row in [*leases6, *reservations6] if row.get("hostname")), "")
    )
    return ClientSubject(
        kind=kind,
        identifier=identifier,
        mac=mac,
        ip=(leases4[0]["ip"] if leases4 else "") or ((device or {}).get("last_ip") or "") or typed_v6,
        duid=duid,
        hostname=hostname,
        leases4=leases4,
        leases6=leases6,
        leases6_not_read=not_read,
        reservations=reservations,
        reservations6=reservations6,
        reservations6_not_read=res6_why,
        reservations_unread=unread,
        device=device,
        subnet_ids=frozenset(subnet_ids),
        mac_source=mac_source,
        link_mac=link_mac,
        fetched_at={"device": t_device, "leases": t_leases, "reservations": t_res6},
    )


def resolve(identifier: str, *, accessible_ids=None, all_subnets: bool = True, now=None) -> ClientSubject:
    """Turn a typed identifier into a `ClientSubject`. `accessible_ids` is
    `None` for an unrestricted caller, else the set of v4 subnet ids they
    may see — used only for the v6-pairing rule here. Visibility of what's
    found is left entirely to `authorize()`: `resolve()` always finds the
    real objects; deciding what the caller may be TOLD about them is
    `authorize()`'s job alone, so the same resolved subject can be
    authorized under different rules by different callers (e.g. Trace vs.
    Timeline) without two different lookups."""
    now = now or datetime.now(timezone.utc)

    kind, normalized = detect_kind(identifier)

    if kind == "hostname":
        macs = macs_for_hostname(normalized, accessible_ids)
        if len(macs) > 1:
            return ClientSubject(
                kind="hostname",
                identifier=identifier,
                hostname=normalized,
                candidates=[{"mac": m, "hostname": normalized} for m in sorted(macs)],
                fetched_at={"device": now, "leases": now, "reservations": now},
            )
        if len(macs) == 1:
            kind, normalized = "mac", next(iter(macs))
        else:
            return ClientSubject(
                kind="hostname",
                identifier=identifier,
                hostname=normalized,
                fetched_at={"device": now, "leases": now, "reservations": now},
            )

    if kind == "mac":
        mac = normalized
        device = load_device(mac)
        t_device = datetime.now(timezone.utc)
        leases4 = load_leases4(mac)
        t_leases = datetime.now(timezone.utc)
        reservations = load_reservations4(mac_hex(mac))
        t_res = datetime.now(timezone.utc)
        leases6, leases6_why = _leases6_or_why(load_leases6, mac, accessible_ids)
        ip = (leases4[0]["ip"] if leases4 else "") or ((device or {}).get("last_ip") or "")
        subnet_ids = {
            *([device["last_subnet_id"]] if device and device.get("last_subnet_id") else []),
            *(row["subnet_id"] for row in leases4 if row.get("subnet_id")),
            *(row["subnet_id"] for row in reservations if row.get("subnet_id")),
        }
        return ClientSubject(
            kind="mac",
            identifier=identifier,
            mac=mac,
            ip=ip,
            hostname=(leases4[0]["hostname"] if leases4 else "") or ((device or {}).get("last_hostname") or ""),
            leases4=leases4,
            leases6=leases6,
            leases6_not_read=leases6_why,
            reservations=reservations,
            reservations_unread=unread_of(reservations),
            device=device,
            subnet_ids=frozenset(subnet_ids),
            duid_links=load_duid_links(mac),
            fetched_at={"device": t_device, "leases": t_leases, "reservations": t_res},
        )

    if kind == "ipv4":
        ip = normalized
        holder = mac_from_ip(ip)
        t_leases = datetime.now(timezone.utc)
        leases4 = load_leases4("", ip)
        device = load_device(holder) if holder else None
        t_device = datetime.now(timezone.utc)
        reservations = load_reservations4(mac_hex(holder)) if holder else []
        t_res = datetime.now(timezone.utc)
        previous = previous_holders_for_ip(ip, holder)
        leases6, leases6_why = _leases6_or_why(load_leases6, holder, accessible_ids) if holder else ([], "")
        subnet_ids = {
            *([device["last_subnet_id"]] if device and device.get("last_subnet_id") else []),
            *(row["subnet_id"] for row in leases4 if row.get("subnet_id")),
            *(row["subnet_id"] for row in reservations if row.get("subnet_id")),
        }
        return ClientSubject(
            kind="ipv4",
            identifier=identifier,
            mac=holder,
            ip=ip,
            hostname=(leases4[0]["hostname"] if leases4 else "") or ((device or {}).get("last_hostname") or ""),
            leases4=leases4,
            leases6=leases6,
            leases6_not_read=leases6_why,
            reservations=reservations,
            reservations_unread=unread_of(reservations),
            device=device,
            subnet_ids=frozenset(subnet_ids),
            holder_mac=holder,
            previous_holders=previous,
            fetched_at={"device": t_device, "leases": t_leases, "reservations": t_res},
        )

    if kind in ("ipv6", "duid"):
        return _resolve_v6(kind, normalized, identifier, now, accessible_ids)

    # unknown — an honestly-empty subject rather than a guess; the page says nothing matched.
    return ClientSubject(
        kind=kind,
        identifier=identifier,
        ip=normalized if kind == "ipv6" else "",
        duid=normalized if kind == "duid" else "",
        fetched_at={"device": now, "leases": now, "reservations": now},
    )


# ── authorize() ──────────────────────────────────────────────────────────────


def _holds_typed_address(subject: "ClientSubject", leases6: list, reservations6: list) -> bool:
    """(Q286, KN) For a subject found by a typed IPv6 ADDRESS: is that address one of a lease or reservation the caller may see? A client that
    has something visible elsewhere is not thereby told that a hidden or global address is its own."""
    typed = _canonical_v6(subject.identifier)
    named = [lease.get("address") for lease in leases6]
    named += [r.get("address") for host in reservations6 for r in host.get("reservations") or []]
    return bool(typed) and any(_canonical_v6(str(value)) == typed for value in named if value)


def _subnet_ok(subnet_id, accessible_ids) -> bool:
    try:
        return subnet_id is not None and int(subnet_id) in accessible_ids
    except (TypeError, ValueError):
        return False


def _is_global(row) -> bool:
    """A reservation with no subnet (Kea's global reservation): nothing to restrict it on."""
    try:
        return int(row.get("subnet_id") or 0) == 0
    except (TypeError, ValueError):
        return False


def names_a_subnet(view: "ClientSubject") -> bool:
    """Did anything survive that places this client in a subnet (the question Timeline asks)?

    v5.65.8 (Q97 f): a KEPT global reservation counts. `authorize` keeps a reservation with no subnet
    for every caller (ARCHITECTURE section 2), but the gate that decides whether the Investigate page
    shows anything asked `subnet_id_for()`, which is None for subnet 0 - so a client known only by a
    global reservation survived authorization and was then hidden, by MAC and by hostname alike, from
    exactly the callers the reservation is kept for."""
    from jen.services.timeline import subnet_id_for

    if subnet_id_for(view.device, view.lease, view.reservation) is not None:
        return True
    if view.leases6 or view.reservations6:
        # (Q134) what `authorize` left of a v6 lease or reservation was kept because its v6 subnet is paired to a v4
        # subnet the caller may see, or (Q280) is given to the caller by its own id - for an unrestricted caller nothing is judged, and this question is not asked
        return True
    return any(_is_global(row) for row in view.reservations)


_names_a_subnet = names_a_subnet


def authorize(
    subject: ClientSubject, *, rule: str, accessible_ids=None, all_subnets: bool = True, resolver=None
) -> ClientSubject:
    """The view `subject` a caller may see under one of three policies
    (docs/ARCHITECTURE.md §2):

    * `per_object` — each object (device/lease/reservation) is judged on
      its OWN subnet independently, the Q55/Q56 "moved client" rule; an
      unrestricted caller (`accessible_ids is None`) gets `subject` back
      unchanged. Never raises — an object that isn't accessible is simply
      dropped from the view, the same as Timeline/the API have always done.
      v5.65.2 (Q91): EVERYTHING the resolver derived is judged, not just the
      three object lists — the MAC a typed address resolved to, `holder_mac`,
      `previous_holders`, `subnet_ids`, and each hostname candidate (resolved
      and judged like a subject of its own; `resolver` overrides `resolve`
      for tests). A global reservation (no subnet) is kept for everyone.
    * `all_known` — the subject qualifies only when EVERY subnet it is
      known in (`subject.subnet_ids`) is accessible; raises
      `ClientNotAuthorized` otherwise. A subject with no known subnet at
      all (never leased or reserved) requires `all_subnets`, the same as
      an unattributed device does elsewhere.
    * `unrestricted` — the caller needs `all_subnets` outright, regardless
      of this particular client (Trace, Doctor, config history); raises
      `ClientNotAuthorized` otherwise.
    """
    if rule == "per_object":
        if accessible_ids is None:
            return subject
        ids = _ids_as_given(accessible_ids)
        leases4 = [row for row in subject.leases4 if _subnet_ok(row.get("subnet_id"), ids)]
        reservations = [row for row in subject.reservations if _subnet_ok(row.get("subnet_id"), ids) or _is_global(row)]
        device = subject.device
        if device and not _subnet_ok(device.get("last_subnet_id"), ids):
            from jen.services.access import _DEVICE_PLACEMENT_FIELDS

            device = {**device, **dict.fromkeys(_DEVICE_PLACEMENT_FIELDS)}
        mac, holder_mac = subject.mac, subject.holder_mac
        previous = list(subject.previous_holders)
        # v6 objects are judged on their OWN v6 subnet's paired v4 subnet (Q134: the same rule Devices and search apply)
        leases6 = [a for a in subject.leases6 if _v6_visible(a.get("subnet_id"), ids)]
        reservations6 = [h for h in subject.reservations6 if _v6_visible(h.get("subnet_id"), ids)]
        duid, mac_source = subject.duid, subject.mac_source
        v6_kind = subject.kind in ("ipv6", "duid")
        # (Q286, KN) the TYPED address is judged, not only the client it led to: an address the caller may not see (a hidden subnet's, a global
        # reservation's) is answered as one nobody holds, whatever else of that client the caller may see
        unseen_address = subject.kind == "ipv6" and not _holds_typed_address(subject, leases6, reservations6)
        if unseen_address:
            leases6, reservations6 = [], []
        if v6_kind and not leases6 and not reservations6:
            # the client was found through a v6 lease or reservation in a subnet the caller cannot see: its MAC, its
            # device, its v4 leases and reservations, and (for a typed address) its DUID are all derived from that, so
            # none of them may show - the identifier alone is what the caller typed. The one thing a caller can derive
            # for themselves is the MAC a DUID-LL/LLT they typed embeds: when that is the MAC the subject resolved to,
            # what is left of its v4 side (already judged object by object above) is theirs to see.
            embedded = mac_from_v6([], subject.duid)[0] if subject.kind == "duid" else ""
            if embedded and embedded == subject.mac:
                mac, mac_source = embedded, "duid"
            else:
                mac = holder_mac = ""
                mac_source = ""
                device = None
                leases4 = []
                reservations = []
                previous = []
            if subject.kind == "ipv6":
                duid = ""
        elif v6_kind:
            # something v6 survived: the MAC may only come from what survived
            mac, mac_source = mac_from_v6(leases6, duid, subject.link_mac)
        if subject.kind == "ipv4" and not leases4:
            # v5.65.2 (Q91) - the client holding a typed address was found through a lease in a subnet
            # the caller cannot see. Its MAC, its device, its reservations, its v6 addresses and the
            # MACs that held the address before are all derived from that lease, so none of them may
            # show; the address alone is what the caller typed.
            mac = holder_mac = ""
            device = None
            reservations = []
            leases6 = []
            previous = []
        # v5.63.0 (Q82) fix — `ip`/`hostname` were set from the UNFILTERED
        # leases4/device during resolve() and, unlike device/leases4/
        # reservations above, were never recomputed here: a MAC subject
        # whose only lease sat in an inaccessible subnet kept showing that
        # lease's IP even after the lease itself was correctly dropped from
        # `leases4` — a real leak, caught by the moved-client fixture run
        # against the Investigation page. `ip` is only ever DERIVED for a
        # "mac"-kind subject; an "ipv4"-kind subject's `ip` is the identifier
        # the caller already typed, never overwritten (matching
        # build_timeline's own `supplied_ip` guard).
        hostname = (leases4[0].get("hostname") if leases4 else "") or ((device or {}).get("last_hostname") or "")
        ip = subject.ip
        if subject.kind == "mac":
            ip = (leases4[0].get("ip") if leases4 else "") or ((device or {}).get("last_ip") or "")
        elif v6_kind:
            typed_v6 = _canonical_v6(subject.identifier) if subject.kind == "ipv6" else ""
            ip = (leases4[0].get("ip") if leases4 else "") or ((device or {}).get("last_ip") or "") or typed_v6
            hostname = hostname or next((r["hostname"] for r in [*leases6, *reservations6] if r.get("hostname")), "")
        # (Q278) a MAC subject is told of the DUIDs linked to it only when one of their leases survived: a DUID whose leases the caller may
        # not see is not named to it. A subject found through hidden v6 objects has no link of its own either.
        link_mac = subject.link_mac if v6_kind and (leases6 or reservations6) else ""
        kept_duids = {(a.get("duid_hex") or "").lower() for a in leases6}
        duid_links = [link for link in subject.duid_links if link["duid"] in kept_duids]
        candidates = []
        if subject.candidates:
            resolve_fn = resolver or resolve
            for cand in subject.candidates:
                judged = authorize(
                    resolve_fn(cand["mac"], accessible_ids=ids, all_subnets=False),
                    rule="per_object",
                    accessible_ids=ids,
                )
                if _names_a_subnet(judged):
                    candidates.append(cand)
        return replace(
            subject,
            device=device,
            leases4=leases4,
            leases6=leases6,
            reservations6=reservations6,
            duid=duid,
            mac_source=mac_source,
            reservations=reservations,
            ip=ip,
            hostname=hostname,
            mac=mac,
            holder_mac=holder_mac,
            previous_holders=previous,
            link_mac=link_mac,
            duid_links=duid_links,
            subnet_ids=frozenset()
            if unseen_address
            else frozenset(i for i in subject.subnet_ids if _subnet_ok(i, ids)),
            candidates=candidates,
        )

    if rule == "all_known":
        if all_subnets:
            return subject
        if not subject.subnet_ids:
            raise ClientNotAuthorized("This client has no known subnet, and you don't have access to all subnets.")
        if not subject.subnet_ids.issubset(set(accessible_ids or ())):
            raise ClientNotAuthorized("You do not have access to every subnet this client is known in.")
        return subject

    if rule == "unrestricted":
        if not all_subnets:
            raise ClientNotAuthorized("This view needs access to all subnets.")
        return subject

    raise ValueError(f"unknown authorize() rule: {rule!r}")

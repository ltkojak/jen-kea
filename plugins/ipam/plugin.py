"""
IPAM Lite plugin for Jen.
Full IP address space management for Kea-managed and unmanaged subnets.
Version lives in manifest.json — not duplicated here.

v1.5.0 — the "Jen already knows this" release. Everything Jen holds
about a subnet is used before an address is called available or a
count is made: the gateway, DNS servers, pools, the Kea servers' and
Jen host's own addresses (Jen's `subnet_context`, v5.30.0), the
`devices` table (a device's name/owner/vendor beside its lease), and
the plugin's own entries — so an address inside a DHCP pool is marked
as such, infrastructure addresses are labeled instead of "available",
a static entry whose IP now carries a dynamic lease is a *conflict*,
and "next free outside the pools" is one click. Overview counts no
longer enumerate every host address of every subnet, and the detail
page collapses long runs of available addresses into one row.
"""

import csv
import html
import io
import ipaddress
import json
import logging
import os as _os
import re

from flask import (
    Blueprint,
    Response,
    abort,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    stream_with_context,
    url_for,
)
from flask_login import current_user, login_required

from jen.plugin_api import is_admin_or_above, safe_row

logger = logging.getLogger(__name__)

bp = Blueprint(
    "ipam",
    __name__,
    template_folder="templates",
    root_path=_os.path.dirname(_os.path.abspath(__file__)),
    url_prefix="/network/ipam",
)

# URL kind → DB kind. 'kea' = Kea-managed subnet, 'u' = unmanaged (IPAM-only).
_KIND_DB = {"kea": "kea", "u": "ipam"}

_FILENAME_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")

# Hard cap on unmanaged subnet size: nothing larger than a /16.
_MAX_PREFIX = 16
# The detail page collapses runs of available addresses by default at EVERY
# prefix length up to a /32 (v1.6.1). It used to stop at a /22, so a /24 —
# the size nearly every subnet is — rendered all 254 rows: 11,337 px tall on
# a desktop and 33,512 px on a phone, almost all of it empty addresses.
# `?all=1` and the per-run expand still show everything.
_COLLAPSE_PREFIX = 32
# A run of at least this many consecutive available addresses becomes one
# row on the detail page; a shorter run is cheaper to show than to summarize,
# so the floor is what keeps a nearly-full /29 readable.
_MIN_RUN = 4
# ?all=1 (every address, uncollapsed) is refused above this size (v1.6.4): a /16 is 65,534 rows.
_MAX_ALL_PREFIX = 22
# v1.8.3 (IPAM-4) - the most addresses of ONE collapsed run that are ever drawn as rows, whatever asked for it
_MAX_EXPAND = 256
# Range operations (mark/clear a from–to span) are capped per action.
_RANGE_MAX = 1024

# Statuses. 'infrastructure' and 'conflict' are derived (never stored).
_DESIGNATED = ("static", "planned")
_ALL_STATUSES = ("available", "dynamic", "reserved", "static", "planned", "infrastructure", "conflict")

# ── Import ────────────────────────────────────────────────────────────────────

_IMPORT_FORMATS = {"jen", "netbox", "generic"}
_IMPORT_MAX_ROWS = 2000
# v1.5.2 — _read_csv_rows() used to read the whole upload into memory before
# _IMPORT_MAX_ROWS ever applied, and Jen sets no MAX_CONTENT_LENGTH. 2 MB is
# about 40x the row cap at Netbox-export row widths, so a legitimate import
# never gets near it.
_IMPORT_MAX_BYTES = 2 * 1024 * 1024

# Netbox IPAM status values → Jen entry status. 'reserved' in Netbox means
# "set aside, not actively assigned yet" — the same idea as Jen's own
# 'planned' status, so that's a natural mapping rather than a guess.
# 'dhcp'/'slaac' rows are Netbox's record of a dynamically-assigned address;
# Kea already owns that state for managed subnets, so those rows are skipped.
_NETBOX_STATUS_MAP = {
    "active": "static",
    "reserved": "planned",
    "deprecated": "static",
    "dhcp": None,
    "slaac": None,
}
# The inverse, for the Netbox-shaped export.
_NETBOX_EXPORT_STATUS = {
    "static": "active",
    "planned": "reserved",
    "reserved": "active",
    "dynamic": "dhcp",
    "infrastructure": "active",
    "conflict": "active",
}

# Column-name aliases used to sniff a generic/unknown CSV export.
_GENERIC_HEADER_ALIASES = {
    "ip": ["ip", "ip address", "ipaddress", "address", "ipaddr"],
    "label": ["label", "name", "device", "device name"],
    "hostname": ["hostname", "dns_name", "dns name", "fqdn"],
    "mac": ["mac", "mac address", "hwaddr", "hardware address"],
    "owner": ["owner", "tenant", "assigned to", "contact"],
    "notes": ["notes", "description", "comments", "comment"],
    "status": ["status", "state"],
}


# ── DB helpers ────────────────────────────────────────────────────────────────


def _jen_db():
    from jen.plugin_api import get_jen_db

    return get_jen_db()


def _leases4_of_subnet(subnet_id):
    from jen.plugin_api import leases4_of_subnet

    return leases4_of_subnet(subnet_id)


def _reservations4(scope=None):
    from jen.plugin_api import reservations4

    return reservations4() if scope is None else reservations4(scope=scope)


def _job_scope():
    """v1.10.1 - what a read made by Jen's own job passes: `{"scope": EVERY_SUBNET}` ("nobody is being answered") on a Jen that has
    the name (7.4.0-beta.5), else nothing."""
    import jen.plugin_api as plugin_api

    every = getattr(plugin_api, "EVERY_SUBNET", None)
    return {"scope": every} if every else {}


# v1.10.1 (JA) - a GLOBAL kea reservation's address counts as taken for everybody; who holds it is for an account with every subnet.
# Jen leaves the holder out of the row it hands to anyone else and marks it `withheld`; IPAM shows these words in its place.
NOT_SHOWN = "Reserved (not shown)"


def _accessible_subnets():
    from jen.plugin_api import get_accessible_subnet_map

    return get_accessible_subnet_map()


def _assert_kea_access(subnet_id, notify=True):
    from jen.plugin_api import assert_subnet_access

    return assert_subnet_access(subnet_id, notify=notify)


def _require_write():
    """v1.5.2 — Jen's viewer tier is read-only everywhere else; IPAM's five
    write routes (save_entry, delete_entry, range_action, import_preview,
    import_commit) used to check only subnet access via _check_access, never
    the role — the templates hid the buttons from viewers, but the routes
    themselves were open to anyone with subnet access. Every write route
    calls this FIRST, before _check_access and before touching
    request.form/request.files.

    This stays IPAM's own rather than plugin_api.require_write: a refused viewer is sent back to the subnet
    page they posted from, and that URL needs the route's own `kind` and `subnet_id`, which the shared
    decorator (it builds its redirect from an endpoint name alone) cannot supply."""
    if is_admin_or_above():
        return True
    flash("Viewers can look at IPAM but not change it.", "error")
    return False


def _audit(action, target, detail):
    try:
        from jen.plugin_api import audit

        audit(action, target, detail)
    except Exception as e:
        logger.error(f"IPAM: audit failed: {e}")


def _normalize_mac(raw):
    """'' for no MAC given, the lowercase MAC for a valid one, None for garbled input.

    v1.6.4 — delegates to plugin_api's normalize_mac(), which returns None for BOTH a blank and a
    garbled value (a plugin route asking "is this a real MAC" has no reason to treat them
    differently); this wrapper keeps IPAM's own "blank is fine, garbage is an error" distinction so
    every existing call site is unchanged."""
    if not raw:
        return ""
    from jen.plugin_api import normalize_mac

    return normalize_mac(raw)


def _format_identifier(hex_str, ident_type):
    """Format a Kea host identifier for display. Only type 0 (hw-address) is a MAC."""
    if not hex_str:
        return ""
    if ident_type == 0 and len(hex_str) == 12:
        return ":".join(hex_str[i : i + 2] for i in range(0, 12, 2)).lower()
    # Non-MAC identifier (client-id, DUID, circuit-id) — show raw hex, labeled.
    return f"id:{hex_str.lower()}"


# ── Unmanaged subnet store ────────────────────────────────────────────────────


def _get_ipam_subnets():
    """Return {id: {name, cidr, description, gateway}} for all unmanaged subnets."""
    subnets = {}
    db = _jen_db()
    try:
        with db.cursor() as cur:
            cur.execute("SELECT id, name, cidr, description, gateway FROM ipam_subnets ORDER BY cidr")
            for row in cur.fetchall():
                subnets[row["id"]] = {
                    "name": row["name"],
                    "cidr": row["cidr"],
                    "description": row["description"] or "",
                    "gateway": row.get("gateway") or "",
                }
    finally:
        db.close()
    return subnets


def _get_subnet(kind, subnet_id):
    """Return the subnet info dict for a kind+id, or None."""
    if kind == "kea":
        return _accessible_subnets().get(subnet_id)
    return _get_ipam_subnets().get(subnet_id)


# ── What Jen already knows about a subnet ─────────────────────────────────────


def _bare_ctx(cidr, gateway=""):
    """The context for a subnet Jen holds no Kea config for (an unmanaged
    subnet, or a Jen older than 5.30.0): network/broadcast, an optional
    operator-recorded gateway, no pools."""
    infra = {}
    try:
        network = ipaddress.IPv4Network(cidr, strict=False)
    except ValueError:
        return {"gateways": [], "dns": [], "pools": [], "infrastructure": {}, "notes": ""}
    if network.prefixlen < 31:
        infra[str(network.network_address)] = "network"
        infra[str(network.broadcast_address)] = "broadcast"
    gateways = []
    if gateway:
        try:
            if ipaddress.IPv4Address(gateway) in network:
                gateways = [gateway]
                infra.setdefault(gateway, "gateway")
        except ValueError:
            pass
    return {"gateways": gateways, "dns": [], "pools": [], "infrastructure": infra, "notes": ""}


def _subnet_ctx(kind, subnet_id, subnet):
    """Jen's subnet_context() for a Kea subnet (gateway, DNS, pools, the
    Kea servers' and Jen host's addresses, notes), else the bare one."""
    if kind == "kea":
        try:
            from jen.plugin_api import subnet_context

            ctx = subnet_context(subnet_id)
            if ctx:
                return ctx
        except Exception as e:
            logger.warning(f"IPAM: subnet_context unavailable for {subnet_id}: {e}")
        return _bare_ctx(subnet["cidr"])
    return _bare_ctx(subnet["cidr"], subnet.get("gateway", ""))


def _in_pool(ctx, ip):
    try:
        n = int(ipaddress.IPv4Address(ip))
    except ValueError:
        return False
    return any(first <= n <= last for first, last, _t in ctx.get("pools", []))


_INFRA_LABELS = {
    "gateway": "Gateway",
    "dns": "DNS server",
    "kea-server": "Kea server",
    "jen-host": "Jen host",
    "network": "Network",
    "broadcast": "Broadcast",
}


def _devices_by_mac(macs):
    """{mac: {name, owner, manufacturer, device_type, icon}} from Jen's
    devices table for the given MACs. Best effort — {} on any failure."""
    macs = [m for m in macs if m and not m.startswith("id:")]
    if not macs:
        return {}
    out = {}
    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            # One fixed statement per MAC (never a runtime-built IN list —
            # Jen's bandit gate scans the bundled copy).
            for mac in macs:
                cur.execute(
                    "SELECT mac, device_name, owner, manufacturer, manufacturer_override, device_type, "
                    "device_type_override, device_icon, device_icon_override FROM devices WHERE mac=%s",
                    (mac,),
                )
                row = cur.fetchone()
                if row:
                    out[mac] = {
                        "name": row.get("device_name") or "",
                        "owner": row.get("owner") or "",
                        "manufacturer": row.get("manufacturer_override") or row.get("manufacturer") or "",
                        "device_type": row.get("device_type_override") or row.get("device_type") or "",
                        "icon": row.get("device_icon_override") or row.get("device_icon") or "",
                    }
    except Exception as e:
        logger.warning(f"IPAM: devices lookup failed: {e}")
    finally:
        if db:
            db.close()
    return out


# ── Address space ─────────────────────────────────────────────────────────────


class _LookupFailed(Exception):
    """v1.8.3 (IPAM-1, IPAM-5) - a lookup did not answer. "Nothing there" and "could not ask" were one answer: with the Kea
    database away, `_load_kea_sets` returned two empty dicts, so the conflict job read "no conflicts" and forgot every one
    it had announced, next-free handed out an address a lease held, and a save skipped the check that a lease or a
    reservation already owns the address. A caller that DECIDES something from the answer passes `strict=True` and gets
    this; a page that only shows the answer still gets the empty one.

    v1.8.4 (BG6) - it says WHICH read failed: `source` is "kea" (Kea's leases and reservations) or "entries" (IPAM's own
    table). There was one refusal sentence and it named Kea even when IPAM's own table was the read that did not answer.
    `str(e)` stays the plain name of what could not be read, for the log."""

    def __init__(self, what, source):
        super().__init__(what)
        self.source = source


LOOKUP_REFUSAL = "Could not check Kea's leases and reservations - nothing was changed. Try again in a moment."
ENTRIES_REFUSAL = "Could not read IPAM's own entries - nothing was changed. Try again in a moment."
_API_ENTRIES_UNREAD = "IPAM's entries could not be read"


def _refusal(failed):
    """v1.8.4 (BG6) - the flash sentence for the read that failed."""
    return ENTRIES_REFUSAL if failed.source == "entries" else LOOKUP_REFUSAL


def _api_refusal(failed, kea_sentence):
    """v1.8.4 (BG6) - the API's 503 for the read that failed: the route's own sentence about Kea, or the one sentence the
    list API already used for IPAM's own table."""
    return jsonify({"error": _API_ENTRIES_UNREAD if failed.source == "entries" else kea_sentence}), 503


def _load_kea_sets(subnet_id, cidr=None, strict=False, scope=None):
    """(active_leases {ip: {hostname, mac}}, reservations {ip: {hostname, mac, host_id}}).

    An "active lease" is Jen's own definition (client_subject.py): state 0 AND not past its expiry
    (1.6.3: this used to be state 0 alone, so an expired-but-not-yet-reclaimed lease kept an address
    "in use"). Reservations are the subnet's own PLUS, when `cidr` is given, every GLOBAL one (a host
    with no subnet, which Kea applies everywhere) whose fixed address falls inside that subnet: it used
    to compose as "available", so next-free, the API and the range skip-set handed out an address Kea
    would never give to anyone else. Network Discovery's `_load_kea` includes them the same way."""
    active_leases = {}
    reservations = {}
    network = None
    if cidr:
        try:
            network = ipaddress.IPv4Network(cidr, strict=False)
        except ValueError:
            network = None
    try:
        for row in _leases4_of_subnet(subnet_id):
            if not row["ip"]:
                continue
            active_leases[row["ip"]] = {
                "hostname": row["hostname"] or "",
                "mac": _format_identifier(row["mac_hex"], 0),
            }
        for row in _reservations4() if scope is None else _reservations4(scope):
            if not row["ip"]:
                continue
            is_global = row["subnet_id"] is None  # a global reservation counts only where its address falls
            if not is_global and str(row["subnet_id"]) != str(subnet_id):
                continue
            if is_global and (network is None or ipaddress.IPv4Address(row["ip"]) not in network):
                continue
            # Kea's row id (host_id) exists only where reservations are in MySQL: the key stays, its value is None.
            if row.get("withheld"):
                reservations.setdefault(row["ip"], {"hostname": "", "mac": "", "host_id": None, "withheld": True})
                continue
            reservations[row["ip"]] = {
                "hostname": row["hostname"] or "",
                "mac": _format_identifier(row["ident_hex"], row["ident_type"]),
                "host_id": None,
            }
    except Exception as e:
        logger.error(f"IPAM: Kea DB error for subnet {subnet_id}: {e}")
        if strict:
            raise _LookupFailed("Kea's leases and reservations", "kea") from e
    return active_leases, reservations


def _load_entries(db_kind, subnet_id, strict=False, family=4):
    """IPAM's own entries of one subnet, `{ip: row}`. v1.10.0 - `family` says whose subnet id it is: an IPv4 subnet and an IPv6
    subnet number on their own, so id 1 of each are two subnets, and every read and write of this table names the family."""
    ipam_entries = {}
    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            cur.execute(
                """
                SELECT ip, label, owner, notes, hostname, mac, duid, is_static, entry_status
                FROM ipam_static_entries
                WHERE subnet_kind=%s AND subnet_id=%s AND family=%s
            """,
                (db_kind, subnet_id, family),
            )
            for row in cur.fetchall():
                ipam_entries[row["ip"]] = row
    except Exception as e:
        logger.error(f"IPAM: entries error for {db_kind}/{subnet_id} (IPv{family}): {e}")
        if strict:
            raise _LookupFailed("IPAM's own entries", "entries") from e
    finally:
        if db:
            db.close()
    return ipam_entries


def _designation_blocker(ip, status, leases, reservations, existing):
    """Pure: why `ip` cannot be newly marked static/planned, or "". A Kea reservation or a live lease
    already owns the address, and range_action already skips those; the single-entry form and the API
    used to accept it and the page then showed a conflict nobody meant to create. An address that is
    ALREADY designated stays editable (its label or notes), so a conflict that arose the other way
    round - the lease came after the entry - can still be worked on."""
    if status not in _DESIGNATED:
        return ""
    if existing and _designated_status(existing) in _DESIGNATED:
        return ""
    if ip in reservations:
        return f"{ip} is a Kea reservation, so it cannot also be marked {status}."
    if ip in leases:
        return f"{ip} is held by a DHCP lease right now, so it cannot be marked {status} until the lease ends."
    return ""


def _designated_status(entry_row):
    s = entry_row.get("entry_status") or ("static" if entry_row.get("is_static") else "available")
    return s if s in _DESIGNATED else "available"


def _compose_entry(ip, active_leases, reservations, ipam_entries, ctx, devices):
    """Pure: ONE address's entry. Precedence: reservation > lease (a designated entry under a lease
    is a *conflict*, not silently 'dynamic') > infrastructure > static/planned > available.

    v1.6.4 — factored out of `_compose_space` so the CSV export and the collapsed detail view can
    build a single address's row without materializing the whole subnet first."""
    infra = ctx.get("infrastructure", {})
    entry = {
        "ip": ip,
        "hostname": "",
        "mac": "",
        "label": "",
        "owner": "",
        "notes": "",
        "host_id": None,
        "status": "available",
        "designated": "",
        "infra": "",
        "in_pool": _in_pool(ctx, ip),
        "device": None,
    }
    s = ipam_entries.get(ip)
    if s:
        entry["label"] = s.get("label") or ""
        entry["owner"] = s.get("owner") or ""
        entry["notes"] = s.get("notes") or ""
        entry["hostname"] = s.get("hostname") or ""
        entry["mac"] = s.get("mac") or ""
        entry["designated"] = _designated_status(s)

    if ip in reservations:
        r = reservations[ip]
        entry["status"] = "reserved"
        entry["host_id"] = r["host_id"]
        entry["hostname"] = r["hostname"] or entry["hostname"]
        entry["mac"] = r["mac"] or entry["mac"]
        if ip in active_leases:
            entry["hostname"] = entry["hostname"] or active_leases[ip]["hostname"]
            entry["mac"] = entry["mac"] or active_leases[ip]["mac"]
        if r.get("withheld"):
            # v1.10.1 (JA) - no name, MAC or link of the hidden holder; a lease on the address is this subnet's own and is shown
            lease = active_leases.get(ip) or {}
            entry["withheld"] = True
            entry["hostname"] = lease.get("hostname") or NOT_SHOWN
            entry["mac"] = lease.get("mac") or ""
    elif ip in active_leases:
        lease = active_leases[ip]
        # v1.5.0 — a designated static/planned address that a DHCP client
        # is now using is a conflict, not a lease that "wins".
        entry["status"] = "conflict" if entry["designated"] in _DESIGNATED else "dynamic"
        entry["hostname"] = lease["hostname"] or entry["hostname"]
        entry["mac"] = lease["mac"] or entry["mac"]
    elif ip in infra:
        entry["status"] = "infrastructure"
        entry["infra"] = infra[ip]
        if not entry["label"]:
            entry["label"] = _INFRA_LABELS.get(infra[ip], infra[ip])
    elif entry["designated"] in _DESIGNATED:
        entry["status"] = entry["designated"]

    if entry["mac"] and entry["mac"] in devices:
        entry["device"] = devices[entry["mac"]]
    return entry


def _compose_space(all_ips, active_leases, reservations, ipam_entries, ctx, devices=None):
    """Pure: the per-address entries, in the order given. See `_compose_entry` for the rule per address."""
    devices = devices or {}
    return [_compose_entry(ip, active_leases, reservations, ipam_entries, ctx, devices) for ip in all_ips]


def _build_address_space(kind, subnet_id, cidr, ctx=None, subnet=None):
    """Every host address of the subnet, with status, annotations, pool
    membership, infrastructure label and (Kea subnets) the device Jen
    knows for the MAC."""
    try:
        network = ipaddress.IPv4Network(cidr, strict=False)
    except ValueError:
        return []
    all_ips = [str(h) for h in network.hosts()]
    db_kind = _KIND_DB[kind]
    if ctx is None:
        ctx = _subnet_ctx(kind, subnet_id, subnet or {"cidr": cidr})
    active_leases, reservations = _load_kea_sets(subnet_id, cidr) if kind == "kea" else ({}, {})
    ipam_entries = _load_entries(db_kind, subnet_id)
    devices = {}
    if kind == "kea":
        macs = {v["mac"] for v in active_leases.values()} | {v["mac"] for v in reservations.values()}
        devices = _devices_by_mac(sorted(m for m in macs if m))
    return _compose_space(all_ips, active_leases, reservations, ipam_entries, ctx, devices)


# v1.8.0 - the address map: one cell per host address above the table. A cell's color is the class the
# utilization bar already uses for that status (`_bar_widths.html`), so the page has ONE legend.
_MAP_CLASS = {
    "dynamic": "ip-seg-dyn",
    "reserved": "ip-seg-res",
    "static": "ip-seg-sta",
    "planned": "ip-seg-pla",
    "infrastructure": "ip-seg-inf",
    "conflict": "ip-seg-con",
}


def _map_cells(space):
    """Pure: an already-built space as map cells, in address order - `{"ip", "octet", "status", "cls"}`.
    `octet` is the last octet, the text the cell shows. `cls` is the whole class attribute: `ip-cell`, the
    status's bar class (none for an available address) and `ip-cell-pool` for an address inside a DHCP pool."""
    cells = []
    for e in space:
        classes = ["ip-cell"]
        if e["status"] in _MAP_CLASS:
            classes.append(_MAP_CLASS[e["status"]])
        if e["in_pool"]:
            classes.append("ip-cell-pool")
        cells.append(
            {"ip": e["ip"], "octet": e["ip"].rsplit(".", 1)[1], "status": e["status"], "cls": " ".join(classes)}
        )
    return cells


def _map_blocks(network, cells):
    """Pure: the map's cells grouped for drawing (v1.8.2) - one block per /24 the subnet covers, each
    `{"label", "cells"}`. `label` is the block's first address (the subnet's own for a subnet inside one
    /24). `cells` holds one entry per address of the block, in order, so a row of 32 always starts on the
    block's first address: a cell from `cells`, or None where the address is not a host (the network and
    the broadcast address), which is drawn as a gap. None in, None out: a subnet above a /22 has no map."""
    if not cells:
        return None
    by_ip = {c["ip"]: c for c in cells}
    first, last = int(network.network_address), int(network.broadcast_address)
    blocks = []
    for start in range(first - first % 256, last + 1, 256):
        low, high = max(start, first), min(start + 255, last)
        blocks.append(
            {
                "label": str(ipaddress.IPv4Address(low)),
                "cells": [by_ip.get(str(ipaddress.IPv4Address(n))) for n in range(low, high + 1)],
            }
        )
    return blocks


def _address_map(network, active_leases, reservations, ipam_entries, ctx):
    """Pure: the map's cells for a subnet up to a /22 (1,022 cells), None for a larger one - the same
    ceiling as `?all=1`, for the same reason: a cell per address of a /16 is 65,534 elements."""
    if network.prefixlen < _MAX_ALL_PREFIX:
        return None
    all_ips = [str(h) for h in network.hosts()]
    return _map_cells(_compose_space(all_ips, active_leases, reservations, ipam_entries, ctx))


def _count_sets(total_hosts, host_ips_in, active_leases, reservations, ipam_entries, ctx):
    """Pure set arithmetic — the overview never enumerates the address
    space (v1.5.0; the old count built every host of every subnet)."""
    res = {ip for ip in reservations if host_ips_in(ip)}  # a global reservation elsewhere is not this subnet's
    leases = set(active_leases)
    designated = {ip for ip, r in ipam_entries.items() if _designated_status(r) in _DESIGNATED}
    infra = {ip for ip in ctx.get("infrastructure", {}) if host_ips_in(ip)}
    dynamic = leases - res
    conflict = dynamic & designated
    dynamic -= conflict
    infra -= res | leases
    static = {ip for ip in designated - res - leases - infra if _designated_status(ipam_entries[ip]) == "static"}
    planned = {ip for ip in designated - res - leases - infra if _designated_status(ipam_entries[ip]) == "planned"}
    counts = {
        "total": total_hosts,
        "reserved": len(res),
        "dynamic": len(dynamic),
        "conflict": len(conflict),
        "infrastructure": len(infra),
        "static": len(static),
        "planned": len(planned),
    }
    counts["used"] = sum(counts[k] for k in ("reserved", "dynamic", "conflict", "infrastructure", "static", "planned"))
    counts["available"] = max(total_hosts - counts["used"], 0)
    counts["pct"] = round(counts["used"] / total_hosts * 100) if total_hosts else 0
    return counts


def _count_space(space):
    """Counts from an already-built space (the detail page)."""
    counts = dict.fromkeys(_ALL_STATUSES, 0)
    counts["total"] = len(space)
    for e in space:
        counts[e["status"]] = counts.get(e["status"], 0) + 1
    counts["used"] = counts["total"] - counts["available"]
    counts["pct"] = round(counts["used"] / counts["total"] * 100) if counts["total"] else 0
    return counts


def _summary(kind, subnet_id, subnet):
    """Overview card numbers without building the space.

    v1.8.5 - `entries` is how many entries of IPAM's own this subnet holds (an annotation with no designation counts), from
    the read this function already made, or None when that read did not answer. The overview shows its first-run block
    only when every subnet answered 0, so a table that could not be read is never taken for an empty one."""
    network = ipaddress.IPv4Network(subnet["cidr"], strict=False)
    total = max(network.num_addresses - (2 if network.prefixlen < 31 else 0), 0)
    ctx = _subnet_ctx(kind, subnet_id, subnet)
    leases, res = _load_kea_sets(subnet_id, subnet["cidr"]) if kind == "kea" else ({}, {})
    try:
        entries = _load_entries(_KIND_DB[kind], subnet_id, strict=True)
        held = len(entries)
    except _LookupFailed:
        entries, held = {}, None
    counts = _count_sets(total, lambda ip: _host_in_network(network, ip), leases, res, entries, ctx)
    counts["entries"] = held
    return counts


def _host_in_network(network, ip):
    """Is `ip` a host address of `network` (not the network or broadcast address)?"""
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return a in network and a not in (network.network_address, network.broadcast_address)


def _should_collapse(prefixlen, all_arg):
    """Pure: does the detail page collapse runs of available addresses?
    Always, unless the caller asked for every address (`?all=1`)."""
    return all_arg != "1" and prefixlen <= _COLLAPSE_PREFIX


def _collapse_runs(space, collapse, expand=None, min_run=_MIN_RUN):
    """Pure: table rows for the detail page. With `collapse`, a run of
    ≥ min_run consecutive available addresses becomes one row
    {"run": True, "first", "last", "count", "in_pool"}; `expand` is a
    "first-last" text naming one run to show in full."""
    if not collapse:
        return list(space)
    rows = []
    i, n = 0, len(space)
    while i < n:
        e = space[i]
        if e["status"] != "available":
            rows.append(e)
            i += 1
            continue
        j = i
        while j < n and space[j]["status"] == "available" and space[j]["in_pool"] == e["in_pool"]:
            j += 1
        run = space[i:j]
        key = f"{run[0]['ip']}-{run[-1]['ip']}"
        if len(run) >= min_run and expand != key:
            rows.append(
                {
                    "run": True,
                    "first": run[0]["ip"],
                    "last": run[-1]["ip"],
                    "count": len(run),
                    "in_pool": e["in_pool"],
                    "key": key,
                }
            )
        else:
            rows.extend(run)
        i = j
    return rows


def _next_free(space):
    """The first available address outside every pool, from an ALREADY-BUILT space. Kept for the
    ?all=1 path, which already has one; the default path uses `_next_free_lazy` below."""
    for e in space:
        if e["status"] == "available" and not e["in_pool"]:
            return e["ip"]
    return None


def _occupied_addresses(active_leases, reservations, ipam_entries, ctx):
    """Every address that will NOT be a plain 'available' row: a lease, a reservation, an
    infrastructure address, or any ipam_static_entries row (even an 'available'-status one, since it
    may carry a label or a note worth showing on its own line)."""
    return set(active_leases) | set(reservations) | set(ctx.get("infrastructure", {})) | set(ipam_entries)


def _run_boundaries(network, ctx, occupied):
    """Pure: the sorted address values (as ints) where a collapsed run's state — occupied or
    available, in a pool or not — can change: the network's own host bounds, each occupied address
    (and the one after it, since a single occupied address always breaks a run), and each pool's
    start and one-past-its-end. Consecutive boundaries bracket a half-open run `[a, b)` that is
    either exactly one occupied address (b == a + 1) or a uniform available/in-pool stretch."""
    lo = int(network.network_address) + (1 if network.prefixlen < 31 else 0)
    hi = int(network.broadcast_address) - (1 if network.prefixlen < 31 else 0)
    points = {lo, hi + 1}
    for ip in occupied:
        try:
            v = int(ipaddress.IPv4Address(ip))
        except ValueError:
            continue
        if lo <= v <= hi:
            points.add(v)
            points.add(v + 1)
    for first, last, _t in ctx.get("pools", []):
        if last < lo or first > hi:
            continue
        points.add(max(first, lo))
        points.add(min(last, hi) + 1)
    return sorted(p for p in points if lo <= p <= hi + 1)


def _expand_window(a, b, expand, focus):
    """Pure: the half-open part `[start, end)` of the run `[a, b)` to show as rows, or None to leave it collapsed.

    v1.8.3 (IPAM-4) - at most `_MAX_EXPAND` addresses of a run are ever rows. `focus` (an address as an int: `?ip=`, `?at=`)
    inside the run opens that many around it; `expand` (`?expand=first-last`, as two ints) lying inside the run opens that
    range from its first address. Until 1.8.2 either one opened the WHOLE run, and on a sparse large subnet one run is
    nearly the whole subnet: the page's own Next free button on an unmanaged /16 answered with 65,534 table rows. What is
    left on each side stays a run with its own `first-last` key, so opening it shows the next `_MAX_EXPAND`."""
    if focus is not None and a <= focus < b:
        start = max(a, focus - _MAX_EXPAND // 2)
        end = min(b, start + _MAX_EXPAND)
        return max(a, end - _MAX_EXPAND), end
    if expand is not None and a <= expand[0] and expand[1] < b:
        return expand[0], min(expand[1] + 1, expand[0] + _MAX_EXPAND)
    return None


def _expand_range(expand):
    """`"first-last"` (already validated by `_parse_expand`) as two ints, or None."""
    if not expand or "-" not in expand:
        return None
    first, _, last = expand.partition("-")
    try:
        return int(ipaddress.IPv4Address(first)), int(ipaddress.IPv4Address(last))
    except ValueError:
        return None


def _build_rows_lazy(
    network, active_leases, reservations, ipam_entries, ctx, devices, expand=None, min_run=_MIN_RUN, focus=None
):
    """Pure: the SAME rows `_collapse_runs(_compose_space(...), collapse=True, expand, min_run)` would
    give for this subnet, without ever materializing the full address list. Every occupied address
    (`_occupied_addresses`) becomes its own entry row via `_compose_entry`; the address ranges between
    them collapse into run rows (or, when shorter than `min_run`, individual 'available' rows) exactly
    as the old builder did — `_run_boundaries` guarantees no boundary interval mixes occupied and
    available addresses, or two different in_pool states. The one difference since 1.8.3: an expanded
    run shows at most `_MAX_EXPAND` of its addresses (`_expand_window`)."""
    occupied = _occupied_addresses(active_leases, reservations, ipam_entries, ctx)
    bounds = _run_boundaries(network, ctx, occupied)
    expand_range = _expand_range(expand)
    try:
        focus_value = int(ipaddress.IPv4Address(focus)) if focus else None
    except ValueError:
        focus_value = None

    def entries(start, end):
        return [
            _compose_entry(str(ipaddress.IPv4Address(v)), active_leases, reservations, ipam_entries, ctx, devices)
            for v in range(start, end)
        ]

    def collapsed(start, end, in_pool):
        """The part of a run that stays closed: a run row, or its addresses when it is shorter than a run."""
        if end - start < min_run:
            return entries(start, end)
        first, last = str(ipaddress.IPv4Address(start)), str(ipaddress.IPv4Address(end - 1))
        return [
            {
                "run": True,
                "first": first,
                "last": last,
                "count": end - start,
                "in_pool": in_pool,
                "key": f"{first}-{last}",
            }
        ]

    rows = []
    for a, b in zip(bounds, bounds[1:], strict=False):
        length = b - a
        first_ip = str(ipaddress.IPv4Address(a))
        if length == 1 and first_ip in occupied:
            rows.append(_compose_entry(first_ip, active_leases, reservations, ipam_entries, ctx, devices))
            continue
        in_pool = _in_pool(ctx, first_ip)
        if length < min_run:
            rows.extend(entries(a, b))
            continue
        window = _expand_window(a, b, expand_range, focus_value)
        if window is None:
            rows.extend(collapsed(a, b, in_pool))
            continue
        rows.extend(collapsed(a, window[0], in_pool))
        rows.extend(entries(*window))
        rows.extend(collapsed(window[1], b, in_pool))
    return rows


def _next_free_lazy(network, active_leases, reservations, ipam_entries, ctx):
    """The first available address outside every pool, walking `network.hosts()` lazily and stopping
    at the first miss — what `_next_free(_build_address_space(...))` did after materializing every
    address of the subnet first; a /16 cost ~60 MB and roughly a second per request for this alone."""
    infra = ctx.get("infrastructure", {})
    for host in network.hosts():
        ip = str(host)
        if ip in reservations or ip in active_leases or ip in infra:
            continue
        entry = ipam_entries.get(ip)
        if entry and _designated_status(entry) in _DESIGNATED:
            continue
        if _in_pool(ctx, ip):
            continue
        return ip
    return None


def _can_see_unmanaged():
    """Unmanaged subnets aren't part of Jen's SUBNET_MAP, so the per-subnet
    restriction check can't apply to them — a user whose access is limited
    to specific Kea subnets gets none of them, the same way an out-of-scope
    Kea subnet is off-limits."""
    return bool(getattr(current_user, "all_subnets", False))


def _can_manage_unmanaged():
    """Creating or deleting an unmanaged subnet: an admin who can also SEE unmanaged subnets
    (an unrestricted account). An unmanaged subnet belongs to no Kea subnet, so it is a global
    object: a scoped admin used to be able to create ones they could never see, delete one by a
    guessed id, and read hidden subnets' names and CIDRs out of the overlap messages."""
    return is_admin_or_above() and _can_see_unmanaged()


def _all_kea_subnets():
    """EVERY Kea subnet Jen knows, not just the caller's: an overlap check against the caller's own
    subnets alone let an unmanaged network overlap a Kea subnet they cannot access."""
    from jen.plugin_api import subnet_map

    return subnet_map()


def _oversized_kea_subnet(kind, network):
    """v1.6.4 — a Kea subnet bigger than `_MAX_PREFIX` (the same cap `add_subnet` already enforces
    for unmanaged ones) still hit `_build_address_space`'s full materialization on every detail view,
    export and next-free call; those routes now refuse it the same way an oversized unmanaged one
    already was refused at creation."""
    return kind == "kea" and network.prefixlen < _MAX_PREFIX


def _check_access(kind, subnet_id, notify=True):
    """Access + existence check. Returns subnet info dict, or None if denied/missing. `notify=False`
    for a JSON route: a flash queued on an answer that is not a page shows on the NEXT page load."""
    if kind not in _KIND_DB:
        return None
    if kind == "kea" and not _assert_kea_access(subnet_id, notify=notify):
        # v1.6.4 - the JSON history route asks for notify=False and used to get it anyway: the kea
        # branch never looked at `notify` before this, so a flash was queued for the next page.
        return None
    if kind == "u" and not _can_see_unmanaged():
        if notify:
            flash("You do not have access to unmanaged subnets.", "error")
        return None
    return _get_subnet(kind, subnet_id)


# ── History ───────────────────────────────────────────────────────────────────


def _record_history(cur, ip, db_kind, subnet_id, action, label="", owner="", actor=None, family=4):
    """`actor` overrides current_user.username — the JSON API (v1.6.0) has
    no Flask-Login session, just an API key, so it passes its own actor
    string instead."""
    cur.execute(
        """
        INSERT INTO ipam_assignment_history
            (ip, subnet_kind, subnet_id, family, label, owner, action, acted_at, acted_by)
        VALUES (%s, %s, %s, %s, %s, %s, %s, UTC_TIMESTAMP(), %s)
    """,
        (ip, db_kind, subnet_id, family, label, owner, action, actor or current_user.username),
    )


def _history_rows(db_kind, subnet_id, ip=None, limit=25, family=4):
    db = None
    rows = []
    try:
        db = _jen_db()
        with db.cursor() as cur:
            if ip:
                cur.execute(
                    "SELECT ip, label, owner, action, acted_at, acted_by FROM ipam_assignment_history "
                    "WHERE subnet_kind=%s AND subnet_id=%s AND family=%s AND ip=%s "
                    "ORDER BY acted_at DESC, id DESC LIMIT %s",
                    (db_kind, subnet_id, family, ip, int(limit)),
                )
            else:
                cur.execute(
                    "SELECT ip, label, owner, action, acted_at, acted_by FROM ipam_assignment_history "
                    "WHERE subnet_kind=%s AND subnet_id=%s AND family=%s ORDER BY acted_at DESC, id DESC LIMIT %s",
                    (db_kind, subnet_id, family, int(limit)),
                )
            for r in cur.fetchall():
                rows.append(
                    {
                        "ip": r["ip"],
                        "label": r.get("label") or "",
                        "owner": r.get("owner") or "",
                        "action": r.get("action") or "",
                        "acted_at": r["acted_at"].strftime("%Y-%m-%d %H:%M") if r.get("acted_at") else "",
                        "acted_by": r.get("acted_by") or "",
                    }
                )
    except Exception as e:
        logger.error(f"IPAM: history error for {db_kind}/{subnet_id}: {e}")
    finally:
        if db:
            db.close()
    return rows


# ── Import ────────────────────────────────────────────────────────────────────


def _norm_header(h):
    return (h or "").strip().lower()


def _find_header(fieldnames, aliases):
    """Case-insensitive lookup of the first matching header name."""
    norm_map = {_norm_header(f): f for f in fieldnames}
    for alias in aliases:
        if alias in norm_map:
            return norm_map[alias]
    return None


def _extract_ip6(raw):
    """Pull a bare IPv6 address out of a cell, in its canonical spelling - tolerates Netbox-style '2001:db8::5/64'."""
    return _canon6((raw or "").strip().split("/")[0])


def _wrong_family(row, family_col, family):
    """Pure: does a CSV row SAY it belongs to the family that is not being imported? A file with no `family` column (every
    export before 1.10.0, and every IPv4 one) says nothing, and its rows are judged by their addresses alone."""
    said = (row.get(family_col) or "").strip() if family_col else ""
    return bool(said) and said != str(family)


def _extract_ip(raw):
    """Pull a bare IPv4 out of a cell — tolerates Netbox-style '10.0.0.5/24'."""
    raw = (raw or "").strip()
    if not raw:
        return None
    raw = raw.split("/")[0].strip()
    try:
        ipaddress.IPv4Address(raw)
        return raw
    except ValueError:
        return None


class _ImportTooLarge(Exception):
    """Raised by _read_csv_rows() when the upload exceeds _IMPORT_MAX_BYTES."""


#: the line of the file a CSV row starts on, kept in the row. Not a `str`, so it can never be a column's name.
_LINE = ("line",)


def _numbered_rows(rows):
    """Pure: (line of the file, row) for rows `_read_csv_rows` read; a row built without a line is numbered by its place."""
    for place, row in enumerate(rows, 2):
        yield row.get(_LINE, place), row


def _read_csv_rows(file_storage):
    # v1.5.2 — read at most _IMPORT_MAX_BYTES + 1 bytes rather than the
    # whole upload: enough to tell "too large" apart from "exactly at the
    # cap" without ever buffering more than one byte past the limit.
    raw = file_storage.read(_IMPORT_MAX_BYTES + 1)
    if len(raw) > _IMPORT_MAX_BYTES:
        raise _ImportTooLarge("That CSV is larger than 2 MB — split it.")
    text = raw.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    rows = []
    for row in reader:
        # v1.10.2 (MM) - the line of the FILE the row starts on. `line_num` is the line it ends on and a quoted value may hold
        # line breaks, and a blank line is no row: counting records called line 4 line 3.
        cells = []
        for value in row.values():
            cells.extend(value if isinstance(value, list) else [value])
        row[_LINE] = reader.line_num - sum(cell.count("\n") for cell in cells if cell)
        rows.append(row)
    return rows, (reader.fieldnames or [])


def _has_content(row):
    return any(row.get(k) for k in ("label", "owner", "notes", "hostname", "mac", "duid"))


def _parse_import_rows(rows, fieldnames, fmt, family=4, skips=None):
    """Map a raw CSV (rows + header list) to a common entry shape:
    {ip, status, label, owner, notes, hostname, mac}
    status is one of 'available' | 'static' | 'planned'.
    Returns (parsed_rows, errors) — errors are fatal (no rows returned).

    v1.10.0 - `family` is the family of the subnet the file is imported into. For 6 the address column is read as IPv6, a row
    carries `duid` too, and a row of a PREFIX is left out. For either family a row whose own `family` column names the one that
    is not being imported is left out; a file with no such column is read as before.

    v1.10.1 - with `skips` (a list), every row that is left out is appended to it as (line of the file, what its address column
    says, why), and every parsed row carries its `line`. The header is line 1.
    """
    parsed = []
    extract = _extract_ip6 if family == 6 else _extract_ip
    family_col = _find_header(fieldnames, ["family"])
    kind_col = _find_header(fieldnames, ["kind"]) if family == 6 else None
    duid_col = _find_header(fieldnames, ["duid", "client duid", "client-id", "client id"]) if family == 6 else None

    def _more(r):
        return {"duid": (r.get(duid_col) or "").strip() if duid_col else ""} if family == 6 else {}

    def _left_out(r):
        return _wrong_family(r, family_col, family) or bool(kind_col and _norm_header(r.get(kind_col)) == "prefix")

    def _skip(line, raw, why):
        if skips is not None:
            skips.append((line, str(raw or "").strip()[:60], why))

    def _skip_left_out(line, raw, r):
        if _wrong_family(r, family_col, family):
            _skip(line, raw, f"the row says it is IPv{4 if family == 6 else 6}")
        else:
            _skip(line, raw, "a row of a prefix")

    def _numbered(line):
        return {"line": line} if skips is not None else {}

    if fmt == "jen":
        ip_col = _find_header(fieldnames, _GENERIC_HEADER_ALIASES["ip"])
        if not ip_col:
            return [], ['No "ip" column found — is this really a Jen IPAM export?']
        status_col = _find_header(fieldnames, ["status"])
        label_col = _find_header(fieldnames, ["label"])
        owner_col = _find_header(fieldnames, ["owner"])
        notes_col = _find_header(fieldnames, ["notes"])
        hostname_col = _find_header(fieldnames, ["hostname"])
        mac_col = _find_header(fieldnames, ["mac"])
        for line, r in _numbered_rows(rows):
            if _left_out(r):
                _skip_left_out(line, r.get(ip_col), r)
                continue
            ip = extract(r.get(ip_col))
            if not ip:
                _skip(line, r.get(ip_col), f"not an IPv{family} address")
                continue
            status = _norm_header(r.get(status_col) if status_col else "")
            if status in ("dynamic", "reserved", "infrastructure", "conflict"):
                # Kea-derived or derived state, not a manual IPAM entry —
                # importing it back would just create a redundant row.
                _skip(line, ip, f"a {status} row is Kea's, not an entry")
                continue
            if status not in _DESIGNATED:
                status = "available"
            parsed.append(
                {
                    "ip": ip,
                    "status": status,
                    "label": (r.get(label_col) or "").strip() if label_col else "",
                    "owner": (r.get(owner_col) or "").strip() if owner_col else "",
                    "notes": (r.get(notes_col) or "").strip() if notes_col else "",
                    "hostname": (r.get(hostname_col) or "").strip() if hostname_col else "",
                    "mac": (r.get(mac_col) or "").strip() if mac_col else "",
                    **_numbered(line),
                    **_more(r),
                }
            )

    elif fmt == "netbox":
        ip_col = _find_header(fieldnames, ["address", "ip", "ip address"])
        if not ip_col:
            return [], ['No "address" column found — expected a Netbox IP Addresses export.']
        status_col = _find_header(fieldnames, ["status"])
        dns_col = _find_header(fieldnames, ["dns_name", "dns name"])
        desc_col = _find_header(fieldnames, ["description"])
        comments_col = _find_header(fieldnames, ["comments"])
        tenant_col = _find_header(fieldnames, ["tenant"])
        for line, r in _numbered_rows(rows):
            ip = extract(r.get(ip_col))
            if not ip:
                _skip(line, r.get(ip_col), f"not an IPv{family} address")
                continue
            nb_status = _norm_header(r.get(status_col) if status_col else "")
            status = _NETBOX_STATUS_MAP.get(nb_status, "static")
            if status is None:
                _skip(line, ip, f"Netbox status {nb_status} is not imported")
                continue
            notes_parts = [
                p
                for p in [
                    (r.get(desc_col) or "").strip() if desc_col else "",
                    (r.get(comments_col) or "").strip() if comments_col else "",
                ]
                if p
            ]
            dns_name = (r.get(dns_col) or "").strip() if dns_col else ""
            parsed.append(
                {
                    "ip": ip,
                    "status": status,
                    "label": dns_name,
                    "owner": (r.get(tenant_col) or "").strip() if tenant_col else "",
                    "notes": " — ".join(notes_parts),
                    "hostname": dns_name,
                    "mac": "",
                    **_numbered(line),
                    **_more(r),
                }
            )

    elif fmt == "generic":
        ip_col = _find_header(fieldnames, _GENERIC_HEADER_ALIASES["ip"])
        if not ip_col:
            return [], ["Couldn't find an IP address column. Columns seen: " + ", ".join(fieldnames)]
        label_col = _find_header(fieldnames, _GENERIC_HEADER_ALIASES["label"])
        owner_col = _find_header(fieldnames, _GENERIC_HEADER_ALIASES["owner"])
        notes_col = _find_header(fieldnames, _GENERIC_HEADER_ALIASES["notes"])
        hostname_col = _find_header(fieldnames, _GENERIC_HEADER_ALIASES["hostname"])
        mac_col = _find_header(fieldnames, _GENERIC_HEADER_ALIASES["mac"])
        status_col = _find_header(fieldnames, _GENERIC_HEADER_ALIASES["status"])
        for line, r in _numbered_rows(rows):
            if _left_out(r):
                _skip_left_out(line, r.get(ip_col), r)
                continue
            ip = extract(r.get(ip_col))
            if not ip:
                _skip(line, r.get(ip_col), f"not an IPv{family} address")
                continue
            raw_status = _norm_header(r.get(status_col) if status_col else "")
            status = raw_status if raw_status in ("static", "planned", "available") else "static"
            parsed.append(
                {
                    "ip": ip,
                    "status": status,
                    "label": (r.get(label_col) or "").strip() if label_col else "",
                    "owner": (r.get(owner_col) or "").strip() if owner_col else "",
                    "notes": (r.get(notes_col) or "").strip() if notes_col else "",
                    "hostname": (r.get(hostname_col) or "").strip() if hostname_col else "",
                    "mac": (r.get(mac_col) or "").strip() if mac_col else "",
                    **_numbered(line),
                    **_more(r),
                }
            )
    else:
        return [], ["Unknown import format."]

    # A blank 'available' row designates nothing and just clutters the
    # preview — drop it, matching how a blank save from the edit modal
    # already clears an entry rather than storing an empty one.
    for r in parsed:
        if r["status"] == "available" and not _has_content(r):
            _skip(r.get("line", 0), r["ip"], "it holds nothing to save")
    parsed = [r for r in parsed if r["status"] != "available" or _has_content(r)]
    return parsed, []


def _skip_text(skips, shown=20):
    """Pure: the skipped rows as one sentence, the first `shown` of them named."""
    named = "; ".join(f"line {line} ({raw or 'empty'}): {why}" for line, raw, why in sorted(skips)[:shown])
    more = len(skips) - shown
    if more > 0:
        named += f"; and {more} more"
    return f"Skipped: {named}." if named else ""


# ── Routes: overview ──────────────────────────────────────────────────────────


@bp.route("/")
@login_required
def index():
    subnet_map = _accessible_subnets()
    ipam_subnets = _get_ipam_subnets() if _can_see_unmanaged() else {}

    summaries = {}
    for sid, info in subnet_map.items():
        try:
            summaries[("kea", sid)] = _summary("kea", sid, info)
        except Exception as e:
            logger.error(f"IPAM: summary failed for kea subnet {sid}: {e}")
            summaries[("kea", sid)] = {}
    for sid, info in ipam_subnets.items():
        try:
            summaries[("u", sid)] = _summary("u", sid, info)
        except Exception as e:
            logger.error(f"IPAM: summary failed for unmanaged subnet {sid}: {e}")
            summaries[("u", sid)] = {}

    # v1.10.0 - with IPv6 on in Jen, the IPv6 subnets this account may see, each as a prefix. Off: none is asked for.
    subnets6, summaries6 = {}, {}
    if _ipv6_on():
        try:
            subnets6 = _accessible_subnets6()
            summaries6 = _summaries6(subnets6)
        except Exception as e:
            logger.error(f"IPAM: the IPv6 subnets could not be listed: {e}")
            subnets6, summaries6 = {}, {}

    can_manage_unmanaged = _can_manage_unmanaged()
    return render_template(
        "ipam/index.html",
        subnet_map=subnet_map,
        ipam_subnets=ipam_subnets,
        summaries=summaries,
        subnets6=subnets6,
        summaries6=summaries6,
        first_run=_first_run(subnet_map, ipam_subnets, summaries, can_manage_unmanaged),
        is_admin=is_admin_or_above(),
        can_manage_unmanaged=can_manage_unmanaged,
    )


def _first_run(subnet_map, ipam_subnets, summaries, can_manage_unmanaged):
    """Pure. v1.8.5 - whether the overview shows its Getting started block: the caller sees no unmanaged subnet, every
    subnet on the page was read and holds no entry of IPAM's own (`entries` is 0, never None and never missing), and there
    is a first step this caller can take (a Kea subnet to open, or the right to add an unmanaged one). It asks nothing
    new of the database: every input is what `index` already loaded."""
    if ipam_subnets:
        return False
    if any(s.get("entries") != 0 for s in summaries.values()):
        return False
    return bool(subnet_map) or bool(can_manage_unmanaged)


# ── Routes: subnet detail / export ────────────────────────────────────────────


def _parse_expand(raw, network):
    """`?expand=first-last` → the same text, only if both ends are inside
    the subnet (anything else is ignored, never echoed)."""
    raw = (raw or "").strip()
    if not raw or "-" not in raw:
        return None
    a, _, b = raw.partition("-")
    try:
        fa, fb = ipaddress.IPv4Address(a.strip()), ipaddress.IPv4Address(b.strip())
    except ValueError:
        return None
    if fa in network and fb in network and fa <= fb:
        return f"{fa}-{fb}"
    return None


@bp.route("/subnet/<kind>/<int:subnet_id>")
@login_required
def subnet_detail(kind, subnet_id):
    subnet = _check_access(kind, subnet_id)
    if subnet is None:
        flash("Subnet not found or access denied.", "error")
        return redirect(url_for("ipam.index"))
    try:
        network = ipaddress.IPv4Network(subnet["cidr"], strict=False)
    except ValueError:
        flash("Subnet CIDR is invalid.", "error")
        return redirect(url_for("ipam.index"))
    if _oversized_kea_subnet(kind, network):
        flash(f"{subnet['cidr']} is larger than a /{_MAX_PREFIX} — IPAM does not show subnets this size.", "error")
        return redirect(url_for("ipam.index"))

    ctx = _subnet_ctx(kind, subnet_id, subnet)
    db_kind = _KIND_DB[kind]
    # v1.8.3 (IPAM-5) - the page still opens when Kea's database does not answer, on IPAM's own entries, and SAYS so: every
    # address used to be drawn as available, with a Next free button that could name one a lease holds.
    kea_unavailable = False
    active_leases, reservations = {}, {}
    if kind == "kea":
        try:
            active_leases, reservations = _load_kea_sets(subnet_id, subnet["cidr"], strict=True)
        except _LookupFailed:
            kea_unavailable = True
    # v1.8.4 (BG7) - the same for IPAM's own table: the page read it without `strict`, so with the table unreadable it opened
    # with no notice and a Next free button that could name an address that is static or planned.
    entries_unavailable = False
    try:
        ipam_entries = _load_entries(db_kind, subnet_id, strict=True)
    except _LookupFailed:
        entries_unavailable = True
        ipam_entries = {}
    devices = {}
    if kind == "kea":
        macs = {v["mac"] for v in active_leases.values()} | {v["mac"] for v in reservations.values()}
        devices = _devices_by_mac(sorted(m for m in macs if m))

    status_filter = request.args.get("filter", "all")
    if status_filter not in ("all", *_ALL_STATUSES):
        status_filter = "all"

    # v1.5.0 — an address to open the edit modal on (Discovery's "Add IPAM
    # entry" link, or "Next free"): if it sits inside a collapsed run,
    # that run is expanded so the row exists.
    open_ip = _extract_ip(request.args.get("ip", ""))
    if open_ip and ipaddress.IPv4Address(open_ip) not in network:
        open_ip = None
    # v1.8.0 - an address to FIND (a click on the address map): its row is highlighted and scrolled to,
    # and a collapsed run that holds it is expanded the way `?ip=` expands one. No modal opens.
    at_ip = _extract_ip(request.args.get("at", ""))
    if at_ip and not _host_in_network(network, at_ip):
        at_ip = None
    focus_ip = open_ip or at_ip

    all_arg = request.args.get("all")
    if all_arg == "1" and network.prefixlen < _MAX_ALL_PREFIX:
        # v1.6.4 — showing every address materializes the whole subnet; offered up to a /22 (1,022
        # hosts), refused above it rather than rendering (or building) tens of thousands of rows.
        flash(f"Showing every address is only offered up to a /{_MAX_ALL_PREFIX}; {subnet['cidr']} is larger.", "error")
        all_arg = None
    collapse = _should_collapse(network.prefixlen, all_arg)

    if collapse:
        # v1.6.4 — the default view is built from the occupied set and the pool boundaries, never
        # the whole address list: a /16 used to cost ~60 MB and about a second per request here.
        total = network.num_addresses - (2 if network.prefixlen < 31 else 0)
        counts = _count_sets(
            total, lambda ip: _host_in_network(network, ip), active_leases, reservations, ipam_entries, ctx
        )
        expand = _parse_expand(request.args.get("expand", ""), network)
        # v1.8.3 (IPAM-4) - one build: the run that holds `focus_ip` opens around it, a run that holds `expand` opens from
        # its first address, and neither opens more than `_MAX_EXPAND` addresses.
        rows = _build_rows_lazy(
            network, active_leases, reservations, ipam_entries, ctx, devices, expand=expand, focus=focus_ip
        )
        next_free = _next_free_lazy(network, active_leases, reservations, ipam_entries, ctx)
        address_map = _address_map(network, active_leases, reservations, ipam_entries, ctx)
    else:
        # ?all=1, allowed only up to a /22 (1,022 hosts): the old full-materialization path, kept as
        # `_build_address_space` since the size is capped and simplicity wins over reusing the sets
        # already loaded above.
        space = _build_address_space(kind, subnet_id, subnet["cidr"], ctx=ctx, subnet=subnet)
        counts = _count_space(space)
        rows = list(space)
        next_free = _next_free(space)
        address_map = _map_cells(space)

    return render_template(
        "ipam/subnet.html",
        kind=kind,
        subnet_id=subnet_id,
        subnet=subnet,
        rows=rows,
        collapsed=collapse,
        counts=counts,
        ctx=ctx,
        pool_texts=[t for _f, _l, t in ctx.get("pools", [])],
        next_free=None if (kea_unavailable or entries_unavailable) else next_free,
        kea_unavailable=kea_unavailable,
        entries_unavailable=entries_unavailable,
        recent_history=_history_rows(_KIND_DB[kind], subnet_id, limit=15),
        status_filter=status_filter,
        open_ip=open_ip,
        at_ip=at_ip,
        address_map=address_map,
        map_blocks=_map_blocks(network, address_map),
        is_admin=is_admin_or_above(),
        can_write=is_admin_or_above(),
        can_manage_unmanaged=_can_manage_unmanaged(),
    )


# Legacy URL from v1.x — redirect to the kea-kind route.
@bp.route("/subnet/<int:subnet_id>")
@login_required
def subnet_detail_legacy(subnet_id):
    return redirect(url_for("ipam.subnet_detail", kind="kea", subnet_id=subnet_id))


@bp.route("/subnet/<kind>/<int:subnet_id>/export")
@login_required
def export_csv(kind, subnet_id):
    subnet = _check_access(kind, subnet_id)
    if subnet is None:
        flash("Subnet not found or access denied.", "error")
        return redirect(url_for("ipam.index"))
    try:
        network = ipaddress.IPv4Network(subnet["cidr"], strict=False)
    except ValueError:
        flash("Subnet CIDR is invalid.", "error")
        return redirect(url_for("ipam.index"))
    if _oversized_kea_subnet(kind, network):
        flash(f"{subnet['cidr']} is larger than a /{_MAX_PREFIX} — IPAM does not export subnets this size.", "error")
        return redirect(url_for("ipam.index"))

    fmt = request.args.get("format", "jen")
    db_kind = _KIND_DB[kind]
    ctx = _subnet_ctx(kind, subnet_id, subnet)
    active_leases, reservations = _load_kea_sets(subnet_id, subnet["cidr"]) if kind == "kea" else ({}, {})
    ipam_entries = _load_entries(db_kind, subnet_id)
    devices = {}
    if kind == "kea":
        macs = {v["mac"] for v in active_leases.values()} | {v["mac"] for v in reservations.values()}
        devices = _devices_by_mac(sorted(m for m in macs if m))
    prefixlen = network.prefixlen

    def _entries():
        # v1.6.4 — one address composed at a time, never the whole subnet materialized at once.
        for host in network.hosts():
            yield _compose_entry(str(host), active_leases, reservations, ipam_entries, ctx, devices)

    if fmt == "netbox":
        header = ["address", "status", "dns_name", "description", "tenant"]

        def _values():
            for entry in _entries():
                if entry["status"] == "available":
                    continue
                desc = entry["label"] if entry["label"] != entry["hostname"] else ""
                if entry["notes"]:
                    desc = f"{desc} — {entry['notes']}" if desc else entry["notes"]
                dns_name = entry["hostname"]
                if dns_name == NOT_SHOWN:
                    dns_name, desc = "", desc if desc and desc != NOT_SHOWN else NOT_SHOWN
                yield [
                    f"{entry['ip']}/{prefixlen}",
                    _NETBOX_EXPORT_STATUS.get(entry["status"], "active"),
                    dns_name,
                    desc,
                    entry["owner"],
                ]

        suffix = "netbox"
    else:
        header = ["ip", "status", "hostname", "mac", "label", "owner", "notes", "in_pool", "device", "vendor"]

        def _values():
            for entry in _entries():
                dev = entry.get("device") or {}
                yield [
                    entry["ip"],
                    entry["status"],
                    entry["hostname"],
                    entry["mac"],
                    entry["label"],
                    entry["owner"],
                    entry["notes"],
                    "yes" if entry["in_pool"] else "no",
                    dev.get("name", ""),
                    dev.get("manufacturer", ""),
                ]

        suffix = "jen"

    safe_name = _FILENAME_SAFE_RE.sub("_", subnet["name"]).strip("_") or "subnet"

    def _stream():
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(safe_row(header))
        yield buf.getvalue()
        for values in _values():
            buf.seek(0)
            buf.truncate(0)
            writer.writerow(safe_row(values))
            yield buf.getvalue()

    response = Response(stream_with_context(_stream()), mimetype="text/csv")
    response.headers["Content-Disposition"] = f"attachment; filename=ipam-{safe_name}-{kind}-{subnet_id}-{suffix}.csv"
    return response


@bp.route("/subnet/<kind>/<int:subnet_id>/history")
@login_required
def history(kind, subnet_id):
    """JSON (the edit modal's History section) or CSV (`?format=csv`)."""
    subnet = _check_access(kind, subnet_id, notify=False)
    if subnet is None:
        return jsonify({"error": "not found"}), 404
    db_kind = _KIND_DB[kind]
    if request.args.get("format") == "csv":
        rows = _history_rows(db_kind, subnet_id, limit=5000)
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["when_utc", "ip", "action", "label", "owner", "by"])
        for r in rows:
            writer.writerow(safe_row([r["acted_at"], r["ip"], r["action"], r["label"], r["owner"], r["acted_by"]]))
        safe_name = _FILENAME_SAFE_RE.sub("_", subnet["name"]).strip("_") or "subnet"
        response = make_response(output.getvalue())
        response.headers["Content-Type"] = "text/csv"
        response.headers["Content-Disposition"] = (
            f"attachment; filename=ipam-history-{safe_name}-{kind}-{subnet_id}.csv"
        )
        return response
    ip = _extract_ip(request.args.get("ip", ""))
    return jsonify({"rows": _history_rows(db_kind, subnet_id, ip=ip, limit=10 if ip else 50)})


@bp.route("/subnet/<kind>/<int:subnet_id>/import/preview", methods=["POST"])
@login_required
def import_preview(kind, subnet_id):
    if not _require_write():
        return redirect(url_for("ipam.subnet_detail", kind=kind, subnet_id=subnet_id))
    subnet = _check_access(kind, subnet_id)
    if subnet is None:
        flash("Subnet not found or access denied.", "error")
        return redirect(url_for("ipam.index"))

    detail_url = url_for("ipam.subnet_detail", kind=kind, subnet_id=subnet_id)

    # v1.5.2 — cheap, early refusal off the browser-declared size, before
    # touching request.form/request.files at all; _read_csv_rows() below
    # enforces the same cap against the actual bytes read, in case
    # Content-Length is absent or wrong.
    if request.content_length and request.content_length > _IMPORT_MAX_BYTES:
        flash("That CSV is larger than 2 MB — split it.", "error")
        return redirect(detail_url)

    fmt = request.form.get("import_format", "").strip().lower()
    if fmt not in _IMPORT_FORMATS:
        flash("Unknown import source.", "error")
        return redirect(detail_url)

    upload = request.files.get("import_file")
    if not upload or not upload.filename:
        flash("Choose a CSV file to import.", "error")
        return redirect(detail_url)
    if not upload.filename.lower().endswith(".csv"):
        flash("Only CSV files are supported.", "error")
        return redirect(detail_url)

    try:
        raw_rows, fieldnames = _read_csv_rows(upload)
    except _ImportTooLarge as e:
        flash(str(e), "error")
        return redirect(detail_url)
    except Exception as e:
        logger.error(f"IPAM: could not read an uploaded CSV: {e}")
        flash("Could not read that CSV file.", "error")
        return redirect(detail_url)

    if not raw_rows:
        flash("The CSV file has no data rows.", "error")
        return redirect(detail_url)

    parsed, errors = _parse_import_rows(raw_rows, fieldnames, fmt)
    if errors:
        for e in errors:
            flash(e, "error")
        return redirect(detail_url)

    if not parsed:
        flash("Nothing in that file looked like an address to import.", "error")
        return redirect(detail_url)

    if len(parsed) > _IMPORT_MAX_ROWS:
        flash(
            f"That file has {len(parsed)} importable rows — imports are capped at {_IMPORT_MAX_ROWS} rows per file.",
            "error",
        )
        return redirect(detail_url)

    try:
        network = ipaddress.IPv4Network(subnet["cidr"], strict=False)
    except ValueError:
        flash("Subnet CIDR is invalid.", "error")
        return redirect(detail_url)

    preview_rows = []
    for row in parsed:
        try:
            in_subnet = ipaddress.IPv4Address(row["ip"]) in network
        except ValueError:
            in_subnet = False
        mac = _normalize_mac(row.get("mac", "")) or ""
        preview_rows.append(
            {
                "ip": row["ip"],
                "status": row["status"],
                "label": row.get("label", "")[:100],
                "owner": row.get("owner", "")[:100],
                "notes": row.get("notes", ""),
                "hostname": row.get("hostname", "")[:255],
                "mac": mac,
                "in_subnet": in_subnet,
            }
        )

    importable = [r for r in preview_rows if r["in_subnet"]]
    skipped = len(preview_rows) - len(importable)

    if not importable:
        flash(f"None of the {len(preview_rows)} rows in that file fall inside {subnet['cidr']}.", "error")
        return redirect(detail_url)

    return render_template(
        "ipam/import_preview.html",
        kind=kind,
        subnet_id=subnet_id,
        subnet=subnet,
        import_format=fmt,
        rows=importable,
        skipped=skipped,
        payload=json.dumps(importable),
    )


def _upsert_entry(cur, ip, db_kind, subnet_id, label, owner, notes, hostname, mac, status, family=4, duid=None):
    """v1.10.0 - `family` is 4 or 6 (the row's key holds it), and `duid` is the client an IPv6 entry is for (hex, or None)."""
    is_static = 1 if status == "static" else 0
    cur.execute(
        """
        INSERT INTO ipam_static_entries
            (ip, subnet_kind, subnet_id, family, label, owner, notes,
             hostname, mac, duid, is_static, entry_status,
             created_at, updated_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                UTC_TIMESTAMP(), UTC_TIMESTAMP())
        ON DUPLICATE KEY UPDATE
            label=VALUES(label), owner=VALUES(owner),
            notes=VALUES(notes), hostname=VALUES(hostname),
            mac=VALUES(mac), duid=VALUES(duid), is_static=VALUES(is_static),
            entry_status=VALUES(entry_status),
            updated_at=UTC_TIMESTAMP()
    """,
        (ip, db_kind, subnet_id, family, label, owner, notes, hostname, mac, duid or None, is_static, status),
    )


@bp.route("/subnet/<kind>/<int:subnet_id>/import/commit", methods=["POST"])
@login_required
def import_commit(kind, subnet_id):
    if not _require_write():
        return redirect(url_for("ipam.subnet_detail", kind=kind, subnet_id=subnet_id))
    subnet = _check_access(kind, subnet_id)
    if subnet is None:
        flash("Subnet not found or access denied.", "error")
        return redirect(url_for("ipam.index"))

    db_kind = _KIND_DB[kind]
    detail_url = url_for("ipam.subnet_detail", kind=kind, subnet_id=subnet_id)

    try:
        rows = json.loads(request.form.get("payload", "[]"))
        if not isinstance(rows, list):
            raise ValueError
    except (ValueError, TypeError):
        flash("Import payload was corrupted — please re-upload the file.", "error")
        return redirect(detail_url)

    try:
        network = ipaddress.IPv4Network(subnet["cidr"], strict=False)
    except ValueError:
        flash("Subnet CIDR is invalid.", "error")
        return redirect(detail_url)

    # v1.6.4 — the same rule save_entry and the API apply: a row importing static/planned onto an
    # address a live Kea lease or reservation already holds is rejected, not written over it. Loaded
    # once for the whole import rather than per row. v1.8.3 (IPAM-5): a lookup that does not answer
    # refuses the import; the preview page still holds the rows, so Confirm Import can be pressed again.
    try:
        leases_now, res_now = _load_kea_sets(subnet_id, subnet["cidr"], strict=True) if kind == "kea" else ({}, {})
        existing_entries = _load_entries(db_kind, subnet_id, strict=True)
    except _LookupFailed as failed:
        flash(_refusal(failed), "error")
        return redirect(detail_url)

    saved = 0
    rejected = 0
    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            for row in rows[:_IMPORT_MAX_ROWS]:
                if not isinstance(row, dict):
                    rejected += 1
                    continue
                ip = str(row.get("ip", "")).strip()
                try:
                    addr = ipaddress.IPv4Address(ip)
                except ValueError:
                    rejected += 1
                    continue
                if addr not in network:
                    rejected += 1
                    continue

                status = row.get("status")
                if status not in _DESIGNATED:
                    status = "available"
                if _designation_blocker(ip, status, leases_now, res_now, existing_entries.get(ip)):
                    rejected += 1
                    continue
                label = str(row.get("label", "") or "")[:100]
                owner = str(row.get("owner", "") or "")[:100]
                notes = str(row.get("notes", "") or "")
                hostname = str(row.get("hostname", "") or "")[:255]
                mac = _normalize_mac(row.get("mac", "")) or ""
                _upsert_entry(cur, ip, db_kind, subnet_id, label, owner, notes, hostname, mac, status)
                _record_history(cur, ip, db_kind, subnet_id, "import", label, owner)
                saved += 1
        db.commit()
        if saved:
            flash(
                f"Imported {saved} address{'es' if saved != 1 else ''}"
                + (f" ({rejected} skipped)" if rejected else "")
                + ".",
                "success",
            )
            _audit(
                "IPAM_IMPORT", subnet["cidr"], f"kind={db_kind} subnet={subnet_id} saved={saved} rejected={rejected}"
            )
        else:
            flash("Nothing was imported — all rows were rejected.", "error")
    except Exception as e:
        logger.error(f"IPAM: import failed: {e}")
        flash("Import failed; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()

    return redirect(detail_url)


# ── Routes: entries ───────────────────────────────────────────────────────────


@bp.route("/entry/<kind>/<int:subnet_id>", methods=["POST"])
@login_required
def save_entry(kind, subnet_id):
    """Create or update an IPAM entry."""
    if not _require_write():
        return redirect(url_for("ipam.subnet_detail", kind=kind, subnet_id=subnet_id))
    subnet = _check_access(kind, subnet_id)
    if subnet is None:
        flash("Subnet not found or access denied.", "error")
        return redirect(url_for("ipam.index"))

    db_kind = _KIND_DB[kind]
    detail_url = url_for("ipam.subnet_detail", kind=kind, subnet_id=subnet_id)

    ip = request.form.get("ip", "").strip()
    label = request.form.get("label", "").strip()[:100]
    owner = request.form.get("owner", "").strip()[:100]
    notes = request.form.get("notes", "").strip()
    hostname = request.form.get("hostname", "").strip()[:255]
    mac_raw = request.form.get("mac", "").strip()
    # ipam_status: 'static' = designated static, 'planned' = earmarked for
    # future use, 'available' = plain annotation (or nothing at all).
    ipam_status = request.form.get("ipam_status", "").strip()
    if ipam_status not in _DESIGNATED:
        ipam_status = "available"

    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        flash("Invalid IP address.", "error")
        return redirect(detail_url)

    # The IP must belong to this subnet.
    try:
        network = ipaddress.IPv4Network(subnet["cidr"], strict=False)
    except ValueError:
        flash("Subnet CIDR is invalid.", "error")
        return redirect(detail_url)
    if addr not in network:
        flash(f"{ip} is not inside {subnet['cidr']}.", "error")
        return redirect(detail_url)

    # v1.5.0 — a manual hostname/MAC is allowed on Kea subnets too: a
    # genuinely static host (no DHCP) has a MAC the operator knows, and
    # Network Discovery matches on it.
    mac = _normalize_mac(mac_raw)
    if mac is None:
        flash("Invalid MAC address format.", "error")
        return redirect(detail_url)

    # v1.8.5 (BH9) - an unmanaged subnet has no leases and no reservations, so this block was skipped for it and a save there
    # read nothing before it wrote: with IPAM's own table unreadable the INSERT itself was what failed, and the answer was the
    # write's sentence where a Kea subnet in the same state gets the read's. Both kinds now read IPAM's entries first, the
    # way `import_commit` always has, and a read that does not answer refuses before anything is written.
    if ipam_status in _DESIGNATED:
        try:
            leases_now, res_now = _load_kea_sets(subnet_id, subnet["cidr"], strict=True) if kind == "kea" else ({}, {})
            existing = _load_entries(db_kind, subnet_id, strict=True).get(ip)
        except _LookupFailed as failed:
            flash(_refusal(failed), "error")
            return redirect(detail_url)
        blocked = _designation_blocker(ip, ipam_status, leases_now, res_now, existing)
        if blocked:
            flash(blocked, "error")
            return redirect(detail_url)

    # Status set back to available with nothing else filled in — clear the entry.
    if ipam_status == "available" and not label and not owner and not notes and not hostname and not mac:
        db = None
        try:
            db = _jen_db()
            with db.cursor() as cur:
                cur.execute(
                    """
                    DELETE FROM ipam_static_entries
                    WHERE ip=%s AND subnet_kind=%s AND subnet_id=%s AND family=4
                """,
                    (ip, db_kind, subnet_id),
                )
                _record_history(cur, ip, db_kind, subnet_id, "cleared")
            db.commit()
            flash(f"Entry for {ip} cleared.", "success")
        except Exception as e:
            logger.error(f"IPAM: error clearing entry: {e}")
            flash("Could not clear the entry; the details are in Jen's log.", "error")
        finally:
            if db:
                db.close()
        return redirect(detail_url)

    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            _upsert_entry(cur, ip, db_kind, subnet_id, label, owner, notes, hostname, mac, ipam_status)
            _record_history(
                cur, ip, db_kind, subnet_id, ipam_status if ipam_status != "available" else "note", label, owner
            )
        db.commit()
        flash(f"Entry saved for {ip}.", "success")
        _audit("IPAM_ENTRY", ip, f"kind={db_kind} subnet={subnet_id} label={label} owner={owner} status={ipam_status}")
    except Exception as e:
        logger.error(f"IPAM: error saving entry: {e}")
        flash("Could not save the entry; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()

    return redirect(detail_url)


@bp.route("/entry/<kind>/<int:subnet_id>/delete", methods=["POST"])
@login_required
def delete_entry(kind, subnet_id):
    if not _require_write():
        return redirect(url_for("ipam.subnet_detail", kind=kind, subnet_id=subnet_id))
    subnet = _check_access(kind, subnet_id)
    if subnet is None:
        flash("Subnet not found or access denied.", "error")
        return redirect(url_for("ipam.index"))

    db_kind = _KIND_DB[kind]
    detail_url = url_for("ipam.subnet_detail", kind=kind, subnet_id=subnet_id)

    ip = request.form.get("ip", "").strip()
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        flash("Invalid IP address.", "error")
        return redirect(detail_url)

    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            cur.execute(
                """
                DELETE FROM ipam_static_entries
                WHERE ip=%s AND subnet_kind=%s AND subnet_id=%s AND family=4
            """,
                (ip, db_kind, subnet_id),
            )
            _record_history(cur, ip, db_kind, subnet_id, "removed")
        db.commit()
        flash(f"Entry for {ip} removed.", "success")
        _audit("IPAM_DELETE", ip, f"kind={db_kind} subnet={subnet_id} entry removed")
    except Exception as e:
        logger.error(f"IPAM: error removing entry: {e}")
        flash("Could not remove the entry; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()

    return redirect(detail_url)


def _range_addresses(network, first_raw, last_raw):
    """Pure: the host addresses from first to last inclusive, both inside
    the subnet, capped at _RANGE_MAX. Returns (ips, error)."""
    try:
        first = ipaddress.IPv4Address((first_raw or "").strip())
        last = ipaddress.IPv4Address((last_raw or "").strip())
    except ValueError:
        return [], "Both ends of the range must be IPv4 addresses."
    if first not in network or last not in network:
        return [], f"The range must lie inside {network}."
    if last < first:
        return [], "The range end is before its start."
    if int(last) - int(first) + 1 > _RANGE_MAX:
        return [], f"A range action covers at most {_RANGE_MAX} addresses at a time."
    hosts = {network.network_address, network.broadcast_address} if network.prefixlen < 31 else set()
    return [
        str(ipaddress.IPv4Address(n)) for n in range(int(first), int(last) + 1) if ipaddress.IPv4Address(n) not in hosts
    ], ""


@bp.route("/range/<kind>/<int:subnet_id>", methods=["POST"])
@login_required
def range_action(kind, subnet_id):
    """v1.5.0 — mark a from–to span planned/static (one label/owner) or
    clear it; one history row per address."""
    if not _require_write():
        return redirect(url_for("ipam.subnet_detail", kind=kind, subnet_id=subnet_id))
    subnet = _check_access(kind, subnet_id)
    if subnet is None:
        flash("Subnet not found or access denied.", "error")
        return redirect(url_for("ipam.index"))
    db_kind = _KIND_DB[kind]
    detail_url = url_for("ipam.subnet_detail", kind=kind, subnet_id=subnet_id)

    action = request.form.get("action", "").strip()
    if action not in ("static", "planned", "clear"):
        flash("Unknown range action.", "error")
        return redirect(detail_url)
    network = ipaddress.IPv4Network(subnet["cidr"], strict=False)
    ips, err = _range_addresses(network, request.form.get("first", ""), request.form.get("last", ""))
    if err:
        flash(err, "error")
        return redirect(detail_url)
    label = request.form.get("label", "").strip()[:100]
    owner = request.form.get("owner", "").strip()[:100]

    # Never overwrite a reservation's or a live lease's address silently.
    skipped = set()
    if kind == "kea" and action != "clear":
        try:
            leases, res = _load_kea_sets(subnet_id, subnet["cidr"], strict=True)
        except _LookupFailed as failed:
            flash(_refusal(failed), "error")
            return redirect(detail_url)
        skipped = (set(leases) | set(res)) & set(ips)
        ips = [ip for ip in ips if ip not in skipped]

    db = None
    done = 0
    try:
        db = _jen_db()
        with db.cursor() as cur:
            for ip in ips:
                if action == "clear":
                    cur.execute(
                        "DELETE FROM ipam_static_entries WHERE ip=%s AND subnet_kind=%s AND subnet_id=%s AND family=4",
                        (ip, db_kind, subnet_id),
                    )
                    _record_history(cur, ip, db_kind, subnet_id, "cleared")
                else:
                    _upsert_entry(cur, ip, db_kind, subnet_id, label, owner, "", "", "", action)
                    _record_history(cur, ip, db_kind, subnet_id, action, label, owner)
                done += 1
        db.commit()
        verb = "cleared" if action == "clear" else f"marked {action}"
        msg = f"{done} address{'es' if done != 1 else ''} {verb}."
        if skipped:
            msg += f" {len(skipped)} skipped (a Kea lease or reservation is there)."
        flash(msg, "success")
        _audit("IPAM_RANGE", subnet["cidr"], f"kind={db_kind} subnet={subnet_id} action={action} count={done}")
    except Exception as e:
        logger.error(f"IPAM: range action failed: {e}")
        flash("The range action failed; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(detail_url)


# ── Routes: unmanaged subnet management (admin only) ─────────────────────────


@bp.route("/subnets/add", methods=["POST"])
@login_required
def add_subnet():
    if not _can_manage_unmanaged():
        flash("Only an administrator with access to every subnet can add unmanaged subnets.", "error")
        return redirect(url_for("ipam.index"))

    name = request.form.get("name", "").strip()[:100]
    cidr_raw = request.form.get("cidr", "").strip()
    description = request.form.get("description", "").strip()
    gateway = request.form.get("gateway", "").strip()

    if not name:
        flash("Subnet name is required.", "error")
        return redirect(url_for("ipam.index"))

    try:
        network = ipaddress.IPv4Network(cidr_raw, strict=False)
    except ValueError:
        flash(f"Invalid CIDR: {cidr_raw}", "error")
        return redirect(url_for("ipam.index"))

    if network.prefixlen < _MAX_PREFIX:
        flash(f"Subnets larger than a /{_MAX_PREFIX} are not supported.", "error")
        return redirect(url_for("ipam.index"))

    if gateway:
        try:
            if ipaddress.IPv4Address(gateway) not in network:
                raise ValueError
        except ValueError:
            flash(f"The gateway must be an address inside {network}.", "error")
            return redirect(url_for("ipam.index"))

    cidr = str(network)

    # Reject overlap with Kea-managed subnets and existing unmanaged subnets.
    for _sid, info in _all_kea_subnets().items():
        try:
            if network.overlaps(ipaddress.IPv4Network(info["cidr"], strict=False)):
                flash(f"{cidr} overlaps Kea-managed subnet {info['name']} ({info['cidr']}).", "error")
                return redirect(url_for("ipam.index"))
        except ValueError:
            continue
    for _sid, info in _get_ipam_subnets().items():
        try:
            if network.overlaps(ipaddress.IPv4Network(info["cidr"], strict=False)):
                flash(f"{cidr} overlaps unmanaged subnet {info['name']} ({info['cidr']}).", "error")
                return redirect(url_for("ipam.index"))
        except ValueError:
            continue

    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO ipam_subnets
                    (name, cidr, description, gateway, created_at, updated_at)
                VALUES (%s, %s, %s, %s, UTC_TIMESTAMP(), UTC_TIMESTAMP())
            """,
                (name, cidr, description, gateway or None),
            )
        db.commit()
        flash(f"Unmanaged subnet {name} ({cidr}) added.", "success")
        _audit("IPAM_SUBNET_ADD", cidr, f"name={name} gateway={gateway}")
    except Exception as e:
        logger.error(f"IPAM: error adding subnet: {e}")
        flash("Could not add the subnet; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()

    return redirect(url_for("ipam.index"))


@bp.route("/subnets/<int:subnet_id>/delete", methods=["POST"])
@login_required
def delete_subnet(subnet_id):
    if not _can_manage_unmanaged():
        flash("Only an administrator with access to every subnet can delete unmanaged subnets.", "error")
        return redirect(url_for("ipam.index"))

    subnet = _get_ipam_subnets().get(subnet_id)
    if subnet is None:
        flash("Subnet not found.", "error")
        return redirect(url_for("ipam.index"))

    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            cur.execute(
                """
                DELETE FROM ipam_static_entries
                WHERE subnet_kind='ipam' AND subnet_id=%s
            """,
                (subnet_id,),
            )
            cur.execute(
                "DELETE FROM ipam_assignment_history WHERE subnet_kind='ipam' AND subnet_id=%s",
                (subnet_id,),
            )
            cur.execute("DELETE FROM ipam_subnets WHERE id=%s", (subnet_id,))
        db.commit()
        flash(f"Unmanaged subnet {subnet['name']} ({subnet['cidr']}) and its entries deleted.", "success")
        _audit("IPAM_SUBNET_DELETE", subnet["cidr"], f"name={subnet['name']}")
    except Exception as e:
        logger.error(f"IPAM: error deleting subnet: {e}")
        flash("Could not delete the subnet; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()

    return redirect(url_for("ipam.index"))


# ── Conflict alerts (v1.6.0, plugin API v3) ───────────────────────────────────

_CONFLICT_ALERT_TYPE = "ipam_conflict"
_CONFLICT_TEMPLATE = (
    "⚠️ <b>IPAM Conflict</b>\n{ip} is designated {designated} in {subnet}, "
    "but a DHCP client currently holds it.\nHostname: {hostname}\nMAC: {mac}"
)


def _conflicts_in(leases, reservations, entries, in_subnet):
    """Pure set arithmetic: the conflicts of ONE subnet, [{ip, designated, hostname, mac}] in address
    order. A conflict is an address with a live lease, no reservation and a static/planned entry:
    (leases - reservations) & designated - the same rule _compose_space applies per address."""
    out = []
    for ip in sorted(set(leases) - set(reservations), key=lambda a: tuple(int(x) for x in a.split("."))):
        entry = entries.get(ip)
        if not entry or _designated_status(entry) not in _DESIGNATED or not in_subnet(ip):
            continue
        out.append(
            {
                "ip": ip,
                "designated": _designated_status(entry),
                "hostname": leases[ip]["hostname"] or entry.get("hostname") or "",
                "mac": leases[ip]["mac"] or entry.get("mac") or "",
            }
        )
    return out


def _kea_conflicts():
    """(subnet_id, subnet_info, entry) for every conflict across every Kea
    subnet Jen knows — unrestricted, for the periodic job (no current_user
    in a background thread). Unmanaged subnets never produce a conflict:
    they have no Kea leases.

    1.6.3: this built the whole address space of every subnet every fifteen minutes (65,534 dicts for a
    /16) and ran one `devices` query per lease and reservation MAC, though the check never reads a
    device. It is now the two Kea sets and the entries of each subnet and a set intersection.

    Returns `(conflicts, unread)`. `unread` is the ids of the subnets whose leases, reservations or entries could not be
    READ this run (v1.8.3, IPAM-1), or None when Jen's subnet list itself is empty or could not be read: for those the run
    knows nothing, which is not the same as knowing there is no conflict."""
    from jen.plugin_api import subnet_map

    out, unread = [], set()
    try:
        subnets = subnet_map()
    except Exception as e:
        logger.error(f"IPAM: conflict scan could not read Jen's subnets: {e}")
        return out, None
    if not subnets:
        return out, None
    for sid, info in subnets.items():
        try:
            network = ipaddress.IPv4Network(info["cidr"], strict=False)
            leases, res = _load_kea_sets(sid, info["cidr"], strict=True, **_job_scope())
            entries = _load_entries("kea", sid, strict=True)
        except _LookupFailed as failed:
            # v1.8.4 (BG6) - the line names the read that failed
            logger.error(f"IPAM: conflict scan could not read {failed} for subnet {sid}")
            unread.add(sid)
            continue
        except Exception as e:
            logger.error(f"IPAM: conflict scan failed for subnet {sid}: {e}")
            unread.add(sid)
            continue
        for entry in _conflicts_in(leases, res, entries, lambda ip, n=network: _host_in_network(n, ip)):
            out.append((sid, info, entry))
    return out, unread


def _check_conflicts():
    """Periodic job (every 15 min): alert once per NEW conflict and drop
    tracking rows for conflicts that have resolved, so a recurrence alerts
    again — the same 'alert only once per new occurrence' rule Network
    Discovery uses for rogue devices.

    v1.8.3 - two rules this job did not keep. (IPAM-1) A tracking row is dropped only for a subnet that was READ this run:
    one run with the Kea database away used to read as "no conflicts anywhere", drop every row, and announce every standing
    conflict again on the next good run. (IPAM-2) An alert is sent only for a conflict whose tracking row was COMMITTED,
    after the connection is closed: the alert used to go out inside the transaction, so any later statement that failed
    rolled the row back and the same conflict was announced again on every run while the failure lasted.

    v1.10.0 - the same job for IPv6 (`_kea6_conflicts`), with both rules. A tracking row carries its family, an IPv4 subnet id
    and an IPv6 subnet id being two numberings, and a family that was not read this run (IPv6 while it is off in Jen) keeps
    every row it has."""
    found = {4: _kea_conflicts(), _FAMILY6: _kea6_conflicts()}
    seen_keys = set()
    new = []
    committed = False
    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            for family, (conflicts, _unread) in found.items():
                for sid, info, entry in conflicts:
                    key = (entry["ip"], "kea", sid, family)
                    seen_keys.add(key)
                    cur.execute(
                        "SELECT id FROM ipam_conflict_state WHERE ip=%s AND subnet_kind=%s AND subnet_id=%s AND family=%s",
                        key,
                    )
                    row = cur.fetchone()
                    if row:
                        cur.execute(
                            "UPDATE ipam_conflict_state SET last_seen=UTC_TIMESTAMP() WHERE id=%s", (row["id"],)
                        )
                        continue
                    cur.execute(
                        "INSERT INTO ipam_conflict_state (ip, subnet_kind, subnet_id, family) VALUES (%s, %s, %s, %s)",
                        key,
                    )
                    new.append((sid, info, entry, family))
            if any(unread is not None for _conflicts, unread in found.values()):
                cur.execute("SELECT id, ip, subnet_kind, subnet_id, family FROM ipam_conflict_state")
                stale = []
                for r in cur.fetchall():
                    unread = found.get(r["family"], ([], None))[1]
                    if unread is None or r["subnet_id"] in unread:
                        continue
                    if (r["ip"], r["subnet_kind"], r["subnet_id"], r["family"]) not in seen_keys:
                        stale.append(r["id"])
                for row_id in stale:
                    cur.execute("DELETE FROM ipam_conflict_state WHERE id=%s", (row_id,))
        db.commit()
        committed = True
    except Exception as e:
        logger.error(f"IPAM: conflict check failed: {e}")
        if db:
            try:
                db.rollback()
            except Exception as rollback_error:
                logger.warning(f"IPAM: could not roll back the failed conflict check: {rollback_error}")
    finally:
        if db:
            db.close()
    if not committed:
        return
    for sid, info, entry, family in new:
        _announce_conflict(sid, info, entry, family)


def _alert_text(value):
    """v1.8.4 (BG1) - one operator- or device-supplied value, escaped for an alert. The default template starts with `<b>`,
    and Telegram and Pushover refuse a whole message that does not parse as HTML, so a conflict on a lease whose hostname
    was `AT&T <hotspot>` was never announced on those channels. `jen.plugin_api.safe_text` does this from Jen 7.2.0; an
    older Jen has no such name and gets the same escape from the standard library."""
    try:
        from jen.plugin_api import safe_text
    except ImportError:
        return html.escape(str(value), quote=False)
    return safe_text(value)


def _announce_conflict(sid, info, entry, family=4):
    """One new conflict: the alert and the Timeline event, each on its own so one failing does not stop the next.

    v1.10.0 - for an IPv6 conflict `sid` is an IPv6 subnet id, which no channel's subnet scope and no Timeline row is read
    by. Both are given the IPv4 subnet the IPv6 subnet is paired with, and the alert is `scoped`, so for an unpaired subnet a
    channel limited to some subnets does not get it. `mac` is then the holder's MAC, or its DUID where Kea saw no MAC.

    v1.8.4 (BG1) - the subnet's name, the designation and the hostname go into the alert through `_alert_text`. The address
    and the MAC are not text anyone chose, and the Timeline event is not HTML, so those stay as they are.

    v1.10.1 (JA) - the holder of a GLOBAL reservation is for an account with every subnet, and one alert goes to every channel. With
    a paired IPv4 subnet a channel limited to it gets the alert, so it carries no hostname, MAC or DUID of that holder. An unpaired
    subnet's alert reaches only channels that have every subnet, and carries them."""
    if entry.get("global_holder") and family != 4 and info.get("paired_subnet4_id") is not None:
        entry = dict(entry, hostname=NOT_SHOWN, mac="")
    try:
        from jen.plugin_api import send_alert

        send_alert(
            _CONFLICT_ALERT_TYPE,
            subnet_id=sid if family == 4 else info.get("paired_subnet4_id"),
            scoped=family != 4,
            ip=entry["ip"],
            subnet=_alert_text(info["name"]),
            designated=_alert_text(entry["designated"] or "static"),
            hostname=_alert_text(entry["hostname"]),
            mac=entry["mac"],
        )
    except Exception as e:
        logger.warning(f"IPAM: could not send the conflict alert for {entry['ip']}: {e}")
    try:
        from jen.plugin_api import emit

        emit(
            "plugin.ipam.conflict",
            mac=(entry["mac"] or None) if family == 4 or len(entry["mac"]) == 17 else None,
            ip=entry["ip"],
            subnet_id=sid if family == 4 else info.get("paired_subnet4_id"),
            detail=f"{entry['ip']} designated {entry['designated']} in {info['name']}, but a DHCP client holds it",
        )
    except Exception as e:
        logger.warning(f"IPAM: could not record the conflict event for {entry['ip']}: {e}")


# ── Search provider (v1.6.0, plugin API v3) ───────────────────────────────────


def _ipam_search(query, accessible_subnet_ids, all_subnets):
    """register_search_provider callback. Only kea-kind entries are
    returned: an unmanaged subnet's id is a separate numbering space from
    Jen's SUBNET_MAP, so it can't be safely compared against
    accessible_subnet_ids — Jen re-filters kea-kind rows by subnet_id
    itself afterward (the Q55 rule), this just supplies candidates."""
    q = (query or "").strip()
    if not q:
        return []
    from jen.plugin_api import like_pattern, search_scope

    # v1.6.4 — filter to the caller's subnets IN THE QUERY, before its own LIMIT 20. It used to take
    # the newest 20 matches of ANY subnet and let Jen's own re-filter drop the ones the caller cannot
    # see afterward (the Q55 rule); a restricted caller whose only matches were past position 20 of
    # some other subnet's got nothing, even with one match of their own.
    scope = search_scope(accessible_subnet_ids, all_subnets, "subnet_id")
    if scope is None:
        return []
    scope_clause, scope_params = scope
    like = like_pattern(q)
    out = []
    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            cur.execute(
                f"""
                SELECT ip, subnet_kind, subnet_id, label, owner, hostname, mac FROM ipam_static_entries
                WHERE subnet_kind='kea' AND family=4 AND {scope_clause}
                  AND (label LIKE %s OR owner LIKE %s OR ip LIKE %s OR hostname LIKE %s)
                ORDER BY updated_at DESC LIMIT 20
            """,  # nosec B608 - scope_clause is `search_scope()`'s own %s placeholders, values bound below
                (*scope_params, like, like, like, like),
            )
            for row in cur.fetchall():
                out.append(
                    {
                        "title": row["label"] or row["hostname"] or row["ip"],
                        "subtitle": f"{row['ip']} · {row['owner'] or 'no owner'}",
                        "href": f"/network/ipam/subnet/kea/{row['subnet_id']}?ip={row['ip']}",
                        "subnet_id": row["subnet_id"],
                    }
                )
    except Exception as e:
        logger.error(f"IPAM: search provider failed: {e}")
    finally:
        if db:
            db.close()
    return out + _ipam_search6(q, accessible_subnet_ids, all_subnets)


# ── IPv6: the prefix view (v1.10.0) ───────────────────────────────────────────
# An IPv6 subnet is never drawn as a grid and never walked: a /64 holds 2^64 addresses. The page shows the prefix itself (its
# address pools and its prefix-delegation pools, every size by arithmetic) and a LIST of what is known in it: Kea's IPv6
# reservations, its current IPv6 leases and IPAM's own entries. An IPv6 subnet id is a numbering of its own, so every row IPAM
# stores for one carries family 6, every route judges the subnet with `can_access_subnet6`, and nothing here answers while IPv6
# is off in Jen. An address is stored in ONE spelling, the compressed lower-case one, so two spellings of it are one row.

_FAMILY6 = 6
# A DUID is at most 130 bytes (RFC 8415, section 11.1): 260 hex digits, the width of the `duid` column.
_DUID_MAX_HEX = 260
_HEX_RE = re.compile(r"^[0-9a-f]+$")
# The most rows of one prefix drawn on its page; a search narrows a longer list.
_LIST6_MAX = 1000
_STATUSES6 = ("reserved", "dynamic", "static", "planned", "conflict", "infrastructure", "note")
_INFRA6_LABELS = {"dns": "DNS server", "kea-server": "Kea server"}
LOOKUP6_REFUSAL = "Could not check Kea's IPv6 leases and reservations - nothing was changed. Try again in a moment."
_EXPORT6_HEADER = ["family", "ip", "kind", "status", "hostname", "duid", "mac", "label", "owner", "notes", "in_pool"]


_IPV6_NAMES = (
    "ipv6_enabled",
    "get_accessible_subnet6_map",
    "api_key_can_access_subnet6",
    "can_access_subnet6",
    "subnet6_context",
    "subnet6_map",
)

# v1.10.1 (JX) - the plugins that read `ipam_static_entries`, each with the first version of it that reads `family`. An older one
# takes an IPv6 subnet's entry for an entry of the IPv4 subnet with the same number, so no IPv6 entry is written while it runs.
_FAMILY_AWARE_READERS = {
    "dns-sync": ("DNS Sync", "1.3.3"),
    "watchdog": ("Host Watchdog", "1.3.2"),
    "network-discovery": ("Network Discovery", "1.5.0"),
}


def _version_key(text):
    """Pure: (X, Y, Z) of a plugin version; anything else is older than every version."""
    match = re.match(r"^\s*(\d+)\.(\d+)\.(\d+)", str(text or ""))
    return tuple(int(part) for part in match.groups()) if match else (0, 0, 0)


def _old_readers(running):
    """Pure: `[(name, version, needed)]` of the running plugins (`{id: version}`) that are older than the first version that knows
    `family`. A plugin IPAM does not know blocks nothing."""
    out = []
    for plugin_id, (name, needed) in sorted(_FAMILY_AWARE_READERS.items()):
        if plugin_id in running and _version_key(running[plugin_id]) < _version_key(needed):
            out.append((name, running[plugin_id], needed))
    return out


def _running_plugins():
    """`{id: version}` of the plugins running now; on a Jen before 7.4.0-beta.5, the enabled plugins as they are on disk."""
    import jen.plugin_api as plugin_api

    loaded = getattr(plugin_api, "loaded_plugins", None)
    if loaded is not None:
        return dict(loaded())
    return {m["id"]: m.get("version") for m in plugin_api.installed_plugins() if m.get("enabled")}


def _reader_refusal():
    """Why no IPv6 entry may be written now, or "". A list of plugins that cannot be asked refuses too."""
    try:
        old = _old_readers(_running_plugins())
    except Exception as e:
        logger.warning(f"IPAM: could not ask which plugins are running: {type(e).__name__}")
        return "Jen could not say which plugins are running, so no IPv6 entry was changed. Try again in a moment."
    if not old:
        return ""
    named = " and ".join(f"{name} {version} (needs {needed} or newer)" for name, version, needed in old)
    return (
        f"No IPv6 entry can be saved while {named} is running: a copy that old reads IPAM's IPv6 entries as entries of the IPv4 "
        "subnet with the same number. Update it on the Plugins page and restart Jen."
    )


MAPPED_REFUSAL = (
    "An IPv4-mapped address (inside ::ffff:0:0/96) is not accepted. Keep the IPv4 address in its IPv4 subnet instead."
)


def _is_mapped(ip):
    """Pure: is this canonical IPv6 address an IPv4-mapped one? (v1.10.1, KM: its spelling differs between Python releases.)"""
    return ipaddress.IPv6Address(ip).ipv4_mapped is not None


def _ipv6_on():
    """Is IPv6 on in Jen? Anything but a plain yes is no."""
    try:
        import jen.plugin_api as plugin_api

        # v1.10.1 - `requires_jen` cannot say "7.4.0-beta.4 or newer" (Jen compares X.Y.Z), and an earlier 7.4.0 beta lacks these
        # names: there the IPv6 section is simply not there, where 1.10.0 answered 500
        if not all(hasattr(plugin_api, name) for name in _IPV6_NAMES):
            return False
        return bool(plugin_api.ipv6_enabled())
    except Exception as e:
        logger.warning(f"IPAM: could not ask whether IPv6 is on: {e}")
        return False


def _canon6(raw):
    """Pure: the ONE spelling an IPv6 address is stored and compared in (compressed, lower case), or None for text that is not a
    plain IPv6 address: a zone index, a prefix length and an IPv4 address are all refused."""
    text = str(raw or "").strip()
    if not text or "%" in text or "/" in text:
        return None
    try:
        return ipaddress.IPv6Address(text).compressed
    except ValueError:
        return None


def _normalize_duid(raw):
    """Pure: '' for no DUID given, lower-case hex with nothing between the bytes for a valid one, None for garbled input. The
    bytes may be written with `:` or `-` between them or with nothing."""
    text = str(raw or "").strip().lower()
    if not text:
        return ""
    if text.startswith("duid:"):
        text = text[5:]
    text = text.replace(":", "").replace("-", "")
    if not text or len(text) % 2 or len(text) > _DUID_MAX_HEX or not _HEX_RE.match(text):
        return None
    return text


def _duid_text(hexed):
    """Pure: a DUID as the page prints it, `00:01:...`."""
    hexed = hexed or ""
    return ":".join(hexed[i : i + 2] for i in range(0, len(hexed), 2))


def _size_text(count):
    """Pure: a number of addresses or prefixes as text, never by counting them: the number itself while it is short, a power of
    two when it is one, `about 2^n` (rounded down) when it is not."""
    count = int(count)
    if count < 1_000_000:
        return f"{count:,}"
    power = count.bit_length() - 1
    return f"2^{power}" if count == 1 << power else f"about 2^{power}"


def _prefix_sizes(network, ctx):
    """Pure arithmetic: what the page says about the prefix and its pools, `{"addresses", "pools": [...], "pd_pools": [...]}`."""
    return {
        "addresses": _size_text(1 << (128 - network.prefixlen)),
        "pools": [{"text": text, "size": _size_text(last - first + 1)} for first, last, text in ctx.get("pools", [])],
        "pd_pools": [
            {
                "text": f"{p['prefix']}/{p['prefix_len']}",
                "delegated_len": p["delegated_len"],
                "size": _size_text(1 << (p["delegated_len"] - p["prefix_len"])),
            }
            for p in ctx.get("pd_pools", [])
        ],
    }


def _bare_ctx6(cidr):
    return {"cidr": cidr, "dns": [], "pools": [], "pd_pools": [], "infrastructure": {}, "config_read": False}


def _subnet6_ctx(subnet_id, subnet):
    """Jen's `subnet6_context()` for the subnet, else a bare one that says the configuration was not read."""
    try:
        from jen.plugin_api import subnet6_context

        ctx = subnet6_context(subnet_id)
        if ctx:
            return ctx
    except Exception as e:
        logger.warning(f"IPAM: subnet6_context unavailable for {subnet_id}: {e}")
    return _bare_ctx6(subnet.get("cidr", ""))


def _accessible_subnets6():
    from jen.plugin_api import get_accessible_subnet6_map

    return get_accessible_subnet6_map()


def _subnet6_or_404(subnet_id):
    """(subnet, network) for an IPv6 subnet the signed-in account may see. 404 while IPv6 is off, for a subnet Jen does not know
    and for one that is not this account's: one answer, as Jen's own IPv6 pages give, so an id cannot be probed."""
    if not _ipv6_on():
        abort(404)
    from jen.plugin_api import can_access_subnet6

    if not can_access_subnet6(subnet_id):
        abort(404)
    subnet = _accessible_subnets6().get(subnet_id)
    if subnet is None:
        abort(404)
    try:
        return subnet, ipaddress.IPv6Network(subnet["cidr"], strict=False)
    except (KeyError, ValueError):
        abort(404)


def _kea6_rows(strict=False, scope=None):
    """(leases, reservations): every current IPv6 lease and every IPv6 reservation, as `jen.plugin_api` gives them, read ONCE
    for a page that shows many subnets. A read that failed is two empty lists, or `_LookupFailed` for a caller that decides.
    `scope` is for the job that answers nobody (`_every_subnet()`)."""
    try:
        from jen.plugin_api import leases6, reservations6

        return list(leases6()), list(reservations6() if scope is None else reservations6(scope=scope))
    except Exception as e:
        logger.error(f"IPAM: Kea's IPv6 leases and reservations were not read: {type(e).__name__}")
        if strict:
            raise _LookupFailed("Kea's IPv6 leases and reservations", "kea") from e
        return [], []


def _kea6_sets(subnet_id, network, lease_rows, reservation_rows):
    """Pure: one subnet's (leases, reservations) from the rows of every subnet, each `{key: {"hostname", "duid", "mac",
    "lease_type", "prefix"}}`. The key is the canonical address, or `address/length` for a delegated or reserved PREFIX. A
    reservation is the subnet's own, or a global one whose address lies inside the subnet's prefix (Kea applies it everywhere);
    a global reservation of a prefix belongs to no subnet and is left out."""
    leases, reservations = {}, {}
    for row in lease_rows:
        if str(row.get("subnet_id")) != str(subnet_id):
            continue
        addr = _canon6(row.get("address"))
        if not addr:
            continue
        is_prefix = row.get("lease_type") == "IA_PD"
        if is_prefix:
            try:
                addr = ipaddress.IPv6Network(f"{addr}/{row.get('prefix_len')}", strict=False).compressed
            except ValueError:
                continue
        leases[addr] = {
            "hostname": row.get("hostname") or "",
            "duid": (row.get("duid_hex") or "").lower(),
            "mac": _format_identifier(row.get("mac_hex") or "", 0) if len(row.get("mac_hex") or "") == 12 else "",
            "lease_type": row.get("lease_type") or "",
            "prefix": is_prefix,
        }
    for row in reservation_rows:
        is_global = row.get("subnet_id") is None
        if not is_global and str(row.get("subnet_id")) != str(subnet_id):
            continue
        ident_hex, ident_type = row.get("ident_hex") or "", row.get("ident_type")
        holder = {
            "hostname": row.get("hostname") or "",
            "duid": ident_hex.lower() if ident_type == 1 else "",
            "mac": _format_identifier(ident_hex, 0) if ident_type == 0 and len(ident_hex) == 12 else "",
            "lease_type": "",
        }
        # v1.10.1 (JA) - `withheld`: Jen left the holder out for this caller. `global`: what an alert may not carry to a subnet
        if row.get("withheld"):
            holder["withheld"] = True
        if is_global:
            holder["global"] = True
        for raw in row.get("addresses") or ():
            addr = _canon6(raw)
            if not addr or (is_global and ipaddress.IPv6Address(addr) not in network):
                continue
            if is_global and addr in reservations:
                continue  # the subnet's own reservation of an address is the one that is shown
            reservations[addr] = dict(holder, prefix=False)
        if is_global:
            continue
        for raw in row.get("prefixes") or ():
            try:
                reserved = ipaddress.IPv6Network(str(raw).strip(), strict=False)
            except ValueError:
                continue
            reservations[reserved.compressed] = dict(holder, prefix=True)
    return leases, reservations


def _load_kea6_sets(subnet_id, network, strict=False):
    """One subnet's (leases, reservations) from Kea: its own leases and every reservation (a global one counts where its address
    falls). A read that failed is two empty dicts, or `_LookupFailed` for a caller that decides something from the answer."""
    try:
        from jen.plugin_api import leases6_of_subnet, reservations6

        lease_rows, reservation_rows = list(leases6_of_subnet(subnet_id)), list(reservations6())
    except Exception as e:
        logger.error(
            f"IPAM: Kea's IPv6 leases and reservations of subnet {subnet_id} were not read: {type(e).__name__}"
        )
        if strict:
            raise _LookupFailed("Kea's IPv6 leases and reservations", "kea") from e
        return {}, {}
    return _kea6_sets(subnet_id, network, lease_rows, reservation_rows)


def _duid_mac(duid):
    """Pure: the Ethernet address inside a DUID-LLT or DUID-LL of hardware type 1, else "". A DUID is one per host and may be built
    from any of its interfaces, so it says "the same client" when it matches and nothing when it does not."""
    hexed = (duid or "").lower()
    if hexed.startswith("00010001") and len(hexed) == 28:
        return _format_identifier(hexed[16:], 0).lower()
    if hexed.startswith("00030001") and len(hexed) == 20:
        return _format_identifier(hexed[8:], 0).lower()
    return ""


def _same_client6(entry, holder):
    """Pure: is the client an IPAM entry names the one that holds the address? True when the entry's DUID or its MAC is the
    holder's (the MAC inside the holder's DUID counts), False when the entry names a client and the holder is not it, None when the
    entry names nobody or it cannot be told: one side has only a MAC and the other only a DUID. A holder MAC that is only the one
    inside its own DUID counts as no MAC (1.10.2): a client has ONE DUID, often made from its first interface, and uses it on
    every interface, so another MAC may be the same client."""
    entry_duid = (entry.get("duid") or "").lower()
    entry_mac = (entry.get("mac") or "").lower()
    if not entry_duid and not entry_mac:
        return None
    holder_duid = holder.get("duid") or ""
    holder_mac = holder.get("mac") or ""
    if entry_duid and holder_duid and entry_duid == holder_duid:
        return True
    inside = _duid_mac(holder_duid)
    if entry_mac and entry_mac in (holder_mac, inside):
        return True
    # v1.10.2 (ML) - Kea's `mac-sources: any` stores for a lease the MAC that is INSIDE the DUID: the DUID again, not a second
    # fact about the client. A MAC of another source (the frame, the link-local address) is one, and still tells two apart.
    if holder_mac == inside:
        holder_mac = ""
    if (entry_duid and holder_duid) or (entry_mac and holder_mac):
        return False
    if (entry_mac and holder_duid) or (entry_duid and holder_mac):
        return None
    return False


def _names_a_client(entry):
    return bool((entry.get("duid") or "") or (entry.get("mac") or ""))


def _with_lease(reservation, lease):
    """Pure: the reservation of an address joined with the lease of it BY DUID (v1.10.1, KZ): a reservation by DUID carries no MAC,
    and the lease of that same client on the address gives both."""
    if reservation is None or lease is None:
        return reservation
    if reservation.get("duid") and reservation["duid"] == lease.get("duid") and not reservation.get("mac"):
        return dict(reservation, mac=lease.get("mac") or "")
    return reservation


def _lease_is_against(entry, lease, reservation):
    """Pure: does a current lease stand against an entry that names its client? Yes unless it is that client, or it is the client the
    address is RESERVED for (the same DUID) and it cannot be told whether the entry means that one."""
    same = _same_client6(entry, lease)
    if same is True:
        return False
    reserved_for_it = bool(reservation and reservation.get("duid") and reservation["duid"] == lease.get("duid"))
    return not (same is None and reserved_for_it)


def _conflict6(entry, lease, reservation):
    """Pure: what holds a static or planned address AGAINST its entry: "lease", "reservation" or "" for no conflict.

    An entry that names its client (a DUID or a MAC) is in conflict with a reservation or a current lease of ANOTHER client, and
    with nothing that client itself holds. An entry that names nobody keeps the IPv4 rule: a lease on the address is a conflict
    unless Kea also reserves the address (reserving in Kea what is marked static in IPAM is ordinary)."""
    if not entry or _designated_status(entry) not in _DESIGNATED:
        return ""
    reservation = _with_lease(reservation, lease)
    names_a_client = _names_a_client(entry)
    # a holder this caller is not shown is nobody we can compare with
    if reservation is not None and reservation.get("withheld"):
        if lease is None or not names_a_client:
            return ""
    elif reservation is not None and names_a_client and _same_client6(entry, reservation) is False:
        return "reservation"
    if lease is not None:
        if names_a_client:
            return "lease" if _lease_is_against(entry, lease, reservation) else ""
        return "" if reservation is not None else "lease"
    return ""


def _entry_can_carry(holder):
    """Pure: what an entry can carry to be recognized as `holder`: "DUID or MAC", "DUID", "MAC" or "" (a reservation by flex-id
    has neither). The MAC inside a DUID-LL or DUID-LLT counts, as it does in `_same_client6`."""
    duid = holder.get("duid") or ""
    mac = holder.get("mac") or _duid_mac(duid)
    return " or ".join(word for word, value in (("DUID", duid), ("MAC", mac)) if value)


def _refusal6(sentence, whose, holder):
    """Pure: a refusal, with the advice that an entry of the holder's client passes ONLY where an entry can carry something of
    it (1.10.2, MM): nobody is told to type a DUID or a MAC the holder does not have."""
    words = _entry_can_carry(holder)
    return f"{sentence} An entry that carries the {whose}'s own {words} can be." if words else sentence


def _designation_blocker6(ip, status, new_entry, leases, reservations, existing):
    """Pure: why `ip` cannot be newly marked static or planned, or "". The IPv4 rule (`_designation_blocker`) with one more way
    through: an entry that names the client which holds the address (its reservation's or its lease's DUID or MAC) may be
    saved, because that is the same client and no conflict. An address that is ALREADY designated stays editable."""
    if status not in _DESIGNATED:
        return ""
    if existing and _designated_status(existing) in _DESIGNATED:
        return ""
    reservation, lease = reservations.get(ip), leases.get(ip)
    reservation = _with_lease(reservation, lease)
    if reservation is not None and reservation.get("withheld"):
        # v1.10.1 (JA) - one sentence whatever was typed, so that it says nothing of the holder
        return f"{ip} is a Kea reservation, so it cannot also be marked {status}."
    if reservation is not None:
        same = _same_client6(new_entry, reservation)
        # v1.10.1 (KZ) - a MAC against a DUID cannot be told apart, and is not refused; another client's lease on it still is
        other_lease = lease is not None and _lease_is_against(new_entry, lease, reservation)
        if not _names_a_client(new_entry) or same is False or (same is None and other_lease):
            return _refusal6(
                f"{ip} is a Kea reservation, so it cannot also be marked {status}.", "reservation", reservation
            )
    if reservation is None and lease is not None and _same_client6(new_entry, lease) is not True:
        return _refusal6(
            f"{ip} is held by a DHCP lease right now, so it cannot be marked {status} until the lease ends.",
            "lease",
            lease,
        )
    return ""


def _in_pool6(ctx, key):
    """Pure: is an address inside an address pool, or a prefix inside a prefix-delegation pool?"""
    try:
        if "/" in key:
            value = int(ipaddress.IPv6Network(key, strict=False).network_address)
            return any(p["first"] <= value <= p["last"] for p in ctx.get("pd_pools", []))
        value = int(ipaddress.IPv6Address(key))
    except ValueError:
        return False
    return any(first <= value <= last for first, last, _t in ctx.get("pools", []))


def _sort_key6(key):
    address, _, length = key.partition("/")
    try:
        return (1 if length else 0, int(ipaddress.IPv6Address(address)), int(length or 128))
    except ValueError:
        return (2, 0, 0)


def _prefix_rows(leases, reservations, entries, ctx):
    """Pure: the list of what is known in one IPv6 subnet, in address order (addresses first, then prefixes). One row per
    address or prefix that Kea reserves, a client currently leases, IPAM holds an entry for, or the subnet's own configuration
    names (a DNS server, a Kea server). Nothing is made for an address nobody knows: the list is never the prefix."""
    infra = ctx.get("infrastructure", {})
    rows = []
    for key in sorted(set(leases) | set(reservations) | set(entries) | set(infra), key=_sort_key6):
        lease, reservation, entry = leases.get(key), reservations.get(key), entries.get(key)
        row = {
            "ip": key,
            "kind": "prefix" if "/" in key else "address",
            "status": "note",
            "hostname": "",
            "duid": "",
            "mac": "",
            "label": "",
            "owner": "",
            "notes": "",
            "designated": "",
            "infra": infra.get(key, ""),
            "in_pool": _in_pool6(ctx, key),
            "lease_type": (lease or {}).get("lease_type", ""),
            "has_entry": entry is not None,
            "held_by": "",
        }
        if entry:
            row["label"] = entry.get("label") or ""
            row["owner"] = entry.get("owner") or ""
            row["notes"] = entry.get("notes") or ""
            row["hostname"] = entry.get("hostname") or ""
            row["mac"] = entry.get("mac") or ""
            row["duid"] = entry.get("duid") or ""
            row["designated"] = _designated_status(entry)
        reservation = _with_lease(reservation, lease)
        holder = reservation or lease
        against = _conflict6(entry, lease, reservation)
        if against:
            row["status"] = "conflict"
            row["held_by"] = against
            holder = reservation if against == "reservation" else lease
        elif reservation is not None:
            row["status"] = "reserved"
        elif lease is not None:
            row["status"] = "dynamic"
        elif row["infra"]:
            row["status"] = "infrastructure"
            if not row["label"]:
                row["label"] = _INFRA6_LABELS.get(row["infra"], row["infra"])
        elif row["designated"] in _DESIGNATED:
            row["status"] = row["designated"]
        if reservation is not None and reservation.get("withheld"):
            # v1.10.1 (JA) - no name, DUID, MAC or link of the hidden holder; a lease on the address is this subnet's own
            row["withheld"] = True
            row["hostname"] = (lease or {}).get("hostname") or NOT_SHOWN
            row["duid"] = (lease or {}).get("duid") or ""
            row["mac"] = (lease or {}).get("mac") or ""
        elif holder:
            # the client that HOLDS the address is the one the row names; the entry's own client stays in the edit form
            row["hostname"] = holder["hostname"] or row["hostname"]
            row["duid"] = holder["duid"] or ("" if against else row["duid"])
            row["mac"] = holder["mac"] or ("" if against else row["mac"])
        row["duid_text"] = _duid_text(row["duid"])
        row["who"] = row["mac"] or row["duid_text"]
        rows.append(row)
    return rows


def _count_rows6(rows):
    """Pure: how many rows of each status, and how many of them are delegated or reserved prefixes."""
    counts = dict.fromkeys(_STATUSES6, 0)
    counts["prefixes"] = 0
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
        if row["kind"] == "prefix":
            counts["prefixes"] += 1
    counts["known"] = len(rows)
    return counts


_BYTE_PAIRS_RE = re.compile(r"[0-9a-f]{2}(?:[:-]?[0-9a-f]{2})*")


def _as_bytes(text):
    """Pure: a search text that is whole bytes of hex, with or without `:` or `-` BETWEEN them, as bare hex; else "". v1.10.1 -
    "-1" or "1:1" is matched as it is written, not as "1" or "11" inside a DUID."""
    lowered = (text or "").lower()
    return lowered.replace(":", "").replace("-", "") if _BYTE_PAIRS_RE.fullmatch(lowered) else ""


def _match6(row, query):
    """Pure: does a row answer a search? By a fragment of the address, the DUID (with or without `:` between its bytes), the
    hostname, the MAC, the label or the owner; an address typed in any spelling finds its own row."""
    q = (query or "").strip().lower()
    if not q:
        return True
    canonical = _canon6(q)
    if canonical and canonical == row["ip"]:
        return True
    hay = (row["ip"], row["hostname"].lower(), row["label"].lower(), row["owner"].lower(), row["mac"], row["duid_text"])
    if any(q in text for text in hay):
        return True
    bare = _as_bytes(q)
    return bool(bare) and (bare in row["duid"] or bare in row["mac"].replace(":", ""))


def _load_entries6_all():
    """Every IPv6 entry of IPAM's own on a Kea subnet, grouped: `{subnet6_id: {ip: row}}`, in ONE query (the overview shows many
    subnets). Raises `_LookupFailed` when the table does not answer."""
    out = {}
    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            cur.execute(
                "SELECT ip, subnet_id, label, owner, notes, hostname, mac, duid, is_static, entry_status "
                "FROM ipam_static_entries WHERE subnet_kind='kea' AND family=6"
            )
            for row in cur.fetchall():
                out.setdefault(row["subnet_id"], {})[row["ip"]] = row
    except Exception as e:
        logger.error(f"IPAM: IPv6 entries error: {e}")
        raise _LookupFailed("IPAM's own entries", "entries") from e
    finally:
        if db:
            db.close()
    return out


def _summaries6(subnets):
    """The overview's numbers for every IPv6 subnet the caller sees, from a BOUNDED number of reads whatever the number of
    subnets: Kea's IPv6 leases once, its IPv6 reservations once, IPAM's IPv6 entries once. `{subnet6_id: {...}}`; a subnet's
    `kea_read` or `entries_read` is False when that read did not answer, so "not read" is never shown as "none"."""
    if not subnets:
        return {}
    kea_read = entries_read = True
    try:
        lease_rows, reservation_rows = _kea6_rows(strict=True)
    except _LookupFailed:
        kea_read, lease_rows, reservation_rows = False, [], []
    try:
        entries_by_subnet = _load_entries6_all()
    except _LookupFailed:
        entries_read, entries_by_subnet = False, {}
    out = {}
    for sid, info in subnets.items():
        try:
            network = ipaddress.IPv6Network(info["cidr"], strict=False)
        except (KeyError, ValueError):
            out[sid] = {}
            continue
        ctx = _subnet6_ctx(sid, info)
        leases, reservations = _kea6_sets(sid, network, lease_rows, reservation_rows)
        counts = _count_rows6(_prefix_rows(leases, reservations, entries_by_subnet.get(sid, {}), ctx))
        counts.update(
            sizes=_prefix_sizes(network, ctx),
            prefixlen=network.prefixlen,
            config_read=bool(ctx.get("config_read")),
            kea_read=kea_read,
            entries_read=entries_read,
        )
        out[sid] = counts
    return out


def _prefix_view(subnet_id, subnet, network):
    """What the prefix page, its export and its API answer are made of: the context, the rows and which reads did not answer."""
    ctx = _subnet6_ctx(subnet_id, subnet)
    kea_unavailable = entries_unavailable = False
    try:
        leases, reservations = _load_kea6_sets(subnet_id, network, strict=True)
    except _LookupFailed:
        kea_unavailable, leases, reservations = True, {}, {}
    try:
        entries = _load_entries("kea", subnet_id, strict=True, family=_FAMILY6)
    except _LookupFailed:
        entries_unavailable, entries = True, {}
    return {
        "ctx": ctx,
        "rows": _prefix_rows(leases, reservations, entries, ctx),
        "entries": entries,
        "kea_unavailable": kea_unavailable,
        "entries_unavailable": entries_unavailable,
    }


def _prefix_url(subnet_id, **args):
    return url_for("ipam.prefix_detail", subnet_id=subnet_id, **args)


@bp.route("/prefix/<int:subnet_id>")
@login_required
def prefix_detail(subnet_id):
    """One IPv6 subnet: its pools, its prefix-delegation pools and the list of what is known in it."""
    subnet, network = _subnet6_or_404(subnet_id)
    return _prefix_page(subnet_id, subnet, network)


def _prefix_page(subnet_id, subnet, network, form=None):
    """The prefix page. `form` is a refused save's form: the page is drawn with the entry form open and everything that was
    typed still in it (v1.10.1, KV), where a redirect threw it away."""
    view = _prefix_view(subnet_id, subnet, network)
    rows = view["rows"]
    counts = _count_rows6(rows)

    query = request.args.get("q", "").strip()[:100]
    status_filter = request.args.get("filter", "all")
    if status_filter not in ("all", *_STATUSES6):
        status_filter = "all"
    shown = [r for r in rows if (status_filter == "all" or r["status"] == status_filter) and _match6(r, query)]

    # `?edit=<address>` opens the entry form on that address (an entry that exists, or a known address with none yet)
    can_write = is_admin_or_above()
    edit_ip = _canon6(request.args.get("edit", "")) if can_write else None
    if edit_ip and ipaddress.IPv6Address(edit_ip) not in network:
        edit_ip = None
    edit_entry = view["entries"].get(edit_ip) if edit_ip else None
    adding = can_write and not edit_ip and request.args.get("edit") == "new"
    edit_values = {k: (edit_entry or {}).get(k) or "" for k in ("label", "owner", "hostname", "mac", "notes")}
    edit_status = _designated_status(edit_entry) if edit_entry else "static"
    edit_duid = _duid_text((edit_entry or {}).get("duid") or "")
    typed_ip = edit_ip or ""
    if form is not None:
        canonical = _canon6(form.get("ip", ""))
        edit_entry = view["entries"].get(canonical) if canonical else None
        edit_ip = canonical if edit_entry else None
        adding = edit_ip is None
        typed_ip = str(form.get("ip", "")).strip()
        edit_values = {k: str(form.get(k, "")) for k in ("label", "owner", "hostname", "mac", "notes")}
        edit_status = form.get("ipam_status", "static")
        edit_duid = str(form.get("duid", ""))

    return render_template(
        "ipam/prefix.html",
        subnet_id=subnet_id,
        subnet=subnet,
        prefixlen=network.prefixlen,
        ctx=view["ctx"],
        sizes=_prefix_sizes(network, view["ctx"]),
        rows=shown[:_LIST6_MAX],
        hidden_rows=max(len(shown) - _LIST6_MAX, 0),
        matched=len(shown),
        counts=counts,
        query=query,
        status_filter=status_filter,
        statuses=_STATUSES6,
        kea_unavailable=view["kea_unavailable"],
        entries_unavailable=view["entries_unavailable"],
        recent_history=_history_rows("kea", subnet_id, limit=15, family=_FAMILY6),
        edit_ip=edit_ip,
        adding=adding,
        edit_entry=edit_entry,
        edit_values=edit_values,
        edit_status=edit_status,
        edit_duid=edit_duid,
        typed_ip=typed_ip,
        can_write=can_write,
    )


@bp.route("/prefix/<int:subnet_id>/export")
@login_required
def export6_csv(subnet_id):
    """The list of the prefix as CSV. The first column is the family, so a file says what it holds and the import can tell."""
    subnet, network = _subnet6_or_404(subnet_id)
    view = _prefix_view(subnet_id, subnet, network)
    if view["kea_unavailable"] or view["entries_unavailable"]:
        flash("The list could not be read in full, so it was not exported. Try again in a moment.", "error")
        return redirect(_prefix_url(subnet_id))
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(safe_row(_EXPORT6_HEADER))
    for row in view["rows"]:
        writer.writerow(
            safe_row(
                [
                    _FAMILY6,
                    row["ip"],
                    row["kind"],
                    row["status"],
                    row["hostname"],
                    row["duid_text"],
                    row["mac"],
                    row["label"],
                    row["owner"],
                    row["notes"],
                    "yes" if row["in_pool"] else "no",
                ]
            )
        )
    safe_name = _FILENAME_SAFE_RE.sub("_", subnet["name"]).strip("_") or "subnet"
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv"
    response.headers["Content-Disposition"] = f"attachment; filename=ipam-{safe_name}-ipv6-{subnet_id}-jen.csv"
    return response


def _entry6_fields(source):
    """The fields of an IPv6 entry from a form or an import row, cut to their columns: (fields, error). `mac` and `duid` are
    '' when not given; a garbled one is the error."""
    mac = _normalize_mac(str(source.get("mac", "") or "").strip())
    if mac is None:
        return None, "Invalid MAC address format."
    duid = _normalize_duid(source.get("duid", ""))
    if duid is None:
        return None, "Invalid DUID: hex bytes, with or without a colon between them."
    return {
        "label": str(source.get("label", "") or "").strip()[:100],
        "owner": str(source.get("owner", "") or "").strip()[:100],
        "notes": str(source.get("notes", "") or "").strip(),
        "hostname": str(source.get("hostname", "") or "").strip()[:255],
        "mac": mac,
        "duid": duid,
    }, ""


def _write_entry6(cur, ip, subnet_id, fields, status, action, actor=None):
    _upsert_entry(
        cur,
        ip,
        "kea",
        subnet_id,
        fields["label"],
        fields["owner"],
        fields["notes"],
        fields["hostname"],
        fields["mac"],
        status,
        family=_FAMILY6,
        duid=fields["duid"],
    )
    _record_history(cur, ip, "kea", subnet_id, action, fields["label"], fields["owner"], actor=actor, family=_FAMILY6)


def _delete_entry6(cur, ip, subnet_id, action, actor=None):
    cur.execute(
        "DELETE FROM ipam_static_entries WHERE ip=%s AND subnet_kind='kea' AND subnet_id=%s AND family=6",
        (ip, subnet_id),
    )
    _record_history(cur, ip, "kea", subnet_id, action, actor=actor, family=_FAMILY6)


@bp.route("/prefix/<int:subnet_id>/entry", methods=["POST"])
@login_required
def save_entry6(subnet_id):
    """Create or update IPAM's entry for one IPv6 address of the subnet."""
    if not _ipv6_on():
        abort(404)
    if not _require_write():
        return redirect(url_for("ipam.index"))
    subnet, network = _subnet6_or_404(subnet_id)
    detail_url = _prefix_url(subnet_id)

    def refuse(sentence):
        flash(sentence, "error")
        return _prefix_page(subnet_id, subnet, network, form=request.form)

    raw_ip = request.form.get("ip", "").strip()
    ip = _canon6(raw_ip)
    if ip is None:
        return refuse("Invalid IPv6 address.")
    if _is_mapped(ip):
        return refuse(MAPPED_REFUSAL)
    if ipaddress.IPv6Address(ip) not in network:
        return refuse(f"{ip} is not inside {subnet['cidr']}.")
    status = request.form.get("ipam_status", "").strip()
    if status not in _DESIGNATED:
        status = "available"
    fields, error = _entry6_fields(request.form)
    if error:
        return refuse(error)
    reader = _reader_refusal()
    if reader:
        return refuse(reader)

    # every save reads first, as the IPv4 save does: a read that does not answer refuses before anything is written
    try:
        existing = _load_entries("kea", subnet_id, strict=True, family=_FAMILY6).get(ip)
        if status in _DESIGNATED:
            leases, reservations = _load_kea6_sets(subnet_id, network, strict=True)
            blocked = _designation_blocker6(ip, status, fields, leases, reservations, existing)
            if blocked:
                return refuse(blocked)
    except _LookupFailed as failed:
        return refuse(ENTRIES_REFUSAL if failed.source == "entries" else LOOKUP6_REFUSAL)

    clearing = status == "available" and not any(fields.values())
    if clearing and existing is None:
        flash(f"Nothing was entered for {ip}, so nothing changed.", "info")
        return redirect(detail_url)
    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            if clearing:
                _delete_entry6(cur, ip, subnet_id, "cleared")
            else:
                _write_entry6(cur, ip, subnet_id, fields, status, status if status != "available" else "note")
        db.commit()
        if clearing:
            flash(f"Entry for {ip} cleared.", "success")
        else:
            flash(f"Entry saved for {ip}.", "success")
            _audit(
                "IPAM_ENTRY",
                ip,
                f"kind=kea family=6 subnet={subnet_id} label={fields['label']} owner={fields['owner']} status={status}",
            )
    except Exception as e:
        logger.error(f"IPAM: error saving an IPv6 entry: {e}")
        return refuse("Could not save the entry; the details are in Jen's log.")
    finally:
        if db:
            db.close()
    return redirect(detail_url)


@bp.route("/prefix/<int:subnet_id>/entry/delete", methods=["POST"])
@login_required
def delete_entry6(subnet_id):
    if not _ipv6_on():
        abort(404)
    if not _require_write():
        return redirect(url_for("ipam.index"))
    _subnet6_or_404(subnet_id)
    detail_url = _prefix_url(subnet_id)
    ip = _canon6(request.form.get("ip", ""))
    if ip is None:
        flash("Invalid IPv6 address.", "error")
        return redirect(detail_url)
    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            _delete_entry6(cur, ip, subnet_id, "removed")
        db.commit()
        flash(f"Entry for {ip} removed.", "success")
        _audit("IPAM_DELETE", ip, f"kind=kea family=6 subnet={subnet_id} entry removed")
    except Exception as e:
        logger.error(f"IPAM: error removing an IPv6 entry: {e}")
        flash("Could not remove the entry; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(detail_url)


@bp.route("/prefix/<int:subnet_id>/import/preview", methods=["POST"])
@login_required
def import6_preview(subnet_id):
    """A CSV for an IPv6 subnet, shown before anything is saved: IPAM's own export of a prefix, a Netbox export or any CSV with
    an address column. A file that says its family is 4 imports nothing here."""
    if not _ipv6_on():
        abort(404)
    if not _require_write():
        return redirect(url_for("ipam.index"))
    subnet, network = _subnet6_or_404(subnet_id)
    detail_url = _prefix_url(subnet_id)
    reader = _reader_refusal()
    if reader:
        flash(reader, "error")
        return redirect(detail_url)

    if request.content_length and request.content_length > _IMPORT_MAX_BYTES:
        flash("That CSV is larger than 2 MB. Split it.", "error")
        return redirect(detail_url)
    fmt = request.form.get("import_format", "").strip().lower()
    if fmt not in _IMPORT_FORMATS:
        flash("Unknown import source.", "error")
        return redirect(detail_url)
    upload = request.files.get("import_file")
    if not upload or not upload.filename:
        flash("Choose a CSV file to import.", "error")
        return redirect(detail_url)
    if not upload.filename.lower().endswith(".csv"):
        flash("Only CSV files are supported.", "error")
        return redirect(detail_url)
    try:
        raw_rows, fieldnames = _read_csv_rows(upload)
    except _ImportTooLarge as e:
        flash(str(e), "error")
        return redirect(detail_url)
    except Exception as e:
        logger.error(f"IPAM: could not read an uploaded CSV: {e}")
        flash("Could not read that CSV file.", "error")
        return redirect(detail_url)
    if not raw_rows:
        flash("The CSV file has no data rows.", "error")
        return redirect(detail_url)

    # v1.10.1 (KV) - every row that is not imported is named: `skips` is [(line of the file, the address it names, why)]
    skips = []
    parsed, errors = _parse_import_rows(raw_rows, fieldnames, fmt, family=_FAMILY6, skips=skips)
    if errors:
        for e in errors:
            flash(e, "error")
        return redirect(detail_url)
    if not parsed:
        flash("Nothing in that file looked like an IPv6 address to import. " + _skip_text(skips), "error")
        return redirect(detail_url)
    if len(parsed) > _IMPORT_MAX_ROWS:
        flash(
            f"That file has {len(parsed)} importable rows. Imports are capped at {_IMPORT_MAX_ROWS} rows per file.",
            "error",
        )
        return redirect(detail_url)

    preview_rows, kept_at = {}, {}
    for row in parsed:
        ip = _canon6(row["ip"])
        fields, error = _entry6_fields(row)
        why = ""
        if ip is None:
            why = "not an IPv6 address"
        elif _is_mapped(ip):
            why = "an IPv4-mapped address"
        elif ipaddress.IPv6Address(ip) not in network:
            why = f"outside {subnet['cidr']}"
        elif error:
            why = error.rstrip(".")
        if why:
            skips.append((row.get("line", 0), row["ip"], why))
            continue
        # two spellings of one address in a file are one row: the later one, as a second save would be. The earlier one is
        # named with the rows that are not imported (1.10.2, MM).
        if ip in kept_at:
            skips.append((kept_at[ip], ip, f"the same address as line {row.get('line', 0)}, which is the one imported"))
        kept_at[ip] = row.get("line", 0)
        preview_rows[ip] = dict(fields, ip=ip, status=row["status"], in_subnet=True)
    importable = list(preview_rows.values())
    if not importable:
        flash(f"Nothing in that file can be imported into {subnet['cidr']}. " + _skip_text(skips), "error")
        return redirect(detail_url)

    return render_template(
        "ipam/import_preview.html",
        kind="kea6",
        family6=True,
        subnet_id=subnet_id,
        subnet=subnet,
        import_format=fmt,
        rows=importable,
        skipped=len(skips),
        skipped_rows=sorted(skips),
        payload=json.dumps(importable),
    )


@bp.route("/prefix/<int:subnet_id>/import/commit", methods=["POST"])
@login_required
def import6_commit(subnet_id):
    if not _ipv6_on():
        abort(404)
    if not _require_write():
        return redirect(url_for("ipam.index"))
    subnet, network = _subnet6_or_404(subnet_id)
    detail_url = _prefix_url(subnet_id)
    reader = _reader_refusal()
    if reader:
        flash(reader, "error")
        return redirect(detail_url)

    try:
        rows = json.loads(request.form.get("payload", "[]"))
        if not isinstance(rows, list):
            raise ValueError
    except (ValueError, TypeError):
        flash("The import was not received whole. Upload the file again.", "error")
        return redirect(detail_url)
    try:
        leases, reservations = _load_kea6_sets(subnet_id, network, strict=True)
        existing_entries = _load_entries("kea", subnet_id, strict=True, family=_FAMILY6)
    except _LookupFailed as failed:
        flash(ENTRIES_REFUSAL if failed.source == "entries" else LOOKUP6_REFUSAL, "error")
        return redirect(detail_url)

    saved = rejected = 0
    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            for row in rows[:_IMPORT_MAX_ROWS]:
                if not isinstance(row, dict):
                    rejected += 1
                    continue
                ip = _canon6(row.get("ip"))
                fields, error = _entry6_fields(row)
                if ip is None or error or _is_mapped(ip) or ipaddress.IPv6Address(ip) not in network:
                    rejected += 1
                    continue
                status = row.get("status")
                if status not in _DESIGNATED:
                    status = "available"
                if _designation_blocker6(ip, status, fields, leases, reservations, existing_entries.get(ip)):
                    rejected += 1
                    continue
                _write_entry6(cur, ip, subnet_id, fields, status, "import")
                saved += 1
        db.commit()
        if saved:
            flash(
                f"Imported {saved} address{'es' if saved != 1 else ''}"
                + (f" ({rejected} skipped)" if rejected else "")
                + ".",
                "success",
            )
            _audit(
                "IPAM_IMPORT", subnet["cidr"], f"kind=kea family=6 subnet={subnet_id} saved={saved} rejected={rejected}"
            )
        else:
            flash("Nothing was imported: every row was rejected.", "error")
    except Exception as e:
        logger.error(f"IPAM: IPv6 import failed: {e}")
        flash("Import failed; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(detail_url)


def _conflicts6_in(leases, reservations, entries):
    """Pure: the conflicts of ONE IPv6 subnet, [{ip, designated, hostname, mac}] in address order (`_conflict6` per entry).
    `mac` is the holder's MAC, or its DUID where Kea saw no hardware address: it is what the alert and the Timeline name."""
    out = []
    for ip in sorted(entries, key=_sort_key6):
        entry = entries[ip]
        against = _conflict6(entry, leases.get(ip), reservations.get(ip))
        if not against:
            continue
        holder = reservations[ip] if against == "reservation" else leases[ip]
        conflict = {
            "ip": ip,
            "designated": _designated_status(entry),
            "hostname": holder["hostname"] or entry.get("hostname") or "",
            "mac": holder["mac"] or _duid_text(holder["duid"]),
            "held_by": against,
        }
        if holder.get("global"):
            conflict["global_holder"] = True
        out.append(conflict)
    return out


def _kea6_conflicts():
    """`_kea_conflicts()` for IPv6: `(conflicts, unread)` over every IPv6 subnet Jen knows, each conflict `(subnet6_id, info,
    entry)`. `unread` is None when IPv6 is off, when Jen knows no IPv6 subnet, or when Kea's IPv6 leases and reservations or
    IPAM's own entries could not be read at all: the run then knows nothing of IPv6, which is not "no conflict"."""
    if not _ipv6_on():
        return [], None
    try:
        from jen.plugin_api import subnet6_map

        subnets = subnet6_map()
    except Exception as e:
        logger.error(f"IPAM: conflict scan could not read Jen's IPv6 subnets: {e}")
        return [], None
    if not subnets:
        return [], None
    try:
        lease_rows, reservation_rows = _kea6_rows(strict=True, **_job_scope())
        entries_by_subnet = _load_entries6_all()
    except _LookupFailed as failed:
        logger.error(f"IPAM: conflict scan could not read {failed} (IPv6)")
        return [], None
    out, unread = [], set()
    for sid, info in subnets.items():
        try:
            network = ipaddress.IPv6Network(info["cidr"], strict=False)
        except (KeyError, ValueError):
            unread.add(sid)
            continue
        leases, reservations = _kea6_sets(sid, network, lease_rows, reservation_rows)
        for entry in _conflicts6_in(leases, reservations, entries_by_subnet.get(sid, {})):
            out.append((sid, info, entry))
    return out, unread


def _ipam_search6(query, accessible_subnet_ids, all_subnets):
    """The search provider's IPv6 half: IPAM's own IPv6 entries by label, owner, hostname, address fragment or DUID. A row is
    offered only for a subnet the caller is handed: every subnet, or an IPv6 subnet PAIRED with an IPv4 subnet of the caller's.
    Its `subnet_id` is that IPv4 subnet's (None for an unpaired one), because Jen's own filter after this reads IPv4 ids."""
    if not _ipv6_on():
        return []
    from jen.plugin_api import like_pattern, subnet6_map

    accessible = {int(i) for i in (accessible_subnet_ids or ())}
    subnets = subnet6_map()
    # v1.10.1 - the caller's subnets go INTO the query, before its own limit (the IPv4 half's rule since 1.6.4)
    offered = sorted(
        sid
        for sid, info in subnets.items()
        if all_subnets or (info.get("paired_subnet4_id") is not None and info["paired_subnet4_id"] in accessible)
    )
    if not offered:
        return []
    like = like_pattern(query)
    as_bytes = _as_bytes(query)
    duid_clause, duid_params = (" OR duid LIKE %s", (like_pattern(as_bytes),)) if as_bytes else ("", ())
    in_subnets = ", ".join(["%s"] * len(offered))
    out = []
    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            cur.execute(
                "SELECT ip, subnet_id, label, owner, hostname FROM ipam_static_entries "
                f"WHERE subnet_kind='kea' AND family=6 AND subnet_id IN ({in_subnets}) "  # nosec B608 - placeholders only
                f"AND (label LIKE %s OR owner LIKE %s OR ip LIKE %s OR hostname LIKE %s{duid_clause}) "
                "ORDER BY updated_at DESC LIMIT 20",
                (*offered, like, like, like, like, *duid_params),
            )
            for row in cur.fetchall():
                paired = (subnets.get(row["subnet_id"]) or {}).get("paired_subnet4_id")
                out.append(
                    {
                        "title": row["label"] or row["hostname"] or row["ip"],
                        "subtitle": f"{row['ip']} · {row['owner'] or 'no owner'}",
                        "href": f"/network/ipam/prefix/{row['subnet_id']}?q={row['ip']}",
                        "subnet_id": paired,
                    }
                )
    except Exception as e:
        logger.error(f"IPAM: IPv6 search failed: {e}")
    finally:
        if db:
            db.close()
    return out


# ── Investigation provider (v1.7.0, Jen 5.68.0) ──────────────────────────────

_INVESTIGATION_MAX_ENTRIES = 10


def _held_addresses(subject):
    """Pure: {ip: how the client holds it} for the client's own addresses - "lease" for an active lease, "reservation" for
    a Kea reservation (a reservation wins when both name the address), "address" for one that was only typed in. Each is
    validated and the map is capped. The keys are what IPAM's own entries are looked up by."""
    held = {}

    def note(raw, how):
        try:
            addr = str(ipaddress.IPv4Address(str(raw).strip()))
        except ValueError:
            return
        if addr not in held or (how == "reservation" and held[addr] != "reservation"):
            held[addr] = how

    for row in getattr(subject, "leases4", None) or []:
        if isinstance(row, dict):
            note(row.get("ip"), "lease")
    for row in getattr(subject, "reservations", None) or []:
        if isinstance(row, dict):
            note(row.get("ip"), "reservation")
    note(getattr(subject, "ip", ""), "address")
    return dict(list(held.items())[:6])


def _who_for(entry, mac, names):
    """Pure: is this client the one the entry was designated for? "yes" / "no" when the entry names a MAC or a hostname to
    compare (the MAC wins when both are there), "" when it names neither - IPAM then has nothing to say about who."""
    entry_mac = (entry.get("mac") or "").strip().lower()
    if entry_mac:
        return "yes" if entry_mac == (mac or "") else "no"
    entry_name = (entry.get("hostname") or "").strip().lower().split(".")[0]
    if entry_name:
        return "yes" if entry_name in names else "no"
    return ""


def investigation_card(entries, held, mac="", names=()):
    """Pure: the Investigation page's card from IPAM's own entries on the client's addresses, or None when there is
    nothing to say. A designated (static or planned) address the client holds by LEASE is the conflict IPAM already flags,
    so it is a warn card, as is an address designated for a different MAC or hostname; an address designated for this
    client, one that is also a Kea reservation, or one merely annotated (a label, an owner), is an ok card. An address with
    no IPAM entry says nothing."""
    parts, rows, warn = [], [], False
    for e in (entries or [])[:_INVESTIGATION_MAX_ENTRIES]:
        status = _designated_status(e)
        designated = status in _DESIGNATED
        name = e.get("label") or e.get("owner") or ""
        if not designated and not (e.get("label") or e.get("owner")):
            continue
        how = held.get(e["ip"], "address")
        who = _who_for(e, mac, names) if designated else ""
        bits = [status if designated else "annotated"]
        if name:
            bits.append(name)
        if e.get("owner") and e.get("owner") != name:
            bits.append(f"owner {e['owner']}")
        verdict = ""
        # v1.8.3 (IPAM-6) - only a LEASE on a designated address is the conflict IPAM flags (`_conflicts_in`, the subnet page
        # and the periodic job all leave a reservation out: reserving in Kea an address marked static in IPAM is ordinary).
        # The card called both a conflict, so that ordinary setup got a warning in the page's one-line answer.
        if designated and how == "lease":
            warn = True
            verdict = "held by a DHCP lease - IPAM flags that as a conflict"
        elif designated and how == "reservation":
            verdict = "also a Kea reservation"
        if designated and who == "no":
            warn = True
            verdict = (verdict + "; " if verdict else "") + "designated for a different client"
        elif designated and who == "yes":
            verdict = (verdict + "; " if verdict else "") + "designated for this client"
        rows.append({"label": e["ip"], "value": " - ".join(bits) + (f" ({verdict})" if verdict else "")})
        parts.append(f"{e['ip']} is {bits[0]}" + (f" ({name})" if name else "") + (f": {verdict}" if verdict else ""))
    if not rows:
        return None
    return {"summary": "; ".join(parts[:3]), "status": "warn" if warn else "ok", "rows": rows}


def _entries_for_addresses(addresses, accessible_subnet_ids, all_subnets):
    """IPAM's own entries on Kea subnets for these addresses, inside the caller's subnet scope - in the query, before its
    LIMIT (the same rule as the search provider). Unmanaged-subnet entries are not read: an unmanaged subnet's id is a
    separate numbering space from Jen's, so it cannot be compared with the caller's scope."""
    from jen.plugin_api import in_placeholders, search_scope

    if not addresses:
        return []
    scope = search_scope(accessible_subnet_ids, all_subnets, "subnet_id")
    if scope is None:
        return []
    scope_clause, scope_params = scope
    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            cur.execute(
                f"SELECT ip, subnet_id, label, owner, hostname, mac, is_static, entry_status FROM ipam_static_entries "
                f"WHERE subnet_kind='kea' AND family=4 AND {scope_clause} AND ip IN ({in_placeholders(addresses)}) "
                f"ORDER BY ip LIMIT {_INVESTIGATION_MAX_ENTRIES}",  # nosec B608 - scope_clause and the IN list are %s placeholders; every value is bound below
                (*scope_params, *addresses),
            )
            return list(cur.fetchall())
    finally:
        if db:
            db.close()


def _investigate(subject, accessible_subnet_ids, all_subnets):
    """The Investigation page's card for the client Jen resolved: what IPAM says about the addresses it holds. Each entry is
    judged on its own subnet, in the query, so a restricted caller never receives one from a subnet outside the set Jen
    handed over. (The subnet page keeps the next-free address; the card links there.)"""
    from jen.plugin_api import normalize_mac

    held = _held_addresses(subject)
    entries = _entries_for_addresses(list(held), accessible_subnet_ids, all_subnets)
    names = set()
    for raw in [getattr(subject, "hostname", "")] + [
        r.get("hostname") for r in (getattr(subject, "leases4", None) or []) if isinstance(r, dict)
    ]:
        label = str(raw or "").strip().lower().split(".")[0]
        if label:
            names.add(label)
    card = investigation_card(entries, held, normalize_mac(getattr(subject, "mac", "") or "") or "", names)
    if card is not None:
        first = entries[0]
        card["href"] = f"/network/ipam/subnet/kea/{first['subnet_id']}?ip={first['ip']}"
    return card


# ── JSON API (v1.6.0, plugin API v3) ──────────────────────────────────────────
# Undecorated on purpose: api_key_required() is applied in register(app), where each
# route is added to the blueprint.

api_bp = Blueprint("ipam_api", __name__, url_prefix="/api/v1/plugins/ipam")


def _api_subnet(subnet_id):
    """(subnet, None) for a subnet this key may use, else (None, (response, status)).

    1.6.0-1.6.2 resolved the subnet through `_accessible_subnets()`, which asks the LOGGED-IN user
    (`current_user.filter_subnet_map`); a Bearer request has Flask-Login's anonymous user, which has no
    such method, so every call the key WAS allowed to make raised and answered 500 - only the refusal
    path ever worked, and it is the only one the tests exercised. The key's own scope decides
    (`api_key_can_access_subnet`, a missing scope = unrestricted, a scoped key only its subnets) and the
    unfiltered map supplies the CIDR. The access check runs first, so a scoped key gets the same 403
    for a subnet that does not exist as for one it may not see."""
    from flask import g

    from jen.plugin_api import api_key_can_access_subnet, subnet_map

    if not api_key_can_access_subnet(g.api_key, subnet_id):
        return None, (jsonify({"error": "subnet not accessible to this key"}), 403)
    subnet = subnet_map().get(subnet_id)
    if subnet is None:
        return None, (jsonify({"error": "not found"}), 404)
    return subnet, None


def _api_family(raw):
    """(family, None) for `family` absent (4), 4 or 6; (None, refusal) for anything else, and a 404 for 6 while IPv6 is off in
    Jen, as Jen's own IPv6 routes answer."""
    if raw is None or raw == "" or str(raw) == "4":
        return 4, None
    if isinstance(raw, bool) or str(raw) != "6":
        return None, (jsonify({"error": "family must be 4 or 6"}), 400)
    if not _ipv6_on():
        return None, (jsonify({"error": "not found"}), 404)
    return _FAMILY6, None


def _api_subnet6(subnet_id):
    """`_api_subnet` for an IPv6 subnet id: (subnet, network, None), else (None, None, (response, status)). The key's own scope
    decides (`api_key_can_access_subnet6`), first, so a subnet that does not exist and one the key may not see answer alike."""
    from flask import g

    from jen.plugin_api import api_key_can_access_subnet6, subnet6_map

    if not _ipv6_on():
        return None, None, (jsonify({"error": "not found"}), 404)
    if not api_key_can_access_subnet6(g.api_key, subnet_id):
        return None, None, (jsonify({"error": "subnet not accessible to this key"}), 403)
    subnet = subnet6_map().get(subnet_id)
    try:
        return subnet, ipaddress.IPv6Network(subnet["cidr"], strict=False), None
    except (KeyError, TypeError, ValueError):
        return None, None, (jsonify({"error": "not found"}), 404)


def _api_entry6(ip, e):
    return {
        "ip": ip,
        "label": e.get("label") or "",
        "owner": e.get("owner") or "",
        "notes": e.get("notes") or "",
        "hostname": e.get("hostname") or "",
        "mac": e.get("mac") or "",
        "duid": _duid_text(e.get("duid") or ""),
        "status": _designated_status(e),
    }


def _api_list_entries():
    try:
        subnet_id = int(request.args.get("subnet_id", ""))
    except (TypeError, ValueError):
        return jsonify({"error": "subnet_id is required"}), 400
    if subnet_id <= 0:
        return jsonify({"error": "subnet_id is required"}), 400
    family, refused = _api_family(request.args.get("family"))
    if refused:
        return refused
    if family == _FAMILY6:
        _subnet, _network, refused = _api_subnet6(subnet_id)
        if refused:
            return refused
        try:
            entries = _load_entries("kea", subnet_id, strict=True, family=_FAMILY6)
        except _LookupFailed:
            return jsonify({"error": _API_ENTRIES_UNREAD}), 503
        return jsonify(
            {
                "subnet_id": subnet_id,
                "family": _FAMILY6,
                "entries": [_api_entry6(ip, entries[ip]) for ip in sorted(entries, key=_sort_key6)],
            }
        )
    subnet, refused = _api_subnet(subnet_id)
    if refused:
        return refused
    try:
        entries = _load_entries("kea", subnet_id, strict=True)
    except _LookupFailed:
        return jsonify({"error": _API_ENTRIES_UNREAD}), 503
    return jsonify(
        {
            "subnet_id": subnet_id,
            "entries": [
                {
                    "ip": ip,
                    "label": e.get("label") or "",
                    "owner": e.get("owner") or "",
                    "notes": e.get("notes") or "",
                    "hostname": e.get("hostname") or "",
                    "mac": e.get("mac") or "",
                    "status": _designated_status(e),
                }
                for ip, e in entries.items()
            ],
        }
    )


def _api_save_entry6(body, subnet_id):
    """`POST /entries` with `"family": 6`: one IPv6 entry, under the rules of the page's own save."""
    from flask import g

    from jen.plugin_api import str_field

    subnet, network, refused = _api_subnet6(subnet_id)
    if refused:
        return refused
    raw_ip = str_field(body, "ip")
    ip = _canon6(raw_ip)
    if ip is None:
        return jsonify({"error": "invalid ip"}), 400
    if _is_mapped(ip):
        return jsonify({"error": MAPPED_REFUSAL}), 400
    if ipaddress.IPv6Address(ip) not in network:
        return jsonify({"error": f"{ip} is not inside {subnet['cidr']}"}), 400
    status = body.get("status", "static")
    if status not in _DESIGNATED:
        return jsonify({"error": "status must be static or planned"}), 400
    for name in ("mac", "duid"):
        if body.get(name) and not isinstance(body.get(name), str):
            return jsonify({"error": f"{name} must be a string"}), 400
    fields, error = _entry6_fields(
        {
            "label": str_field(body, "label", 100),
            "owner": str_field(body, "owner", 100),
            "notes": str_field(body, "notes"),
            "hostname": str_field(body, "hostname", 255),
            "mac": body.get("mac") or "",
            "duid": body.get("duid") or "",
        }
    )
    if error:
        return jsonify({"error": "invalid mac" if "MAC" in error else "invalid duid"}), 400
    reader = _reader_refusal()
    if reader:
        return jsonify({"error": reader}), 409
    try:
        leases, reservations = _load_kea6_sets(subnet_id, network, strict=True)
        existing = _load_entries("kea", subnet_id, strict=True, family=_FAMILY6).get(ip)
    except _LookupFailed as failed:
        return _api_refusal(failed, "Kea's IPv6 leases and reservations could not be checked; nothing was changed")
    blocked = _designation_blocker6(ip, status, fields, leases, reservations, existing)
    if blocked:
        return jsonify({"error": blocked}), 409
    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            _write_entry6(cur, ip, subnet_id, fields, status, status, actor=f"api:{g.api_key['name']}")
        db.commit()
    except Exception as e:
        logger.error(f"IPAM: API IPv6 entry save failed: {e}")
        return jsonify({"error": "could not save the entry"}), 500
    finally:
        if db:
            db.close()
    return jsonify({"ok": True, "ip": ip, "status": status, "family": _FAMILY6})


def _api_prefix(subnet_id):
    """`GET /prefix/<subnet6_id>`: the prefix view as JSON - the prefix, its pools and the rows the page lists."""
    subnet, network, refused = _api_subnet6(subnet_id)
    if refused:
        return refused
    view = _prefix_view(subnet_id, subnet, network)
    if view["kea_unavailable"]:
        return jsonify({"error": "Kea's IPv6 leases and reservations could not be read"}), 503
    if view["entries_unavailable"]:
        return jsonify({"error": _API_ENTRIES_UNREAD}), 503
    ctx = view["ctx"]
    return jsonify(
        {
            "subnet_id": subnet_id,
            "family": _FAMILY6,
            "name": subnet.get("name", ""),
            "cidr": network.compressed,
            "prefix_len": network.prefixlen,
            "config_read": bool(ctx.get("config_read")),
            "pools": [{"pool": text} for _first, _last, text in ctx.get("pools", [])],
            "pd_pools": [
                {"prefix": p["prefix"], "prefix_len": p["prefix_len"], "delegated_len": p["delegated_len"]}
                for p in ctx.get("pd_pools", [])
            ],
            "rows": [
                {
                    "ip": r["ip"],
                    "kind": r["kind"],
                    "status": r["status"],
                    "hostname": r["hostname"],
                    "duid": r["duid_text"],
                    "mac": r["mac"],
                    "label": r["label"],
                    "owner": r["owner"],
                    "notes": r["notes"],
                    "in_pool": r["in_pool"],
                }
                for r in view["rows"]
            ],
        }
    )


def _api_save_entry():
    from flask import g

    from jen.plugin_api import json_object_body, str_field

    body, bad_body = json_object_body()
    if bad_body:
        return bad_body
    try:
        subnet_id = int(body.get("subnet_id"))
    except (TypeError, ValueError):
        return jsonify({"error": "subnet_id is required"}), 400
    family, refused = _api_family(body.get("family"))
    if refused:
        return refused
    if family == _FAMILY6:
        return _api_save_entry6(body, subnet_id)
    subnet, refused = _api_subnet(subnet_id)
    if refused:
        return refused

    ip = str_field(body, "ip")
    try:
        addr = ipaddress.IPv4Address(ip)
        network = ipaddress.IPv4Network(subnet["cidr"], strict=False)
    except ValueError:
        return jsonify({"error": "invalid ip"}), 400
    if addr not in network:
        return jsonify({"error": f"{ip} is not inside {subnet['cidr']}"}), 400

    # v1.6.4 — an omitted status still defaults to static (unchanged); an EXPLICIT one that is not
    # static/planned used to be silently coerced to static, the most consequential value, with a 200.
    status = body.get("status", "static")
    if status not in _DESIGNATED:
        return jsonify({"error": "status must be static or planned"}), 400
    try:
        leases_now, res_now = _load_kea_sets(subnet_id, subnet["cidr"], strict=True)
        existing = _load_entries("kea", subnet_id, strict=True).get(ip)
    except _LookupFailed as failed:
        return _api_refusal(failed, "Kea's leases and reservations could not be checked; nothing was changed")
    blocked = _designation_blocker(ip, status, leases_now, res_now, existing)
    if blocked:
        return jsonify({"error": blocked}), 409
    label = str_field(body, "label", 100)
    owner = str_field(body, "owner", 100)
    notes = str_field(body, "notes")
    hostname = str_field(body, "hostname", 255)
    raw_mac = body.get("mac", "")
    if raw_mac and not isinstance(raw_mac, str):
        return jsonify({"error": "mac must be a string"}), 400
    mac = _normalize_mac(raw_mac) or ""
    if raw_mac and not mac:
        return jsonify({"error": "invalid mac"}), 400
    actor = f"api:{g.api_key['name']}"

    db = None
    try:
        db = _jen_db()
        with db.cursor() as cur:
            _upsert_entry(cur, ip, "kea", subnet_id, label, owner, notes, hostname, mac, status)
            _record_history(cur, ip, "kea", subnet_id, status, label, owner, actor=actor)
        db.commit()
    except Exception as e:
        logger.error(f"IPAM: API entry save failed: {e}")
        return jsonify({"error": "could not save the entry"}), 500
    finally:
        if db:
            db.close()
    return jsonify({"ok": True, "ip": ip, "status": status})


def _api_next_free(subnet_id):
    subnet, refused = _api_subnet(subnet_id)
    if refused:
        return refused
    try:
        network = ipaddress.IPv4Network(subnet["cidr"], strict=False)
    except ValueError:
        return jsonify({"error": "subnet CIDR is invalid"}), 500
    if network.prefixlen < _MAX_PREFIX:
        return jsonify({"error": f"subnet is larger than a /{_MAX_PREFIX}"}), 400
    ctx = _subnet_ctx("kea", subnet_id, subnet)
    try:
        active_leases, reservations = _load_kea_sets(subnet_id, subnet["cidr"], strict=True)
        ipam_entries = _load_entries("kea", subnet_id, strict=True)
    except _LookupFailed as failed:
        # v1.8.3 (IPAM-5) - never name an address from a lookup that did not answer: it may be one a lease holds
        return _api_refusal(failed, "Kea's leases and reservations could not be read; no address is offered")
    # v1.6.4 — walks the network lazily instead of materializing the whole address space for one IP.
    return jsonify({"ip": _next_free_lazy(network, active_leases, reservations, ipam_entries, ctx)})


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

    api_bp.add_url_rule(
        "/entries", "api_list_entries", api_key_required(write=False)(_api_list_entries), methods=["GET"]
    )
    api_bp.add_url_rule("/entries", "api_save_entry", api_key_required(write=True)(_api_save_entry), methods=["POST"])
    api_bp.add_url_rule(
        "/next-free/<int:subnet_id>", "api_next_free", api_key_required(write=False)(_api_next_free), methods=["GET"]
    )
    api_bp.add_url_rule(
        "/prefix/<int:subnet_id>", "api_prefix", api_key_required(write=False)(_api_prefix), methods=["GET"]
    )
    app.register_blueprint(api_bp)

    register_alert_type(
        "ipam", _CONFLICT_ALERT_TYPE, label="IPAM Conflict", icon="triangle-alert", default_template=_CONFLICT_TEMPLATE
    )
    register_periodic("ipam", "conflict_check", _check_conflicts, every_minutes=15)
    register_row_action(
        "ipam",
        "reservation",
        label="Open in IPAM",
        icon="clipboard-list",
        href="/network/ipam/subnet/kea/{subnet_id}?ip={ip}",
    )
    register_search_provider("ipam", title="IPAM", fn=_ipam_search)
    register_investigation_provider("ipam", title="IPAM Lite", fn=_investigate)

    logger.info("IPAM Lite plugin registered")

"""
jen/routes/api.py
─────────────────
REST API v1 endpoints and API key management routes.
"""

import hashlib
import logging
import secrets
from datetime import datetime, timezone

from flask import Blueprint, flash, jsonify, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required

import jen.services.auth as __auth
import jen.services.events as __events
import jen.services.kea as __kea
import jen.services.kea6 as __kea6
from jen import extensions
from jen.models.db import jen_db
from jen.models.user import audit
from jen.services import client_subject as __subject
from jen.services import ipv6_cards as __cards
from jen.services import kea_store as __store
from jen.services import pools as __pools
from jen.services import reservation_notes as __notes
from jen.services import reservations6_ops as __ops
from jen.services import scope6_form as __scope6
from jen.services.access import (
    accessible_subnet6_map,
    diagnostic_surface,
    refusal_sentence,
    scope6_for_key,
    scope_for_key,
    subnet6_map_for_key,
)
from jen.services.api_auth import RATE_LIMIT_MESSAGE, json_object_body, write_rate_limited
from jen.services.api_auth import api_auth as _api_auth
from jen.services.api_auth import key_subnet_ids as _api_key_subnet_ids
from jen.services.fingerprint import get_device_info_map
from jen.services.forms import flash_field
from jen.services.kea import (
    all_cached_kea_health,
    cached_active_server,
    get_active_kea_server,
    kea_command,
    probe_kea_health,
)
from jen.services.kea_store import host6 as __host6
from jen.services.kea_store import host_writes as __writes
from jen.services.text import is_whole

bp = Blueprint("api", __name__)

logger = logging.getLogger(__name__)

JEN_VERSION = None  # injected by app factory


# ── Helpers ──────────────────────────────────────────────────────────────────
def _utc_now() -> datetime:
    """Now, naive and in UTC: what a lease's `expires` is (every session of Jen's is UTC). `datetime.now()` is the box's local time, and off UTC it read
    an expired lease as current or a current one as ended (Q288)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


# _api_auth()/_api_key_subnet_ids() moved to jen/services/api_auth.py
# (v5.57.0, Q73) so api_key_required() — the plugin-API v3 decorator for
# routes under /api/v1/plugins/<plugin_id>/… — can reuse the exact same
# validation. Imported here under their original names so every call
# site below is unchanged.


def api_error(message, code=400):
    return jsonify({"error": message}), code


def api_error_from_kea(result, said_by_kea, unknown):
    """(Q275, BW15 R5) The 502 of a failed reservation create or delete. `error` is `failed_call_text`'s sentence, as before. A reply Kea never
    answered carries `transport` (`timeout`, `connect` or `error`) and the body repeats it, so a script can tell "Kea refused" from "Jen could not
    reach Kea" and, with `timeout`, knows Kea may have applied the change. A refusal by Kea carries no such field."""
    body = {"error": __kea.failed_call_text(result, said_by_kea, unknown)}
    if (result or {}).get("transport"):
        body["transport"] = result["transport"]
    return jsonify(body), 502


def api_ok(data):
    return jsonify(data)


def _store_said_why(error):
    """(Q266, BO5) What a route answers when Kea's leases or reservations could not be read and the store said why (`kea_store.SAID_WHY`: Kea
    not answering, its lease commands not loaded, a store this release does not read): 503 with that sentence, which carries no credential
    and no driver's text. Any other failure is the 500 it always was, with its reason in Jen's log."""
    logger.warning(f"the store could not be asked: {error}")
    return api_error(error.sentence, 503)


def _kea6_of(server) -> dict:
    """(Q279) One server's kea-dhcp6 as the API says it: `configured`, `up`, `version`, `checked_at`, from `cached_kea6_health` (what the alert loop
    last learned; nothing is asked of Kea for this request). `configured` and `up` are None when it is not known."""
    got = __kea6.cached_kea6_health(server)
    return {name: got[name] for name in ("configured", "up", "version", "checked_at")}


IPV6_OFF = "IPv6 is off in Jen."


def _ipv6_off():
    """(Q279) What every IPv6 route answers while IPv6 is off in Jen, once the key has been checked."""
    return api_error(IPV6_OFF, 404)


def _incomplete(body: dict) -> dict:
    """(Q269, BR12) `body` as it is, plus `"incomplete": true` and the one sentence while the reservations in Kea's configuration file are
    missing from what this answer holds (an install that reads reservations from Kea's database while Kea does not answer for its file).
    Both are absent when the answer is whole: the fields are additive."""
    sentence = __store.config_reservations_unread()
    if sentence:
        body = {**body, "incomplete": True, "warning": sentence}
    return body


def _outside_subnet(info, ip):
    """(Q269, BR36) The sentence for an address that is not inside the subnet (`info`: its entry of the subnet map, which the caller has judged
    the key may see) it was sent for, else None: asked of Jen's own map before Kea is."""
    import ipaddress

    try:
        inside = ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(info["cidr"], strict=False)
    except (ValueError, KeyError, TypeError):
        return None
    return None if inside else f"{ip} is not inside {info['name']} ({info['cidr']})."


def _resolve_subnet_filter(raw, scope):
    """`(subnet_id, None)` for a `?subnet=` the key may filter by, `(None, None)` when there is no filter, `(None, 400 response)` when it names no subnet the key can see.
    It used to be dropped silently - a typo returned EVERYTHING in scope - and a subnet outside a scoped key's list now answers exactly like one that does not exist
    (v5.69.0-beta.5, Q174)."""
    if not raw:
        return None, None
    sid = next((k for k, v in extensions.SUBNET_MAP.items() if v["name"].lower() == raw.lower() or str(k) == raw), None)
    if sid is None or (scope is not None and sid not in scope):
        return None, api_error("Unknown subnet: the subnet filter matches no subnet this key can see.", 400)
    return sid, None


# ── REST API v1 ───────────────────────────────────────────────────────────────


@bp.route("/api/v1/health")
def api_v1_health():
    """Jen's own liveness, unauthenticated, answered from Jen alone: `jen_version` and NOTHING else
    (v5.65.12, Q101). Every real consumer of this route (the self-updater's version confirmation,
    the restore poll, the system suite) reads `jen_version` only - Kea's up/version/checked-at state
    and the subnet count were reconnaissance for no benefit to anyone who could merely reach the
    page. They moved to the key-gated /api/v1/health/kea (already cached there - no new probe) in
    two steps: 5.65.8 added a per-server list here by mistake, 5.65.10 moved THAT to /health/kea but
    kept the single-server summary here; this drops the summary too. This route also never calls
    Kea, for the same reason it never did: it used to probe live, twice, each up to the Kea API
    timeout, so with Kea down - a condition Jen is meant to survive - it took ~20 s, and the
    self-updater's version confirmation (5 s timeout) and the restore's health poll read that as
    "Jen is not up" and ROLLED BACK a healthy update or restore."""
    from jen import JEN_VERSION as _ver

    return api_ok({"jen_version": _ver})


@bp.route("/api/v1/health/kea")
def api_v1_health_kea():
    """The live probe (v5.65.6): asks the active Kea server now, so it can take as long as the Kea
    API timeout when Kea is unreachable. Needs an API key - unlike /api/v1/health, which anyone can
    poll, this one makes Jen wait on a network call per request. Also carries the subnet count
    (v5.65.12, Q101 a) - it used to sit on the public /health; no extra work to compute it here."""
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)
    # the count of what THIS key may see (a scoped key was told how many subnets the install has)
    scope = _api_key_subnet_ids(key)
    subnets = len(extensions.SUBNET_MAP) if scope is None else len([i for i in scope if i in extensions.SUBNET_MAP])
    # the ACTIVE server (the one Jen serves from), not `[kea] api_url`'s primary: in an HA pair with
    # server 1 down this said kea_up false while Jen was serving from server 2. It is chosen WITHOUT a
    # probe (cached_active_server) and probed ONCE (probe_kea_health): this route used to run the
    # HA election (a version-get and a heartbeat per server), then kea_is_up, then a second version-get -
    # two to six calls at the 10 s timeout, and `kea_up` true with an empty version when only the
    # last one failed.
    server = cached_active_server()
    if server is None:  # no Kea server configured at all
        return api_ok(
            {
                "kea_up": False,
                "kea_version": "",
                "kea_checked_at": None,
                "server": None,
                "servers": [],
                "subnets": subnets,
            }
        )
    entry = probe_kea_health(server)
    from datetime import datetime, timezone

    # every server's last known state (the probe above just refreshed this one's); no extra probe
    servers = all_cached_kea_health()
    if __kea6.is_ipv6_enabled():
        # (Q279) beside each server's kea-dhcp6, from what the alert loop last learned: no probe is made for this request
        for each, configured in zip(servers, extensions.KEA_SERVERS, strict=False):
            each["kea6"] = _kea6_of(configured)
    return api_ok(
        {
            "kea_up": entry["up"],
            "kea_version": entry["version"] or "",
            "kea_checked_at": datetime.fromtimestamp(entry["at"], timezone.utc).isoformat(timespec="seconds"),
            "server": server.get("name"),
            "servers": servers,
            "subnets": subnets,
        }
    )


@bp.route("/api/v1/subnets")
def api_v1_subnets():
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)
    scope = _api_key_subnet_ids(key)
    result = []
    try:
        active_by_subnet = __store.active_counts(
            [sid for sid in extensions.SUBNET_MAP if scope is None or sid in scope], scope=scope_for_key(key)
        )
        with __store.statements(beside_leases=True) as db, db.cursor() as cur:
            for sid, info in extensions.SUBNET_MAP.items():
                if scope is not None and sid not in scope:
                    continue
                if sid not in active_by_subnet:
                    continue  # (Q265, BO25) the subnet left the map, or this caller's scope, after the list above was made: it is not in the answer
                active = active_by_subnet[sid]
                cur.api_api_v1_subnets_1(sid=sid)
                reserved = cur.fetchone()["cnt"]
                result.append(
                    {
                        "id": sid,
                        "name": info["name"],
                        "cidr": info["cidr"],
                        "active_leases": active,
                        "reservations": reserved,
                        "pool_size": 0,
                        "pools": [],
                        "utilization_pct": 0,
                        "peak_30d": None,
                        "trend_per_day": None,
                        "days_to_90pct": None,
                        "forecast": "insufficient",
                    }
                )
        # v5.36.0 (Q35): the exhaustion forecast from the lease history.
        # A history read that fails leaves the forecast fields at their
        # "insufficient" defaults rather than failing the whole call.
        try:
            from jen.services import capacity as _capacity
            from jen.services.health import lease_history_window

            history = lease_history_window()
            for r in result:
                rows = history.get(r["id"], [])
                if not rows:
                    continue
                f = _capacity.forecast(rows)
                hw = _capacity.high_water(rows)
                r["peak_30d"] = hw["peak"] if hw else None
                r["trend_per_day"] = f["slope_per_day"] if f["trend"] in ("rising", "flat", "falling") else None
                r["days_to_90pct"] = f["days_to_90pct"]
                r["forecast"] = f["trend"]
        except Exception as e:
            logger.warning(f"api_v1_subnets forecast skipped: {e}")
        try:
            cfg_result = kea_command("config-get", server=get_active_kea_server())
            if cfg_result.get("result") == 0:
                from jen.services.kea_config_view import iter_subnet4

                for s, _sn in iter_subnet4(cfg_result["arguments"].get("Dhcp4", {})):
                    for r in result:
                        if r["id"] == s["id"]:
                            # v5.68.0-beta.18 (Q153): the total of every pool (ranges AND CIDRs, merged), and utilization over the
                            # pool union from the leases INSIDE it - an active lease outside every pool (a reservation) consumes
                            # no dynamic capacity. `active_leases` stays the subnet's whole active count.
                            pool_size = __pools.total_pool_size(s.get("pools", []))
                            r["pool_size"] = pool_size
                            r["pools"] = [
                                (p.get("pool", "") if isinstance(p, dict) else str(p)).strip()
                                for p in s.get("pools", [])
                                if __pools.parse_pool(p.get("pool", "") if isinstance(p, dict) else p) is not None
                            ]
                            used = 0
                            if pool_size:
                                used = __store.pool_use(s["id"], s.get("pools", []), scope=scope_for_key(key))
                            r["pool_used"] = used
                            r["utilization_pct"] = round(used / pool_size * 100, 1) if pool_size else 0
        except Exception:
            pass
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_subnets error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    return api_ok(_incomplete({"subnets": result, "count": len(result)}))


def _packet_health_summary(server_id, window_minutes=60):
    """{status, window_minutes, rates} for GET /api/v1/servers — a lighter
    shape than servers.html's block (jen.routes.servers::
    _packet_health_for_server), which also carries the sparkline and the
    full counters table. None until the server has two snapshots."""
    import json as _json

    from jen.services import packet_health as _packet_health

    try:
        with jen_db() as db, db.cursor() as cur:
            cur.execute(
                "SELECT snapshot_time, stats FROM server_stats WHERE server_id=%s "
                "AND snapshot_time > DATE_SUB(NOW(), INTERVAL 90 MINUTE) ORDER BY snapshot_time",
                (server_id,),
            )
            raw_rows = cur.fetchall()
    except Exception as e:
        logger.warning(f"api_v1_servers packet health for server {server_id}: {e}")
        return None
    rows = []
    for r in raw_rows:
        stats = r["stats"]
        if isinstance(stats, str):
            stats = _json.loads(stats)
        rows.append({"snapshot_time": r["snapshot_time"], "stats": stats})
    if len(rows) < 2:
        return None
    rates = _packet_health.rates(_packet_health.deltas(rows), window_minutes=window_minutes)
    assessment = _packet_health.assess(rates)
    return {
        "status": assessment["status"],
        "window_minutes": round(rates["window_minutes"]),
        "rates": {k: round(v, 2) for k, v in rates["rates"].items()},
    }


@bp.route("/api/v1/servers")
def api_v1_servers():
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)
    result = []
    try:
        with_kea6 = __kea6.is_ipv6_enabled()
        from jen.services import kea_ha as _ha

        for s in __kea.get_all_server_status():
            entry = {
                "id": s["server"]["id"],
                "name": s["server"]["name"],
                "role": s["server"].get("role", ""),
                "up": s["up"],
                "ha_state": s.get("ha_state"),
                # (Q284, D15) `ha_state` stays Kea's own word, so no consumer breaks; this says what it does not: the state is `hot-standby` or
                # `load-balancing` and the partner is not answering (what the alert loop last learned: nothing is sent for it)
                "ha_partner_unreachable": bool(
                    s.get("ha_state") in _ha.PARTNER_ASKED_STATES and _ha.reading(s["server"], "dhcp4")["unreachable"]
                ),
                "version": s.get("version", ""),
                "packet_health": _packet_health_summary(s["server"]["id"]) if s["up"] else None,
            }
            if with_kea6:
                entry["kea6"] = _kea6_of(
                    s["server"]
                )  # (Q279) only while IPv6 is on: an IPv4-only install's answer is what it was
                # (Q282) kea-dhcp6's own HA state: a string when its `ha-heartbeat` named one, null when it was not asked, did not answer or runs no HA
                entry["kea6"]["ha_state"] = s.get("ha6_state")
                entry["kea6"]["ha_partner_unreachable"] = bool(
                    s.get("ha6_state") in _ha.STEADY_STATES and s.get("ha6_partner_unreachable")
                )
            result.append(entry)
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_servers error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    return api_ok({"servers": result, "count": len(result)})


@bp.route("/api/v1/leases")
def api_v1_leases():
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)
    scope = _api_key_subnet_ids(key)
    subnet = request.args.get("subnet", "")
    mac = request.args.get("mac", "").lower().replace(":", "").replace("-", "")
    hostname = request.args.get("hostname", "")
    try:
        limit = max(1, min(int(request.args.get("limit", 200)), 1000))
    except ValueError:
        limit = 200
    if scope is not None and not scope:
        return api_ok({"leases": [], "count": 0})
    sid, bad = _resolve_subnet_filter(subnet, scope)
    if bad:
        return bad
    result = []
    try:
        for row in __store.leases_for_api(sid, mac, hostname, limit, scope=scope_for_key(key)):
            mf = ":".join(row["mac_hex"][i : i + 2] for i in range(0, 12, 2)).lower() if row["mac_hex"] else ""
            si = extensions.SUBNET_MAP.get(row["subnet_id"], {})
            result.append(
                {
                    "ip": row["ip"],
                    "mac": mf,
                    "hostname": row["hostname"] or "",
                    "subnet_id": row["subnet_id"],
                    "subnet_name": si.get("name", ""),
                    "obtained": row["obtained"].isoformat() if row["obtained"] else None,
                    "expires": row["expires"].isoformat() if row["expires"] else None,
                    "valid_lifetime": row["valid_lifetime"],
                }
            )
        di = get_device_info_map([r["mac"] for r in result if r["mac"]])
        for r in result:
            info = di.get(r["mac"], {})
            r["manufacturer"] = info.get("manufacturer", "")
            r["device_type"] = info.get("device_type", "unknown")
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_leases error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    return api_ok({"leases": result, "count": len(result)})


@bp.route("/api/v1/leases/<mac>")
@diagnostic_surface(subject="client")
def api_v1_lease_by_mac(mac):
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)
    scope = _api_key_subnet_ids(key)
    mac_clean = mac.lower().replace(":", "").replace("-", "")
    if len(mac_clean) != 12:
        return api_error("Invalid MAC address format.", 400)
    try:
        # every subnet: the row's subnet is judged against the key's own subnets on the next line
        row = __store.newest_lease_of_mac(mac_clean.upper(), scope=__store.Scope.ALL)
        if not row or (scope is not None and row["subnet_id"] not in scope):
            # Same 404 whether the lease doesn't exist or this key just
            # can't see its subnet — don't reveal which via a different
            # status code.
            return api_error("No lease found for this MAC address.", 404)
        mf = ":".join(row["mac_hex"][i : i + 2] for i in range(0, 12, 2)).lower() if row["mac_hex"] else ""
        si = extensions.SUBNET_MAP.get(row["subnet_id"], {})
        active = row["state"] == 0 and row["expires"] and row["expires"] > _utc_now()
        return api_ok(
            {
                "ip": row["ip"],
                "mac": mf,
                "hostname": row["hostname"] or "",
                "subnet_id": row["subnet_id"],
                "subnet_name": si.get("name", ""),
                "obtained": row["obtained"].isoformat() if row["obtained"] else None,
                "expires": row["expires"].isoformat() if row["expires"] else None,
                "valid_lifetime": row["valid_lifetime"],
                "active": active,
            }
        )
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_lease_by_mac error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)


@bp.route("/api/v1/devices")
@diagnostic_surface(subject="client")
def api_v1_devices_endpoint():
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)
    scope = _api_key_subnet_ids(key)
    mac = request.args.get("mac", "").lower().replace(":", "").replace("-", "")
    name = request.args.get("name", "")
    subnet = request.args.get("subnet", "")
    try:
        limit = max(1, min(int(request.args.get("limit", 200)), 1000))
    except ValueError:
        limit = 200
    if scope is not None and not scope:
        return api_ok({"devices": [], "count": 0})
    sid, bad = _resolve_subnet_filter(subnet, scope)
    if bad:
        return bad
    result = []
    try:
        with jen_db() as db, db.cursor() as cur:
            where = ["1=1"]
            params = []
            if scope is not None:
                placeholders = ",".join(["%s"] * len(scope))
                where.append(f"d.last_subnet_id IN ({placeholders})")
                params.extend(scope)
            if mac:
                where.append("REPLACE(d.mac, ':', '') LIKE %s")
                params.append("%" + mac + "%")
            if name:
                where.append("(d.device_name LIKE %s OR d.last_hostname LIKE %s)")
                params += ["%" + name + "%", "%" + name + "%"]
            if sid is not None:
                where.append("d.last_subnet_id=%s")
                params.append(sid)
            cur.execute(
                "SELECT d.mac, d.device_name, d.owner, d.last_ip, d.last_hostname, "
                "d.last_subnet_id, d.first_seen, d.last_seen, "
                "DATEDIFF(NOW(), d.last_seen) as days_inactive "
                "FROM devices d WHERE " + " AND ".join(where) + " ORDER BY d.last_seen DESC LIMIT %s",
                params + [limit],
            )
            for row in cur.fetchall():
                si = extensions.SUBNET_MAP.get(row["last_subnet_id"], {})
                result.append(
                    {
                        "mac": row["mac"],
                        "device_name": row["device_name"] or "",
                        "owner": row["owner"] or "",
                        "last_ip": row["last_ip"] or "",
                        "last_hostname": row["last_hostname"] or "",
                        "subnet_name": si.get("name", ""),
                        "first_seen": row["first_seen"].isoformat() if row["first_seen"] else None,
                        "last_seen": row["last_seen"].isoformat() if row["last_seen"] else None,
                        "days_inactive": row["days_inactive"],
                    }
                )
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_devices_endpoint error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    return api_ok({"devices": result, "count": len(result)})


@bp.route("/api/v1/devices/<mac>")
@diagnostic_surface(subject="client")
def api_v1_device_by_mac(mac):
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)
    scope = _api_key_subnet_ids(key)
    mac_fmt = mac.lower().replace("-", ":")
    try:
        # v5.63.0 (Q82) — the device lookup itself is client_subject's now
        # (the same query every other consumer uses); the lease query below
        # stays this route's own — it needs the raw row regardless of
        # lease state (to report `online: false` rather than 404) and a
        # precomputed `obtained` column client_subject.load_leases4 doesn't
        # return, so it isn't a fit for the shared loader.
        row = __subject.load_device(mac_fmt)
        # The lease is read BEFORE the device is judged, as Kea's database was opened before it: with that database down this route answers 500
        # for a device it would not have shown, as it always has. Every subnet: the lease's subnet is judged against the key's below.
        lease = __store.newest_lease_of_device(mac_fmt.replace(":", "").upper(), scope=__store.Scope.ALL)
        if not row or (scope is not None and row["last_subnet_id"] not in scope):
            return api_error("Device not found.", 404)
        if scope is not None and lease and lease.get("subnet_id") not in scope:
            # the device is in a subnet this key covers, but its newest lease
            # is in one it does not (a client that moved) — never show that
            lease = None
        si = extensions.SUBNET_MAP.get(row["last_subnet_id"], {})
        result = {
            "mac": row["mac"],
            "device_name": row["device_name"] or "",
            "owner": row["owner"] or "",
            "last_ip": row["last_ip"] or "",
            "last_hostname": row["last_hostname"] or "",
            "subnet_name": si.get("name", ""),
            "first_seen": row["first_seen"].isoformat() if row["first_seen"] else None,
            "last_seen": row["last_seen"].isoformat() if row["last_seen"] else None,
            "online": False,
            "current_lease": None,
        }
        if lease and lease["state"] == 0 and lease["expires"] and lease["expires"] > _utc_now():
            result["online"] = True
            result["current_lease"] = {
                "ip": lease["ip"],
                "hostname": lease["hostname"] or "",
                "obtained": lease["obtained"].isoformat() if lease["obtained"] else None,
                "expires": lease["expires"].isoformat() if lease["expires"] else None,
            }
        return api_ok(result)
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_device_by_mac error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)


@bp.route("/api/v1/reservations")
def api_v1_reservations():
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)
    scope = _api_key_subnet_ids(key)
    subnet = request.args.get("subnet", "")
    try:
        limit = max(1, min(int(request.args.get("limit", 200)), 1000))
    except ValueError:
        limit = 200
    if scope is not None and not scope:
        return api_ok({"reservations": [], "count": 0})
    sid, bad = _resolve_subnet_filter(subnet, scope)
    if bad:
        return bad
    result = []
    try:
        with __store.statements() as db, db.cursor() as cur:
            where = ["dhcp4_subnet_id > 0"]
            params = []
            if scope is not None:
                placeholders = ",".join(["%s"] * len(scope))
                where.append(f"dhcp4_subnet_id IN ({placeholders})")
                params.extend(scope)
            if sid is not None:
                where.append("dhcp4_subnet_id=%s")
                params.append(sid)
            cur.api_api_v1_reservations_1(where=where, params=params, limit=limit)
            for row in cur.fetchall():
                mf = ":".join(row["mac_hex"][i : i + 2] for i in range(0, 12, 2)).lower() if row["mac_hex"] else ""
                si = extensions.SUBNET_MAP.get(row["subnet_id"], {})
                result.append(
                    {
                        "ip": row["ip"],
                        "mac": mf,
                        "hostname": row["hostname"] or "",
                        "subnet_id": row["subnet_id"],
                        "subnet_name": si.get("name", ""),
                        # (Q267) the reservation's name on every store: what DELETE /api/v1/reservations/<key> takes
                        "key": __notes.key_of_row(row),
                        # (Q268) where Kea keeps it: "database" (a hosts database) or "config" (Kea's configuration file)
                        "source": row.get("source") or "database",
                    }
                )
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_reservations error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    return api_ok(_incomplete({"reservations": result, "count": len(result)}))


# ── REST API v1 — writes (v5.34.0, Q33) ──────────────────────────────────────
#
# Same Bearer auth and the same per-key subnet scope as the reads, plus the
# key's `can_write` flag (migration 25, off by default). Nothing here
# touches a Kea config file on its own: a reservation is written where Kea keeps it, as the Reservations page does (a hosts database
# through Kea's host_cmds hook, else Kea's configuration file), device overrides and subnet notes are
# Jen's own tables. Every write is audited with the key's name as the
# actor — an API request has no Flask-Login user.


def _api_write_gate():
    """(key, None) when the request may write, else (None, error response)."""
    key = _api_auth()
    if not key:
        return None, api_error("Invalid or missing API key.", 401)
    if not key.get("can_write"):
        return None, api_error(
            "This API key is read-only. Create one with write access under Settings → API Keys.", 403
        )
    if write_rate_limited(key["id"]):
        return None, api_error(RATE_LIMIT_MESSAGE, 429)
    return key, None


def _api_scope_allows(key, subnet_id) -> bool:
    scope = _api_key_subnet_ids(key)
    return scope is None or int(subnet_id) in scope


def _api_audit(key, action, entity, details=""):
    audit(action, entity, f"[api-key:{key.get('name')}] {details}".strip())


def _json_body():
    """`(dict, None)` or `(None, error_response)` - a body that is not a JSON object is a 400 (v5.65.10)."""
    return json_object_body()


@bp.route("/api/v1/reservations", methods=["POST"])
def api_v1_reservation_create():
    key, err = _api_write_gate()
    if err:
        return err
    body, err = _json_body()
    if err:
        return err
    try:
        subnet_id = int(body.get("subnet_id"))
    except (TypeError, ValueError):
        return api_error("subnet_id (integer) is required.", 400)
    if subnet_id not in extensions.SUBNET_MAP:
        return api_error(f"Unknown subnet_id {subnet_id}.", 404)
    if not _api_scope_allows(key, subnet_id):
        return api_error("This key has no access to that subnet.", 403)
    ip = str(body.get("ip") or "").strip()
    mac = str(body.get("mac") or "").strip().lower()
    hostname = str(body.get("hostname") or "").strip()[:253]
    dns = str(body.get("dns") or "").strip()
    notes = str(body.get("notes") or "").strip()[:1000]
    problems = []
    if not __auth.valid_ip(ip):
        problems.append(f"invalid ip {ip!r}")
    if not __auth.valid_mac(mac):
        problems.append(f"invalid mac {mac!r}")
    if hostname and not __auth.valid_hostname(hostname):
        problems.append("invalid hostname")
    if dns and not __auth.valid_dns(dns):
        problems.append("invalid dns")
    if problems:
        return api_error("; ".join(problems), 400)
    # (Q269, BR36) Jen's own check, before Kea is asked: the same answer whichever store the reservation would have gone to
    outside = _outside_subnet(extensions.SUBNET_MAP[subnet_id], ip)
    if outside:
        return api_error(outside, 400)
    res = {"subnet-id": subnet_id, "hw-address": mac, "ip-address": ip, "hostname": hostname}
    if dns:
        res["option-data"] = [{"name": "domain-name-servers", "data": dns}]
    # (Q266) refused before Kea is sent anything where this install reads no reservations: the reads below would be refused after the write
    available, sentence = __store.reservations_readable()
    if not available:
        return api_error(sentence, 503)
    # (Q268) a new reservation is written where Kea keeps them: its hosts database, else its configuration file (one change set)
    try:
        target = __writes.new_goes_to()
        # (Q269, BR10) the import's check, for every source: an address or a client that another source reserves in this subnet is refused, and a
        # source that cannot be read refuses the create with the store's sentence
        __store.require_config_rows()
        with __store.statements() as db, db.cursor() as cur:
            ip_taken, client_taken = __store.taken_by_another(
                cur, subnet_id, ip, "hw-address", __store.normalize_identifier(mac)
            )
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    if ip_taken or client_taken:
        return api_error(f"{ip if ip_taken else mac} is already reserved in subnet {subnet_id}.", 409)
    if target == __writes.DATABASE:
        result = __writes.kea_add(res)
        if result.get("result") != 0:
            return api_error_from_kea(result, "Kea refused the reservation", "unknown error")
    else:
        # Kea's configuration file reads a hardware address with colons: the form typed is made one spelling
        in_file = {k: v for k, v in res.items() if k != "subnet-id"}
        in_file["hw-address"] = ":".join(__store.normalize_identifier(mac)[i : i + 2] for i in range(0, 12, 2))
        applied, lines, _code = __writes.config_add([(subnet_id, in_file)], f"reservation {ip} added")
        if not applied:
            return api_error("; ".join(text for _style, text in lines) or "Kea's configuration was not changed.", 409)
    host_id = None
    res_key = __store.reservation_key(subnet_id, "hw-address", mac)
    try:
        # (Q268, BQ12) the row id is read BY KEY on a fresh read, never by address; None where Kea keeps no row of its database for it
        with __store.statements(fresh=True) as db, db.cursor() as cur:
            cur.reservation_by_key(subnet_id=subnet_id, id_type=0, identifier_hex=__store.normalize_identifier(mac))
            row = cur.fetchone()
            host_id = row["host_id"] if row else None
        if notes:
            # (Q267) the note is held by the key; the row id is kept beside it while Kea's database gives one
            __notes.ensure()
            with jen_db() as jdb:
                __notes.save(jdb, res_key, notes, host_id=host_id)
                jdb.commit()
    except Exception as e:
        logger.warning(f"api reservation create: notes/host_id lookup failed: {e}")
    _api_audit(key, "ADD_RESERVATION", ip, f"MAC={mac} hostname={hostname} subnet={subnet_id}")
    __events.emit(
        "reservation.added", mac=mac, ip=ip, subnet_id=subnet_id, hostname=hostname or None, actor=key["name"]
    )
    return api_ok(
        {
            "host_id": host_id,
            "key": res_key,
            "ip": ip,
            "mac": mac,
            "hostname": hostname,
            "subnet_id": subnet_id,
            "source": "database" if target == __writes.DATABASE else "config",
        }
    ), 201


def _api_delete_reservation(key, host, res_key, said, audit_as, deleted):
    """(Q267) The one deletion behind both DELETE routes. `host` is the row of Kea's `hosts` table (None: no such reservation), `res_key` its
    key, `said` how the request named it in the not-found sentence, `audit_as` in the audit row, and `deleted` what the reply's `deleted` carries."""
    # (Q269, BR23) a global reservation (subnet 0) is on no list: not found
    if not host or not res_key or not host["subnet_id"] or not _api_scope_allows(key, host["subnet_id"]):
        # v5.69.0-beta.2 (Q171 fixup, G6): a reservation the key may not see is answered as one that does not exist (RBAC-002) - the same status and body
        return api_error(f"No reservation with {said}.", 404)
    subnet_id, id_type, identifier = __store.parse_reservation_key(res_key)
    by_mac = id_type == "hw-address"
    # by the key's own type and identifier: a reservation by client id or DUID was sent as one by hardware address, and Kea found none
    sent = ":".join(identifier[i : i + 2] for i in range(0, len(identifier), 2)) if by_mac else identifier
    mac = sent if by_mac and len(identifier) == 12 else ""  # (Q268, BQ7) a hardware address is six bytes
    if host.get("source") == __writes.CONFIG:
        # (Q268) kept in Kea's configuration file: ONE change set
        applied, lines, _code = __writes.config_delete([host], f"reservation {host['ip']} deleted")
        if not applied:
            return api_error(
                "Kea's configuration was not changed: "
                + ("; ".join(text for _style, text in lines) or "no reason given"),
                502,
            )
    else:
        result = __writes.kea_delete(subnet_id, id_type, sent)
        if result.get("result") != 0:
            return api_error_from_kea(result, "Kea refused the deletion", "unknown error")
    try:
        with jen_db() as jdb:
            __notes.forget(jdb, res_key)
            jdb.commit()
    except Exception as e:
        logger.warning(f"api reservation delete: notes cleanup failed: {e}")
    _api_audit(key, "DELETE_RESERVATION", host["ip"], f"MAC={mac} {audit_as}")
    __events.emit("reservation.deleted", mac=mac, ip=host["ip"], subnet_id=host["subnet_id"], actor=key["name"])
    return api_ok({"deleted": deleted, "key": res_key, "ip": host["ip"], "mac": mac, "subnet_id": host["subnet_id"]})


NO_ROW_ID = (
    "This install does not read reservations from Kea's database, so a reservation has no row id. Delete it by its key: "
    "DELETE /api/v1/reservations/<key> (the key is in the list)."
)


@bp.route("/api/v1/reservations/<int:host_id>", methods=["DELETE"])
def api_v1_reservation_delete(host_id):
    """By the row id of Kea's database, as before 7.3.0-beta.3: it works wherever Jen reads reservations from that database."""
    key, err = _api_write_gate()
    if err:
        return err
    if __store.engine().hosts != __store.SQL:
        # (Q268) a reservation has a row id only where Jen reads Kea's `hosts` table: say so, and name the way that works on every install
        return api_error(NO_ROW_ID, 409)
    try:
        __notes.ensure()
        __store.require_config_rows()  # (Q269, BR9) which source the row is in is not known while the file cannot be read
        with __store.statements() as db, db.cursor() as cur:
            cur.api_api_v1_reservation_delete_1(host_id=host_id)
            host = cur.fetchone()
            res_key = None
            if host:
                cur.reservation_keys_of_hosts(marks="%s", host_ids=[host_id])
                parts = cur.fetchone()
                res_key = __notes.key_of_row(parts) if parts else None
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api reservation delete lookup: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    return _api_delete_reservation(key, host, res_key, f"host_id {host_id}", f"host_id={host_id}", host_id)


@bp.route("/api/v1/reservations/<res_key>", methods=["DELETE"])
def api_v1_reservation_delete_by_key(res_key):
    """(Q267) By the reservation's key (`key` in every reservation this API returns): the same on every store Jen reads."""
    key, err = _api_write_gate()
    if err:
        return err
    host = None
    try:
        __notes.ensure()
        __store.require_config_rows()  # (Q269, BR9) which source the reservation is in is not known while the file cannot be read
        try:
            subnet_id, id_type, identifier = __store.parse_reservation_key(res_key)
        except ValueError:
            subnet_id = None
        if subnet_id is not None:
            with __store.statements() as db, db.cursor() as cur:
                cur.reservation_by_key(
                    subnet_id=subnet_id, id_type=__store.IDENTIFIER_TYPES.index(id_type), identifier_hex=identifier
                )
                host = cur.fetchone()
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api reservation delete lookup: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    return _api_delete_reservation(key, host, res_key, f"key {res_key[:80]}", f"key={res_key}", res_key)


# ── REST API v1 - IPv6 (Q279) ────────────────────────────────────────────────
# The twins of what IPv4 has, and nothing IPv4 lacks. Every route asks the key first (a bad key is a 401 whatever else is true), then whether IPv6
# is on (404 `IPV6_OFF` while it is not). A key limited to IPv4 subnets reaches an IPv6 subnet only through the IPv4 subnet it is paired with
# (`access.scope6_for_key`, the one rule, RBAC-007); a subnet the key may not see is answered as one that does not exist. A read that could not be
# made is the store's own sentence in a 503, never an empty list, and a figure that was not read is `null`, never 0.


def _resolve_subnet6_filter(raw, visible):
    """`(subnet_id, None)` for a `?subnet=` the key may filter by (an IPv6 subnet's id or name), `(None, None)` when there is no filter, `(None, 400
    response)` when it names no IPv6 subnet this key can see: an unknown subnet and one the key may not see are ONE answer."""
    if not raw:
        return None, None
    sid = next((k for k, v in visible.items() if v["name"].lower() == raw.lower() or str(k) == raw), None)
    if sid is None:
        return None, api_error("Unknown subnet: the subnet filter matches no subnet this key can see.", 400)
    return sid, None


def _page_of(args) -> tuple:
    """`(limit, page)` of a list: `limit` 1 to 1000 (a bad one is 200), `page` from 1 (a bad one is 1)."""
    try:
        limit = max(1, min(int(args.get("limit", 200)), 1000))
    except ValueError:
        limit = 200
    try:
        page = max(1, min(int(args.get("page", 1)), 1_000_000))  # (Q280) with `limit` 1000 the largest offset is 10^9
    except ValueError:
        page = 1
    return limit, page


def _when_text(moment):
    return moment.isoformat() if moment else None


def _lease6_json(row, visible):
    return {
        "address": row["address"],
        "prefix_len": row["prefix_len"],
        "lease_type": row["lease_type_name"],
        "duid": row["duid_hex"],
        "iaid": row["iaid"],
        "mac": row["mac"],
        "mac_source": row["mac_source"],
        "hostname": row["hostname"] or "",
        "subnet_id": row["subnet_id"],
        "subnet_name": visible.get(row["subnet_id"], {}).get("name", ""),
        "obtained": _when_text(row["obtained"]),
        "expires": _when_text(row["expire"]),
        "valid_lifetime": row["valid_lifetime"],
        "expired": bool(row["expired"]),
    }


def _reservation6_json(row):
    """A reservation as the API says it. `raw`, Kea's own object, is never in it."""
    return {
        "key": row["key"],
        "subnet_id": row["subnet_id"] or None,
        "subnet_name": __ops.subnet6_name(row["subnet_id"]),
        "identifier_type": row["id_name"],
        "identifier": __ops.identifier6(row),
        "hostname": row["hostname"] or "",
        "addresses": list(row["addresses"]),
        "prefixes": list(row["prefixes"]),
        "source": row["source"],
    }


@bp.route("/api/v1/subnets6")
def api_v1_subnets6():
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)
    if not __kea6.is_ipv6_enabled():
        return _ipv6_off()
    visible = subnet6_map_for_key(key)
    result = []
    try:
        for card in __cards.subnet6_cards(visible) if visible else []:
            not_read = []
            for figure, why in (("active", "active_why"), ("reserved", "reserved_why")):
                if card[figure] is None:
                    not_read.append(card.get(why) or "Not read.")
            result.append(
                {
                    "id": card["id"],
                    "name": card["name"],
                    "cidr": card["cidr"],
                    "paired_subnet4_id": card["paired_v4_id"],
                    "active": card["active"],
                    "reserved": card["reserved"],
                    "na_capacity": card.get("na_capacity"),
                    "na_used": card.get("na_used"),
                    "na_pct": card.get("na_pct"),
                    "pd_capacity": card.get("pd_capacity"),
                    "pd_used": card.get("pd_used"),
                    "pd_pct": card.get("pd_pct"),
                    "not_read": list(dict.fromkeys(not_read)),
                }
            )
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_subnets6 error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    return api_ok({"subnets": result, "count": len(result)})


@bp.route("/api/v1/leases6")
def api_v1_leases6():
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)
    if not __kea6.is_ipv6_enabled():
        return _ipv6_off()
    visible = subnet6_map_for_key(key)
    limit, page = _page_of(request.args)
    sid, bad = _resolve_subnet6_filter(request.args.get("subnet", ""), visible)
    if bad:
        return bad
    kind = request.args.get("type", "").strip().lower()
    if kind not in ("", "na", "pd"):
        return api_error("Unknown type: use na or pd.", 400)
    if not visible:
        return api_ok({"leases": [], "count": 0, "total": 0})
    try:
        found = __store.lease6_page(
            __store.Lease6Query(
                subnet_id=sid,
                lease_type={"": None, "na": 0, "pd": 2}[kind],
                search=__auth.sanitize_search(request.args.get("search", "").strip()),
                show_expired=request.args.get("expired") == "1",
                per_page=limit,
                page=page,
            ),
            scope=scope6_for_key(key),
        )
        result = [_lease6_json(row, visible) for row in found.rows]
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_leases6 error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    return api_ok({"leases": result, "count": len(result), "total": found.total})


@bp.route("/api/v1/leases6/<duid>")
def api_v1_leases6_by_duid(duid):
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)
    if not __kea6.is_ipv6_enabled():
        return _ipv6_off()
    try:
        duid_hex = __kea6.normalize_duid(duid).replace(":", "").upper()
    except ValueError:
        return api_error("Invalid DUID: it is hex, whole bytes, with or without colons.", 400)
    visible = subnet6_map_for_key(key)
    none = api_error(
        "No lease found for this DUID.", 404
    )  # one answer for no lease and a lease of a subnet the key may not see
    if not visible:
        return none
    try:
        found = __store.lease6_page(__store.Lease6Query(duid_hex=duid_hex), scope=scope6_for_key(key))
        if not found.rows:
            return none
        result = [_lease6_json(row, visible) for row in found.rows]
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_leases6_by_duid error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    return api_ok({"duid": duid_hex, "leases": result})


@bp.route("/api/v1/reservations6")
def api_v1_reservations6():
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)
    if not __kea6.is_ipv6_enabled():
        return _ipv6_off()
    visible = subnet6_map_for_key(key)
    limit, page = _page_of(request.args)
    sid, bad = _resolve_subnet6_filter(request.args.get("subnet", ""), visible)
    if bad:
        return bad
    search = __auth.sanitize_search(request.args.get("search", "").strip())
    try:
        # (Q279, KEASTORE-031) `complete`: a list that leaves Jen is of every reservation or it is not made: where kea-dhcp6 did not answer for
        # its configuration file this raises the store's sentence, and the answer is a 503, never a short list
        found = __store.reservations6(scope=scope6_for_key(key, with_global=True), complete=True)
        rows = [row for row in found.rows if not row.get("shadowed") and (sid is None or row["subnet_id"] == sid)]
        if search:
            rows = [row for row in rows if __host6.matches(row, search)]
        rows = __host6.sort_rows(rows, "subnet", False)
        total = len(rows)
        result = [_reservation6_json(row) for row in rows[(page - 1) * limit : page * limit]]
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_reservations6 error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    return api_ok({"reservations": result, "count": len(result), "total": total})


def _refusal6(refusal, status):
    """(Q279) A refusal of `reservations6_ops` as an answer: its sentence in `error`, and `transport` where Kea did not answer (as the IPv4 routes)."""
    body = {"error": str(refusal)}
    transport = (refusal.reply or {}).get("transport") if isinstance(refusal.reply, dict) else None
    if transport:
        body["transport"] = transport
    return jsonify(body), status


def _text_list(value, name):
    """`(list of strings, None)` for a body field that is a list of strings (or absent), else `(None, 400 response)`."""
    if value is None:
        return [], None
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return None, api_error(f"{name} must be a list of strings.", 400)
    return value, None


@bp.route("/api/v1/reservations6", methods=["POST"])
def api_v1_reservation6_create():
    key, err = _api_write_gate()
    if err:
        return err
    if not __kea6.is_ipv6_enabled():
        return _ipv6_off()
    body, err = _json_body()
    if err:
        return err
    raw_subnet = body.get("subnet_id")
    if isinstance(raw_subnet, bool) or not isinstance(raw_subnet, int):
        return api_error("subnet_id (integer) is required.", 400)
    addresses, err = _text_list(body.get("addresses"), "addresses")
    if err:
        return err
    prefixes, err = _text_list(body.get("prefixes"), "prefixes")
    if err:
        return err
    id_type = body.get("identifier_type")
    identifier = body.get("identifier")
    hostname = body.get("hostname")
    lines: list = []
    try:
        ok, value, status = __ops.add6(
            subnet_raw=str(raw_subnet),
            id_type=id_type if isinstance(id_type, str) else "",
            identifier=identifier if isinstance(identifier, str) else "",
            hostname=hostname.strip()[:253] if isinstance(hostname, str) else "",
            addresses_text="\n".join(addresses),
            prefix="",
            prefix_len_raw="",
            notes="",
            visible6=subnet6_map_for_key(key),
            lines=lines,
            prefixes_text="\n".join(prefixes),
        )
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_reservation6_create error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    if not ok:
        return _refusal6(value, status)
    row = {
        name: value[name]
        for name in (
            "key",
            "subnet_id",
            "subnet_name",
            "identifier_type",
            "identifier",
            "hostname",
            "addresses",
            "prefixes",
            "source",
        )
    }
    _api_audit(
        key,
        "ADD_RESERVATION6",
        value["identifier"],
        f"subnet={value['subnet_id']} hostname={value['hostname']}",
    )
    return api_ok(row), 201


@bp.route("/api/v1/reservations6/<res_key>", methods=["DELETE"])
def api_v1_reservation6_delete_by_key(res_key):
    key, err = _api_write_gate()
    if err:
        return err
    if not __kea6.is_ipv6_enabled():
        return _ipv6_off()
    lines: list = []
    try:
        ok, value, status = __ops.delete6(res_key, scope6_for_key(key, with_global=True), lines)
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_reservation6_delete_by_key error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    if status == 404:
        # hidden, shadowed, missing and not a key: one answer (RBAC-002)
        return api_error(f"No reservation with key {res_key[:80]}.", 404)
    if not ok:
        return _refusal6(value, 503 if status == 503 else 502)
    row, remains = value["row"], value["remains"]
    _api_audit(
        key,
        "DELETE_RESERVATION6",
        __ops.identifier6(row),
        f"key={res_key}" + (" the hosts database's copy remains" if remains else ""),
    )
    body = {"deleted": res_key}
    if remains:
        body["copy_remains"] = True
    return api_ok(body)


@bp.route("/api/v1/devices/<mac>", methods=["PATCH"])
@diagnostic_surface(subject="client")
def api_v1_device_patch(mac):
    """The plain-text fields an admin can set on the Devices page: name,
    owner, notes. Type/icon overrides stay UI-only (they map through a
    display table)."""
    key, err = _api_write_gate()
    if err:
        return err
    mac = (mac or "").strip().lower()
    if not __auth.valid_mac(mac):
        return api_error("Invalid MAC address.", 400)
    body, err = _json_body()
    if err:
        return err
    fields = {}
    for name, column, limit in (("name", "device_name", 200), ("owner", "owner", 200), ("notes", "notes", 1000)):
        if name in body:
            value = body.get(name)
            if value is not None and not isinstance(value, str):
                return api_error(f"{name} must be a string or null.", 400)
            fields[column] = (value or "").strip()[:limit] or None
    if not fields:
        return api_error("Nothing to change: send name, owner and/or notes.", 400)
    try:
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SELECT id, last_subnet_id FROM devices WHERE mac=%s", (mac,))
            row = cur.fetchone()
            if not row:
                return api_error(f"No device with MAC {mac}.", 404)
            # A subnet-scoped key may only touch a device Jen has placed in
            # a subnet the key covers; an unplaced device has no subnet to
            # check, so it is refused rather than waved through.
            # (v5.69.0-beta.2, Q171 fixup, G6: both refusals are the answer for a MAC that is not there - RBAC-002)
            if _api_key_subnet_ids(key) is not None and (
                row.get("last_subnet_id") is None or not _api_scope_allows(key, row["last_subnet_id"])
            ):
                return api_error(f"No device with MAC {mac}.", 404)
            # One fixed statement: IF(flag, new, old) per column, so no SQL is
            # built from strings and an unsent field is left untouched.
            cur.execute(
                "UPDATE devices SET device_name=IF(%s, %s, device_name), owner=IF(%s, %s, owner), "
                "notes=IF(%s, %s, notes) WHERE id=%s",
                (
                    "device_name" in fields,
                    fields.get("device_name"),
                    "owner" in fields,
                    fields.get("owner"),
                    "notes" in fields,
                    fields.get("notes"),
                    row["id"],
                ),
            )
            db.commit()
            cur.execute(
                "SELECT mac, device_name, owner, notes, last_ip, last_subnet_id FROM devices WHERE id=%s", (row["id"],)
            )
            out = cur.fetchone()
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api device patch: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    _api_audit(key, "EDIT_DEVICE", mac, ", ".join(f"{k}={v!r}" for k, v in fields.items()))
    return api_ok(
        {
            "mac": out["mac"],
            "name": out["device_name"],
            "owner": out["owner"],
            "notes": out["notes"],
            "last_ip": out["last_ip"],
            "subnet_id": out["last_subnet_id"],
        }
    )


@bp.route("/api/v1/subnets/<int:subnet_id>/notes", methods=["POST"])
def api_v1_subnet_notes(subnet_id):
    key, err = _api_write_gate()
    if err:
        return err
    if subnet_id not in extensions.SUBNET_MAP:
        return api_error(f"Unknown subnet_id {subnet_id}.", 404)
    if not _api_scope_allows(key, subnet_id):
        return api_error("This key has no access to that subnet.", 403)
    body, err = _json_body()
    if err:
        return err
    text = body.get("text")
    if text is not None and not isinstance(text, str):
        return api_error("text must be a string (empty string clears the note).", 400)
    text = (text or "").strip()[:5000]
    try:
        with jen_db() as db, db.cursor() as cur:
            cur.execute(
                "INSERT INTO subnet_notes (subnet_id, notes) VALUES (%s, %s) ON DUPLICATE KEY UPDATE notes=%s, updated_at=NOW()",
                (subnet_id, text, text),
            )
            db.commit()
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api subnet notes: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    _api_audit(key, "SUBNET_NOTES", str(subnet_id), f"{len(text)} chars")
    return api_ok({"subnet_id": subnet_id, "notes": text})


@bp.route("/api/v1/events")
@diagnostic_surface(subject="client")
def api_v1_events():
    """v5.42.0 (Q43) — raw events rows (jen.services.events.emit()), not
    the merged timeline. mac/ip/kind/since are all optional filters,
    ANDed together; a key scoped to specific subnets never sees another
    subnet's events, and never sees a subnet-less event (config.applied,
    alert.sent to no particular subnet, …) at all."""
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)
    mac = (request.args.get("mac") or "").strip().lower()
    ip = (request.args.get("ip") or "").strip()
    kind = (request.args.get("kind") or "").strip()
    since_raw = (request.args.get("since") or "").strip()
    # Epoch, not '' — MySQL 8's strict mode rejects casting '' to the
    # ts column outright (error 1525) even inside an "(%s = '' OR …)"
    # branch that would otherwise short-circuit past it; a real,
    # always-valid TIMESTAMP sidesteps that rather than relying on
    # short-circuiting a typed column comparison.
    since = "1970-01-01 00:00:00"
    if since_raw:
        try:
            datetime.fromisoformat(since_raw.replace("Z", "+00:00"))
            since = since_raw
        except ValueError:
            return api_error("since must be an ISO 8601 date or datetime.", 400)
    try:
        limit = max(1, min(int(request.args.get("limit", 200)), 1000))
    except ValueError:
        limit = 200

    scope = _api_key_subnet_ids(key)
    result = []
    try:
        with jen_db() as db, db.cursor() as cur:
            # One fixed statement (bandit B608) — each filter is
            # "blank means match everything", never string-joined.
            cur.execute(
                "SELECT id, ts, kind, mac, ip, subnet_id, hostname, server, actor, detail FROM events "
                "WHERE (%s = '' OR mac = %s) AND (%s = '' OR ip = %s) AND (%s = '' OR kind = %s) "
                "AND ts >= %s ORDER BY ts DESC LIMIT %s",
                (mac, mac, ip, ip, kind, kind, since, limit),
            )
            for r in cur.fetchall():
                if scope is not None and (r["subnet_id"] is None or r["subnet_id"] not in scope):
                    continue
                result.append(
                    {
                        "id": r["id"],
                        "ts": r["ts"].isoformat() if r["ts"] else None,
                        "kind": r["kind"],
                        "mac": r["mac"],
                        "ip": r["ip"],
                        "subnet_id": r["subnet_id"],
                        "hostname": r["hostname"],
                        "server": r["server"],
                        "actor": r["actor"],
                        "detail": r["detail"],
                    }
                )
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_events error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    return api_ok({"events": result, "count": len(result)})


@bp.route("/api/v1/timeline/<mac>")
@diagnostic_surface(subject="client")
def api_v1_timeline(mac):
    """v5.42.0 (Q43) — the same merged view GET /timeline renders,
    scoped to a single MAC. Subnet rules match the page: a key scoped to
    specific subnets needs access to the client's resolved subnet (or is
    refused outright if it can't be resolved at all), and any individual
    row outside that key's scope — including every subnet-less audit_log/
    alert_log row — is dropped rather than returned."""
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)
    mac = (mac or "").strip().lower()
    if not __auth.valid_mac(mac):
        return api_error("Invalid MAC address.", 400)

    from jen.services.timeline import build_timeline

    scope = _api_key_subnet_ids(key)
    # (Q276) the answer carries no IPv6 address, so no IPv6 lease is read for it
    result = build_timeline(mac=mac, accessible_v4_ids=scope, with_v6=False)
    if scope is not None:
        if result["subnet_id"] is None or result["subnet_id"] not in scope:
            return api_error("This key has no access to that subnet.", 403)
        result["rows"] = [r for r in result["rows"] if r["subnet_id"] in scope]

    device = result["device"]
    lease = result["lease"]
    if device:
        device = {
            **device,
            "first_seen": device["first_seen"].isoformat(),
            "last_seen": device["last_seen"].isoformat(),
        }
    if lease:
        lease = {**lease, "expire": lease["expire"].isoformat()}
    body = {
        "mac": result["mac"],
        "ip": result["ip"],
        "subnet_id": result["subnet_id"],
        "device": device,
        "lease": lease,
        "reservation": result["reservation"],
        "rows": [{**r, "ts": r["ts"].isoformat() if r["ts"] else None} for r in result["rows"]],
    }
    # (Q270, BS7) "reservation": null is "none" only when the reservations were read; else the answer says it is incomplete, with the store's sentence
    if result.get("reservations_unread"):
        body = {**body, "incomplete": True, "warning": result["reservations_unread"]}
    return api_ok(body)


@bp.route("/api/v1/health/checks")
@diagnostic_surface(subject="client")
def api_v1_health_checks():
    """v5.43.0 (Q44) — the Health Center run as JSON, scoped to the key's
    subnet access exactly like a restricted viewer's page load
    (health.run_checks's subnet_filter callable)."""
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)

    from jen.services import health as _health

    scope = _api_key_subnet_ids(key)
    subnet_filter = (lambda _sid: True) if scope is None else (lambda sid: sid in scope)
    try:
        checks = _health.run_checks({"subnet_filter": subnet_filter, "unrestricted": scope is None})
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_health_checks error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    return api_ok(
        {
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "summary": _health.summarize(checks),
            "checks": [c.as_dict() for c in checks],
        }
    )


@bp.route("/api/v1/health/readiness")
def api_v1_health_readiness():
    """v5.43.0 (Q44) — just the Kea 3.2 readiness group, the same five
    checks Settings → Kea's "ready for Kea 3.2?" line summarizes."""
    key = _api_auth()
    if not key:
        return api_error("Invalid or missing API key.", 401)

    from jen.services import health as _health
    from jen.services import kea_readiness as _readiness

    try:
        checks = _health.readiness_checks(unrestricted=_api_key_subnet_ids(key) is None)  # (Q204 second pass H1)
    except __store.SAID_WHY as e:
        return _store_said_why(e)
    except Exception as e:
        logger.error(f"api_v1_health_readiness error: {e}")
        return api_error("Internal error. Check server logs for details.", 500)
    return api_ok(
        {
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "summary": _readiness.summarize(checks),
            "checks": [c.as_dict() for c in checks],
        }
    )


@bp.route("/api/v1/openapi.json")
def api_v1_openapi():
    """v5.34.0 (Q33) — the OpenAPI 3.0 description of this API, from one
    dict in jen/routes/api_spec.py; tests/test_api_spec.py diffs it
    against the URL map. No auth, like /api/v1/health."""
    from jen import JEN_VERSION as _v
    from jen.routes.api_spec import build_spec

    return jsonify(build_spec(_v, request.host_url.rstrip("/")))


# ── API Key Management ────────────────────────────────────────────────────────


@bp.route("/settings/api-keys")
@login_required
def api_keys():
    if current_user.role not in ("superadmin", "admin"):
        flash(refusal_sentence("Admin"), "error")
        return redirect(url_for("dashboard.dashboard"))
    keys = []
    try:
        with jen_db() as db, db.cursor() as cur:
            # v5.2.10 security fix — this previously loaded every
            # key regardless of who created it, and any admin
            # (not just superadmin) could view, revoke, or delete
            # any other admin's key just by knowing or guessing its
            # id, including one with broader subnet access than
            # they themselves have. A plain admin now only ever
            # sees keys they created; superadmins continue to see
            # everything, consistent with how superadmin access
            # works everywhere else in the app.
            if current_user.is_superadmin:
                cur.execute(
                    "SELECT k.id, k.name, k.key_prefix, k.created_at, k.last_used, k.active, k.can_write, "
                    "k.subnet_access, k.subnet6_access, k.created_by, u.username as created_by_name "
                    "FROM api_keys k LEFT JOIN users u ON u.id = k.created_by "
                    "ORDER BY k.created_at DESC"
                )
            else:
                cur.execute(
                    "SELECT k.id, k.name, k.key_prefix, k.created_at, k.last_used, k.active, k.can_write, "
                    "k.subnet_access, k.subnet6_access, k.created_by, u.username as created_by_name "
                    "FROM api_keys k LEFT JOIN users u ON u.id = k.created_by "
                    "WHERE k.created_by = %s "
                    "ORDER BY k.created_at DESC",
                    (current_user.id,),
                )
            keys = cur.fetchall()
        import json as _json

        for k in keys:
            # (Q281, R3) "all" is a stored NULL and nothing else. Every other value is read by the reader the key's own access check uses
            # (`key_subnet_ids`), so the page can never name a scope the key does not have: ids it reads are "some", a stored `[]` is "none",
            # and anything it reads as no subnet is "unreadable".
            k["subnet_names"] = None
            stored = k.get("subnet_access")
            if stored is None:
                k["scope_state"] = "all"
            else:
                scope = _api_key_subnet_ids(k)
                if scope:
                    k["scope_state"] = "some"
                    k["subnet_names"] = [extensions.SUBNET_MAP.get(i, {}).get("name", str(i)) for i in sorted(scope)]
                else:
                    try:
                        parsed = _json.loads(stored) if isinstance(stored, (str, bytes, bytearray)) else stored
                    except Exception:
                        parsed = None
                    k["scope_state"] = "none" if parsed == [] else "unreadable"
            # (Q280) the IPv6 subnets the key is given by their own id, read as an account's is (a value that cannot be read is none); shown only where the page offers the list
            if __scope6.offered():
                from jen.models.user import read_subnet_scope

                k["subnet6_names"] = [
                    extensions.SUBNET6_MAP.get(i, {}).get("name", str(i))
                    for i in (read_subnet_scope(k.get("subnet6_access")) or [])
                ]
    except Exception as e:
        logger.error(f"Could not load API keys: {e}")
        flash("Could not load API keys. Check server logs for details.", "error")
    accessible_subnet_map = current_user.filter_subnet_map(extensions.SUBNET_MAP)
    # (Q280) the second list: the IPv6 subnets the creator can see (every one for an account with every subnet), offered with IPv6 on and one IPv6 subnet in the config
    subnet6_choices = __scope6.choices(accessible_subnet6_map()) if __scope6.offered() else []
    return render_template(
        "api_keys.html",
        keys=keys,
        subnet_map=accessible_subnet_map,
        subnet6_choices=subnet6_choices,
        can_grant_all_subnets=current_user.all_subnets,
    )


@bp.route("/settings/api-keys/create", methods=["POST"])
@login_required
def api_keys_create():
    if current_user.role not in ("superadmin", "admin"):
        flash(refusal_sentence("Admin"), "error")
        return redirect(url_for("dashboard.dashboard"))
    name = request.form.get("name", "").strip()[:100]
    if not name:
        flash_field("name", "Key name is required.")
        return redirect(url_for("api.api_keys"))

    # Scope: chosen independently per-key at creation time, not inherited
    # from the creating user's own account and not unrestricted by default
    # (v5.1.11 — see migration 13). A key's access can never exceed what
    # the creating user can themselves see: for a subnet-restricted admin,
    # any "all" selection or any subnet id outside their own access is
    # dropped server-side, regardless of what the submitted form contains
    # — the form only offers their own subnets in the first place, but
    # this clamp holds even against a hand-crafted request.
    import json as _json

    subnet_ids_raw = request.form.getlist("subnet_ids")
    # (Q280) a key may be given IPv6 subnets by their own id and no IPv4 subnet: its IPv4 list is then the EMPTY list (none), never NULL (every subnet)
    raw6_all = [s for s in request.form.getlist("subnet6_ids") if s] if __scope6.offered() else []
    if current_user.all_subnets:
        # (Q248, BH1 and BH2) an unrestricted key is made ONLY by "all" alone. Nothing ticked used to read as "all" (one
        # click on the form: untick All Subnets, tick nothing), and "all" beside a subnet id read as "all" too (what a
        # browser sends when the page's script did not run and a subnet was ticked). Both are refused: the key a person
        # gets is never wider than the boxes that were ticked.
        if not subnet_ids_raw and not raw6_all:
            flash_field("subnet_ids", "Tick All Subnets or at least one subnet. No key was created.")
            return redirect(url_for("api.api_keys"))
        if not subnet_ids_raw:
            subnet_access = _json.dumps([])
        elif "all" in subnet_ids_raw:
            if any(s != "all" for s in subnet_ids_raw):
                flash_field("subnet_ids", "Tick All Subnets or named subnets, not both. No key was created.")
                return redirect(url_for("api.api_keys"))
            subnet_access = None
        else:
            # (Q226, AL19) the shape its siblings have: refused whole for a value that is not a whole number (DEF-003), never None for an all-garbage selection, each id once, in order
            if not all(is_whole(s) for s in subnet_ids_raw):
                flash_field("subnet_ids", "Subnet ids must be numbers.")
                return redirect(url_for("api.api_keys"))
            subnet_access = _json.dumps(sorted({int(s) for s in subnet_ids_raw}))
    else:
        allowed = set(current_user.accessible_subnet_ids(extensions.SUBNET_MAP))
        ids = sorted({int(s) for s in subnet_ids_raw if is_whole(s) and int(s) in allowed})
        if not ids and not any(is_whole(s) and int(s) in accessible_subnet6_map() for s in raw6_all):
            flash_field("subnet_ids", "Select at least one subnet this key should have access to.")
            return redirect(url_for("api.api_keys"))
        subnet_access = _json.dumps(ids)

    # (Q280) the key's own IPv6 list, beside the IPv4 one: None where the key has every subnet or the page offers no list. A creator may give only the IPv6 subnets they
    # can see: an unrestricted creator is refused for an id that is not an IPv6 subnet of Jen's; a restricted one has the ids outside its own scope dropped, as the IPv4 list is.
    subnet6_access = None
    if subnet_access is not None and __scope6.offered():
        visible6 = accessible_subnet6_map()
        raw6 = request.form.getlist("subnet6_ids")
        if not current_user.all_subnets:
            raw6 = [s for s in raw6 if is_whole(s) and int(s) in visible6]
        ok6, subnet6_access = __scope6.read(raw6, visible6, __scope6.NOT_YOURS)
        if not ok6:
            flash_field("subnet6_ids", subnet6_access)
            return redirect(url_for("api.api_keys"))

    # v5.34.0 (Q33) — write access is opt-in per key, off by default.
    can_write = 1 if request.form.get("can_write") == "1" else 0
    raw_key = "jen_" + secrets.token_hex(24)
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
    try:
        with jen_db() as db:
            with db.cursor() as cur:
                cur.execute(
                    "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, subnet_access, subnet6_access, can_write) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s)",
                    (name, key_hash, raw_key[:8], current_user.id, subnet_access, subnet6_access, can_write),
                )
            db.commit()
        scope_desc = "all subnets" if subnet_access is None else f"subnets {subnet_access}"
        if subnet6_access:
            scope_desc += f", IPv6 subnets {subnet6_access}"
        audit(
            "API_KEY_CREATE",
            "api_keys",
            f"Key '{name}' created by {current_user.username}, scope={scope_desc}, "
            f"{'read/write' if can_write else 'read-only'}",
        )
        session["new_api_key"] = raw_key
        session["new_api_key_name"] = name
        flash("API key created. Copy it now — it won't be shown again.", "success")
    except Exception as e:
        logger.error(f"Error creating API key: {e}")
        flash("Error creating key. Check server logs for details.", "error")
    return redirect(url_for("api.api_keys"))


@bp.route("/settings/api-keys/revoke/<int:key_id>", methods=["POST"])
@login_required
def api_keys_revoke(key_id):
    if current_user.role not in ("superadmin", "admin"):
        flash(refusal_sentence("Admin"), "error")
        return redirect(url_for("dashboard.dashboard"))
    try:
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SELECT name, created_by FROM api_keys WHERE id=%s", (key_id,))
            row = cur.fetchone()
            # v5.2.10 security fix — this previously let any admin
            # revoke any key by id, including one created by
            # another admin (or a superadmin) with broader subnet
            # access than they themselves have. Now scoped to
            # "you created it, or you're a superadmin" — the same
            # rule the listing query above applies. Deliberately
            # one generic message for both "no such key" and
            # "exists but isn't yours" — distinguishing the two
            # would let someone confirm a specific key id exists
            # even though they can't act on it either way.
            if not row or (not current_user.is_superadmin and row["created_by"] != current_user.id):
                flash("API key not found.", "error")
                return redirect(url_for("api.api_keys"))
            cur.execute("UPDATE api_keys SET active=0 WHERE id=%s", (key_id,))
            db.commit()
            audit("API_KEY_REVOKE", "api_keys", f"Key '{row['name']}' revoked")
            flash(f"API key '{row['name']}' revoked.", "success")
    except Exception as e:
        logger.error(f"Error revoking API key {key_id}: {e}")
        flash("Error revoking key. Check server logs for details.", "error")
    return redirect(url_for("api.api_keys"))


@bp.route("/settings/api-keys/delete/<int:key_id>", methods=["POST"])
@login_required
def api_keys_delete(key_id):
    if current_user.role not in ("superadmin", "admin"):
        flash(refusal_sentence("Admin"), "error")
        return redirect(url_for("dashboard.dashboard"))
    try:
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SELECT name, created_by FROM api_keys WHERE id=%s", (key_id,))
            row = cur.fetchone()
            # Same ownership rule and same-message-either-way
            # reasoning as api_keys_revoke() above.
            if not row or (not current_user.is_superadmin and row["created_by"] != current_user.id):
                flash("API key not found.", "error")
                return redirect(url_for("api.api_keys"))
            cur.execute("DELETE FROM api_keys WHERE id=%s", (key_id,))
            db.commit()
            audit("API_KEY_DELETE", "api_keys", f"Key '{row['name']}' deleted")
            flash(f"API key '{row['name']}' deleted.", "success")
    except Exception as e:
        logger.error(f"Error deleting API key {key_id}: {e}")
        flash("Error deleting key. Check server logs for details.", "error")
    return redirect(url_for("api.api_keys"))


@bp.route("/settings/api-docs")
@login_required
def api_docs():
    keys = []
    # v5.10.4 — the "pre-fill from your keys" list showed every active
    # key's name and prefix to any logged-in user, including viewers, even
    # though /settings/api-keys itself is admin-only. Viewers get the
    # empty-state ("create one") the template already renders.
    if current_user.is_admin_or_above:
        try:
            with jen_db() as db, db.cursor() as cur:
                # Same ownership predicate as the API Keys page: a plain admin
                # sees only the keys they created, a superadmin sees all. One
                # fixed statement (the flag picks the branch), no string building.
                cur.execute(
                    "SELECT id, name, key_prefix FROM api_keys WHERE active=1 AND (%s OR created_by=%s) "
                    "ORDER BY created_at DESC LIMIT 10",
                    (bool(current_user.is_superadmin), current_user.id),
                )
                keys = cur.fetchall()
        except Exception:
            pass
    return render_template("api_docs.html", keys=keys, base_url=request.host_url.rstrip("/"))

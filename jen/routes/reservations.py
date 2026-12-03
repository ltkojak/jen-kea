"""
jen/routes/reservations.py
───────────────────────────
Reservation management routes including bulk operations.
"""

import csv
import io
import ipaddress
import logging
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
    url_for,
)
from flask_login import current_user, login_required

import jen.models.db as __db
import jen.models.user as __user
import jen.services.auth as __auth
import jen.services.client_subject as __client_subject
import jen.services.events as __events
import jen.services.fingerprint as __fp
import jen.services.kea as __kea
import jen.services.kea6 as __kea6
import jen.services.kea_config_view as __view
import jen.services.kea_store as __store
import jen.services.pools as __pools
import jen.services.reservation_notes as __notes
import jen.services.view_prefs as __view_prefs
from jen import extensions
from jen.services.access import accessible_subnet6_map, assert_subnet6_access
from jen.services.access import admin_required as _admin_required
from jen.services.csv_safe import safe_row as _safe_row
from jen.services.forms import flash_field
from jen.services.reltime import plural as _plural
from jen.services.text import is_whole

logger = logging.getLogger(__name__)
bp = Blueprint("reservations", __name__)


@bp.before_request
def _reservations_need_their_store():
    """(Q266, BO5) Every route of this blueprint IS Kea's database reservations. On an install that does not read them (no Kea database, or
    `[kea_db] reservations = no`) each one answers the store's sentence before it does anything: a page for a GET, the sentence as JSON with
    503 for a request that asked for JSON, a flash and the same page for a POST. 7.3.0-beta.1 let each route fail in its own way, with "check
    the logs". A person who is not signed in is not answered here: `login_required` sends them to the sign-in page first."""
    if not current_user.is_authenticated:
        return None
    ok, sentence = __store.available(__store.HOSTS)
    if ok:
        return None
    if request.endpoint == "reservations.next_free":
        return jsonify({"ip": None, "message": sentence}), 503
    if request.method != "GET":
        flash(sentence, "error")
        return redirect(url_for("reservations.reservations"))
    return render_template("store_unavailable.html", what="Reservations", sentence=sentence)


def _JEN_VERSION():
    from jen import JEN_VERSION

    return JEN_VERSION


def _dns_and_notes(kea_cur, jen_db, rows):
    """`({host_id: dhcp4_options row}, {key: note})` for `rows` of Kea's `hosts` table, one query each (v5.69.0-beta.3, Q172): the DNS override
    (option 6, Kea's own table - the first row of a host stands) and the note (Jen's own; (Q267) held by the reservation's key). Each row is
    given its `key` (None for a row that has none). Empty dicts for no rows."""
    dns_by_host: dict = {}
    for row in rows:
        row["key"] = __notes.key_of_row(row)
    host_ids = [row["host_id"] for row in rows]
    if not host_ids:
        return dns_by_host, {}
    marks = ",".join(["%s"] * len(host_ids))
    kea_cur.reservations_dns_and_notes_by_host_1(marks=marks, host_ids=host_ids)
    for d in kea_cur.fetchall():
        dns_by_host.setdefault(d["host_id"], d)
    return dns_by_host, __notes.by_keys(jen_db, [row["key"] for row in rows])


def _mac_of(row) -> str:
    """The first six bytes of a reservation's identifier, written as a hardware address: what the list has always shown in its MAC column."""
    return ":".join(row["mac_hex"][i : i + 2] for i in range(0, 12, 2)) if row["mac_hex"] else ""


def _host_of_key(cur, res_key):
    """(Q267) The row of Kea's `hosts` table that `res_key` names, with its `key`, or None: text that is not a key, a key of no reservation.
    Whether the caller may see its subnet is the caller's own question, asked right after."""
    try:
        subnet_id, id_type, identifier = __store.parse_reservation_key(res_key)
    except ValueError:
        return None
    cur.reservation_by_key(
        subnet_id=subnet_id, id_type=__store.IDENTIFIER_TYPES.index(id_type), identifier_hex=identifier
    )
    host = cur.fetchone()
    if host:
        host["key"] = res_key
    return host


def _key_of_host_id(host_id):
    """(Q267) The key of the reservation that has this row id in Kea's database, or None: what a URL from before 7.3.0-beta.3 is answered with."""
    with __store.statements() as db, db.cursor() as cur:
        cur.reservation_keys_of_hosts(marks="%s", host_ids=[host_id])
        row = cur.fetchone()
    return __notes.key_of_row(row) if row else None


def _kea_identifier(res_key, capitals: bool = True) -> tuple:
    """`(identifier type, identifier)` as Kea's host commands take them, from a key. A hardware address is written with colons, as Jen has
    always sent it (in capitals from the single routes, as the database's HEX gives them, and in small letters from the bulk delete); every
    other type as plain hex."""
    _subnet_id, id_type, identifier = __store.parse_reservation_key(res_key)
    if id_type == "hw-address":
        colons = ":".join(identifier[i : i + 2] for i in range(0, len(identifier), 2))
        return id_type, colons.upper() if capitals else colons
    return id_type, identifier


def _event_mac(res_key) -> str:
    """The hardware address an event and an audit row carry: the reservation's own when it is one by hardware address, "" for any other type
    (a circuit id or a DUID cut to six bytes is the address of no client)."""
    id_type, identifier = _kea_identifier(res_key)
    return identifier if id_type == "hw-address" else ""


OLD_PAGE = "This page is from before the upgrade. Reload it and select again."


@bp.route("/reservations")
@login_required
def reservations():
    view_mode = request.args.get("view", "v4")
    # v5.69.0-beta.2 (Q171): IPv6 is off until the superadmin turns it on, and a `[subnets6]` section in the config does not turn it on - the view falls back to the v4 page
    if view_mode == "v6" and __kea6.is_ipv6_enabled():
        return _reservations_v6()

    subnet_filter = request.args.get("subnet", "all")
    search = __auth.sanitize_search(request.args.get("search", "").strip())
    status_filter = request.args.get("status", "all")
    if status_filter not in ("all", "active", "inactive"):
        status_filter = "all"
    sort = request.args.get("sort", "ip")
    direction = request.args.get("dir", "asc")
    if direction not in ("asc", "desc"):
        direction = "asc"
    sort_map = {
        "ip": "h.ipv4_address",
        "hostname": "COALESCE(h.hostname, '')",  # (Q205 AU10)
        "mac": "h.dhcp_identifier",
        "subnet": "h.dhcp4_subnet_id",
    }
    # Q210 (AZ6 a): the EFFECTIVE sort reaches the template, so ?sort=bogus (or an empty or mistyped one) marks the default column the rows are really ordered by
    sort = sort if sort in sort_map else "ip"
    sort_col = sort_map[sort]
    # Pagination — default is "all". User can opt-in via per_page param, and the choice is remembered per browser (Q206, AV5: view_prefs, the `jen_view` cookie).
    per_page_param, remembered = __view_prefs.resolve("reservations", request.args, request.cookies)
    try:
        per_page = int(per_page_param) if per_page_param != "all" else None
    except ValueError:
        per_page = None
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    if per_page is None:
        page = 1
    hosts = []
    total = 0
    accessible_subnet_map = current_user.filter_subnet_map(extensions.SUBNET_MAP)
    __notes.ensure()
    try:
        with __store.statements() as kdb, __db.jen_db() as jdb, kdb.cursor() as cur:
            where = ["h.dhcp4_subnet_id > 0"]
            params = []
            if subnet_filter != "all":
                try:
                    sid = int(subnet_filter)
                    # v5.1.12 — this branch used to skip straight to
                    # can_access_subnet() without first checking the
                    # id is a subnet Jen actually knows about. A
                    # superadmin's can_access_subnet() is always
                    # True, so any integer at all — including a
                    # stale/mistyped id left over from a config
                    # change — passed straight through as a real
                    # filter and silently returned whatever
                    # currently holds that dhcp4_subnet_id, with no
                    # indication the requested subnet doesn't exist.
                    # leases.py already guarded this; bringing
                    # reservations/devices in line with it.
                    if sid not in extensions.SUBNET_MAP:
                        subnet_filter = "all"
                    elif current_user.can_access_subnet(sid):
                        where.append("h.dhcp4_subnet_id=%s")
                        params.append(sid)
                    else:
                        subnet_filter = "all"
                except ValueError:
                    subnet_filter = "all"
            if subnet_filter == "all" and not current_user.all_subnets:
                from jen.services.access import add_subnet_restriction

                where, params = add_subnet_restriction(where, params, "h", "dhcp4_subnet_id")
            if search:
                where.append(
                    "(inet_ntoa(h.ipv4_address) LIKE %s OR h.hostname LIKE %s OR HEX(h.dhcp_identifier) LIKE %s)"
                )
                s = f"%{search}%"
                params += [s, s, s.replace(":", "")]
            # v5.1.3 — reservation active/inactive status, same
            # concept Windows DHCP shows: does the reserved IP
            # currently have a live, non-expired lease bound to
            # it? (Q265) The filter, the count, the page and the lease
            # of each row are the door's (`reservation_page_on`): it
            # runs this list's two statements where the leases are in
            # Kea's database, and reads the leases from Kea where they
            # are not.
            rows, total = __store.reservation_page_on(
                cur, where, params, status_filter, sort_col, direction, per_page, page
            )
            # v5.69.0-beta.3 (Q172): the note and the DNS override of every row of the page in ONE query each (they were two queries PER row)
            dns_by_host, notes_by_key = _dns_and_notes(cur, jdb, rows)
            for row in rows:
                mac = _mac_of(row)
                note = notes_by_key.get(row["key"])
                dns_row = dns_by_host.get(row["host_id"])
                # Active: the reserved IP currently has a live
                # lease (the JOIN above only matches CURRENT leases -
                # ACTIVE_LEASE4: state 0 and not expired - so a match here means "in use
                # right now"). Conflict: that live lease belongs
                # to a DIFFERENT MAC than the reservation itself
                # — the reservation exists but something else is
                # currently sitting on its address, worth
                # flagging distinctly from a plain inactive
                # reservation rather than showing it as simply
                # "active" (technically true, but misleading).
                is_active = row["lease_expire"] is not None
                lease_mac = (
                    ":".join(row["lease_mac_hex"][i : i + 2] for i in range(0, 12, 2))
                    if row.get("lease_mac_hex")
                    else ""
                )
                is_conflict = is_active and lease_mac and mac and lease_mac.lower() != mac.lower()
                hosts.append(
                    {
                        **row,
                        "mac": mac,
                        "notes": note or "",
                        "dom_id": __notes.dom_id(row["key"]) if row["key"] else f"reservation-{row['host_id']}",
                        "dns_override": dns_row["formatted_value"] if dns_row else "",
                        "subnet_name": extensions.SUBNET_MAP.get(row["subnet_id"], {}).get("name", ""),
                        "is_active": is_active,
                        "is_conflict": is_conflict,
                    }
                )
    except Exception as e:
        logger.error(f"Could not load reservations: {e}")
        flash("Could not load reservations. Check server logs for details.", "error")
    pages = max(1, (total + per_page - 1) // per_page) if per_page else 1
    stale_days = __user.get_stale_device_days()
    mac_list = [h["mac"] for h in hosts if h.get("mac")]
    device_info = __fp.get_device_info_map(mac_list)
    template_vars = {
        "hosts": hosts,
        "subnet_filter": subnet_filter,
        "search": search,
        "subnet_map": accessible_subnet_map,
        "page": page,
        "pages": pages,
        "total": total,
        "stale_days": stale_days,
        "sort": sort,
        "direction": direction,
        "device_info": device_info,
        "per_page": per_page_param,
        "status_filter": status_filter,
        "get_manufacturer_icon_url": __fp.get_manufacturer_icon_url,
        "device_type_display": __fp.DEVICE_TYPE_DISPLAY,
        "view_mode": "v4",
        "subnet6_map": accessible_subnet6_map(),
        # Q206 (AV4, AV6): the subnet's name is the filter's own, looked up in the caller's OWN map (view_prefs.subnet_filter_name)
        "subnet_filter_name": __view_prefs.subnet_filter_name(subnet_filter, accessible_subnet_map),
    }
    if request.headers.get("HX-Request") == "true" and request.headers.get("HX-History-Restore-Request") != "true":
        # v4.4.6 fix: previously hand-built just the <tr> rows HTML,
        # leaving the sort-link headers and pagination (rendered outside
        # the htmx swap target) stuck on stale subnet/search/per_page
        # values from the last full page load — same class of bug fixed
        # in leases.py. Rendering the whole results partial keeps
        # everything in sync with the live filter state.
        # Q206 (AV4): the summary line is part of that partial now, for the same reason.
        return __view_prefs.remember(
            make_response(render_template("_reservations_results.html", **template_vars), 200), request, remembered
        )
    return __view_prefs.remember(
        make_response(render_template("reservations.html", **template_vars)), request, remembered
    )


def _reservations_v6():
    """
    v5.0 Phase 2 — read-only IPv6 reservations view. Reuses
    jen.services.kea6.get_ipv6_reservations() directly, which already
    returns the real one-to-many shape (a host can carry both an IA_NA
    address reservation and an IA_PD prefix-delegation reservation at
    once) — this route just filters by subnet/search and renders it,
    same read-only pattern as the leases/devices/subnets v6 views.
    Write support (add/edit v6 reservations) is Phase 3.
    """
    visible6 = accessible_subnet6_map()
    if not visible6:
        flash("No IPv6 subnets are configured.", "error")
        return redirect(url_for("reservations.reservations"))

    search = __auth.sanitize_search(request.args.get("search", "").strip())
    subnet_filter = request.args.get("subnet", "all")
    subnet_id = None
    if subnet_filter != "all":
        try:
            subnet_id = int(subnet_filter)
        except ValueError:
            subnet_filter = "all"
        else:
            # v5.68.0-beta.8 (Q143) — forbidden or unknown: 404, never a fallback to the (formerly unfiltered) "all" view.
            assert_subnet6_access(subnet_id)

    hosts6 = []
    try:
        hosts6 = [h for h in __kea6.get_ipv6_reservations(subnet_id=subnet_id) if h["subnet_id"] in visible6]
        if search:
            s = search.lower()
            hosts6 = [
                h
                for h in hosts6
                if s in (h["hostname"] or "").lower()
                or s in (h["duid_hex"] or "").lower()
                or any(s in (r["address"] or "").lower() for r in h["reservations"])
            ]
        for h in hosts6:
            h["subnet_name"] = extensions.SUBNET6_MAP.get(h["subnet_id"], {}).get("name", "")
    except Exception as e:
        logger.error(f"Could not load IPv6 reservations: {e}")
        flash("Could not load IPv6 reservations. Check server logs for details.", "error")

    template_vars = {
        "hosts6": hosts6,
        "total": len(hosts6),
        "subnet_filter": subnet_filter,
        "search": search,
        "subnet6_map": visible6,
        "view_mode": "v6",
    }
    if request.headers.get("HX-Request") == "true" and request.headers.get("HX-History-Restore-Request") != "true":
        return render_template("_reservations6_results.html", **template_vars), 200
    return render_template("reservations.html", **template_vars)


def _resolve_add_reservation_subnet(accessible_map: dict, ip: str, mac: str) -> int | None:
    """Where the Add Reservation form preselects its subnet — first hit wins, and only ever a
    subnet the caller can access (ARCHITECTURE §2: an inaccessible subnet is never selected or
    named, even as a fallback): (1) `subnet_id`; (2) `subnet`, the alias some plugin links still
    carry; (3) the subnet whose CIDR contains the prefilled IP; (4) the MAC's current subnet
    (`client_subject.client_subnet_for_mac`). None means nothing resolved — the form opens on
    its placeholder option, never a silent default (v5.66.0-beta.8, Q110)."""
    for raw in (request.args.get("subnet_id", ""), request.args.get("subnet", "")):
        raw = raw.strip()
        if not raw:
            continue
        try:
            candidate = int(raw)
        except ValueError:
            continue
        if candidate in accessible_map:
            return candidate
    ip = (ip or "").strip()
    if ip:
        candidate = __client_subject.subnet_for_ip(ip)
        if candidate is not None and candidate in accessible_map:
            return candidate
    mac = (mac or "").strip()
    if mac:
        candidate = __client_subject.client_subnet_for_mac(mac)
        if candidate is not None and candidate in accessible_map:
            return candidate
    return None


def _address_outside_subnet(subnet_id: int, ip: str) -> tuple[bool, int | None]:
    """True (plus the real subnet `ip` belongs to, if any) when `ip` is not inside `subnet_id`'s
    own CIDR — checked here BEFORE ever calling Kea (v5.66.0-beta.8, Q110): Kea's host_cmds
    `reservation-add` refuses the identical mismatch itself (host_cmds.cc's
    validateHostForSubnet4 — "is not matching the IPv4 subnet prefix"), so catching it here first
    saves the round trip and gives a far more specific, actionable message than Kea's own text."""
    info = extensions.SUBNET_MAP.get(subnet_id)
    if not info:
        return False, None
    try:
        addr = ipaddress.IPv4Address(ip)
        cidr = ipaddress.IPv4Network(info["cidr"], strict=False)
    except (ValueError, KeyError):
        return False, None
    if addr in cidr:
        return False, None
    return True, __client_subject.subnet_for_ip(ip)


def _pools_by_subnet(subnet_map: dict) -> dict:
    """Q248 (help choosing an address): `{subnet id: ["first - last", ...]}`, the pools of each subnet in `subnet_map` - the caller's OWN map, so a subnet the
    account may not see has no entry - read from Kea's running configuration and merged the way every capacity number reads them (`pools.pool_ranges`). A subnet
    with no readable pool has no entry, and `{}` is the answer when Kea's configuration could not be read: the form then shows the subnet's range alone."""
    out = {}
    try:
        result = __kea.kea_command("config-get", server=__kea.get_active_kea_server())
        if result.get("result") != 0:
            return {}
        for s, _sn in __view.iter_subnet4((result.get("arguments") or {}).get("Dhcp4", {})):
            if s.get("id") not in subnet_map:
                continue
            ranges = __pools.pool_ranges(s.get("pools", []))
            if ranges:
                out[s["id"]] = [
                    f"{ipaddress.IPv4Address(first)} - {ipaddress.IPv4Address(last)}" for first, last in ranges
                ]
    except Exception as e:
        logger.warning(f"add reservation: the pools could not be read: {type(e).__name__}")
        return {}
    return out


# (Q258) "Use next free" on Add Reservation: why no address is suggested, one sentence each
NEXT_FREE_UNREAD = "Kea's configuration or its leases could not be read, so no address is suggested."
NEXT_FREE_NO_POOL = "Kea's configuration names no pool for this subnet, so no address is suggested."
NEXT_FREE_OUT_OF_POOL = (
    "This subnet keeps reservations outside its pools (reservations-out-of-pool), so no address is suggested."
)
NEXT_FREE_NONE = "Every address in this subnet's pools has a lease or a reservation."


def _reservations_out_of_pool(dhcp4_cfg, subnet, shared_network_name) -> bool:
    """Kea's `reservations-out-of-pool` for `subnet`: its own value, else its shared network's, else the global one, else off."""
    levels = [subnet]
    if shared_network_name is not None:
        levels += [sn for sn in dhcp4_cfg.get("shared-networks") or [] if sn.get("name") == shared_network_name]
    levels.append(dhcp4_cfg)
    for level in levels:
        if "reservations-out-of-pool" in level:
            return bool(level["reservations-out-of-pool"])
    return False


def _config_reserved_addresses(dhcp4_cfg) -> set:
    """(Q265, BO9) The addresses (numbers) that Kea's own configuration reserves: its global `reservations`, and every subnet's, in a shared network or
    not. Kea reads these beside its reservation database on every install, and Use next free offered one of them: it read the database only."""
    lists = [dhcp4_cfg.get("reservations")]
    lists += [subnet.get("reservations") for subnet, _shared in __view.iter_subnet4(dhcp4_cfg)]
    out = set()
    for found in lists:
        for reservation in found if isinstance(found, list) else ():
            if not isinstance(reservation, dict) or not reservation.get("ip-address"):
                continue  # a reservation of a hostname or of options alone names no address
            try:
                out.add(int(ipaddress.IPv4Address(str(reservation["ip-address"]))))
            except ValueError:
                continue  # not an IPv4 address: Kea would not have loaded it, and it takes no address of a pool
    return out


def _next_free_address(subnet_id):
    """(Q258) `(address, "")` for the lowest free address of `subnet_id`, or `(None, why)`. FREE is: inside a pool of the subnet in Kea's running configuration;
    not the subnet's own network or broadcast address; held by no lease that has not expired (whatever its state: a declined address is not offered either;
    (Q265) a lease that never expires holds its address); and the address of no reservation, of any identifier type, in any subnet, in Kea's database
    or (Q265) in Kea's own configuration. A subnet whose reservations Kea expects outside its pools gets no suggestion: Kea would not honor one inside.
    The caller has checked that the account may see the subnet."""
    result = __kea.kea_command("config-get", server=__kea.get_active_kea_server())
    if result.get("result") != 0:
        return None, NEXT_FREE_UNREAD
    dhcp4_cfg = (result.get("arguments") or {}).get("Dhcp4", {})
    found = [(s, sn) for s, sn in __view.iter_subnet4(dhcp4_cfg) if s.get("id") == subnet_id]
    if not found:
        return None, NEXT_FREE_NO_POOL
    subnet, shared_network_name = found[0]
    ranges = __pools.pool_ranges(subnet.get("pools", []))
    if not ranges:
        return None, NEXT_FREE_NO_POOL
    if _reservations_out_of_pool(dhcp4_cfg, subnet, shared_network_name):
        return None, NEXT_FREE_OUT_OF_POOL
    never = set()
    try:
        network = ipaddress.IPv4Network(str(subnet.get("subnet")), strict=False)
        if network.prefixlen < 31:
            never = {int(network.network_address), int(network.broadcast_address)}
    except ValueError:
        pass
    in_kea_config = _config_reserved_addresses(dhcp4_cfg)
    with __store.statements() as db, db.cursor() as cur:
        for first, last in ranges:
            # every subnet: the range is a pool of the one subnet this account was checked for
            leased = __store.leased_addresses_between(first, last, scope=__store.Scope.ALL)
            taken = {int(r["address"]) for r in leased}
            cur.reservations_next_free_address_1(first=first, last=last)
            taken |= {int(r["ipv4_address"]) for r in cur.fetchall()}
            taken |= never
            taken |= in_kea_config
            candidate = first
            while candidate <= last and candidate in taken:
                candidate += 1
            if candidate <= last:
                return str(ipaddress.IPv4Address(candidate)), ""
    return None, NEXT_FREE_NONE


@bp.route("/reservations/next-free")
@login_required
@_admin_required
def next_free():
    """(Q258) What the Add Reservation form's "Use next free" asks: `{"ip": "10.0.0.5", "message": ""}`, or `{"ip": null, "message": why}`. The subnet is one of the
    caller's OWN map, as the form's select is; any other id, and anything that is no id, is the same 404."""
    subnet_map = current_user.filter_subnet_map(extensions.SUBNET_MAP)
    raw = request.args.get("subnet_id", "").strip()
    if not is_whole(raw) or int(raw) not in subnet_map:
        return jsonify({"ip": None, "message": "Subnet not found."}), 404
    try:
        ip, why = _next_free_address(int(raw))
    except Exception as e:
        logger.warning(f"next free: could not be read: {type(e).__name__}")
        ip, why = None, NEXT_FREE_UNREAD
    return jsonify({"ip": ip, "message": why})


@bp.route("/reservations/add")
@login_required
@_admin_required
def add_reservation():
    ip = request.args.get("ip", "")
    mac = request.args.get("mac", "")
    subnet_map = current_user.filter_subnet_map(extensions.SUBNET_MAP)
    resolved = _resolve_add_reservation_subnet(subnet_map, ip, mac)
    prefill = {
        "ip": ip,
        "mac": mac,
        "hostname": request.args.get("hostname", ""),
        "notes": "",
        "dns_override": "",
        "subnet_id": resolved if resolved is not None else "",
    }
    return render_template(
        "add_reservation.html",
        subnet_map=subnet_map,
        prefill=prefill,
        # v5.66.0-beta.8 (Q110) — the nonce'd "follows the address" script needs to know each
        # accessible subnet's own CIDR client-side; only ever the caller's OWN map, never the
        # unfiltered one.
        subnet_cidrs={sid: info["cidr"] for sid, info in subnet_map.items()},
        subnet_pools=_pools_by_subnet(subnet_map),
    )


@bp.route("/reservations/add", methods=["POST"])
@login_required
@_admin_required
def add_reservation_post():
    ip = request.form.get("ip", "").strip()
    mac = request.form.get("mac", "").strip().lower()
    hostname = request.form.get("hostname", "").strip()[:253]
    notes = request.form.get("notes", "").strip()[:1000]
    dns_override = request.form.get("dns_override", "").strip()
    raw_subnet = request.form.get("subnet_id", "").strip()
    subnet_map = current_user.filter_subnet_map(extensions.SUBNET_MAP)

    # v5.66.0-beta.8 (Q110) — every failure path below re-renders the form with everything the
    # operator typed instead of a blank redirect; HTTP 400 in place of the old 302.
    def _refuse(*errors):
        # an error is a message, or (field, message) when it belongs to one input of the form (Q208, AX4)
        for e in errors:
            if isinstance(e, tuple):
                flash_field(*e)
            else:
                flash(e, "error")
        prefill = {
            "ip": ip,
            "mac": mac,
            "hostname": hostname,
            "notes": notes,
            "dns_override": dns_override,
            "subnet_id": raw_subnet,
        }
        return render_template(
            "add_reservation.html",
            subnet_map=subnet_map,
            prefill=prefill,
            subnet_cidrs={sid: info["cidr"] for sid, info in subnet_map.items()},
            subnet_pools=_pools_by_subnet(subnet_map),
        ), 400

    # No fallback to subnet 1 — an untouched or empty select is refused, never silently defaulted.
    if not raw_subnet:
        return _refuse(("subnet_id", "Choose a subnet."))
    try:
        subnet_id = int(raw_subnet)
    except ValueError:
        return _refuse(("subnet_id", "Invalid subnet."))
    if subnet_id not in subnet_map:
        return _refuse(("subnet_id", "Subnet not found."))

    errors = []
    if not __auth.valid_ip(ip):
        errors.append(("ip", f"Invalid IP: {ip}"))
    if not __auth.valid_mac(mac):
        errors.append(("mac", f"Invalid MAC: {mac}"))
    if hostname and not __auth.valid_hostname(hostname):
        errors.append(("hostname", f"Invalid hostname: {hostname}"))
    if dns_override and not __auth.valid_dns(dns_override):
        errors.append(("dns_override", f"Invalid DNS: {dns_override}"))
    if not errors:
        # v5.66.0-beta.8 (Q110) — verified against Kea's own host_cmds source
        # (validateHostForSubnet4): reservation-add refuses an ip-address outside the named
        # subnet-id's own range, every time subnet-id isn't 0. Catching it here first is a local
        # check, not a round trip, and names the subnet the address actually belongs to.
        outside, actual_subnet_id = _address_outside_subnet(subnet_id, ip)
        if outside:
            info = extensions.SUBNET_MAP[subnet_id]
            msg = f"{ip} is not inside {info['name']} ({info['cidr']})"
            if actual_subnet_id is not None and current_user.can_access_subnet(actual_subnet_id):
                actual_info = extensions.SUBNET_MAP[actual_subnet_id]
                msg += f" — it belongs to {actual_info['name']} ({actual_info['cidr']})"
            errors.append(("ip", msg))
    if errors:
        return _refuse(*errors)

    res = {"subnet-id": subnet_id, "hw-address": mac, "ip-address": ip, "hostname": hostname}
    if dns_override:
        res["option-data"] = [{"name": "domain-name-servers", "data": dns_override}]
    result = __kea.kea_command("reservation-add", arguments={"reservation": res})
    if result.get("result") == 0:
        if notes:
            try:
                __notes.ensure()
                # (Q267) the note is held by the key, which is known from what was just added; the row id is kept beside it while Kea's database gives one
                with __store.statements() as db, db.cursor() as cur:
                    cur.reservations_add_reservation_post_1(ip=ip)
                    row = cur.fetchone()
                with __db.jen_db() as jdb:
                    __notes.save(
                        jdb,
                        __store.reservation_key(subnet_id, "hw-address", mac),
                        notes,
                        host_id=row["host_id"] if row else None,
                    )
                    jdb.commit()
            except Exception:
                pass
        flash(f"Reservation added: {ip} → {mac}", "success")
        __user.audit("ADD_RESERVATION", ip, f"MAC={mac} hostname={hostname}")
        __events.emit("reservation.added", mac=mac, ip=ip, subnet_id=subnet_id, hostname=hostname or None)
        return redirect(url_for("reservations.reservations"))
    else:
        return _refuse(f"Kea error: {result.get('text', 'Unknown error')}")


def _old_url(host_id, endpoint, code):
    """(Q267) A URL that names a reservation by its row id in Kea's database, as every such URL did before 7.3.0-beta.3: answered with a
    redirect to the same page by the reservation's key (307 for a POST, so the browser sends the same form again). A row id of no
    reservation, and one in a subnet the caller may not see, get the answer they always got."""
    try:
        with __store.statements() as db, db.cursor() as cur:
            cur.reservations_delete_reservation_1(host_id=host_id)
            host = cur.fetchone()
        key = _key_of_host_id(host_id) if host and current_user.can_access_subnet(host["subnet_id"]) else None
    except Exception as e:
        logger.error(f"Error looking for reservation {host_id}: {e}")
        key = None
    if not key:
        if request.headers.get("HX-Request") == "true" and request.method == "POST":
            return (
                '<tr><td colspan="7" style="color:var(--danger);padding:8px;">Reservation not found.</td></tr>',
                404,
            )
        flash("Reservation not found.", "error")
        return redirect(url_for("reservations.reservations"))
    return redirect(url_for(endpoint, res_key=key), code=code)


@bp.route("/reservations/edit/<int:host_id>")
@login_required
@_admin_required
def edit_reservation_by_host_id(host_id):
    return _old_url(host_id, "reservations.edit_reservation", 302)


@bp.route("/reservations/edit/<int:host_id>", methods=["POST"])
@login_required
@_admin_required
def edit_reservation_post_by_host_id(host_id):
    return _old_url(host_id, "reservations.edit_reservation_post", 307)


@bp.route("/reservations/delete/<int:host_id>", methods=["POST"])
@login_required
@_admin_required
def delete_reservation_by_host_id(host_id):
    return _old_url(host_id, "reservations.delete_reservation", 307)


@bp.route("/reservations/edit/<res_key>")
@login_required
@_admin_required
def edit_reservation(res_key):
    __notes.ensure()
    try:
        with __store.statements() as db, __db.jen_db() as jdb, db.cursor() as cur:
            host = _host_of_key(cur, res_key)
            # v5.69.0-beta.2 (Q171): a reservation in a subnet the caller may not see is answered exactly as one that does not exist
            if not host or not current_user.can_access_subnet(host["subnet_id"]):
                flash("Reservation not found.", "error")
                return redirect(url_for("reservations.reservations"))
            host_id = host["host_id"]
            mac = _mac_of(host)
            cur.reservations_edit_reservation_1(host_id=host_id)
            dns_row = cur.fetchone()
            host["mac"] = mac
            host["dns_override"] = dns_row["formatted_value"] if dns_row else ""
            host["notes"] = __notes.of(jdb, res_key)
    except Exception as e:
        logger.error(f"Error loading reservation {res_key} for edit: {e}")
        flash("Error loading reservation. Check server logs for details.", "error")
        return redirect(url_for("reservations.reservations"))
    return render_template(
        "edit_reservation.html", host=host, subnet_map=current_user.filter_subnet_map(extensions.SUBNET_MAP)
    )


# What a reservation carries beyond its address, hostname and DNS option, that an edit (Kea's delete + add) must not drop (the second pass, Q172, finding 3).
_KEPT_RESERVATION_KEYS = ("client-classes", "boot-file-name", "next-server", "server-hostname", "user-context")


def _is_dns_option(option):
    return isinstance(option, dict) and (option.get("name") == "domain-name-servers" or option.get("code") == 6)


def _capture_reservation(host, id_type, identifier):
    """The settings of a reservation Kea holds that the edit form does not show - client classes, boot file, next server, user context and every option other than the DNS
    servers - read back with `reservation-get` BEFORE the delete, so the new reservation and a restored original both carry them. {} when Kea does not answer (the edit then
    carries the address, the hostname and the DNS option only, as it always did)."""
    import copy

    try:
        got = __kea.kea_command(
            "reservation-get",
            arguments={"subnet-id": host["subnet_id"], "identifier-type": id_type, "identifier": identifier},
        )
    except Exception:
        return {}
    args = got.get("arguments") if isinstance(got, dict) and got.get("result") == 0 else None
    if not isinstance(args, dict) or args.get("ip-address") != host["ip"]:
        return {}
    kept = {k: copy.deepcopy(args[k]) for k in _KEPT_RESERVATION_KEYS if args.get(k) not in (None, "", [], {})}
    options = [copy.deepcopy(o) for o in args.get("option-data") or [] if isinstance(o, dict) and not _is_dns_option(o)]
    if options:
        kept["option-data"] = options
    return kept


def _host_present(host_id):
    """True / False / None (could not tell): is the `hosts` row still there? A FRESH read - Kea writes over its own connection, and this is asked
    from inside the edit's own block. (Q265) `fresh=True` says so: a thread holds one connection, so the second one this used to open is gone."""
    try:
        with __store.statements(fresh=True) as kdb, kdb.cursor() as kcur:
            kcur.reservations_host_present_1(host_id=host_id)
            return kcur.fetchone() is not None
    except Exception as e:
        logger.error(f"Could not look for reservation {host_id}: {e}")
        return None


def _reservation_present(subnet_id, ip):
    """True / False / None: is there a reservation of this address in this subnet NOW (any host_id)? A fresh read, as `_host_present`."""
    try:
        with __store.statements(fresh=True) as kdb, kdb.cursor() as kcur:
            kcur.reservations_reservation_present_1(subnet_id=subnet_id, ip=ip)
            return kcur.fetchone() is not None
    except Exception as e:
        logger.error(f"Could not look for the reservation of {ip}: {e}")
        return None


def _with_options(base, dns):
    """`base` (what was captured, without its DNS option) plus one DNS option when there is one."""
    out = dict(base)
    options = list(out.get("option-data") or [])
    if dns:
        options.append({"name": "domain-name-servers", "data": dns})
    if options:
        out["option-data"] = options
    else:
        out.pop("option-data", None)
    return out


@bp.route("/reservations/edit/<res_key>", methods=["POST"])
@login_required
@_admin_required
def edit_reservation_post(res_key):
    hostname = request.form.get("hostname", "").strip()[:253]
    notes = request.form.get("notes", "").strip()[:1000]
    dns_override = request.form.get("dns_override", "").strip()
    __notes.ensure()
    try:
        with __store.statements() as db, db.cursor() as cur:
            host = _host_of_key(cur, res_key)
            # v5.69.0-beta.2 (Q171): a reservation in a subnet the caller may not see is answered exactly as one that does not exist
            if not host or not current_user.can_access_subnet(host["subnet_id"]):
                flash("Reservation not found.", "error")
                return redirect(url_for("reservations.reservations"))
            host_id = host["host_id"]
            # (Q267) Kea is told which reservation by the key's own type and identifier. Until 7.3.0-beta.3 every reservation was sent as one
            # by hardware address with the first six bytes of its identifier, so an edit of one by client id or DUID rebuilt it as another reservation.
            id_type, identifier = _kea_identifier(res_key)
            mac = _event_mac(res_key)
            # v5.69.0-beta.3 (Q172): the edit is Kea's delete and add, so a value Kea will refuse must be refused HERE, before the delete - with the validators the add
            # route uses. A refusal after the delete left the reservation gone: the client lost its address on the strength of a typo.
            cur.reservations_edit_reservation_post_2(host_id=host_id)
            original_dns = cur.fetchone()
            original_dns_value = (original_dns["formatted_value"] if original_dns else "") or ""
            # only a value the person CHANGED is held to the add route's rules: a reservation that came from Kea's own file (a hostname with an underscore) must stay editable
            invalid = []
            if hostname and hostname != (host["hostname"] or "") and not __auth.valid_hostname(hostname):
                invalid.append(f"Invalid hostname: {hostname}")
            if dns_override and dns_override != original_dns_value and not __auth.valid_dns(dns_override):
                invalid.append(f"Invalid DNS: {dns_override}")
            if invalid:
                for message in invalid:
                    flash(message, "error")
                return redirect(url_for("reservations.edit_reservation", res_key=res_key))
            # what the reservation is NOW, captured before the delete, so a failed add can put exactly this back - and what the form does not show (classes, boot file,
            # options) travels with it, in the edit and in the restore alike
            carried = _capture_reservation(host, id_type, identifier)
            original = _with_options(
                {
                    "subnet-id": host["subnet_id"],
                    id_type: identifier,
                    "ip-address": host["ip"],
                    "hostname": host["hostname"] or "",
                    **carried,
                },
                original_dns_value,
            )
            deleted = __kea.kea_command(
                "reservation-del",
                arguments={"subnet-id": host["subnet_id"], "identifier-type": id_type, "identifier": identifier},
            )
            if deleted.get("result") != 0:
                # A refusal and a lost reply look the same here (`kea_command` turns a timeout or a 5xx into result 1), and a reply that never came may have been APPLIED:
                # ask the database whether the row is still there before deciding that nothing happened.
                still_there = _host_present(host_id)
                if still_there is not False:
                    if still_there is None:
                        flash(
                            f"Kea error: {deleted.get('text')} - Jen could not tell whether the reservation for {host['ip']} was removed. Check the reservations list.",
                            "error",
                        )
                    else:
                        flash(f"Kea error: {deleted.get('text')} - the reservation was not changed.", "error")
                    return redirect(url_for("reservations.edit_reservation", res_key=res_key))
                logger.warning(
                    f"reservation-del for {host['ip']} answered an error but the reservation is gone: the reply was lost"
                )
            res = _with_options(
                {
                    "subnet-id": host["subnet_id"],
                    id_type: identifier,
                    "ip-address": host["ip"],
                    "hostname": hostname,
                    **carried,
                },
                dns_override,
            )
            result = __kea.kea_command("reservation-add", arguments={"reservation": res})
            if result.get("result") != 0 and _reservation_present(host["subnet_id"], host["ip"]):
                # the add was applied and its reply was lost: the edited reservation exists, and putting the original "back" would only fail as a duplicate
                logger.warning(
                    f"reservation-add for {host['ip']} answered an error but the reservation exists: the reply was lost"
                )
                result = {"result": 0}
            if result.get("result") != 0:
                # the delete went through and the add did not: put the ORIGINAL back, and say which of the two states the client is in
                restored = __kea.kea_command("reservation-add", arguments={"reservation": original})
                if restored.get("result") != 0 and _reservation_present(host["subnet_id"], host["ip"]):
                    restored = {"result": 0}
                if restored.get("result") == 0:
                    # (Q267) the note stays where it is: it is held by the key, and the reservation put back has the key it had
                    flash(
                        f"Kea error: {result.get('text')} - the reservation for {host['ip']} was put back with its address, hostname and options.",
                        "error",
                    )
                else:
                    logger.error(
                        f"Reservation {host['ip']} / {identifier} was deleted by an edit and could not be put back"
                    )
                    flash(
                        f"Kea error: {result.get('text')} - and the reservation for {host['ip']} could NOT be put back "
                        f"({restored.get('text')}). It no longer exists: add {host['ip']} for {identifier} again by hand.",
                        "error",
                    )
                return redirect(url_for("reservations.edit_reservation", res_key=res_key))
        # Kea's reservation-del + reservation-add gives the row a new hosts.host_id (an AUTO_INCREMENT key). (Q267) The note no longer
        # follows it: it is held by the reservation's key, which an edit does not change. The new row id is still kept beside the note while
        # Kea's database gives one; Kea wrote it over its own connection, so it is read on a FRESH one (the one above still sees the row
        # it read before Kea's write, under REPEATABLE READ).
        with __store.statements(fresh=True) as db2, db2.cursor() as cur2:
            cur2.reservations_edit_reservation_post_1(host=host)
            new_host_row = cur2.fetchone()
        with __db.jen_db() as jdb:
            __notes.save(jdb, res_key, notes, host_id=new_host_row["host_id"] if new_host_row else None)
            jdb.commit()
        flash("Reservation updated.", "success")
        __user.audit("EDIT_RESERVATION", host["ip"], f"hostname={hostname}")
        __events.emit(
            "reservation.changed", mac=mac, ip=host["ip"], subnet_id=host["subnet_id"], hostname=hostname or None
        )
    except Exception as e:
        logger.error(f"Error editing reservation {res_key}: {e}")
        flash("Error saving reservation. Check server logs for details.", "error")
    return redirect(url_for("reservations.reservations"))


@bp.route("/reservations/delete/<res_key>", methods=["POST"])
@login_required
@_admin_required
def delete_reservation(res_key):
    is_htmx = request.headers.get("HX-Request") == "true"
    row_id = "reservation-unknown"
    try:
        with __store.statements() as db, db.cursor() as cur:
            host = _host_of_key(cur, res_key)
            # v5.69.0-beta.2 (Q171): hidden and nonexistent are ONE answer (the same sentence, the same status, the same redirect)
            if not host or not current_user.can_access_subnet(host["subnet_id"]):
                if is_htmx:
                    return (
                        '<tr><td colspan="7" style="color:var(--danger);padding:8px;">Reservation not found.</td></tr>',
                        404,
                    )
                flash("Reservation not found.", "error")
                return redirect(url_for("reservations.reservations"))
            row_id = __notes.dom_id(res_key)
            # (Q267) by the key's own type and identifier: a reservation by client id or DUID was sent as one by hardware address, and Kea found none
            id_type, identifier = _kea_identifier(res_key)
            mac = _event_mac(res_key)
            result = __kea.kea_command(
                "reservation-del",
                arguments={"subnet-id": host["subnet_id"], "identifier-type": id_type, "identifier": identifier},
            )
            if result.get("result") == 0:
                with __db.jen_db() as jdb:
                    __notes.forget(jdb, res_key)
                    jdb.commit()
                __user.audit("DELETE_RESERVATION", host["ip"], f"MAC={mac}")
                __events.emit("reservation.deleted", mac=mac, ip=host["ip"], subnet_id=host["subnet_id"])
                if is_htmx:
                    # Return empty string — HTMX swaps row with nothing (removes it)
                    return "", 200
                flash(f"Reservation {host['ip']} deleted.", "success")
            else:
                if is_htmx:
                    return (
                        f'<tr id="{row_id}"><td colspan="7" style="color:var(--danger);padding:8px;">Kea error: {result.get("text")}</td></tr>',
                        422,
                    )
                flash(f"Kea error: {result.get('text')}", "error")
    except Exception as e:
        logger.error(f"Error deleting reservation {res_key}: {e}")
        if is_htmx:
            return (
                f'<tr id="{row_id}"><td colspan="7" style="color:var(--danger);padding:8px;">Error deleting reservation — check server logs.</td></tr>',
                500,
            )
        flash("Error deleting reservation. Check server logs for details.", "error")
    return redirect(url_for("reservations.reservations"))


# ── v6 write-side (Phase 3) ──────────────────────────────────────────────────


def _require_ipv6():
    """A v6 write answers 404 while IPv6 is off, whatever `[subnets6]` says (v5.69.0-beta.2, Q171): these routes edit Kea's dhcp6 reservations."""
    if not __kea6.is_ipv6_enabled():
        abort(404)


@bp.route("/reservations/add6")
@login_required
@_admin_required
def add_reservation6():
    """v5.0 Phase 3 — add a v6 host reservation form. Superadmin/admin
    only, same gating as the v4 add flow."""
    _require_ipv6()
    subnet6_map = accessible_subnet6_map()
    if not subnet6_map:
        flash("No IPv6 subnets are configured.", "error")
        return redirect(url_for("reservations.reservations"))
    prefill = {
        "duid": request.args.get("duid", ""),
        "hostname": request.args.get("hostname", ""),
        "address": "",
        "prefix": "",
        "prefix_len": "",
        # v5.66.0-beta.8 (Q110) — no first-option default here either: an unresolved subnet_id
        # opens the form on its placeholder option, the same as the v4 form.
        "subnet_id": request.args.get("subnet_id", ""),
    }
    return render_template("add_reservation6.html", subnet6_map=subnet6_map, prefill=prefill)


@bp.route("/reservations/add6", methods=["POST"])
@login_required
@_admin_required
def add_reservation6_post():
    """
    v5.0 Phase 3 — write a v6 host reservation via Kea's reservation-add
    command (host_cmds hook — already required/loaded for the v4 flow
    this mirrors). Accepts an address (IA_NA), a delegated prefix
    (IA_PD), or both on the same DUID at once — the genuine one-to-many
    shape the read side already represents, not retrofitted here.
    """
    _require_ipv6()
    duid = request.form.get("duid", "").strip()
    hostname = request.form.get("hostname", "").strip()[:253]
    address = request.form.get("address", "").strip()
    prefix = request.form.get("prefix", "").strip()
    prefix_len_raw = request.form.get("prefix_len", "").strip()
    raw_subnet = request.form.get("subnet_id", "").strip()
    subnet6_map = accessible_subnet6_map()

    # v5.66.0-beta.8 (Q110) — every failure path re-renders with everything typed instead of a
    # blank redirect; HTTP 400 in place of the old 302 (the same treatment the v4 form got).
    def _refuse(*errors):
        for e in errors:
            flash(e, "error")
        prefill = {
            "duid": duid,
            "hostname": hostname,
            "address": address,
            "prefix": prefix,
            "prefix_len": prefix_len_raw,
            "subnet_id": raw_subnet,
        }
        return render_template("add_reservation6.html", subnet6_map=subnet6_map, prefill=prefill), 400

    if not raw_subnet:
        return _refuse("Choose a subnet.")
    try:
        subnet_id = int(raw_subnet)
    except ValueError:
        return _refuse("Invalid subnet.")
    # v5.66.0-beta.8 (Q110) — checked against the CALLER's accessible map now, not the whole
    # SUBNET6_MAP: the old check only verified the subnet existed, never that a subnet-restricted
    # admin could actually see it (ARCHITECTURE §2 — found on the way, same shape as the v4 bug).
    if subnet_id not in subnet6_map:
        return _refuse("Subnet not found.")

    errors = []
    try:
        duid_norm = __kea6.normalize_duid(duid)
    except ValueError as e:
        duid_norm = None
        errors.append(str(e))
    if hostname and not __auth.valid_hostname(hostname):
        errors.append(f"Invalid hostname: {hostname}")
    if not address and not prefix:
        errors.append("Specify an address, a prefix, or both.")
    if address and not __auth.valid_ip(address):
        errors.append(f"Invalid address: {address}")
    prefix_len = None
    if prefix:
        if not __auth.valid_ip(prefix):
            errors.append(f"Invalid prefix: {prefix}")
        try:
            prefix_len = int(prefix_len_raw)
            if not (1 <= prefix_len <= 128):
                errors.append("Prefix length must be between 1 and 128.")
        except ValueError:
            errors.append("Prefix length is required when reserving a prefix.")
    if errors:
        return _refuse(*errors)

    result = __kea6.add_v6_reservation(
        subnet_id,
        duid_norm,
        hostname=hostname,
        addresses=[address] if address else None,
        prefix=prefix or None,
        prefix_len=prefix_len,
    )
    if result.get("result") == 0:
        flash(f"IPv6 reservation added for DUID {duid_norm}.", "success")
        __user.audit("ADD_RESERVATION6", duid_norm, f"subnet={subnet_id} hostname={hostname}")
        return redirect(url_for("reservations.reservations", view="v6"))
    else:
        return _refuse(f"Kea error: {result.get('text', 'Unknown error')}")


@bp.route("/reservations/delete6", methods=["POST"])
@login_required
@_admin_required
def delete_reservation6():
    """v5.0 Phase 3 — delete a v6 host reservation by subnet + DUID
    (posted as hidden fields from the reservations page, mirroring the
    v4 delete flow's host_id-in-URL pattern but keyed differently since
    v6 reservations don't have a single-column host_id shortcut exposed
    in the read layer today)."""
    _require_ipv6()
    duid = request.form.get("duid", "").strip()
    try:
        subnet_id = int(request.form.get("subnet_id", 0))
    except ValueError:
        flash("Invalid subnet.", "error")
        return redirect(url_for("reservations.reservations", view="v6"))
    # v5.68.0-beta.8 (Q143) — this only asked whether the subnet existed: a subnet-restricted admin could delete a reservation in a v6
    # subnet they cannot see. Hidden and unknown are the same 404.
    assert_subnet6_access(subnet_id)
    try:
        duid_norm = __kea6.normalize_duid(duid)
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("reservations.reservations", view="v6"))

    result = __kea6.delete_v6_reservation(subnet_id, duid_norm)
    if result.get("result") == 0:
        flash(f"IPv6 reservation deleted for DUID {duid_norm}.", "success")
        __user.audit("DELETE_RESERVATION6", duid_norm, f"subnet={subnet_id}")
    else:
        flash(f"Kea error: {result.get('text', 'Unknown error')}", "error")
    return redirect(url_for("reservations.reservations", view="v6"))


@bp.route("/reservations/export")
@login_required
def export_reservations():
    __notes.ensure()
    try:
        with __store.statements() as db, __db.jen_db() as jdb:
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["ip", "mac", "hostname", "subnet_id", "subnet_name", "dns_override", "notes"])
            with db.cursor() as cur:
                cur.reservations_export_reservations_1()
                visible = [r for r in cur.fetchall() if current_user.can_access_subnet(r["subnet_id"])]
                # v5.69.0-beta.3 (Q172): the DNS override and the note of every exported row in ONE query each (they were two queries PER row)
                dns_by_host, notes_by_key = _dns_and_notes(cur, jdb, visible)
                for row in visible:
                    mac = _mac_of(row)
                    dns_row = dns_by_host.get(row["host_id"])
                    dns = dns_row["formatted_value"] if dns_row else ""
                    note = notes_by_key.get(row["key"])
                    subnet_name = extensions.SUBNET_MAP.get(row["subnet_id"], {}).get("name", "")
                    # v5.30.0 (Q30, A3) — hostname/notes are operator- and
                    # device-supplied text; never let a cell open as a formula.
                    writer.writerow(
                        _safe_row(
                            [
                                row["ip"],
                                mac,
                                row["hostname"] or "",
                                row["subnet_id"],
                                subnet_name,
                                dns,
                                note or "",
                            ]
                        )
                    )
        output.seek(0)
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment;filename=reservations.csv"},
        )
    except Exception as e:
        logger.error(f"Error exporting reservations: {e}")
        flash("Export failed. Check server logs for details.", "error")
        return redirect(url_for("reservations.reservations"))


@bp.route("/reservations/import", methods=["POST"])
@login_required
@_admin_required
def import_reservations():
    dry_run = request.args.get("dry_run", "0") == "1"
    csv_file = request.files.get("csv_file")
    if not csv_file or not csv_file.filename:
        flash("No file selected.", "error")
        return redirect(url_for("reservations.reservations"))
    results = {"added": 0, "skipped": 0, "errors": [], "skips": []}
    try:
        stream = io.StringIO(csv_file.stream.read().decode("utf-8-sig"))
        reader = csv.DictReader(stream)
        # v5.69.0-beta.3 (Q172): the rows of the file that are already taken, so the dry run (which inserts nothing) and the real run answer the same way
        seen_ips: set = set()
        seen_macs: set = set()
        with __store.statements() as db:
            for row in reader:
                line = reader.line_num  # the file's own line, header included: the line a person finds the row on
                ip = (row.get("ip") or row.get("IP") or "").strip()
                mac_raw = (row.get("mac") or row.get("MAC") or "").strip()
                hostname = (row.get("hostname") or row.get("HOSTNAME") or "").strip()
                subnet_id = (row.get("subnet_id") or row.get("SUBNET_ID") or "").strip()
                if not ip or not mac_raw:
                    results["errors"].append(f"line {line}: missing IP or MAC")
                    continue
                # every value is checked before anything is written for the row, with the rules the add route holds a typed reservation to
                try:
                    ipaddress.IPv4Address(ip)
                except ValueError:
                    results["errors"].append(f"line {line}: not an IPv4 address")
                    continue
                mac_bytes = re.sub(r"[:\-.\s]", "", mac_raw).lower()
                if not re.fullmatch(r"[0-9a-f]{12}", mac_bytes):
                    results["errors"].append(f"line {line}: not a MAC address (12 hex digits)")
                    continue
                if hostname and not __auth.valid_hostname(hostname):
                    results["errors"].append(f"line {line}: not a valid hostname")
                    continue
                try:
                    subnet_id = int(subnet_id)
                except (ValueError, TypeError):
                    results["errors"].append(f"line {line}: invalid subnet_id")
                    continue
                if subnet_id not in extensions.SUBNET_MAP:
                    results["errors"].append(f"line {line}: unknown subnet_id {subnet_id}")
                    continue
                if not current_user.can_access_subnet(subnet_id):
                    results["errors"].append(f"line {line}: no access to subnet_id {subnet_id}")
                    continue
                outside, _actual = _address_outside_subnet(subnet_id, ip)
                if outside:
                    info = extensions.SUBNET_MAP[subnet_id]
                    results["errors"].append(f"line {line}: {ip} is not inside {info['name']} ({info['cidr']})")
                    continue
                with db.cursor() as cur:
                    # the duplicate check runs in the dry run too: a preview that says "would be added" for a row the real run skips is not a preview
                    cur.reservations_import_reservations_3(ip=ip, subnet_id=subnet_id)
                    ip_taken = bool(cur.fetchone()) or (ip, subnet_id) in seen_ips
                    cur.reservations_import_reservations_2(mac_bytes=mac_bytes, subnet_id=subnet_id)
                    mac_taken = bool(cur.fetchone()) or (mac_bytes, subnet_id) in seen_macs
                    if ip_taken or mac_taken:
                        results["skipped"] += 1
                        what = f"{ip} is" if ip_taken else f"{mac_raw} is"
                        results["skips"].append(f"line {line}: {what} already reserved in subnet {subnet_id} - skipped")
                        continue
                    if not dry_run:
                        cur.reservations_import_reservations_1(
                            mac_bytes=mac_bytes, subnet_id=subnet_id, ip=ip, hostname=hostname
                        )
                seen_ips.add((ip, subnet_id))
                seen_macs.add((mac_bytes, subnet_id))
                results["added"] += 1
            if not dry_run:
                db.commit()
        if dry_run:
            flash(
                f"Dry run: {results['added']} would be added, {results['skipped']} skipped. {_plural(len(results['errors']), 'error')}.",
                "info",
            )
        else:
            flash(
                f"Import complete: {results['added']} added, {results['skipped']} skipped. {_plural(len(results['errors']), 'error')}.",
                "success",
            )
            __user.audit("IMPORT_RESERVATIONS", "reservations", f"Added {results['added']} by {current_user.username}")
        for err in results["errors"][:10]:
            flash(err, "warning")
        if len(results["errors"]) > 10:
            flash(f"... and {_plural(len(results['errors']) - 10, 'more row')} with errors.", "warning")
        for skip in results["skips"][:10]:
            flash(skip, "info")
    except Exception as e:
        logger.error(f"Error importing reservations: {e}")
        flash("Import failed. Check server logs for details.", "error")
    return redirect(url_for("reservations.reservations"))


# ─────────────────────────────────────────
# Subnets
# ─────────────────────────────────────────


def _posted_keys():
    """(Q267) `(keys, answer)`: the reservation keys a bulk form posted, or the answer for a post that has none. A form drawn before
    7.3.0-beta.3 posts row ids (`host_ids[]`): it is told to reload, and nothing is done."""
    keys = request.form.getlist("res_keys[]")
    if keys:
        return keys, None
    flash(OLD_PAGE if request.form.getlist("host_ids[]") else "No reservations selected.", "error")
    return [], redirect(url_for("reservations.reservations"))


@bp.route("/reservations/bulk-delete", methods=["POST"])
@login_required
@_admin_required
def bulk_delete_reservations():
    res_keys, answer = _posted_keys()
    if answer is not None:
        return answer

    deleted = 0
    errors = 0
    __notes.ensure()
    try:
        with __store.statements() as db, __db.jen_db() as jdb:
            with db.cursor() as cur:
                for res_key in res_keys:
                    try:
                        host = _host_of_key(cur, res_key)
                        if host and not current_user.can_access_subnet(host["subnet_id"]):
                            errors += 1
                            continue
                        if host:
                            id_type, identifier = _kea_identifier(res_key, capitals=False)
                            result = __kea.kea_command(
                                "reservation-del",
                                arguments={
                                    "subnet-id": host["subnet_id"],
                                    "identifier-type": id_type,
                                    "identifier": identifier,
                                },
                            )
                            if result.get("result") == 0:
                                __notes.forget(jdb, res_key)
                                deleted += 1
                            else:
                                errors += 1
                    except Exception:
                        errors += 1
            jdb.commit()
    except Exception as e:
        logger.error(f"Bulk delete reservations error: {e}")
        flash("Bulk delete failed. Check server logs for details.", "error")
        return redirect(url_for("reservations.reservations"))

    flash(
        f"Deleted {_plural(deleted, 'reservation')}." + (f" {errors} failed." if errors else ""),
        "success" if errors == 0 else "warning",
    )
    __user.audit("BULK_DELETE_RESERVATIONS", "reservations", f"Deleted={deleted} Errors={errors}")
    return redirect(url_for("reservations.reservations"))


@bp.route("/reservations/bulk-export", methods=["POST"])
@login_required
def bulk_export_reservations():
    res_keys, answer = _posted_keys()
    if answer is not None:
        return answer
    __notes.ensure()
    try:
        with __store.statements() as db, __db.jen_db() as jdb:
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["ip", "mac", "hostname", "subnet_id", "subnet_name", "dns_override", "notes"])
            with db.cursor() as cur:
                for res_key in res_keys:
                    try:
                        row = _host_of_key(cur, res_key)
                        if row and not current_user.can_access_subnet(row["subnet_id"]):
                            continue
                        if row:
                            # the whole identifier with colons, as this export has always written it
                            mac = ":".join(row["mac_hex"][i : i + 2] for i in range(0, len(row["mac_hex"]), 2)).lower()
                            cur.reservations_bulk_export_reservations_1(host_id=row["host_id"])
                            dns_row = cur.fetchone()
                            dns = dns_row["formatted_value"] if dns_row and dns_row["formatted_value"] else ""
                            subnet_name = extensions.SUBNET_MAP.get(row["subnet_id"], {}).get("name", "")
                            writer.writerow(
                                _safe_row(
                                    [
                                        row["ip"],
                                        mac,
                                        row["hostname"] or "",
                                        row["subnet_id"],
                                        subnet_name,
                                        dns,
                                        __notes.of(jdb, res_key),
                                    ]
                                )
                            )
                    except Exception:
                        pass
        output.seek(0)
        __user.audit("BULK_EXPORT_RESERVATIONS", "reservations", f"Exported {len(res_keys)} selected")
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment;filename=reservations_selected.csv"},
        )
    except Exception as e:
        logger.error(f"Error exporting selected reservations: {e}")
        flash("Export failed. Check server logs for details.", "error")
        return redirect(url_for("reservations.reservations"))


# ─────────────────────────────────────────
# Subnet notes
# ─────────────────────────────────────────

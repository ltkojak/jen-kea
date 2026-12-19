"""
jen/routes/devices.py
──────────────────────
Device inventory routes.
"""

import logging
import os
from urllib.parse import quote

from flask import Blueprint, flash, jsonify, make_response, redirect, render_template, request, url_for
from flask_login import current_user, login_required

import jen.models.db as __db
import jen.models.user as __user
import jen.services.auth as __auth
import jen.services.device_duids as __duids
import jen.services.devices_v6 as __v6
import jen.services.fingerprint as __fp
import jen.services.kea6 as __kea6
import jen.services.setting_bounds as __bounds
import jen.services.view_prefs as __view_prefs
from jen import extensions
from jen.services import kea_store as __store
from jen.services.access import (
    accessible_subnet6_map,
    assert_subnet6_access,
    diagnostic_surface,
    scope6_for_user,
    sees_reservation_in,
)
from jen.services.access import admin_required as _admin_required
from jen.services.reltime import plural as _plural

logger = logging.getLogger(__name__)
bp = Blueprint("devices", __name__)


def _JEN_VERSION():
    from jen import JEN_VERSION

    return JEN_VERSION


@bp.route("/devices")
@login_required
@diagnostic_surface(subject="client")
def devices():
    view_mode = request.args.get("view", "v4")
    # v5.69.0-beta.2 (Q171): IPv6 is off until the superadmin turns it on, and a `[subnets6]` section in the config does not turn it on - the view falls back to the v4 page
    if view_mode == "v6" and __kea6.is_ipv6_enabled():
        return _devices_v6()

    # Pagination — default is "all". User can opt-in via per_page param, and the choice is remembered per browser (Q206, AV5: view_prefs, the `jen_view` cookie).
    per_page_param, remembered = __view_prefs.resolve("devices", request.args, request.cookies)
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
    search = __auth.sanitize_search(request.args.get("search", "").strip())
    show_stale = request.args.get("stale", "0") == "1"
    type_filter = request.args.get("type", "").strip()
    subnet_filter = request.args.get("subnet", "all")
    sort = request.args.get("sort", "last_seen")
    direction = request.args.get("dir", "desc")
    if direction not in ("asc", "desc"):
        direction = "desc"
    sort_map = {
        "mac": "d.mac",
        "device_name": "d.device_name",
        "owner": "d.owner",
        "last_ip": "d.last_ip",
        "hostname": "COALESCE(d.last_hostname, '')",  # (Q205 AU10)
        "subnet": "d.last_subnet_id",
        "first_seen": "d.first_seen",
        "last_seen": "d.last_seen",
    }
    # Q210 (AZ6 a): the EFFECTIVE sort reaches the template, so ?sort=bogus (or an empty or mistyped one) marks the default column the rows are really ordered by
    sort = sort if sort in sort_map else "last_seen"
    sort_col = sort_map[sort]
    stale_days = __user.get_stale_device_days()

    devices_list = []
    total = 0
    accessible_subnet_map = current_user.filter_subnet_map(extensions.SUBNET_MAP)
    try:
        with __db.jen_db() as db, __store.statements(beside_leases=True) as kdb, db.cursor() as cur:
            where = []
            params = []
            if search:
                where.append(
                    "(d.mac LIKE %s OR d.device_name LIKE %s OR d.owner LIKE %s OR d.last_ip LIKE %s OR d.last_hostname LIKE %s)"
                )
                s = f"%{search}%"
                params += [s, s, s, s, s]
            if show_stale:
                # (Q226, AL10) a parameter, never text in the statement (BOUND-001) - an `int` by construction, and still a parameter
                where.append("d.last_seen < DATE_SUB(NOW(), INTERVAL %s DAY)")
                params.append(stale_days)
            if type_filter:
                where.append("d.device_type=%s")
                params.append(type_filter)
            if subnet_filter != "all":
                try:
                    sid = int(subnet_filter)
                    # v5.1.12 — same fix as reservations.py: verify
                    # the id actually exists in SUBNET_MAP before
                    # trusting it, matching leases.py's existing
                    # guard, rather than filtering directly on a
                    # possibly stale/nonexistent id.
                    if sid not in extensions.SUBNET_MAP:
                        subnet_filter = "all"
                    elif current_user.can_access_subnet(sid):
                        where.append("d.last_subnet_id=%s")
                        params.append(sid)
                    else:
                        subnet_filter = "all"
                except ValueError:
                    subnet_filter = "all"
            if subnet_filter == "all" and not current_user.all_subnets:
                from jen.services.access import add_subnet_restriction

                where, params = add_subnet_restriction(where, params, "d", "last_subnet_id")
            where_str = " AND ".join(where) if where else "1=1"

            cur.execute(f"SELECT COUNT(*) as cnt FROM devices d WHERE {where_str}", params)
            total = cur.fetchone()["cnt"]
            if per_page:
                offset = (page - 1) * per_page
                limit_clause = f"LIMIT {per_page} OFFSET {offset}"
            else:
                limit_clause = ""
            cur.execute(
                f"""
                SELECT d.id, d.mac, d.device_name, d.owner, d.notes,
                       d.first_seen, d.last_seen, d.last_ip, d.last_hostname, d.last_subnet_id,
                       COALESCE(d.manufacturer_override, d.manufacturer) AS manufacturer,
                       COALESCE(d.device_type_override, d.device_type) AS device_type,
                       COALESCE(d.device_icon_override, d.device_icon) AS device_icon,
                       d.manufacturer_override IS NOT NULL AS is_manual,
                       d.device_type_override AS type_override_key,
                       d.device_icon_override AS icon_override_key,
                       DATEDIFF(NOW(), d.last_seen) as days_since_seen
                FROM devices d
                WHERE {where_str}
                ORDER BY {sort_col} {direction}
                {limit_clause}
            """,
                params,
            )
            rows = cur.fetchall()

            # v5.69.0-beta.3 (Q172): every row's reservations in ONE query (it was one per row), grouped by MAC in the order the per-row query returned them
            reservations_by_mac: dict = {}
            mac_hexes = sorted({row["mac"].replace(":", "").upper() for row in rows})
            if mac_hexes:
                marks = ",".join(["%s"] * len(mac_hexes))
                with kdb.cursor() as kcur:
                    kcur.devices_devices_1(marks=marks, mac_hexes=mac_hexes)
                    for h in kcur.fetchall():
                        reservations_by_mac.setdefault(h["mac_hex"].upper(), []).append(h)
            for row in rows:
                # A client that moved subnets can have a reservation in a
                # subnet this user cannot see: only a reservation in an
                # accessible subnet is shown (unrestricted users see all).
                # (Q250) and Kea's global ones (subnet 0): the one rule of the Leases list and the dashboard, `sees_reservation_in`.
                res = next(
                    (
                        h
                        for h in reservations_by_mac.get(row["mac"].replace(":", "").upper(), [])
                        if sees_reservation_in(current_user, h["subnet_id"])
                    ),
                    None,
                )
                row["has_reservation"] = bool(res)
                row["reservation_ip"] = res["ip"] if res else None
                row["subnet_name"] = (
                    extensions.SUBNET_MAP.get(row["last_subnet_id"], {}).get("name", "")
                    if row["last_subnet_id"]
                    else ""
                )
                row["is_stale"] = row["days_since_seen"] >= stale_days
                devices_list.append(row)
    except __store.SAID_WHY as e:
        # (Q266, BO5) the store said why: its own sentence, which carries no credential and no driver's text
        logger.error(f"Devices error: {e}")
        flash(e.sentence, "error")
    except Exception as e:
        logger.error(f"Devices error: {e}")
        flash("Could not load device inventory. Check server logs for details.", "error")

    # v5.45.0 (Q46) — join v6 leases onto this same list, one row per
    # thing rather than the separate ?view=v6 page's own disconnected
    # list: a lease6 with a REAL captured hwaddr (not Jen's own DUID
    # guess — see kea6.list_lease6()'s mac_source) joins onto the v4
    # device row with the matching MAC; a lease6 with no hwaddr can't be
    # safely attributed to a v4 device at all, so it becomes its own
    # "DUID only" row instead, appended at the bottom, never merged.
    # Access-filtered by the one v6 rule (access.accessible_subnet6_map, v5.68.0-beta.8 / Q143).
    v6_duid_only = []
    v6_by_mac = {}
    visible6 = accessible_subnet6_map()
    if __kea6.is_ipv6_enabled() and visible6:
        try:
            # (Q276) the read is of the caller's scope: a lease outside it is not returned, so the Python filters that judged the row's
            # subnet again are gone (the door's scope is the one check)
            # (Q278) ONE read of the current leases serves both halves (it was two, each of every lease), and a DUID linked to a device
            # (`device_duids`) is put on that device before the hardware address on the lease is looked at
            leases6 = __kea6.list_lease6(show_expired=False, scope=scope6_for_user())
            links = __v6.visible_links([lease["duid_hex"] for lease in leases6 if lease["duid_hex"]], _may_touch_device)
            v6_by_mac, v6_duid_only = __v6.correlate(leases6, links)
            offers = __v6.offers([dev["duid"] for dev in v6_duid_only], links, _may_touch_device)
            for dev in v6_duid_only:
                dev["subnet_name"] = visible6.get(dev["subnet_id"], {}).get("name", "")
                dev["offer"] = offers.get(dev["duid"])
        except Exception as e:
            logger.error(f"Could not load IPv6 device correlation: {e}")
            v6_by_mac, v6_duid_only = {}, []
    for row in devices_list:
        # (Q279, CH-2) a link names its MAC in lower case, as Jen writes every MAC: a device row stored in upper case is the same device
        row["v6_addresses"] = v6_by_mac.get((row["mac"] or "").lower(), [])

    pages = max(1, (total + per_page - 1) // per_page) if per_page else 1
    bundled_icons = (
        sorted([f.replace(".svg", "") for f in os.listdir(extensions.ICONS_BUNDLED_DIR) if f.endswith(".svg")])
        if os.path.exists(extensions.ICONS_BUNDLED_DIR)
        else []
    )
    custom_icons = (
        sorted([f.replace(".svg", "") for f in os.listdir(extensions.ICONS_CUSTOM_DIR) if f.endswith(".svg")])
        if os.path.exists(extensions.ICONS_CUSTOM_DIR)
        else []
    )
    template_vars = {
        "devices": devices_list,
        "page": page,
        "pages": pages,
        "total": total,
        "search": search,
        "show_stale": show_stale,
        "stale_days": stale_days,
        "subnet_map": accessible_subnet_map,
        "sort": sort,
        "direction": direction,
        "per_page": per_page_param,
        "type_filter": type_filter,
        "subnet_filter": subnet_filter,
        "device_type_display": __fp.DEVICE_TYPE_DISPLAY,
        "get_manufacturer_icon_url": __fp.get_manufacturer_icon_url,
        "bundled_icons": bundled_icons,
        "custom_icons": custom_icons,
        "view_mode": "v4",
        "subnet6_map": visible6,
        "v6_duid_only": v6_duid_only,
        # Q206 (AV4, AV6): the subnet's name is the filter's own, looked up in the caller's OWN map (view_prefs.subnet_filter_name)
        "subnet_filter_name": __view_prefs.subnet_filter_name(subnet_filter, accessible_subnet_map),
    }
    if request.headers.get("HX-Request") == "true" and request.headers.get("HX-History-Restore-Request") != "true":
        # v4.4.6 fix: same class of bug fixed in leases.py/reservations.py
        # — headers and pagination live outside the old #devices-table-body
        # swap target and were going stale on every htmx-driven filter
        # change. Render the whole results partial instead.
        # Q206 (AV4): the summary line is part of that partial now, for the same reason.
        return __view_prefs.remember(
            make_response(render_template("_devices_results.html", **template_vars), 200), request, remembered
        )
    return __view_prefs.remember(make_response(render_template("devices.html", **template_vars)), request, remembered)


def _annotate_duids(rows) -> None:
    """(Q278) Give each row of the IPv6 view its `duid` (what the forms send), its `link` (the device it is linked to, when the caller may see
    that device) and its `offer` (the device a DUID-LL or DUID-LLT names, when there is no link). A failure is logged and leaves the rows
    as they were: the leases are still the answer."""
    try:
        links = __v6.visible_links([d["duid_hex"] for d in rows if d["duid_hex"]], _may_touch_device)
        offers = __v6.offers([d["duid_hex"] for d in rows if d["duid_hex"]], links, _may_touch_device)
    except Exception as e:
        logger.error(f"Could not look up the devices of the IPv6 DUIDs: {e}")
        links, offers = {}, {}
    for d in rows:
        d["duid"] = __duids.normalize(d["duid_hex"])
        d["link"] = links.get(d["duid"])
        d["offer"] = offers.get(d["duid"])


def _devices_v6():
    """
    v5.0 Phase 2 — IPv6 devices view. Separate function from the v4 branch
    above for the same reasons as leases/subnets: different query layer
    (list_lease6_devices(), which groups by DUID rather than reading
    Jen's own `devices` tracking table), different columns, and this
    keeps the well-tested v4 path untouched.

    No device tracking/notes/manual-override editing here — Jen's
    `devices` table is v4-only (per the plan's open question #2, v4/v6
    device correlation isn't attempted), so this is a live read straight
    from lease6 each time, not a persisted inventory. Read-only, matching
    every other Phase 2 v6 view.
    """
    visible6 = accessible_subnet6_map()
    if not visible6:
        flash("No IPv6 subnets are configured.", "error")
        return redirect(url_for("devices.devices"))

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

    devices_list = []
    not_read = False
    try:
        devices_list = __kea6.list_lease6_devices(subnet_id=subnet_id, search=search or None, scope=scope6_for_user())
        for d in devices_list:
            d["subnet_name"] = extensions.SUBNET6_MAP.get(d["subnet_id"], {}).get("name", "")
        _annotate_duids(devices_list)
    except __store.SAID_WHY as e:
        # (Q275) no database is configured for IPv6: the store's own sentence, where the page said "Check server logs"
        logger.error(f"Could not load IPv6 devices: {e}")
        flash(e.sentence, "error")
        not_read = True
    except Exception as e:
        logger.error(f"Could not load IPv6 devices: {e}")
        flash("Could not load IPv6 devices. Check server logs for details.", "error")
        not_read = True

    template_vars = {
        "devices6": devices_list,
        "not_read": not_read,  # (Q276, BX4) a refused read is "Not read.", never "No IPv6 devices found."
        "total": len(devices_list),
        "subnet_filter": subnet_filter,
        "search": search,
        "subnet6_map": visible6,
        "view_mode": "v6",
    }
    if request.headers.get("HX-Request") == "true" and request.headers.get("HX-History-Restore-Request") != "true":
        return render_template("_devices6_results.html", **template_vars), 200
    return render_template("devices.html", **template_vars)


@bp.route("/devices/edit/<int:device_id>", methods=["POST"])
@login_required
@_admin_required
def edit_device(device_id):
    device_name = request.form.get("device_name", "").strip()[:200]
    owner = request.form.get("owner", "").strip()[:200]
    notes = request.form.get("notes", "").strip()[:1000]
    type_override = request.form.get("type_override", "").strip()
    icon_override = request.form.get("icon_override", "").strip()  # icon name without .svg
    # v4.4.9: this value is used to build a filesystem path check in
    # fingerprint.get_device_info_map() — same class of gap already
    # closed for the sibling icon upload/delete routes elsewhere in
    # settings.py. Not independently exploitable (requires admin access,
    # and the actual file-serving is Flask's own static route, which
    # already rejects traversal), but should match the same validation
    # discipline as every other icon-name input in the app.
    if icon_override and not icon_override.replace("-", "").replace("_", "").isalnum():
        return jsonify({"ok": False, "error": "Invalid icon name."}), 400
    try:
        with __db.jen_db() as db:
            with db.cursor() as cur:
                cur.execute("SELECT last_subnet_id FROM devices WHERE id=%s", (device_id,))
                existing = cur.fetchone()
                # v5.69.0-beta.2 (Q171): a device the caller may not touch is answered as one that does not exist - and an id that does not exist is no longer a success
                if not existing or not _may_touch_device(existing.get("last_subnet_id")):
                    return jsonify({"ok": False, "error": "Device not found."}), 404
                if type_override == "auto" or type_override == "":
                    # Clear manual override (but keep icon override if set)
                    if icon_override:
                        cur.execute(
                            """UPDATE devices SET device_name=%s, owner=%s, notes=%s,
                                       manufacturer_override=NULL, device_type_override=NULL,
                                       device_icon_override=%s
                                       WHERE id=%s""",
                            (device_name or None, owner or None, notes or None, icon_override, device_id),
                        )
                    else:
                        cur.execute(
                            """UPDATE devices SET device_name=%s, owner=%s, notes=%s,
                                       manufacturer_override=NULL, device_type_override=NULL, device_icon_override=NULL
                                       WHERE id=%s""",
                            (device_name or None, owner or None, notes or None, device_id),
                        )
                    override_info = None
                elif type_override in __fp.DEVICE_TYPE_DISPLAY:
                    type_label, _ = __fp.DEVICE_TYPE_DISPLAY[type_override]
                    type_icon_map = {
                        "apple": ("Apple", "🍎"),
                        "android": ("Android", "📱"),
                        "windows": ("Windows", "🖥️"),
                        "linux": ("Linux", "🐧"),
                        "amazon": ("Amazon", "📦"),
                        "iot": ("IoT Device", "🔌"),
                        "tv": ("Smart TV", "📺"),
                        "printer": ("Printer", "🖨️"),
                        "nas": ("NAS", "🗄️"),
                        "network": ("Network Device", "🌐"),
                        "gaming": ("Gaming", "🎮"),
                        "raspberry_pi": ("Raspberry Pi", "🥧"),
                        "google": ("Google", "🔍"),
                        "pc": ("PC", "🖥️"),
                        "unknown": ("Unknown", "❓"),
                    }
                    mfr_override, icon_default = type_icon_map.get(type_override, (type_label, "❓"))
                    # Use explicit icon override if set, otherwise default for type
                    final_icon = icon_override if icon_override else icon_default
                    cur.execute(
                        """UPDATE devices SET device_name=%s, owner=%s, notes=%s,
                                   manufacturer_override=%s, device_type_override=%s, device_icon_override=%s
                                   WHERE id=%s""",
                        (
                            device_name or None,
                            owner or None,
                            notes or None,
                            mfr_override,
                            type_override,
                            final_icon,
                            device_id,
                        ),
                    )
                    override_info = {
                        "manufacturer": mfr_override,
                        "device_type": type_override,
                        "device_icon": final_icon,
                    }
                else:
                    cur.execute(
                        "UPDATE devices SET device_name=%s, owner=%s, notes=%s WHERE id=%s",
                        (device_name or None, owner or None, notes or None, device_id),
                    )
                    override_info = None
            db.commit()
        return jsonify({"ok": True, "override": override_info})
    except Exception as e:
        logger.error(f"Error editing device {device_id}: {e}")
        return jsonify({"ok": False, "error": "Could not save device. Check server logs for details."})


def _may_touch_device(last_subnet_id) -> bool:
    """Edit/delete gate for one device row. A restricted user may act only on
    a device Jen has placed in a subnet they can access; an UNPLACED device
    (last_subnet_id NULL) belongs to no subnet they have, so it is for
    unrestricted users only — the same rule as the API (Q54-F) and Global
    Search."""
    if current_user.all_subnets:
        return True
    return last_subnet_id is not None and current_user.can_access_subnet(last_subnet_id)


@bp.route("/devices/delete/<int:device_id>", methods=["POST"])
@login_required
@_admin_required
def delete_device(device_id):
    try:
        with __db.jen_db() as db:
            with db.cursor() as cur:
                cur.execute("SELECT last_subnet_id FROM devices WHERE id=%s", (device_id,))
                existing = cur.fetchone()
                if not existing or not _may_touch_device(existing.get("last_subnet_id")):
                    flash("Device not found.", "error")
                    return redirect(url_for("devices.devices"))
                cur.execute("DELETE FROM devices WHERE id=%s", (device_id,))
            db.commit()
        flash("Device removed from inventory.", "success")
        __user.audit("DELETE_DEVICE", str(device_id), "Removed from device inventory")
    except Exception as e:
        logger.error(f"Error deleting device {device_id}: {e}")
        flash("Error deleting device. Check server logs for details.", "error")
    return redirect(url_for("devices.devices"))


@bp.route("/devices/bulk-delete", methods=["POST"])
@login_required
@_admin_required
def bulk_delete_devices():
    """
    Remove multiple devices from inventory at once — mirrors
    reservations.py's bulk_delete_reservations() and leases.py's
    bulk_release_leases() in shape. Purely a Jen-side inventory
    cleanup (unlike the reservation/lease bulk actions, this never
    touches Kea's own config or lease table at all — a device with no
    associated reservation or active lease is just historical record-
    keeping in Jen's own devices table), so there's no external system
    to fail against; the only per-item check is the same subnet-access
    guard the single-device delete route already applies.
    """
    device_ids = request.form.getlist("device_ids[]")
    if not device_ids:
        flash("No devices selected.", "error")
        return redirect(url_for("devices.devices"))

    deleted = 0
    errors = 0
    try:
        with __db.jen_db() as db:
            with db.cursor() as cur:
                for device_id in device_ids:
                    try:
                        device_id = int(device_id)
                        cur.execute("SELECT last_subnet_id FROM devices WHERE id=%s", (device_id,))
                        existing = cur.fetchone()
                        if existing and not _may_touch_device(existing.get("last_subnet_id")):
                            errors += 1
                            continue
                        cur.execute("DELETE FROM devices WHERE id=%s", (device_id,))
                        if cur.rowcount:
                            deleted += 1
                        else:
                            errors += 1
                    except Exception:
                        errors += 1
            db.commit()
    except Exception as e:
        logger.error(f"Bulk delete devices error: {e}")
        flash("Bulk delete failed. Check server logs for details.", "error")
        return redirect(url_for("devices.devices"))

    flash(
        f"Removed {_plural(deleted, 'device')} from inventory." + (f" {errors} failed or skipped." if errors else ""),
        "success" if errors == 0 else "warning",
    )
    __user.audit("BULK_DELETE_DEVICES", "devices", f"Deleted={deleted} Errors={errors} by {current_user.username}")
    return redirect(url_for("devices.devices"))


NO_DUID_LEASE = "That DUID has no lease you can see."
NO_SUCH_DEVICE = "That MAC address is not a device Jen knows."


def _back_to_devices(duid: str):
    """Where a DUID action returns to: the page it was made on, from a short list (never an address the form chose)."""
    back = request.form.get("back", "")
    if back == "v6":
        return redirect(url_for("devices.devices", view="v6"))
    if back == "client" and duid:
        # the Investigation page the form was on: its own identifier (a MAC or a DUID the caller typed), else the DUID
        asked = request.form.get("q", "").strip()[:300] or "duid:" + duid
        return redirect("/client?q=" + quote(asked, safe=""))
    return redirect(url_for("devices.devices"))


def _duid_problem(duid: str, *, orphan_ok: bool = False) -> str:
    """The sentence to flash when the caller may not act on `duid`, else "". The caller may act on a DUID only when the door, asked with
    THEIR scope, shows a current lease of it: a DUID they cannot see is answered as one that does not exist. `orphan_ok` (Unlink only): a
    link that outlived every lease of its DUID can be removed by an account that has every subnet, since no scope can show it."""
    if not duid:
        return NO_DUID_LEASE
    if not __kea6.is_ipv6_enabled() or not accessible_subnet6_map():
        return NO_DUID_LEASE
    try:
        leases = __kea6.list_lease6(duid_hex=duid, show_expired=False, scope=scope6_for_user())
    except __store.SAID_WHY as e:
        logger.error(f"DUID action: the IPv6 leases could not be read: {e}")
        return e.sentence
    except Exception as e:
        logger.error(f"DUID action: the IPv6 leases could not be read: {e}")
        return "Could not check that DUID. Check server logs for details."
    if leases:
        return ""
    if orphan_ok and current_user.all_subnets and __duids.links_for([duid]):
        return ""
    return NO_DUID_LEASE


def _link_the_caller_may_change(duid: str) -> str | None:
    """(Q279, CH-1) The sentence to flash when the link `duid` holds NOW names a device the caller may not touch, else None. Link and Unlink judge
    the link already there with this one function: Link re-points it, Unlink removes it, and either one on a device outside the caller's subnets
    would change what the caller is not allowed to see."""
    had = __duids.links_for([duid]).get(duid)
    if not had:
        return None
    device = __duids.devices_by_mac([had["mac"]]).get(had["mac"])
    if device and not _may_touch_device(device["last_subnet_id"]):
        return NO_SUCH_DEVICE
    return None


@bp.route("/devices/duid/link", methods=["POST"])
@login_required
@_admin_required
def link_duid():
    """(Q278) Link an IPv6 client's DUID to a device by hand. The DUID must have a current lease in a subnet the caller may see, and the
    device must be one the caller may see (`_may_touch_device`): both answered with a sentence that is the same for "no such" and "not yours"."""
    duid = __duids.normalize(request.form.get("duid", ""))
    mac = __duids.normalize_mac(request.form.get("mac", ""))
    problem = _duid_problem(duid)
    if problem:
        flash(problem, "error")
        return _back_to_devices(duid)
    device = __duids.devices_by_mac([mac]).get(mac) if mac else None
    if not device or not _may_touch_device(device["last_subnet_id"]):
        flash(NO_SUCH_DEVICE, "error")
        return _back_to_devices(duid)
    held = _link_the_caller_may_change(duid)
    if held:
        flash(held, "error")
        return _back_to_devices(duid)
    try:
        __duids.link(duid, mac)
    except Exception as e:
        logger.error(f"Could not link DUID {duid} to {mac}: {e}")
        flash("Could not save the link. Check server logs for details.", "error")
        return _back_to_devices(duid)
    __user.audit("LINK_DEVICE_DUID", mac, f"DUID {duid} linked to {mac} by {current_user.username}")
    flash("Linked.", "success")
    return _back_to_devices(duid)


@bp.route("/devices/duid/unlink", methods=["POST"])
@login_required
@_admin_required
def unlink_duid():
    """(Q278) Remove a DUID's link. The DUID is judged as `link_duid` judges it; a link to a device the caller may not see is answered as
    one that is not a device Jen knows."""
    duid = __duids.normalize(request.form.get("duid", ""))
    problem = _duid_problem(duid, orphan_ok=True)
    if problem:
        flash(problem, "error")
        return _back_to_devices(duid)
    held = _link_the_caller_may_change(duid)
    if held:
        flash(held, "error")
        return _back_to_devices(duid)
    had = __duids.links_for([duid]).get(duid)
    try:
        __duids.unlink(duid)
    except Exception as e:
        logger.error(f"Could not unlink DUID {duid}: {e}")
        flash("Could not remove the link. Check server logs for details.", "error")
        return _back_to_devices(duid)
    __user.audit(
        "UNLINK_DEVICE_DUID",
        had["mac"] if had else "device_duids",
        f"DUID {duid} unlinked{' from ' + had['mac'] if had else ''} by {current_user.username}",
    )
    flash("Unlinked.", "success")
    return _back_to_devices(duid)


@bp.route("/devices/settings", methods=["POST"])
@login_required
@_admin_required
def save_device_settings():
    stale_days = request.form.get("stale_days", "30").strip()
    if not __bounds.in_bounds(
        "stale_device_days", stale_days
    ):  # (Q226, AL9) the table's bound, which the reader applies too
        flash("Stale threshold must be between 1 and 365 days.", "error")
        return redirect(url_for("devices.devices"))
    stale_days = str(
        int(stale_days)
    )  # (Q225, AK23) the canonical text, as its neighbors store theirs: `007` is stored as 7
    if not __user.set_global_setting("stale_device_days", stale_days):  # (Q226) "saved" only when it is
        flash("The stale device threshold could not be saved. Check server logs for details.", "error")
        return redirect(url_for("devices.devices"))
    flash(f"Stale device threshold set to {stale_days} days.", "success")
    return redirect(url_for("devices.devices"))


# ─────────────────────────────────────────
# Reservations — bulk actions + stale detection
# ─────────────────────────────────────────

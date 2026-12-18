"""
jen/routes/reservations.py
───────────────────────────
Reservation management routes including bulk operations.
"""

import csv
import functools
import hashlib
import io
import ipaddress
import json
import logging
import re
from datetime import datetime, timezone

import pymysql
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
from markupsafe import escape
from werkzeug.exceptions import HTTPException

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
import jen.services.kea_store.host6 as __host6
import jen.services.kea_store.host6_writes as __writes6
import jen.services.kea_store.host_writes as __writes
import jen.services.pools as __pools
import jen.services.reservation_notes as __notes
import jen.services.view_prefs as __view_prefs
from jen import extensions
from jen.services.access import accessible_subnet6_map, assert_subnet6_access, scope6_for_user
from jen.services.access import admin_required as _admin_required
from jen.services.csv_safe import safe_row as _safe_row
from jen.services.forms import flash_field
from jen.services.reltime import plural as _plural
from jen.services.text import is_whole

logger = logging.getLogger(__name__)
bp = Blueprint("reservations", __name__)


#: Where a GET is answered by a flash and a redirect and not by the page of the sentence: the two CSV exports (a file is what the caller asked for).
_EXPORTS = ("reservations.export_reservations", "reservations.bulk_export_reservations")


def _unreadable_answer():
    """(Q266 BO5, Q268) None when this install has somewhere to read reservations from (Kea's database, or a Kea server to ask: its
    configuration file's reservations and a hosts database it reaches itself). Else the answer of a route that cannot do anything: the store's
    sentence as a page for a GET, as JSON with 503 for `next_free`, as a flash and a redirect for a POST and for an export (BP32: an export
    never answers with an HTML page and 200)."""
    ok, sentence = __store.reservations_readable()
    if ok:
        return None
    if request.endpoint == "reservations.next_free":
        return jsonify({"ip": None, "message": sentence}), 503
    if request.method != "GET" or request.endpoint in _EXPORTS:
        flash(sentence, "error")
        return redirect(url_for("reservations.reservations"))
    return render_template("store_unavailable.html", what="Reservations", sentence=sentence)


def _needs_reservations(view):
    """(Q268) The gate of an IPv4 reservation route, which replaces the blueprint's `before_request` (BP9: the IPv6 routes are not behind it).
    It is placed BELOW `login_required` and `_admin_required`, so a person who is not signed in or may not write gets the answer they always
    got and never the store's sentence (BP23)."""

    @functools.wraps(view)
    def gated(*args, **kwargs):
        answer = _unreadable_answer()
        return answer if answer is not None else view(*args, **kwargs)

    return gated


def _seen(*parts) -> str:
    """(Q268, BQ8, BQ9) What a form carries of the reservation it drew: the first 16 hex characters of the sha256 of its parts. The POST computes it
    from the reservation as it is NOW; a different one means the reservation changed between the page and the click."""
    return hashlib.sha256("|".join(str(part) for part in parts).encode("utf-8")).hexdigest()[:16]


def _seen_of(row, dns) -> str:
    return _seen(row["ip"], row["hostname"] or "", dns or "", _source_of(row))


def _source_of(row) -> str:
    """Where Kea keeps a reservation: a row of `HostRows` says (`config` or `database`); a row of the table's own statements is the database's."""
    return row.get("source") or "database"


def _dns_of(cur, row) -> str:
    """The reservation's own domain-name-servers option: the row's own `dns_override` where it carries one (a row of `HostRows`), else the
    table's lookup by its row id."""
    if "dns_override" in row:
        return row["dns_override"] or ""
    cur.reservations_edit_reservation_1(host_id=row["host_id"])
    found = cur.fetchone()
    return (found["formatted_value"] if found else "") or ""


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
    if not rows:
        return dns_by_host, {}
    # (Q268) a row of `HostRows` carries its own DNS option (and may have no row id): only the table's own rows are asked for by id, in ONE query
    host_ids = [row["host_id"] for row in rows if "dns_override" not in row and row["host_id"] is not None]
    if host_ids:
        marks = ",".join(["%s"] * len(host_ids))
        kea_cur.reservations_dns_and_notes_by_host_1(marks=marks, host_ids=host_ids)
        for d in kea_cur.fetchall():
            dns_by_host.setdefault(d["host_id"], d)
    return dns_by_host, __notes.by_keys(jen_db, [row["key"] for row in rows])


def _listed_dns(row, dns_by_host) -> str:
    """The DNS option of a row of a list read by `_dns_and_notes`."""
    if "dns_override" in row:
        return row["dns_override"] or ""
    found = dns_by_host.get(row["host_id"])
    return (found["formatted_value"] if found else "") or ""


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
    _subnet_id, id_type, identifier = __store.parse_reservation_key(res_key)
    if (
        id_type != "hw-address" or len(identifier) != 12
    ):  # (Q268, BQ7) a hardware address is six bytes: any other length is no client's address
        return ""
    return ":".join(identifier[i : i + 2] for i in range(0, 12, 2)).upper()


OLD_PAGE = "This page is from before the upgrade. Reload it and select again."


@bp.route("/reservations")
@login_required
def reservations():
    view_mode = request.args.get("view", "v4")
    # v5.69.0-beta.2 (Q171): IPv6 is off until the superadmin turns it on, and a `[subnets6]` section in the config does not turn it on - the view falls back to the v4 page
    if view_mode == "v6" and __kea6.is_ipv6_enabled():
        return _reservations_v6()
    gated = _unreadable_answer()
    if gated is not None:
        return gated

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
    unread = False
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
            for number, row in enumerate(rows):
                mac = _mac_of(row)
                note = notes_by_key.get(row["key"])
                dns = _listed_dns(row, dns_by_host)
                shadowed = bool(row.get("shadowed"))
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
                        # a database row the configuration file also holds has the same key as that file's row: its element id is its own
                        "dom_id": __notes.dom_id(row["key"]) + ("-database" if shadowed else "")
                        if row["key"]
                        else f"reservation-{row['host_id'] if row['host_id'] is not None else 'row-' + str(number)}",
                        "dns_override": dns,
                        # (Q268) where Kea keeps it, and whether Kea uses it: a database row the configuration file also holds is listed and has no actions
                        "source": _source_of(row),
                        "shadowed": shadowed,
                        "actionable": bool(row["key"]) and not shadowed,
                        "seen_delete": _seen(row["ip"]),
                        "subnet_name": extensions.SUBNET_MAP.get(row["subnet_id"], {}).get("name", ""),
                        "is_active": is_active,
                        "is_conflict": is_conflict,
                    }
                )
    except __store.SAID_WHY as e:
        # (Q268, BQ5) the store says why it could not be read: that sentence, which carries no credential, and not "check the logs"
        flash(e.sentence, "error")
        unread = True
    except Exception as e:
        logger.error(f"Could not load reservations: {e}")
        flash("Could not load reservations. Check server logs for details.", "error")
        unread = True
    pages = max(1, (total + per_page - 1) // per_page) if per_page else 1
    stale_days = __user.get_stale_device_days()
    mac_list = [h["mac"] for h in hosts if h.get("mac")]
    device_info = __fp.get_device_info_map(mac_list)
    template_vars = {
        "hosts": hosts,
        # (Q268) the read failed: the table says so, and never "No reservations" (a read that could not be made is not "none")
        "unread": unread,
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
        # (Q268) Kea did not answer for its configuration file, so only the database's reservations are shown: the page says so
        "config_not_read": not __store.config_reservations_read(),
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


def _scope6_res():
    """(Q277) The IPv6 subnets this account may be answered about, as the `Scope` of every IPv6 reservation read: its own IPv6 subnets
    (`accessible_subnet6_map()`, which never holds subnet 0) and, for an account that sees every subnet, also subnet 0, kea-dhcp6's global
    reservations. A restricted account never sees or changes subnet 0."""
    if current_user.all_subnets:
        return __store.Scope.of(set(extensions.SUBNET6_MAP) | {0})
    return scope6_for_user()


def _subnet6_name(subnet_id) -> str:
    """The name of an IPv6 subnet for a row of the list: "Global" for subnet 0, the configured name, else the number."""
    if subnet_id == 0:
        return "Global"
    return extensions.SUBNET6_MAP.get(subnet_id, {}).get("name") or str(subnet_id)


def _identifier6(row) -> str:
    """A reservation's identifier as colon-separated lowercase bytes."""
    text = (row.get("identifier_hex") or "").lower()
    return ":".join(text[i : i + 2] for i in range(0, len(text), 2))


def _who6(row) -> str:
    """What the Investigate link of an IPv6 reservation is given: its DUID, or its hardware address; nothing for any other identifier."""
    if row.get("id_name") in ("duid", "hw-address"):
        return _identifier6(row)
    return ""


def _listed6(row, notes) -> dict:
    """One row of the IPv6 list, as the template reads it."""
    shadowed = bool(row.get("shadowed"))
    key = row["key"]
    return {
        **row,
        "notes": (notes.get(key) or "") if key else "",
        "dom_id": (__notes.dom_id(key) + ("-database" if shadowed else "")) if key else "reservation6-unreadable",
        "actionable": bool(key) and not shadowed,
        "subnet_name": _subnet6_name(row["subnet_id"]),
        "identifier_text": _identifier6(row),
        "who": _who6(row),
    }


def _reservations_v6():
    """
    The IPv6 Reservations list (`?view=v6`).

    (Q277) ONE read, `kea_store.reservation6_page`: where kea-dhcp6 keeps the reservations (the tables of `[kea6_db]`, a hosts database it
    reaches itself, its configuration file) is the store's business, and so are the search, the filters, the sort and the cut. The scope of
    the read is the account's own IPv6 subnets, so a reservation of a subnet it may not see is never read, listed or counted. The route only
    turns the query string into a `Reservation6Query` and hands the answer to the template.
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
            # v5.68.0-beta.8 (Q143) - forbidden or unknown: 404, never a fallback to the (formerly unfiltered) "all" view.
            assert_subnet6_access(subnet_id)
    status_filter = request.args.get("status", "all")
    if status_filter not in ("all", "active", "inactive"):
        status_filter = "all"
    sort = request.args.get("sort", "hostname")
    sort = sort if sort in __store.RESERVATION6_SORTS else "hostname"  # the EFFECTIVE sort reaches the template
    direction = request.args.get("dir", "asc")
    if direction not in ("asc", "desc"):
        direction = "asc"
    per_page_param, remembered = __view_prefs.resolve("reservations6", request.args, request.cookies)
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

    hosts6 = []
    total = 0
    not_read = False
    not_read_sentence = ""
    config_not_read = False
    leases_sentence = ""
    try:
        found = __store.reservation6_page(
            __store.Reservation6Query(
                subnet_id=subnet_id,
                search=search,
                status=status_filter,
                sort=sort,
                desc=direction == "desc",
                per_page=per_page,
                page=page,
            ),
            scope=_scope6_res(),
        )
        with __db.jen_db() as jdb:
            notes = __notes.by_keys(jdb, [row["key"] for row in found.rows])
        hosts6 = [_listed6(row, notes) for row in found.rows]
        total = found.total
        config_not_read = not found.config_read
        leases_sentence = "" if found.leases_read else found.leases_sentence
    except __store.SAID_WHY as e:
        # the store's own sentence (kea-dhcp6 did not answer, no database is configured for IPv6): a read that could not be made is "Not read."
        logger.error(f"Could not load IPv6 reservations: {e}")
        flash(e.sentence, "error")
        not_read, not_read_sentence = True, e.sentence
    except Exception as e:
        logger.error(f"Could not load IPv6 reservations: {e}")
        flash("Could not load IPv6 reservations. Check server logs for details.", "error")
        not_read = True

    pages = max(1, (total + per_page - 1) // per_page) if per_page else 1
    template_vars = {
        "hosts6": hosts6,
        "not_read": not_read,  # (Q276, BX4) a refused read is "Not read.", never "No IPv6 reservations found."
        "not_read_sentence": not_read_sentence,
        "config_not_read": config_not_read,
        "config_sentence": __store.CONFIG6_NOT_SHOWN,
        "leases_sentence": leases_sentence,
        "total": total,
        "page": page,
        "pages": pages,
        "per_page": per_page_param,
        "sort": sort,
        "direction": direction,
        "status_filter": status_filter,
        "subnet_filter": subnet_filter,
        "subnet_filter_name": __view_prefs.subnet_filter_name(subnet_filter, visible6),
        "search": search,
        "subnet6_map": visible6,
        "view_mode": "v6",
    }
    if request.headers.get("HX-Request") == "true" and request.headers.get("HX-History-Restore-Request") != "true":
        return __view_prefs.remember(
            make_response(render_template("_reservations6_results.html", **template_vars), 200), request, remembered
        )
    return __view_prefs.remember(
        make_response(render_template("reservations.html", **template_vars)), request, remembered
    )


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
@_needs_reservations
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
@_needs_reservations
def add_reservation():
    ip = request.args.get("ip", "")
    mac = request.args.get("mac", "")
    subnet_map = current_user.filter_subnet_map(extensions.SUBNET_MAP)
    resolved = _resolve_add_reservation_subnet(subnet_map, ip, mac)
    try:
        notice = __writes.notice_for_config() if __writes.new_goes_to() == __writes.CONFIG else ""
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
        return redirect(url_for("reservations.reservations"))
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
        config_notice=notice,
    )


@bp.route("/reservations/add", methods=["POST"])
@login_required
@_admin_required
@_needs_reservations
def add_reservation_post():
    ip = request.form.get("ip", "").strip()
    mac = request.form.get("mac", "").strip().lower()
    hostname = request.form.get("hostname", "").strip()[:253]
    notes = request.form.get("notes", "").strip()[:1000]
    dns_override = request.form.get("dns_override", "").strip()
    raw_subnet = request.form.get("subnet_id", "").strip()
    subnet_map = current_user.filter_subnet_map(extensions.SUBNET_MAP)
    # (Q268) where a new reservation is written: nothing is sent when that cannot be told, and the form shows the sentence
    notice = ""
    target_error = None
    try:
        target = __writes.new_goes_to()
        if target == __writes.CONFIG:
            notice = __writes.notice_for_config()
    except __store.SAID_WHY as e:
        target, target_error = None, e.sentence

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
            config_notice=notice,
        ), 400

    if target_error:
        return _refuse(target_error)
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

    # (Q269, BR10) the import's own check, for every source Kea reads: an address or a client another source already reserves in this subnet is
    # refused here, and a source that cannot be read refuses the Add with the store's sentence
    try:
        __store.require_config_rows()
        with __store.statements() as db, db.cursor() as cur:
            ip_taken, client_taken = __store.taken_by_another(
                cur, subnet_id, ip, "hw-address", __store.normalize_identifier(mac)
            )
    except __store.SAID_WHY as e:
        return _refuse(e.sentence)
    if ip_taken:
        errors.append(("ip", f"{ip} is already reserved in subnet {subnet_id}"))
    if client_taken:
        errors.append(("mac", f"{mac} is already reserved in subnet {subnet_id}"))
    if errors:
        return _refuse(*errors)

    res = {"subnet-id": subnet_id, "hw-address": mac, "ip-address": ip, "hostname": hostname}
    if dns_override:
        res["option-data"] = [{"name": "domain-name-servers", "data": dns_override}]
    if target == __writes.DATABASE:
        result = __writes.kea_add(res)
    else:
        # the configuration file: ONE change set, and every line of it is the person's to read (KEASTORE-016)
        # Kea's configuration file reads a hardware address with colons: the form typed is made one spelling
        in_file = {k: v for k, v in res.items() if k != "subnet-id"}
        in_file["hw-address"] = ":".join(__store.normalize_identifier(mac)[i : i + 2] for i in range(0, 12, 2))
        applied, lines, _code = __writes.config_add([(subnet_id, in_file)], f"reservation {ip} added")
        for style, text in lines:
            flash(text, style)
        if not applied:
            return _refuse()
        result = {"result": 0}
    if result.get("result") == 0:
        if notes:
            try:
                __notes.ensure()
                # (Q267) the note is held by the key, which is known from what was just added. (Q268, BQ12) the row id is read BY KEY, on a fresh read,
                # and is None where Kea's reservation has no row of Kea's database
                key = __store.reservation_key(subnet_id, "hw-address", mac)
                with __store.statements(fresh=True) as db, db.cursor() as cur:
                    cur.reservation_by_key(
                        subnet_id=subnet_id, id_type=0, identifier_hex=__store.normalize_identifier(mac)
                    )
                    row = cur.fetchone()
                with __db.jen_db() as jdb:
                    __notes.save(jdb, key, notes, host_id=row["host_id"] if row else None)
                    jdb.commit()
            except Exception:
                pass
        flash(f"Reservation added: {ip} → {mac}", "success")
        __user.audit("ADD_RESERVATION", ip, f"MAC={mac} hostname={hostname}")
        __events.emit("reservation.added", mac=mac, ip=ip, subnet_id=subnet_id, hostname=hostname or None)
        return redirect(url_for("reservations.reservations"))
    else:
        return _refuse(__kea.failed_call_text(result, "Kea error", "Unknown error"))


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
@_needs_reservations
def edit_reservation_by_host_id(host_id):
    return _old_url(host_id, "reservations.edit_reservation", 302)


@bp.route("/reservations/edit/<int:host_id>", methods=["POST"])
@login_required
@_admin_required
@_needs_reservations
def edit_reservation_post_by_host_id(host_id):
    return _old_url(host_id, "reservations.edit_reservation_post", 307)


@bp.route("/reservations/delete/<int:host_id>", methods=["POST"])
@login_required
@_admin_required
@_needs_reservations
def delete_reservation_by_host_id(host_id):
    return _old_url(host_id, "reservations.delete_reservation", 307)


@bp.route("/reservations/edit/<res_key>")
@login_required
@_admin_required
@_needs_reservations
def edit_reservation(res_key):
    __notes.ensure()
    try:
        with __store.statements() as db, __db.jen_db() as jdb, db.cursor() as cur:
            host = _host_of_key(cur, res_key)
            # v5.69.0-beta.2 (Q171): a reservation in a subnet the caller may not see is answered exactly as one that does not exist
            # (Q270, BS11) and a global reservation (subnet 0), which the Delete answers as not found, is answered so by the Edit page too
            if not host or not host["subnet_id"] or not current_user.can_access_subnet(host["subnet_id"]):
                flash("Reservation not found.", "error")
                return redirect(url_for("reservations.reservations"))
            host["mac"] = _mac_of(host)
            host["dns_override"] = _dns_of(cur, host)
            host["notes"] = __notes.of(jdb, res_key)
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
        return redirect(url_for("reservations.reservations"))
    except Exception as e:
        logger.error(f"Error loading reservation {res_key} for edit: {e}")
        flash("Error loading reservation. Check server logs for details.", "error")
        return redirect(url_for("reservations.reservations"))
    return render_template(
        "edit_reservation.html",
        host=host,
        subnet_map=current_user.filter_subnet_map(extensions.SUBNET_MAP),
        # (Q268) what the form tells about a reservation Kea keeps in its configuration file, and what it drew (BQ8, BQ9)
        config_notice=__writes.notice_for_config() if _source_of(host) == __writes.CONFIG else "",
        seen=_seen_of(host, host["dns_override"]),
        seen_delete=_seen(host["ip"]),
    )


# What a reservation carries beyond its address, hostname and DNS option, that an edit (Kea's delete + add) must not drop (the second pass, Q172, finding 3).
_KEPT_RESERVATION_KEYS = ("client-classes", "boot-file-name", "next-server", "server-hostname", "user-context")

CHANGED_SINCE_EDIT = (
    "This reservation was changed since this page was loaded. Nothing was saved; the form shows it as it is now."
)
GONE_SINCE_EDIT = "This reservation was deleted since this page was loaded. Nothing was saved."
CHANGED_SINCE_DELETE = "This reservation was changed since this page was loaded. Reload the page."


def _is_dns_option(option):
    return isinstance(option, dict) and (option.get("name") == "domain-name-servers" or option.get("code") == 6)


def _carried(args):
    """What of a reservation Kea gave (`args`) the edit form does not show - client classes, boot file, next server, user context and every option other than
    the DNS servers - so the edited reservation and a restored original both carry them."""
    import copy

    kept = {k: copy.deepcopy(args[k]) for k in _KEPT_RESERVATION_KEYS if args.get(k) not in (None, "", [], {})}
    options = [copy.deepcopy(o) for o in args.get("option-data") or [] if isinstance(o, dict) and not _is_dns_option(o)]
    if options:
        kept["option-data"] = options
    return kept


def _capture_reservation(host, id_type, identifier):
    """The settings of a reservation Kea holds in its DATABASE that the edit form does not show (`_carried`), read with `reservation-get`. {} when Kea does
    not answer (the edit then carries the address, the hostname and the DNS option only, as it always did)."""
    state, args = _read_in_database(host, id_type, identifier)
    return _carried(args) if state else {}


def _present_by_key(res_key):
    """True / False / None (could not tell): is the reservation `res_key` names there NOW? A FRESH read - Kea writes over its own connection, and this is asked from
    inside the edit's own block. (Q268, BQ12) By the key: a row id is not a reservation's identity, and a reservation Kea keeps outside a database has none. (Q265)
    `fresh=True` says so: a thread holds one connection, so the second one this used to open is gone."""
    try:
        subnet_id, id_type, identifier = __store.parse_reservation_key(res_key)
        with __store.statements(fresh=True) as kdb, kdb.cursor() as kcur:
            kcur.reservation_by_key(
                subnet_id=subnet_id, id_type=__store.IDENTIFIER_TYPES.index(id_type), identifier_hex=identifier
            )
            return kcur.fetchone() is not None
    except Exception as e:
        logger.error(f"Could not look for the reservation {res_key}: {e}")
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
@_needs_reservations
def edit_reservation_post(res_key):
    hostname = request.form.get("hostname", "").strip()[:253]
    notes = request.form.get("notes", "").strip()[:1000]
    dns_override = request.form.get("dns_override", "").strip()
    seen = request.form.get("seen", "").strip()
    __notes.ensure()
    try:
        # (Q270, BS23) where the reservation is kept is read from the file as well as the table, as the Delete reads it: a file that cannot be read is
        # not "has none", and a reservation held in both would be edited in its table copy while Kea uses the file's
        __store.require_config_rows()
        with __store.statements() as db, db.cursor() as cur:
            host = _host_of_key(cur, res_key)
            # v5.69.0-beta.2 (Q171): a reservation in a subnet the caller may not see is answered exactly as one that does not exist
            # (Q270, BS11) a global reservation (subnet 0) is answered as the Delete answers it: not found
            if not host or not host["subnet_id"] or not current_user.can_access_subnet(host["subnet_id"]):
                flash("Reservation not found.", "error")
                return redirect(url_for("reservations.reservations"))
            # (Q267) Kea is told which reservation by the key's own type and identifier. Until 7.3.0-beta.3 every reservation was sent as one
            # by hardware address with the first six bytes of its identifier, so an edit of one by client id or DUID rebuilt it as another reservation.
            id_type, identifier = _kea_identifier(res_key)
            mac = _event_mac(res_key)
            # v5.69.0-beta.3 (Q172): the edit is Kea's delete and add, so a value Kea will refuse must be refused HERE, before the delete - with the validators the add
            # route uses. A refusal after the delete left the reservation gone: the client lost its address on the strength of a typo.
            original_dns_value = _dns_of(cur, host)
            # (Q268, BQ8) the form drew the reservation as it was: one that is different now is not overwritten with what a person typed over the old one. A
            # script that posts no `seen` is accepted.
            if seen and seen != _seen_of(host, original_dns_value):
                flash(CHANGED_SINCE_EDIT, "error")
                return redirect(url_for("reservations.edit_reservation", res_key=res_key))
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
            if _source_of(host) == __writes.CONFIG:
                # (Q268) kept in Kea's configuration file: ONE in-place replace, in the change set (KEASTORE-016). "nothing to change" is a success
                applied, lines, code = __writes.config_replace(
                    host,
                    __writes.edited(host["raw"], hostname, dns_override),
                    f"reservation {host['ip']} changed",
                )
                if not applied and code == "notfound":
                    # (Q269, BR39) another admin deleted it since the page was drawn: an error line, and the list (the edit page of a gone reservation)
                    flash(GONE_SINCE_EDIT, "error")
                    return redirect(url_for("reservations.reservations"))
                for style, text in lines:
                    flash(text, style)
                if not (applied or code == "nochange"):
                    return redirect(url_for("reservations.edit_reservation", res_key=res_key))
            else:
                if __store.addresses_are_unique() and _database_rivals(cur, host):
                    # (Q270, BS3) Kea's update is a delete and an add inside Kea, and Kea refuses the add where another database row holds the address:
                    # the reservation would be gone. Nothing is sent
                    flash(
                        f"Kea holds two reservations for {host['ip']} in this subnet. Kea would refuse to write this one back, and it would be lost: remove one of the two first.",
                        "error",
                    )
                    return redirect(url_for("reservations.edit_reservation", res_key=res_key))
                failed = _edit_in_database(
                    host, res_key, id_type, identifier, hostname, dns_override, original_dns_value
                )
                if failed is not None:
                    return failed
        # the row id of the reservation is read BY KEY on a FRESH read (Kea wrote over its own connection; the read above still sees the row it read
        # before, under REPEATABLE READ), and is None where Kea keeps no row of its database for it. (Q267) The note is held by the key.
        with __store.statements(fresh=True) as db2, db2.cursor() as cur2:
            subnet_id, key_type, key_identifier = __store.parse_reservation_key(res_key)
            cur2.reservation_by_key(
                subnet_id=subnet_id,
                id_type=__store.IDENTIFIER_TYPES.index(key_type),
                identifier_hex=key_identifier,
            )
            new_host_row = cur2.fetchone()
        with __db.jen_db() as jdb:
            __notes.save(jdb, res_key, notes, host_id=new_host_row["host_id"] if new_host_row else None)
            jdb.commit()
        flash("Reservation updated.", "success")
        __user.audit("EDIT_RESERVATION", host["ip"], f"hostname={hostname}")
        __events.emit(
            "reservation.changed", mac=mac, ip=host["ip"], subnet_id=host["subnet_id"], hostname=hostname or None
        )
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
    except Exception as e:
        logger.error(f"Error editing reservation {res_key}: {e}")
        flash("Error saving reservation. Check server logs for details.", "error")
    return redirect(url_for("reservations.reservations"))


def _database_rivals(cur, host) -> list:
    """(Q270, BS3) The reservations of ANOTHER client that the hosts DATABASE holds at this reservation's address in its subnet: the rows of the table
    where the table is read, and the rows of `host_set` with source "database" where Kea is asked. A reservation in Kea's configuration file is
    not one of them. Raises `StoreUnavailable` (the store's own sentence) when they cannot be read."""
    if hasattr(cur, "rows"):
        return [
            row
            for row in cur.rows()
            if row["source"] == __writes.DATABASE
            and row["ip"] == host["ip"]
            and row["subnet_id"] == host["subnet_id"]
            and row["key"] != host["key"]
        ]
    cur.reservations_edit_reservation_post_1(host)
    return [row for row in cur.fetchall() if row["host_id"] != host["host_id"]]


def _read_in_database(host, id_type, identifier):
    """`(state, arguments)`: `reservation-get` in the DATABASE. state True with the reservation as Kea holds it, False when the database has none
    (result 3), None when it could not be told (no answer, an error, or a reservation that is not at this address)."""
    try:
        got = __writes.kea_get(host["subnet_id"], id_type, identifier)
    except Exception:
        return None, {}
    if not isinstance(got, dict) or got.get("transport"):
        return None, {}
    if got.get("result") == 3:
        return False, {}
    args = got.get("arguments") if got.get("result") == 0 else None
    if not isinstance(args, dict) or args.get("ip-address") != host["ip"]:
        return None, {}
    return True, args


def _edit_in_database(host, res_key, id_type, identifier, hostname, dns_override, original_dns_value):
    """(Q270, BS2) An edit of a reservation in Kea's hosts database is ONE command: `reservation-update` of the whole edited reservation. It used to be
    Kea's delete and add, and a Kea that answered the delete late removed the reservation after Jen said "not changed". An update that fails is
    followed by a read, and a reservation that Kea's own update removed (FACTS.md K3 f) is put back. None when the edit was made, else the redirect
    to answer with (the reason is flashed)."""
    ip = host["ip"]
    # what the reservation is NOW, in the database: what the form does not show (classes, boot file, options) travels with the edit and with a put-back
    state, read = _read_in_database(host, id_type, identifier)
    carried = _carried(read) if state else {}
    original = (
        {k: v for k, v in read.items() if k != "host-id"} | {"subnet-id": host["subnet_id"]}
        if state
        else _with_options(
            {
                "subnet-id": host["subnet_id"],
                id_type: identifier,
                "ip-address": ip,
                "hostname": host["hostname"] or "",
                **carried,
            },
            original_dns_value,
        )
    )
    again = redirect(url_for("reservations.edit_reservation", res_key=res_key))
    if state is None:
        # `reservation-update` replaces the WHOLE reservation: one sent without what Kea holds now would drop its classes, boot fields and options
        flash(f"Jen could not read the reservation for {ip} from Kea, so it was not changed.", "error")
        return again
    if state is False:
        # (Q269, BR39) the database has none: another admin deleted it. Nothing is sent
        flash(GONE_SINCE_EDIT, "error")
        return redirect(url_for("reservations.reservations"))
    res = _with_options(
        {"subnet-id": host["subnet_id"], id_type: identifier, "ip-address": ip, "hostname": hostname, **carried},
        dns_override,
    )
    result = __writes.kea_update(res)
    if result.get("result") == 0:
        return None
    if result.get("transport"):
        # no answer: Kea may have applied it. Nothing more is sent
        flash(
            f"Kea did not answer in time. The change to {ip} may still be applied: check the reservation before editing it again.",
            "error",
        )
        return again
    now, _args = _read_in_database(host, id_type, identifier)
    # (Q274, BV36) Kea's own refusal is named as Kea's; a call Kea never answered is Jen's sentence alone
    why = __kea.failed_call_text(result, "Kea error", "None")
    if now is None:
        flash(
            f"{why} - Jen could not tell whether the reservation for {ip} was removed. Check the reservations list.",
            "error",
        )
        return again
    if now:
        flash(f"{why} - the reservation was not changed.", "error")
        return again
    if state is False:
        # (Q269, BR39) Kea had none when the edit began: another admin deleted it. It is not put back
        flash(GONE_SINCE_EDIT, "error")
        return redirect(url_for("reservations.reservations"))
    # Kea's update took the reservation out and did not put the new one in: put the ORIGINAL back, and say which of the two states the client is in
    restored = __writes.kea_add(original)
    if restored.get("result") == 0:
        # (Q267) the note stays where it is: it is held by the key, and the reservation put back has the key it had
        flash(
            f"{why} - the reservation for {ip} was put back with its address, hostname and options.",
            "error",
        )
    else:
        logger.error(f"Reservation {ip} / {identifier} was removed by an edit and could not be put back")
        flash(
            f"{why} - and the reservation for {ip} could NOT be put back "
            f"({restored.get('text')}). It no longer exists: add {ip} for {identifier} again by hand.",
            "error",
        )
    return again


def _row_answer(row_id, text, status):
    """What a failed Delete from the list answers in place of the row (htmx swaps the row for it)."""
    return (
        f'<tr id="{row_id}"><td colspan="7" style="color:var(--danger);padding:8px;">{escape(text)}</td></tr>',
        status,
    )


@bp.route("/reservations/delete/<res_key>", methods=["POST"])
@login_required
@_admin_required
@_needs_reservations
def delete_reservation(res_key):
    is_htmx = request.headers.get("HX-Request") == "true"
    seen = request.form.get("seen", "").strip()
    row_id = "reservation-unknown"
    try:
        # (Q269, BR9) where the reservation is kept is read from the file as well as the table: a file that cannot be read is not "has none"
        __store.require_config_rows()
        with __store.statements() as db, db.cursor() as cur:
            host = _host_of_key(cur, res_key)
            # v5.69.0-beta.2 (Q171): hidden and nonexistent are ONE answer (the same sentence, the same status, the same redirect)
            # (Q269, BR23) a global reservation (subnet 0) is on no list and is answered as the REST route answers it: not found
            if not host or not host["subnet_id"] or not current_user.can_access_subnet(host["subnet_id"]):
                if is_htmx:
                    return (
                        '<tr><td colspan="7" style="color:var(--danger);padding:8px;">Reservation not found.</td></tr>',
                        404,
                    )
                flash("Reservation not found.", "error")
                return redirect(url_for("reservations.reservations"))
            row_id = __notes.dom_id(res_key)
            # (Q268, BQ9) the page drew the reservation at this address; one that is another now is not deleted on the strength of the old picture
            if seen and seen != _seen(host["ip"]):
                if is_htmx:
                    return _row_answer(row_id, CHANGED_SINCE_DELETE, 409)
                flash(CHANGED_SINCE_DELETE, "error")
                return redirect(url_for("reservations.reservations"))
            # (Q267) by the key's own type and identifier: a reservation by client id or DUID was sent as one by hardware address, and Kea found none
            id_type, identifier = _kea_identifier(res_key)
            mac = _event_mac(res_key)
            lines = []
            if _source_of(host) == __writes.CONFIG:
                applied, lines, _code = __writes.config_delete([host], f"reservation {host['ip']} deleted")
                done, why = applied, " ".join(text for _style, text in lines) or "Kea's configuration was not changed."
            else:
                result = __writes.kea_delete(host["subnet_id"], id_type, identifier)
                done, why = result.get("result") == 0, __kea.failed_call_text(result, "Kea error", "None")
            if done:
                with __db.jen_db() as jdb:
                    __notes.forget(jdb, res_key)
                    jdb.commit()
                __user.audit("DELETE_RESERVATION", host["ip"], f"MAC={mac}")
                __events.emit("reservation.deleted", mac=mac, ip=host["ip"], subnet_id=host["subnet_id"])
                if is_htmx:
                    # Return empty string — HTMX swaps row with nothing (removes it)
                    return "", 200
                for style, text in lines:
                    flash(text, style)
                flash(f"Reservation {host['ip']} deleted.", "success")
            else:
                if is_htmx:
                    return _row_answer(row_id, why, 422)
                if lines:
                    for style, text in lines:
                        flash(text, style)
                else:
                    flash(why, "error")
    except __store.SAID_WHY as e:
        if is_htmx:
            return _row_answer(row_id, e.sentence, 503)
        flash(e.sentence, "error")
    except Exception as e:
        logger.error(f"Error deleting reservation {res_key}: {e}")
        if is_htmx:
            return _row_answer(row_id, "Error deleting reservation — check server logs.", 500)
        flash("Error deleting reservation. Check server logs for details.", "error")
    return redirect(url_for("reservations.reservations"))


# ── IPv6 reservations: the write side and the CSV (Q277) ─────────────────────
# Every route below finds the reservation by its key through the store (`kea_store.reservation6_by_key`, `reservations6`) and judges the ROW's own
# subnet against `_scope6_res()`: a reservation of a subnet the account may not see (subnet 0 included) is answered exactly as one that does not
# exist. A write goes where kea-dhcp6 keeps the reservation (`host6_writes`); a check that could not be made refuses the write with the store's
# sentence.


def _require_ipv6():
    """A v6 route answers 404 while IPv6 is off, whatever `[subnets6]` says (v5.69.0-beta.2, Q171): these routes edit Kea's dhcp6 reservations."""
    if not __kea6.is_ipv6_enabled():
        abort(404)


CHANGED_SINCE_EDIT6 = "This reservation changed while you were editing it."
GONE_SINCE_EDIT6 = "This reservation was deleted since this page was loaded. Nothing was saved."
# (Q278) `{held}` is what else the reservation held (`_held6`): its hostname, client classes, excluded prefixes, options and user context,
# so that the sentence is enough to add it again.
NOT_PUT_BACK6 = (
    "Kea refused the change and removed the reservation; Jen could not put it back: {identifier}, {addresses}.{held}"
)
#: The longest the "also held" part of that sentence is in a flash (the whole of it is in Jen's log).
HELD6_LIMIT = 1200
#: (Q278, BZ14) What an export says when the driver refused Kea's IPv6 database: the door's one sentence. The driver's text is logged, never shown.
IPV6_DATABASE_NOT_READ = __store.IPV6_DATABASE_NOT_READ
PUT_BACK6 = "Kea refused the change, and the reservation is as it was."
EXCLUDED6 = "This reservation excludes a prefix from a delegated one, and Jen does not change its prefixes."
V6_ID_TYPES = ("duid", "hw-address")
#: What an import file may name besides the two the form offers: the identifier types kea-dhcp6 has.
IMPORT6_ID_TYPES = ("duid", "hw-address", "flex-id")
EXPORT6_COLUMNS = [
    "subnet_id",
    "subnet_name",
    "identifier_type",
    "identifier",
    "hostname",
    "addresses",
    "prefixes",
    "notes",
]
IMPORT6_REQUIRED = ("subnet_id", "identifier_type", "identifier", "hostname", "addresses", "prefixes")


def _list6():
    return redirect(url_for("reservations.reservations", view="v6"))


def _row6(key):
    """The IPv6 reservation `key` names, or None: text that is no key, a key of no reservation, a reservation of a subnet this account may not
    see (subnet 0 for a restricted account), and a database row the configuration file shadows are ONE answer. Raises the store's refusal."""
    # (Q278) whole: the row decides a write, and without the file's part a database row the file shadows would pass for the one Kea uses
    row = __store.reservation6_by_key(key, scope=__store.Scope.ALL, fresh=True, whole=True)
    if row is None or row.get("shadowed") or not _scope6_res().allows(row["subnet_id"]):
        return None
    return row


def _rows6_by_key() -> dict:
    """`{key: row}` of every IPv6 reservation this account may act on, from ONE whole read (it decides a write or leaves Jen, so a part of it
    that cannot be read raises the store's refusal). The configuration file's row stands where both stores have a client; a shadowed database
    row and a row with no key are not in it."""
    out: dict = {}
    for row in __store.reservations6(scope=_scope6_res(), whole=True).rows:
        if not row["key"] or row.get("shadowed"):
            continue
        if row["key"] not in out or row["source"] == __writes6.CONFIG:
            out[row["key"]] = row
    return out


def _seen6(row) -> str:
    """What the edit form carries of the reservation it drew (the IPv4 `_seen` idea): its hostname, addresses and prefixes."""
    return _seen(row["hostname"] or "", ",".join(row["addresses"]), ",".join(row["prefixes"]))


def _words6(text) -> list:
    """The items of a box that takes one address (or prefix) per line or several separated by commas or spaces, each once, in the order typed."""
    out: list = []
    for item in re.split(r"[\s,]+", text or ""):
        if item and item not in out:
            out.append(item)
    return out


def _addresses6(text, subnet_id, known=()) -> tuple:
    """`(canonical addresses, errors)` of a box of addresses. One that is not an IPv6 address is an error; one outside the subnet's prefix is an
    error too, unless the subnet is 0 (the global reservations) or the address is one the reservation already had (`known`: a value Kea loaded
    from its own file stays editable)."""
    out, errors = [], []
    network = None
    cidr = extensions.SUBNET6_MAP.get(subnet_id, {}).get("cidr") if subnet_id else None
    if cidr:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            network = None
    for item in _words6(text):
        try:
            address = __host6.canonical_address(item)
        except ValueError:
            errors.append(f"Invalid address: {item}")
            continue
        if network is not None and address not in known and ipaddress.IPv6Address(address) not in network:
            errors.append(f"{address} is not inside {_subnet6_name(subnet_id)} ({cidr})")
            continue
        if address not in out:
            out.append(address)
    return out, errors


def _prefixes6(text) -> tuple:
    """`(canonical prefixes `address/length`, errors)` of a box with one prefix per line (or several separated by commas or spaces)."""
    out, errors = [], []
    for item in _words6(text):
        try:
            prefix = __host6.canonical_prefix(item)
        except ValueError:
            errors.append(f"Invalid prefix: {item} (an address, a slash and a length from 1 to 128)")
            continue
        if prefix not in out:
            out.append(prefix)
    return out, errors


def _taken_errors6(found, subnet_id, id_name, identifier_hex, addresses, prefixes, except_key=None, index=None) -> list:
    """The refusals of a client or an address another IPv6 reservation of the subnet already holds. `found` is one whole read
    (`kea_store.reservations6(whole=True)`): its rows, and kea-dhcp6's `ip-reservations-unique` as that read had it (where it is false,
    Kea lets two clients reserve one address, and so does Jen). (Q278) `index` stands in for the read's rows (`host6.Taken6Index`: an
    import adds its own rows to it as it goes, and asks it once per row of the file)."""
    if index is None:
        client, held = __host6.taken6(
            found.rows,
            subnet_id,
            id_name,
            identifier_hex,
            addresses,
            prefixes,
            ip_unique=found.ip_unique,
            except_key=except_key,
        )
    else:
        client, held = index.taken(
            subnet_id, id_name, identifier_hex, addresses, prefixes, ip_unique=found.ip_unique, except_key=except_key
        )
    errors = []
    if client:
        errors.append(("identifier", "That client already has a reservation in this subnet."))
    for item in held:
        errors.append(("addresses", f"{item} is already reserved in this subnet."))
    return errors


def _kea_text(reply) -> str:
    return __kea.failed_call_text(reply, "Kea error", "Unknown error")


def _form6(prefill, config_notice, subnet6_map, status=200):
    return (
        render_template("add_reservation6.html", subnet6_map=subnet6_map, prefill=prefill, config_notice=config_notice),
        status,
    )


@bp.route("/reservations/add6")
@login_required
@_admin_required
def add_reservation6():
    """The Add IPv6 Reservation form. Superadmin/admin only, as the IPv4 one."""
    _require_ipv6()
    subnet6_map = accessible_subnet6_map()
    if not subnet6_map:
        flash("No IPv6 subnets are configured.", "error")
        return redirect(url_for("reservations.reservations"))
    try:
        notice = __writes6.notice_for_config6() if __writes6.new_goes_to6() == __writes6.CONFIG else ""
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
        return _list6()
    prefill = {
        "id_type": request.args.get("id_type", "duid"),
        "identifier": request.args.get("identifier", request.args.get("duid", "")),
        "hostname": request.args.get("hostname", ""),
        "addresses": request.args.get("addresses", ""),
        "prefix": "",
        "prefix_len": "",
        "notes": "",
        # v5.66.0-beta.8 (Q110) - no first-option default: an unresolved subnet_id opens the form on its placeholder option
        "subnet_id": request.args.get("subnet_id", ""),
    }
    return render_template("add_reservation6.html", subnet6_map=subnet6_map, prefill=prefill, config_notice=notice)


@bp.route("/reservations/add6", methods=["POST"])
@login_required
@_admin_required
def add_reservation6_post():
    """
    Adds an IPv6 reservation: an address (IA_NA), a delegated prefix (IA_PD), or both on one client, written where kea-dhcp6 keeps new ones
    (its hosts database through its own commands, else its configuration file through the change set).
    """
    _require_ipv6()
    id_type = request.form.get("id_type", "duid").strip() or "duid"
    identifier = (request.form.get("identifier") or request.form.get("duid") or "").strip()
    hostname = request.form.get("hostname", "").strip()[:253]
    addresses_text = request.form.get("addresses") if "addresses" in request.form else request.form.get("address", "")
    addresses_text = (addresses_text or "").strip()
    prefix = request.form.get("prefix", "").strip()
    prefix_len_raw = request.form.get("prefix_len", "").strip()
    notes = request.form.get("notes", "").strip()[:1000]
    raw_subnet = request.form.get("subnet_id", "").strip()
    subnet6_map = accessible_subnet6_map()
    notice = ""
    target = None
    target_error = None
    try:
        target = __writes6.new_goes_to6()
        if target == __writes6.CONFIG:
            notice = __writes6.notice_for_config6()
    except __store.SAID_WHY as e:
        target_error = e.sentence

    def _refuse(*errors):
        # an error is a message, or (field, message) when it belongs to one input of the form (Q208, AX4)
        for e in errors:
            if isinstance(e, tuple):
                flash_field(*e)
            else:
                flash(e, "error")
        prefill = {
            "id_type": id_type,
            "identifier": identifier,
            "hostname": hostname,
            "addresses": addresses_text,
            "prefix": prefix,
            "prefix_len": prefix_len_raw,
            "notes": notes,
            "subnet_id": raw_subnet,
        }
        return _form6(prefill, notice, subnet6_map, 400)

    if target_error:
        return _refuse(target_error)
    if not raw_subnet:
        return _refuse(("subnet_id", "Choose a subnet."))
    try:
        subnet_id = int(raw_subnet)
    except ValueError:
        return _refuse(("subnet_id", "Invalid subnet."))
    # checked against the CALLER's accessible map, not the whole SUBNET6_MAP: a subnet-restricted admin cannot add to a subnet it cannot see
    if subnet_id not in subnet6_map:
        return _refuse(("subnet_id", "Subnet not found."))

    errors = []
    if id_type not in V6_ID_TYPES:
        errors.append(("id_type", "Choose DUID or hardware address."))
        id_type = "duid"
    identifier_hex = ""
    try:
        identifier_hex = __store.normalize_identifier(identifier)
        if id_type == "hw-address" and len(identifier_hex) != 12:
            errors.append(("identifier", "A hardware address is 6 bytes (12 hex digits)."))
    except ValueError:
        errors.append(("identifier", "The identifier must be hex, with or without colons."))
    if hostname and not __auth.valid_hostname(hostname):
        errors.append(("hostname", f"Invalid hostname: {hostname}"))
    addresses, address_errors = _addresses6(addresses_text, subnet_id)
    errors += [("addresses", message) for message in address_errors]
    prefixes = []
    if prefix:
        if not prefix_len_raw:
            errors.append(("prefix_len", "Prefix length is required when reserving a prefix."))
        elif not re.fullmatch(r"[0-9]{1,3}", prefix_len_raw) or not 1 <= int(prefix_len_raw) <= 128:
            errors.append(("prefix_len", "Prefix length must be between 1 and 128."))
        else:
            prefixes, prefix_errors = _prefixes6(f"{prefix}/{int(prefix_len_raw)}" if "/" not in prefix else prefix)
            errors += [("prefix", message) for message in prefix_errors]
    if not addresses and not prefixes and not hostname and not errors:
        errors.append("Specify an address, a prefix or a hostname.")
    if errors:
        return _refuse(*errors)

    # before anything is sent: every reservation kea-dhcp6 has, read whole. A client or an address another one holds in this subnet is
    # refused here, and a read that could not be made refuses the Add with the store's sentence
    try:
        found = __store.reservations6(scope=__store.Scope.ALL, whole=True)
    except __store.SAID_WHY as e:
        return _refuse(e.sentence)
    taken = _taken_errors6(found, subnet_id, id_type, identifier_hex.upper(), addresses, prefixes)
    if taken:
        return _refuse(*taken)

    new = __writes6.reservation6(id_type, identifier_hex, hostname, addresses, prefixes)
    summary = f"IPv6 reservation for {identifier_hex.lower()} added"
    if target == __writes6.DATABASE:
        reply = __writes6.kea_add6({"subnet-id": subnet_id, **new})
        if reply.get("result") != 0:
            return _refuse(_kea_text(reply))
    else:
        if not __writes6.config_is_writable6():
            return _refuse(__writes6.NO_FILE_WRITE6)
        applied, lines, _code = __writes6.config_add6([(subnet_id, new)], summary)
        for style, text in lines:
            flash(text, style)
        if not applied:
            return _refuse()
    key = __store.reservation_key6(subnet_id, id_type, identifier_hex)
    if notes:
        try:
            with __db.jen_db() as jdb:
                __notes.save(jdb, key, notes)
                jdb.commit()
        except Exception as e:
            logger.error(f"The note of {key} was not saved: {type(e).__name__}")
    __store.drop_reservations6()
    flash(f"IPv6 reservation added for {id_type} {_colons(identifier_hex)}.", "success")
    __user.audit("ADD_RESERVATION6", _colons(identifier_hex), f"subnet={subnet_id} hostname={hostname}")
    return _list6()


def _colons(identifier_hex) -> str:
    text = (identifier_hex or "").lower()
    return ":".join(text[i : i + 2] for i in range(0, len(text), 2))


@bp.route("/reservations/edit6/<res_key>")
@login_required
@_admin_required
def edit_reservation6(res_key):
    _require_ipv6()
    try:
        row = _row6(res_key)
        if row is None:
            abort(404)
        with __db.jen_db() as jdb:
            notes = __notes.of(jdb, res_key)
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
        return _list6()
    host = {
        **row,
        "notes": notes,
        "subnet_name": _subnet6_name(row["subnet_id"]),
        "identifier_text": _identifier6(row),
        "excluded": any(entry["excluded_prefix"] for entry in row["reservations"]),
    }
    return render_template(
        "edit_reservation6.html",
        host=host,
        addresses_text="\n".join(row["addresses"]),
        prefixes_text="\n".join(row["prefixes"]),
        config_notice=__writes6.notice_for_config6() if row["source"] == __writes6.CONFIG else "",
        seen=_seen6(row),
        excluded_sentence=EXCLUDED6,
    )


def _held6(original) -> str:
    """(Q278) What a reservation Kea held carried besides its identifier, addresses and prefixes, as one sentence for a person who must add it
    again: the hostname, the client classes, the excluded prefixes, the options and the user context. Empty when it held none of them."""
    parts = []
    if original.get("hostname"):
        parts.append(f"hostname {original['hostname']}")
    classes = original.get("client-classes")
    if isinstance(classes, list) and classes:
        parts.append("client classes " + ", ".join(str(item) for item in classes))
    excluded = original.get("excluded-prefixes")
    if isinstance(excluded, list) and excluded:
        parts.append("excluded prefixes " + ", ".join(str(item) for item in excluded))
    options = original.get("option-data")
    if isinstance(options, list) and options:
        shown = []
        for option in options:
            if not isinstance(option, dict):
                continue
            name = option.get("name") or f"code {option.get('code')}"
            space = option.get("space")
            label = f"{space}.{name}" if space and space != "dhcp6" else str(name)
            shown.append(f"{label}={option.get('data', '')}")
        if shown:
            parts.append("options " + ", ".join(shown))
    context = original.get("user-context")
    if context:
        parts.append("user context " + json.dumps(context, sort_keys=True, separators=(",", ":")))
    return " It also held: " + "; ".join(parts) + "." if parts else ""


def _edit6_in_database(row, hostname, addresses, prefixes):
    """An edit of a reservation in a hosts database is ONE command, `reservation-update` of the whole edited reservation (read with
    `reservation-get` just before: Kea's update replaces the WHOLE reservation, and what the form does not show travels with it). An update that
    fails is followed by a read, and a reservation Kea's own update removed is put back. None when the edit was made, else `(sentences, gone,
    lost)`: what to flash, whether the list is the page to go to, and whether the reservation could not be put back."""
    subnet_id, id_name, identifier = row["subnet_id"], row["id_name"], _identifier6(row)
    got = __writes6.kea_get6(subnet_id, id_name, identifier)
    if got.get("transport") or got.get("result") not in (0, 3):
        return [_kea_text(got)], False, False
    if got.get("result") == 3:
        return [GONE_SINCE_EDIT6], True, False
    arguments = got.get("arguments")
    if not isinstance(arguments, dict):
        return ["kea-dhcp6 answered with a reservation Jen cannot read, so it was not changed."], False, False
    original = {**{k: v for k, v in arguments.items() if k != "host-id"}, "subnet-id": subnet_id}
    new = {"subnet-id": subnet_id, **__writes6.edited6(original, hostname, addresses, prefixes)}
    reply = __writes6.kea_update6(new)
    if reply.get("result") == 0:
        return None
    if reply.get("transport"):
        return (
            [
                "Kea did not answer in time. The change may still be applied: check the reservation before editing it again."
            ],
            False,
            False,
        )
    why = _kea_text(reply)
    again = __writes6.kea_get6(subnet_id, id_name, identifier)
    if again.get("transport") or again.get("result") not in (0, 3):
        return (
            [f"{why} - Jen could not tell whether the reservation was removed. Check the reservations list."],
            False,
            False,
        )
    if again.get("result") == 0:
        return [f"{why} - the reservation was not changed."], False, False
    # Kea's update took the reservation out and did not put the new one in: put the ORIGINAL back, and say which of the two states the client is in
    restored = __writes6.kea_add6(original)
    if restored.get("result") == 0:
        return [why, PUT_BACK6], False, False
    held = _held6(original)
    logger.error(
        f"IPv6 reservation {subnet_id}/{id_name}/{identifier} was removed by an edit and could not be put back.{held}"
    )
    if len(held) > HELD6_LIMIT:
        held = held[:HELD6_LIMIT].rstrip() + " ... (the rest is in Jen's log)"
    return (
        [
            why,
            NOT_PUT_BACK6.format(
                identifier=identifier,
                addresses=", ".join(row["addresses"] + row["prefixes"]) or "no address",
                held=held,
            ),
        ],
        False,
        True,
    )


@bp.route("/reservations/edit6/<res_key>", methods=["POST"])
@login_required
@_admin_required
def edit_reservation6_post(res_key):
    _require_ipv6()
    hostname = request.form.get("hostname", "").strip()[:253]
    addresses_text = request.form.get("addresses", "")
    prefixes_text = request.form.get("prefixes", "")
    notes = request.form.get("notes", "").strip()[:1000]
    seen = request.form.get("seen", "").strip()
    again = redirect(url_for("reservations.edit_reservation6", res_key=res_key))
    try:
        row = _row6(res_key)
        if row is None:
            abort(404)
        # the form drew the reservation as it was: one that is different now is not overwritten with what a person typed over the old one
        if seen and seen != _seen6(row):
            flash(CHANGED_SINCE_EDIT6, "error")
            return again
        excluded = any(entry["excluded_prefix"] for entry in row["reservations"])
        addresses, errors = _addresses6(addresses_text, row["subnet_id"], known=row["addresses"])
        if excluded:
            prefixes = list(row["prefixes"])
        else:
            prefixes, prefix_errors = _prefixes6(prefixes_text)
            errors += prefix_errors
        # only a value the person CHANGED is held to the add form's rules: a reservation that came from kea-dhcp6's own file must stay editable
        if hostname and hostname != row["hostname"] and not __auth.valid_hostname(hostname):
            errors.append(f"Invalid hostname: {hostname}")
        if not errors and not addresses and not prefixes and not hostname:
            errors.append("Specify an address, a prefix or a hostname.")
        if errors:
            for message in errors:
                flash(message, "error")
            return again
        changed = (
            hostname != row["hostname"] or addresses != list(row["addresses"]) or prefixes != list(row["prefixes"])
        )
        if changed:
            fresh_addresses = [a for a in addresses if a not in row["addresses"]]
            fresh_prefixes = [p for p in prefixes if p not in row["prefixes"]]
            found = __store.reservations6(scope=__store.Scope.ALL, whole=True)
            taken = _taken_errors6(
                found,
                row["subnet_id"],
                row["id_name"],
                row["identifier_hex"],
                fresh_addresses,
                fresh_prefixes,
                except_key=res_key,
            )
            if taken:
                for _field, message in taken:
                    flash(message, "error")
                return again
            summary = f"IPv6 reservation for {row['identifier_hex'].lower()} changed"
            if row["source"] == __writes6.CONFIG:
                if not __writes6.config_is_writable6():
                    flash(__writes6.NO_FILE_WRITE6, "error")
                    return again
                applied, lines, code = __writes6.config_replace6(
                    row, __writes6.edited6(row["raw"], hostname, addresses, prefixes), summary
                )
                if not applied and code == "notfound":
                    flash(GONE_SINCE_EDIT6, "error")
                    return _list6()
                for style, text in lines:
                    flash(text, style)
                if not (applied or code == "nochange"):
                    return again
            else:
                failure = _edit6_in_database(row, hostname, addresses, prefixes)
                if failure is not None:
                    sentences, gone, lost = failure
                    for message in sentences:
                        flash(message, "error")
                    if lost:
                        __user.audit(
                            "EDIT_RESERVATION6_FAILED",
                            _identifier6(row),
                            f"subnet={row['subnet_id']} removed and not put back",
                        )
                    return _list6() if gone else again
        with __db.jen_db() as jdb:
            __notes.save(jdb, res_key, notes)
            jdb.commit()
        flash("Reservation updated.", "success")
        __user.audit("EDIT_RESERVATION6", _identifier6(row), f"subnet={row['subnet_id']} hostname={hostname}")
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
        return again
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error editing IPv6 reservation {res_key}: {e}")
        flash("Error saving reservation. Check server logs for details.", "error")
    return _list6()


#: (Q278, BZ18) What a delete says when the reservation it removed from kea-dhcp6's configuration file also exists in the hosts database: the client
#: still has one, the database's, and it is the one Kea uses now.
DATABASE_COPY_REMAINS6 = (
    "A copy of this reservation in the hosts database remains, and it is the one kea-dhcp6 uses now."
)


def _database_copies6(rows) -> set:
    """(Q278, BZ18) The keys among `rows` (rows of the configuration file) whose reservation ALSO exists in the hosts database: deleting the
    file's copy leaves that one standing. From the reading the caller's whole read just made (nothing is asked again)."""
    wanted = {row["key"] for row in rows if row["source"] == __writes6.CONFIG and row["key"]}
    if not wanted:
        return set()
    return {
        row["key"]
        for row in __store.reservations6(scope=__store.Scope.ALL, complete=True).rows
        if row["key"] in wanted and row["source"] != __writes6.CONFIG
    }


def _delete6_rows(rows, summary) -> tuple:
    """Deletes the IPv6 reservations `rows` (rows of the store) where kea-dhcp6 keeps them: one `reservation-del` each for the database's, ONE
    change set for all of the configuration file's. `(removed, failed, lines)`: the rows that are gone, how many were not deleted, and the lines
    the change set gave. A database row Kea says was already gone counts as removed (the note is forgotten all the same)."""
    removed, failed, lines = [], 0, []
    in_file = [row for row in rows if row["source"] == __writes6.CONFIG]
    for row in rows:
        if row["source"] == __writes6.CONFIG:
            continue
        reply = __writes6.kea_delete6(row["subnet_id"], row["id_name"], _identifier6(row))
        if reply.get("result") in (0, 3):
            removed.append(row)
        else:
            failed += 1
            lines.append(("error", _kea_text(reply)))
            logger.error(f"IPv6 reservation {row['key']} was not deleted: {_kea_text(reply)}")
    if in_file:
        applied, lines, _code, found = __writes6.config_delete6(in_file, summary)
        if applied:
            gone = {id(row) for row in found}
            removed += [row for row in in_file if id(row) in gone]
            failed += sum(1 for row in in_file if id(row) not in gone)
        else:
            failed += len(in_file)
    return removed, failed, lines


def _delete6_answer(res_key):
    """The answer of a Delete of one IPv6 reservation, for the new route and for the old one (which builds the key)."""
    is_htmx = request.headers.get("HX-Request") == "true"
    row_id = (
        __notes.dom_id(res_key) if isinstance(res_key, str) and res_key.startswith("6~") else "reservation6-unknown"
    )
    try:
        row = _row6(res_key)
        if row is None:
            if is_htmx:
                return (
                    '<tr><td colspan="9" style="color:var(--danger);padding:8px;">Reservation not found.</td></tr>',
                    404,
                )
            abort(404)
        # (Q278, BZ18) known before the delete: the file's copy of a pair is the one Kea uses, and the database's stays when it is deleted
        remains = bool(_database_copies6([row]))
        removed, _failed, lines = _delete6_rows([row], f"IPv6 reservation for {row['identifier_hex'].lower()} deleted")
        if removed:
            if not remains:  # a note belongs to the reservation: it stays with the copy that is still there
                with __db.jen_db() as jdb:
                    __notes.forget(jdb, res_key)
                    jdb.commit()
            __user.audit(
                "DELETE_RESERVATION6",
                _identifier6(row),
                f"subnet={row['subnet_id']}" + (" the hosts database's copy remains" if remains else ""),
            )
            if is_htmx:
                return "", 200  # htmx swaps the row for nothing
            for style, text in lines:
                flash(text, style)
            if remains:
                flash(
                    f"IPv6 reservation deleted for {row['id_name']} {_identifier6(row)} from kea-dhcp6's configuration file. "
                    + DATABASE_COPY_REMAINS6,
                    "warning",
                )
            else:
                flash(f"IPv6 reservation deleted for {row['id_name']} {_identifier6(row)}.", "success")
        else:
            why = " ".join(text for _style, text in lines) or "kea-dhcp6 did not delete the reservation."
            if is_htmx:
                return _row_answer(row_id, why, 422)
            flash(why, "error")
    except __store.SAID_WHY as e:
        if is_htmx:
            return _row_answer(row_id, e.sentence, 503)
        flash(e.sentence, "error")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error deleting IPv6 reservation {res_key}: {e}")
        if is_htmx:
            return _row_answer(row_id, "Error deleting reservation - check server logs.", 500)
        flash("Error deleting reservation. Check server logs for details.", "error")
    return _list6()


@bp.route("/reservations/delete6/<res_key>", methods=["POST"])
@login_required
@_admin_required
def delete_reservation6_by_key(res_key):
    _require_ipv6()
    return _delete6_answer(res_key)


@bp.route("/reservations/delete6", methods=["POST"])
@login_required
@_admin_required
def delete_reservation6():
    """The delete of a form from before 7.4.0 (fields `subnet_id` and `duid`): it builds the key and does what the delete of a key does."""
    _require_ipv6()
    duid = request.form.get("duid", "").strip()
    try:
        subnet_id = int(request.form.get("subnet_id", 0))
    except ValueError:
        flash("Invalid subnet.", "error")
        return _list6()
    # v5.68.0-beta.8 (Q143) - a subnet the caller may not see (or that does not exist) is the same 404
    if not _scope6_res().allows(subnet_id):
        abort(404)
    try:
        key = __store.reservation_key6(subnet_id, "duid", __kea6.normalize_duid(duid))
    except ValueError as e:
        flash(str(e), "error")
        return _list6()
    return _delete6_answer(key)


def _posted6_keys():
    """`(keys, answer)`: the reservation keys a bulk form posted, or the answer for a post that has none."""
    keys = [key for key in request.form.getlist("keys") if key]
    if keys:
        return keys, None
    flash("No reservations selected.", "error")
    return [], _list6()


@bp.route("/reservations/bulk-delete6", methods=["POST"])
@login_required
@_admin_required
def bulk_delete_reservations6():
    _require_ipv6()
    keys, answer = _posted6_keys()
    if answer is not None:
        return answer
    skipped = 0
    try:
        # nothing is deleted when what kea-dhcp6 holds cannot be read whole: which of these is the file's is not known
        known = _rows6_by_key()
        rows = []
        for key in dict.fromkeys(keys):
            # hidden, unknown, shadowed and not a key are ONE answer: skipped, and counted as skipped
            if key in known:
                rows.append(known[key])
            else:
                skipped += 1
        remaining = _database_copies6(rows) if rows else set()
        removed, failed, lines = _delete6_rows(rows, f"{len(rows)} IPv6 reservations deleted") if rows else ([], 0, [])
        if removed:
            with __db.jen_db() as jdb:
                for row in removed:
                    if row["key"] not in remaining:
                        __notes.forget(jdb, row["key"])
                jdb.commit()
        for style, text in lines[:10]:
            flash(text, style)
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
        return _list6()
    except Exception as e:
        logger.error(f"Bulk delete of IPv6 reservations: {e}")
        flash("Bulk delete failed. Check server logs for details.", "error")
        return _list6()
    missed = skipped + failed
    left = sum(1 for row in removed if row["key"] in remaining)
    flash(
        f"Deleted {_plural(len(removed), 'reservation')}."
        + (f" {missed} skipped or failed." if missed else "")
        + (
            f" {left} of them also exist in the hosts database, which remains and is the copy kea-dhcp6 uses now."
            if left
            else ""
        ),
        "success" if not (missed or left) else "warning",
    )
    __user.audit(
        "BULK_DELETE_RESERVATION6", "reservations6", f"Deleted={len(removed)} Skipped={skipped} Failed={failed}"
    )
    return _list6()


def _csv6(rows, notes) -> Response:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(EXPORT6_COLUMNS)
    for row in rows:
        # hostnames and notes are operator- and device-supplied text: never let a cell open as a formula
        writer.writerow(
            _safe_row(
                [
                    row["subnet_id"],
                    _subnet6_name(row["subnet_id"]) if row["subnet_id"] else "",
                    row["id_name"],
                    row["identifier_hex"].lower(),
                    row["hostname"] or "",
                    " ".join(row["addresses"]),
                    " ".join(row["prefixes"]),
                    notes.get(row["key"]) or "",
                ]
            )
        )
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename=jen-reservations6-{stamp}.csv"},
    )


@bp.route("/reservations/export6")
@login_required
def export_reservations6():
    _require_ipv6()
    subnet_filter = request.args.get("subnet", "all")
    search = __auth.sanitize_search(request.args.get("search", "").strip())
    subnet_id = None
    if subnet_filter != "all":
        try:
            subnet_id = int(subnet_filter)
        except ValueError:
            subnet_id = None
        else:
            assert_subnet6_access(subnet_id)
    try:
        # an export that could not read everything is refused with the sentence, never shorter
        rows = [row for row in _rows6_by_key().values() if subnet_id is None or row["subnet_id"] == subnet_id]
        if search:
            rows = [row for row in rows if __host6.matches(row, search)]
        rows = __host6.sort_rows(rows, "subnet", False)
        with __db.jen_db() as jdb:
            notes = __notes.by_keys(jdb, [row["key"] for row in rows])
        return _csv6(rows, notes)
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
        return _list6()
    except pymysql.err.MySQLError as e:
        # (Q278, BZ14) Kea's IPv6 database refused Jen (a wrong password, a host that is down): the driver's text carries the host and the account
        logger.error(f"Error exporting IPv6 reservations: {e}")
        flash(IPV6_DATABASE_NOT_READ, "error")
        return _list6()
    except Exception as e:
        logger.error(f"Error exporting IPv6 reservations: {e}")
        flash("Export failed. Check server logs for details.", "error")
        return _list6()


@bp.route("/reservations/bulk-export6", methods=["POST"])
@login_required
def bulk_export_reservations6():
    _require_ipv6()
    keys, answer = _posted6_keys()
    if answer is not None:
        return answer
    try:
        known = _rows6_by_key()
        rows = [known[key] for key in dict.fromkeys(keys) if key in known]
        with __db.jen_db() as jdb:
            notes = __notes.by_keys(jdb, [row["key"] for row in rows])
        return _csv6(rows, notes)
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
        return _list6()
    except pymysql.err.MySQLError as e:
        logger.error(f"Error exporting selected IPv6 reservations: {e}")
        flash(IPV6_DATABASE_NOT_READ, "error")
        return _list6()
    except Exception as e:
        logger.error(f"Error exporting selected IPv6 reservations: {e}")
        flash("Export failed. Check server logs for details.", "error")
        return _list6()


def _line_ranges(lines) -> str:
    """`1-3, 7, 9-10` for the line numbers `lines`."""
    out, run = [], []
    for number in sorted(set(lines)):
        if run and number == run[-1] + 1:
            run.append(number)
            continue
        if run:
            out.append(run)
        run = [number]
    if run:
        out.append(run)
    return ", ".join(str(run[0]) if len(run) == 1 else f"{run[0]}-{run[-1]}" for run in out)


def _drop_lines6(added) -> str:
    """(Q278) What the operator does before running a partly imported file again: the lines of the rows already added, which a second run
    would refuse as already reserved. Empty when nothing was added."""
    if not added:
        return ""
    return f" Remove these lines of the file before importing it again: {_line_ranges(item[0] for item in added)}."


def _import6_rows(reader, found) -> tuple:
    """`(items, errors)` of an import file: `items` is `(line, subnet_id, id_name, identifier_hex, hostname, addresses, prefixes, notes)` for each
    row that passed every check, `errors` the sentences of the rows that did not, each with its line. `found` is what kea-dhcp6 holds (one whole read): a row is
    refused when it takes a client or an address that exists or that an earlier row of the same file takes."""
    scope = _scope6_res()
    # (Q278) one index of what exists, which each accepted row joins: a row is checked in the time of its own answer, not against every row before it
    index = __host6.Taken6Index(found.rows)
    items, errors = [], []
    for record in reader:
        line = reader.line_num  # the file's own line, header included: the line a person finds the row on
        cell = {(k or "").strip().lower(): (v or "").strip() for k, v in record.items() if isinstance(k, str)}
        try:
            subnet_id = int(cell["subnet_id"])
        except ValueError:
            errors.append(f"line {line}: invalid subnet_id")
            continue
        # a subnet that does not exist and one this account may not see are the same words
        if not scope.allows(subnet_id) or (subnet_id != 0 and subnet_id not in extensions.SUBNET6_MAP):
            errors.append(f"line {line}: unknown subnet")
            continue
        id_name = cell["identifier_type"].lower()
        if id_name not in IMPORT6_ID_TYPES:
            errors.append(f"line {line}: not an identifier type kea-dhcp6 has")
            continue
        try:
            identifier_hex = __store.normalize_identifier(cell["identifier"])
        except ValueError:
            errors.append(f"line {line}: not an identifier (hex digits)")
            continue
        if id_name == "hw-address" and len(identifier_hex) != 12:
            errors.append(f"line {line}: a hardware address is 6 bytes (12 hex digits)")
            continue
        hostname = cell["hostname"]
        if hostname and not __auth.valid_hostname(hostname):
            errors.append(f"line {line}: not a valid hostname")
            continue
        addresses, address_errors = _addresses6(cell["addresses"], subnet_id)
        prefixes, prefix_errors = _prefixes6(cell["prefixes"])
        if address_errors or prefix_errors:
            errors.append(f"line {line}: " + "; ".join(address_errors + prefix_errors))
            continue
        if not addresses and not prefixes and not hostname:
            errors.append(f"line {line}: no address, prefix or hostname")
            continue
        taken = _taken_errors6(found, subnet_id, id_name, identifier_hex.upper(), addresses, prefixes, index=index)
        if taken:
            errors.append(f"line {line}: " + " ".join(message for _field, message in taken))
            continue
        index.add(
            {
                "subnet_id": subnet_id,
                "key": None,
                "id_name": id_name,
                "identifier_hex": identifier_hex.upper(),
                "addresses": tuple(addresses),
                "prefixes": tuple(prefixes),
            }
        )
        items.append(
            (line, subnet_id, id_name, identifier_hex, hostname, addresses, prefixes, cell.get("notes", "")[:1000])
        )
    return items, errors


@bp.route("/reservations/import6", methods=["POST"])
@login_required
@_admin_required
def import_reservations6():
    _require_ipv6()
    upload = request.files.get("file")
    if not upload or not upload.filename:
        flash("No file selected.", "error")
        return _list6()
    try:
        text = upload.stream.read().decode("utf-8-sig")
    except UnicodeDecodeError:
        flash("The file is not UTF-8 text.", "error")
        return _list6()
    reader = csv.DictReader(io.StringIO(text))
    header = {(name or "").strip().lower() for name in (reader.fieldnames or [])}
    missing = [name for name in IMPORT6_REQUIRED if name not in header]
    if missing:
        flash("The file's first line must name these columns: " + ", ".join(EXPORT6_COLUMNS) + ".", "error")
        return _list6()
    try:
        found = __store.reservations6(scope=__store.Scope.ALL, whole=True)
        items, errors = _import6_rows(reader, found)
        if errors:
            flash(f"Nothing was imported: {_plural(len(errors), 'row')} with errors.", "error")
            for message in errors[:20]:
                flash(message, "warning")
            if len(errors) > 20:
                flash(f"... and {_plural(len(errors) - 20, 'more row')} with errors.", "warning")
            return _list6()
        if not items:
            flash("The file has no reservations.", "info")
            return _list6()
        target = __writes6.new_goes_to6()
        added = []
        if target == __writes6.CONFIG:
            if not __writes6.config_is_writable6():
                flash(__writes6.NO_FILE_WRITE6, "error")
                return _list6()
            # kea-dhcp6's configuration file: ONE change set for the whole file, all or nothing
            applied, lines, _code = __writes6.config_add6(
                [
                    (sid, __writes6.reservation6(name, hexed, hostname, addresses, prefixes))
                    for _line, sid, name, hexed, hostname, addresses, prefixes, _notes in items
                ],
                f"{len(items)} IPv6 reservations imported",
            )
            for style, line_text in lines:
                flash(line_text, style)
            if not applied:
                flash("Import failed: nothing was added, because kea-dhcp6's configuration was not changed.", "error")
                return _list6()
            added = list(items)
        else:
            # a hosts database: kea-dhcp6's own command for each row, so Kea validates it; the first refusal stops the import
            for item in items:
                line, sid, name, hexed, hostname, addresses, prefixes, _notes = item
                reply = __writes6.kea_add6(
                    {"subnet-id": sid, **__writes6.reservation6(name, hexed, hostname, addresses, prefixes)}
                )
                if reply.get("result") != 0:
                    flash(
                        f"Imported {len(added)} of {len(items)}; line {line} was refused by Kea: "
                        f"{str(reply.get('text') or 'no reason given')[:200]}. The {_plural(len(added), 'row')} already added stay."
                        + _drop_lines6(added),
                        "error",
                    )
                    break
                added.append(item)
        with __db.jen_db() as jdb:
            for _line, sid, name, hexed, _hostname, _addresses, _prefixes, note in added:
                if note:
                    __notes.save(jdb, __store.reservation_key6(sid, name, hexed), note)
            jdb.commit()
        __store.drop_reservations6()
        if len(added) == len(items):
            flash(f"Import complete: {_plural(len(added), 'reservation')} added.", "success")
        __user.audit("IMPORT_RESERVATIONS6", "reservations6", f"Added={len(added)} Of={len(items)}")
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
    except Exception as e:
        logger.error(f"Error importing IPv6 reservations: {e}")
        flash("Import failed. Check server logs for details.", "error")
    return _list6()


#: What both exports write, in this order. (Q268, BQ13) The last two name the reservation by its identifier's type and the whole identifier as lowercase hex, so a
#: reservation by client id, DUID or circuit id survives an export and an import; `mac` stays as it was.
EXPORT_COLUMNS = [
    "ip",
    "mac",
    "hostname",
    "subnet_id",
    "subnet_name",
    "dns_override",
    "notes",
    "identifier_type",
    "identifier",
]


def _identity_columns(row) -> list:
    return [__store.IDENTIFIER_TYPES[row["id_type"]], (row["mac_hex"] or "").lower()]


@bp.route("/reservations/export")
@login_required
@_needs_reservations
def export_reservations():
    __notes.ensure()
    try:
        # (Q269, BR12) a CSV that leaves out the file's reservations without a word is not exported: Kea's file may hold some and cannot be read
        __store.refuse_if_file_may_hold()
        with __store.statements() as db, __db.jen_db() as jdb:
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(EXPORT_COLUMNS)
            with db.cursor() as cur:
                cur.reservations_export_reservations_1()
                visible = [r for r in cur.fetchall() if current_user.can_access_subnet(r["subnet_id"])]
                # v5.69.0-beta.3 (Q172): the DNS override and the note of every exported row in ONE query each (they were two queries PER row)
                dns_by_host, notes_by_key = _dns_and_notes(cur, jdb, visible)
                for row in visible:
                    mac = _mac_of(row)
                    dns = _listed_dns(row, dns_by_host)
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
                                *_identity_columns(row),
                            ]
                        )
                    )
        output.seek(0)
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment;filename=reservations.csv"},
        )
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
        return redirect(url_for("reservations.reservations"))
    except Exception as e:
        logger.error(f"Error exporting reservations: {e}")
        flash("Export failed. Check server logs for details.", "error")
        return redirect(url_for("reservations.reservations"))


def _import_identity(row, line):
    """`(identifier type name, identifier as lowercase hex, error)` for a row of an import file. A row that has BOTH `identifier_type` and `identifier` (what the
    exports write) names its reservation by them, whatever Kea's type; else it is one by hardware address, from `mac`, as the file always was."""
    id_name = (row.get("identifier_type") or "").strip().lower()
    raw_identifier = (row.get("identifier") or "").strip()
    if id_name and raw_identifier:
        if id_name not in __store.IDENTIFIER_TYPES:
            return None, None, f"line {line}: not an identifier type Kea has"
        try:
            return id_name, __store.normalize_identifier(raw_identifier), None
        except ValueError:
            return None, None, f"line {line}: not an identifier (hex digits)"
    mac_raw = (row.get("mac") or row.get("MAC") or "").strip()
    if not mac_raw:
        return None, None, f"line {line}: missing IP or MAC"
    mac_bytes = re.sub(r"[:\-.\s]", "", mac_raw).lower()
    if not re.fullmatch(r"[0-9a-f]{12}", mac_bytes):
        return None, None, f"line {line}: not a MAC address (12 hex digits)"
    return "hw-address", mac_bytes, None


def _import_reservation(subnet_id, id_name, identifier, ip, hostname) -> dict:
    """The reservation as Kea's commands take it: a hardware address with colons (as the Add form sends it), every other type as plain hex."""
    sent = (
        ":".join(identifier[i : i + 2] for i in range(0, len(identifier), 2)) if id_name == "hw-address" else identifier
    )
    return {"subnet-id": subnet_id, id_name: sent, "ip-address": ip, "hostname": hostname}


@bp.route("/reservations/import", methods=["POST"])
@login_required
@_admin_required
@_needs_reservations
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
        # v5.69.0-beta.3 (Q172): the rows of the file that are already taken, so the dry run (which adds nothing) and the real run answer the same way
        seen_ips: set = set()
        seen_clients: set = set()
        accepted = []  # (line, subnet_id, reservation): what a real run sends
        # (Q269, BR10, BR12) the check below reads every source: a file that cannot be read refuses the import, the dry run too
        __store.require_config_rows()
        target = None if dry_run else __writes.new_goes_to()
        with __store.statements() as db:
            for row in reader:
                line = reader.line_num  # the file's own line, header included: the line a person finds the row on
                ip = (row.get("ip") or row.get("IP") or "").strip()
                hostname = (row.get("hostname") or row.get("HOSTNAME") or "").strip()
                subnet_id = (row.get("subnet_id") or row.get("SUBNET_ID") or "").strip()
                named = (row.get("identifier_type") or "").strip() and (row.get("identifier") or "").strip()
                if not ip or not (named or (row.get("mac") or row.get("MAC") or "").strip()):
                    results["errors"].append(f"line {line}: missing IP or MAC")
                    continue
                # every value is checked before anything is written for the row, with the rules the add route holds a typed reservation to
                try:
                    ipaddress.IPv4Address(ip)
                except ValueError:
                    results["errors"].append(f"line {line}: not an IPv4 address")
                    continue
                id_name, identifier, error = _import_identity(row, line)
                if error:
                    results["errors"].append(error)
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
                    # (Q269, BR10) the one check the Add form and the REST create make too: `kea_store.taken_by_another`
                    ip_taken, client_taken = __store.taken_by_another(cur, subnet_id, ip, id_name, identifier)
                    ip_taken = ip_taken or ((ip, subnet_id) in seen_ips and __store.addresses_are_unique())
                    client_taken = client_taken or (id_name, identifier, subnet_id) in seen_clients
                    if ip_taken or client_taken:
                        results["skipped"] += 1
                        typed = (row.get("mac") or row.get("MAC") or "").strip()
                        what = (
                            f"{ip} is"
                            if ip_taken
                            else f"{typed if id_name == 'hw-address' and typed else identifier} is"
                        )
                        results["skips"].append(f"line {line}: {what} already reserved in subnet {subnet_id} - skipped")
                        continue
                seen_ips.add((ip, subnet_id))
                seen_clients.add((id_name, identifier, subnet_id))
                accepted.append((line, subnet_id, _import_reservation(subnet_id, id_name, identifier, ip, hostname)))
                results["added"] += 1
        failed = 0
        if not dry_run and accepted:
            if target == __writes.CONFIG:
                # Kea's configuration file: ONE change set for the whole file (KEASTORE-016), all or nothing
                applied, lines, _code = __writes.config_add(
                    [
                        (subnet_id, {k: v for k, v in res.items() if k != "subnet-id"})
                        for _line, subnet_id, res in accepted
                    ],
                    f"{len(accepted)} reservations imported",
                )
                for style, text in lines:
                    flash(text, style)
                if not applied:
                    failed, results["added"] = len(accepted), 0
            else:
                # Kea's hosts database: Kea's own command for each row, so Kea validates it and every Kea server sees it
                results["added"] = 0
                for line, _subnet_id, res in accepted:
                    reply = __writes.kea_add(res)
                    if reply.get("result") == 0:
                        results["added"] += 1
                    else:
                        failed += 1
                        results["errors"].append(
                            f"line {line}: "
                            + __kea.failed_call_text(
                                {**reply, "text": str(reply.get("text") or "no reason given")[:200]}, "Kea refused it"
                            )
                        )
        if dry_run:
            flash(
                f"Dry run: {results['added']} would be added, {results['skipped']} skipped. {_plural(len(results['errors']), 'error')}.",
                "info",
            )
        else:
            if failed and target == __writes.CONFIG:
                flash("Import failed: nothing was added, because Kea's configuration was not changed.", "error")
            else:
                flash(
                    f"Import complete: {results['added']} added, {results['skipped']} skipped. {_plural(len(results['errors']), 'error')}.",
                    "success" if not failed else "warning",
                )
            __user.audit(
                "IMPORT_RESERVATIONS_FAILED" if failed else "IMPORT_RESERVATIONS",
                "reservations",
                f"Added={results['added']} Failed={failed}",
            )
        for err in results["errors"][:10]:
            flash(err, "warning")
        if len(results["errors"]) > 10:
            flash(f"... and {_plural(len(results['errors']) - 10, 'more row')} with errors.", "warning")
        for skip in results["skips"][:10]:
            flash(skip, "info")
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
    except Exception as e:
        logger.error(f"Error importing reservations: {e}")
        flash("Import failed. Check server logs for details.", "error")
    return redirect(url_for("reservations.reservations"))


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
@_needs_reservations
def bulk_delete_reservations():
    res_keys, answer = _posted_keys()
    if answer is not None:
        return answer

    deleted = 0
    errors = 0
    __notes.ensure()
    try:
        # (Q269, BR9) nothing is deleted when the file's reservations cannot be read: which of these is the file's is not known
        __store.require_config_rows()
        with __store.statements() as db, __db.jen_db() as jdb:
            in_config = []  # the rows Kea keeps in its configuration file: ONE change set for all of them
            with db.cursor() as cur:
                for res_key in dict.fromkeys(res_keys):
                    try:
                        host = _host_of_key(cur, res_key)
                        # (Q268, BQ2) a reservation in a subnet this account may not see is answered exactly as a key of no reservation: nothing
                        # is deleted, and it is neither counted as deleted nor as an error
                        if not host or not host["subnet_id"] or not current_user.can_access_subnet(host["subnet_id"]):
                            continue
                        if _source_of(host) == __writes.CONFIG:
                            in_config.append((res_key, host))
                            continue
                        id_type, identifier = _kea_identifier(res_key, capitals=False)
                        result = __writes.kea_delete(host["subnet_id"], id_type, identifier)
                        if result.get("result") == 0:
                            __notes.forget(jdb, res_key)
                            deleted += 1
                        else:
                            errors += 1
                    except __store.SAID_WHY:
                        errors += 1
                    except Exception:
                        errors += 1
                if in_config:
                    applied, lines, _code, found = __writes.config_delete_found(
                        [host for _key, host in in_config], f"{len(in_config)} reservations deleted"
                    )
                    for style, text in lines:
                        flash(text, style)
                    if applied:
                        # (Q269, BR40) only what the change set found in the file and removed is deleted: the rest is neither counted nor forgotten
                        removed = {id(row) for row in found}
                        for res_key, row in in_config:
                            if id(row) in removed:
                                __notes.forget(jdb, res_key)
                                deleted += 1
                            else:
                                errors += 1
                    else:
                        errors += len(in_config)
            jdb.commit()
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
        return redirect(url_for("reservations.reservations"))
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
@_needs_reservations
def bulk_export_reservations():
    res_keys, answer = _posted_keys()
    if answer is not None:
        return answer
    __notes.ensure()
    written = 0
    try:
        # (Q270, BS24) the same refusal as the CSV export: a file of Kea's reservations that cannot be read is not left out without a word
        __store.refuse_if_file_may_hold()
        with __store.statements() as db, __db.jen_db() as jdb:
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(EXPORT_COLUMNS)
            with db.cursor() as cur:
                # (Q274; reader B of the pass on v7.3.1) a row that raises ends the export with the route's own refusal below. Until 7.3.2 a
                # row that raised anything but the store's own refusal was left out of the file without a word.
                for res_key in res_keys:
                    row = _host_of_key(cur, res_key)
                    if row and not current_user.can_access_subnet(row["subnet_id"]):
                        continue
                    if row:
                        # the whole identifier with colons, as this export has always written it
                        mac = ":".join(row["mac_hex"][i : i + 2] for i in range(0, len(row["mac_hex"]), 2)).lower()
                        dns = _dns_of(cur, row)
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
                                    *_identity_columns(row),
                                ]
                            )
                        )
                        written += 1
        output.seek(0)
        # (Q268, BQ18) the rows written, not the keys posted: a key of no reservation, or of one this account may not see, is not a row
        __user.audit("BULK_EXPORT_RESERVATIONS", "reservations", f"Exported {written} selected")
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment;filename=reservations_selected.csv"},
        )
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
        return redirect(url_for("reservations.reservations"))
    except Exception as e:
        logger.error(f"Error exporting selected reservations: {e}")
        flash("Export failed. Check server logs for details.", "error")
        return redirect(url_for("reservations.reservations"))


# ─────────────────────────────────────────
# Subnet notes
# ─────────────────────────────────────────

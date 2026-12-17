"""
jen/routes/leases.py
─────────────────────
Lease management routes.
"""

import ipaddress
import logging

from flask import Blueprint, abort, flash, make_response, redirect, render_template, request, url_for
from flask_login import current_user, login_required

import jen.models.user as __user
import jen.services.auth as __auth
import jen.services.fingerprint as __fp
import jen.services.kea as __kea
import jen.services.kea6 as __kea6
import jen.services.kea_store as __store
import jen.services.view_prefs as __view_prefs
from jen import extensions
from jen.services.access import (
    accessible_subnet6_map,
    assert_subnet6_access,
    scope6_for_user,
    scope_for_user,
    sees_reservation_in,
)
from jen.services.access import admin_required as _admin_required
from jen.services.pools import parse_pool
from jen.services.reltime import plural as _plural

logger = logging.getLogger(__name__)
bp = Blueprint("leases", __name__)

# Q248 (addition 5) - the two conditions the summary line's counts link to, each ONE MORE condition of the list's own query (fixed text; the one value is a parameter).
#: "expires within the hour": the condition the summary has counted with since Q206, on the one clock every connection runs in (UTC)
EXPIRING_SOON = __store.EXPIRING_SOON  # (Q262) the text is the door's: the Leases page's statements are there
#: Q249 - "this lease has a reservation" reads only a host row that is an IPv4 reservation: one whose `dhcp4_subnet_id` is not NULL. Kea keeps an IPv6
#: reservation in the same table with `dhcp4_subnet_id` NULL, and one identified by the same hardware address marked the client's IPv4 lease Reserved (and broke
#: the page for a subnet-restricted account). Subnet 0 is Kea's GLOBAL IPv4 reservation and is one: it marks the lease for every account (Q250: it belongs to
#: no subnet an account can be scoped out of - `access.sees_reservation_in` is the one rule of who counts which reservation).
#: (Q257) and it is a reservation BY HARDWARE ADDRESS: identifier type 0. Kea keeps a DUID, circuit-id, client-id and flex-id reservation in the same column,
#: and one whose bytes equal a client's hardware address is another client's (what Investigate and the stale-reservation alert have always read).
#: `{h}` is the alias of the hosts table, with its dot, or nothing.
V4_RESERVATION = "{h}dhcp_identifier_type = 0 AND {h}dhcp4_subnet_id IS NOT NULL"
#: "reserved": the lease's client has a reservation - what the summary's "N reserved" has counted since Q206 ...
#: (written out as ONE literal: `tests/test_q249_b.py` holds it to `V4_RESERVATION`, and a string built with `+` reads as assembled SQL to bandit, B608)
RESERVED_ANY = "EXISTS (SELECT 1 FROM hosts h WHERE h.dhcp_identifier = l.hwaddr AND h.dhcp_identifier_type = 0 AND h.dhcp4_subnet_id IS NOT NULL)"
#: ... in a subnet the caller may see (Q206, SP-1: a hidden subnet's reservation never changes a visible answer), or a global one (Q250: subnet 0; the SQL of
#: `access.sees_reservation_in`). The parameter is the caller's own subnet ids, "1,3". A NULL id (an IPv6 reservation) matches neither half.
RESERVED_VISIBLE = (
    "EXISTS (SELECT 1 FROM hosts h WHERE h.dhcp_identifier = l.hwaddr AND h.dhcp_identifier_type = 0 "
    "AND (h.dhcp4_subnet_id = 0 OR FIND_IN_SET(h.dhcp4_subnet_id, %s)))"
)


def _counted_subnet_ids(account) -> str:
    """The subnet ids in which an account that does not see every subnet counts a reservation, as the "1,3" `RESERVED_VISIBLE` is given: the subnets of its
    own list that Jen's subnet map names, the set `access.sees_reservation_in` answers from, so the Reserved filter and the row's Reserved mark ask one set.
    (Q251 gave the stored list, to match the mark; Q257 moved the mark and this together to the set the Reservations list and Investigate show.)"""
    return ",".join(str(i) for i in account.accessible_subnet_ids(extensions.SUBNET_MAP))


def _reserved_hexes(account) -> frozenset:
    """(Q265) The Reserved filter for an install whose leases are read from Kea itself: the hardware addresses (hex, capitals) of the clients this
    account counts as reserved. It is `RESERVED_ANY` and `RESERVED_VISIBLE` asked of the reservation table alone: every IPv4 reservation by hardware
    address (`V4_RESERVATION`), kept when `sees_reservation_in` says the account counts it."""
    with __store.statements(beside_leases=True) as db, db.cursor() as cur:
        cur.v4_reservations_by_hw(V4_RESERVATION=V4_RESERVATION)
        return frozenset(
            row["mac_hex"].upper() for row in cur.fetchall() if sees_reservation_in(account, row["subnet_id"])
        )


def _JEN_VERSION():
    from jen import JEN_VERSION

    return JEN_VERSION


@bp.route("/leases")
@login_required
def leases():
    view_mode = request.args.get("view", "v4")
    # v5.69.0-beta.2 (Q171): IPv6 is off until the superadmin turns it on, and a `[subnets6]` section in the config does not turn it on - the view falls back to the v4 page
    if view_mode == "v6" and __kea6.is_ipv6_enabled():
        return _leases_v6()

    subnet_filter = request.args.get("subnet", "all")
    minutes = request.args.get("minutes", "")
    search = __auth.sanitize_search(request.args.get("search", "").strip())
    show_expired = request.args.get("expired", "0") == "1"
    # Q248 (addition 5): the two filters of the live list. The history has neither a count nor a mark for them, so it has neither filter.
    reserved_only = request.args.get("reserved") == "1" and not show_expired
    expiring_only = request.args.get("expiring") == "1" and not show_expired
    sort = request.args.get("sort", "expires")
    direction = request.args.get("dir", "desc")
    if direction not in ("asc", "desc"):
        direction = "desc"
    # Q210 (AZ6 a): the EFFECTIVE sort reaches the template, so ?sort=bogus (or an empty or mistyped one) marks the default column the rows are really ordered by
    sort = sort if sort in __store.LEASE_SORTS else "expires"
    # Pagination — default is "all" (no limit). User can opt-in to per-page, and the choice is remembered per browser (Q206, AV5: view_prefs, the `jen_view` cookie).
    per_page_param, remembered = __view_prefs.resolve("leases", request.args, request.cookies)
    try:
        per_page = int(per_page_param) if per_page_param != "all" else None
    except ValueError:
        per_page = None
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    if per_page is None:
        page = 1  # no pagination = always page 1
    if subnet_filter != "all":
        try:
            if int(subnet_filter) not in extensions.SUBNET_MAP or not current_user.can_access_subnet(
                int(subnet_filter)
            ):
                subnet_filter = "all"
        except ValueError:
            subnet_filter = "all"

    # Build accessible subnet map for this user
    accessible_subnet_map = current_user.filter_subnet_map(extensions.SUBNET_MAP)
    leases_list = []
    total = 0
    expiring_soon = 0
    reserved_visible = set()
    reserved_listed = set()
    minutes_applied = None
    try:
        window_minutes = None
        if minutes:
            try:
                window_minutes = int(minutes)
            except ValueError:
                window_minutes = None
        # Q248 (addition 5): each filter is one more condition of the list's own query - inside the subnet restriction, counted by the same COUNT, paged by
        # the same LIMIT. "Reserved" asks about the hosts table, so it carries the caller's scope itself: a restricted account's filter matches a reservation
        # only in a subnet it may see, or a global one, which is what its "N reserved" counts. (Q262) The statements are the door's; the reserved condition
        # is handed to it from here, where the reservation rule is written.
        conditions = []
        if reserved_only:
            if current_user.all_subnets:
                conditions.append((RESERVED_ANY, ()))
            else:
                params = []
                # the set the row's mark reads (`sees_reservation_in`): the count above the list and the filter under it never disagree (Q251)
                params.append(_counted_subnet_ids(current_user))
                conditions.append((RESERVED_VISIBLE, tuple(params)))
        found = __store.lease_page(
            __store.LeaseQuery(
                subnet_id=int(subnet_filter) if subnet_filter != "all" else None,
                show_expired=show_expired,
                minutes=window_minutes,
                search=search,
                expiring=expiring_only,
                conditions=tuple(conditions),
                reserved_of=(lambda: _reserved_hexes(current_user)) if conditions else None,
                sort=sort,
                desc=direction == "desc",
                per_page=per_page,
                page=page,
            ),
            scope=scope_for_user(),
        )
        # the page says which window was applied only once Kea's database has answered for it, as before
        minutes_applied = window_minutes
        total, expiring_soon = found.total, found.expiring_soon
        with __store.statements(beside_leases=True) as db:
            for row in found.rows:
                mac = ":".join(row["mac_hex"][i : i + 2] for i in range(0, 12, 2)) if row["mac_hex"] else ""
                leases_list.append(
                    {
                        **row,
                        "mac": mac,
                        "subnet_id": row["subnet_id"],
                        "subnet_name": extensions.SUBNET_MAP.get(row["subnet_id"], {}).get("name", ""),
                    }
                )
            # Build set of MACs that have reservations — single query, O(1) lookup per lease
            if leases_list:
                mac_hexes = [row["mac"].replace(":", "") for row in leases_list if row.get("mac")]
                if mac_hexes:
                    placeholders = ",".join(["%s"] * len(mac_hexes))
                    with db.cursor() as res_cur:
                        res_cur.leases_leases_1(
                            placeholders=placeholders, V4_RESERVATION=V4_RESERVATION, mac_hexes=mac_hexes
                        )
                        host_rows = res_cur.fetchall()
                        # Q206 (SP-1): the summary's "N reserved" is a number a viewer reads, so it counts only a reservation the caller may see; a hidden subnet's
                        # reservation never changes a visible answer. Q250: ONE rule (`sees_reservation_in`: the caller's subnets and Kea's global ones), and the admin's
                        # checkbox and menu read it too. `has_reservation` read every subnet, so a one-subnet admin's row for a client reserved only in a hidden
                        # subnet had a disabled box titled Reserved and "View reservation" where Create, Explain and Release belong.
                        reserved_visible = {
                            row["mac_hex"].upper()
                            for row in host_rows
                            if sees_reservation_in(current_user, row["subnet_id"])
                        }
                        # (Q251) of those, the ones the Reservations list can show: it lists a reservation of a subnet (an id above 0), never Kea's global
                        # ones. A client reserved only globally has "View reservation (global)" in its menu, to its Investigate page.
                        reserved_listed = {
                            row["mac_hex"].upper()
                            for row in host_rows
                            if row["subnet_id"]
                            and row["subnet_id"] > 0
                            and sees_reservation_in(current_user, row["subnet_id"])
                        }
            for lease in leases_list:
                # Q248 (addition 5): the row's "Reserved" mark is what the summary counts - a reservation the caller may see. (Q250) `has_reservation`, which the
                # admin's checkbox and menu read, is the same answer.
                lease["reserved"] = lease["mac"].replace(":", "").upper() in reserved_visible
                lease["has_reservation"] = lease["reserved"]
                lease["reservation_listed"] = lease["mac"].replace(":", "").upper() in reserved_listed
    except __store.SAID_WHY as e:
        # (Q266, BO5) the store said why: its own sentence, which carries no credential and no driver's text
        logger.error(f"Could not load leases: {e}")
        flash(e.sentence, "error")
    except Exception as e:
        logger.error(f"Could not load leases: {e}")
        flash("Could not load leases. Check server logs for details.", "error")
    pages = max(1, (total + per_page - 1) // per_page) if per_page else 1
    mac_list = [row["mac"] for row in leases_list if row.get("mac")]
    device_info = __fp.get_device_info_map(mac_list)
    template_vars = {
        "leases": leases_list,
        "page": page,
        "pages": pages,
        "total": total,
        "subnet_filter": subnet_filter,
        "minutes": minutes,
        "search": search,
        "show_expired": show_expired,
        "subnet_map": accessible_subnet_map,
        "sort": sort,
        "direction": direction,
        "device_info": device_info,
        "per_page": per_page_param,
        "get_manufacturer_icon_url": __fp.get_manufacturer_icon_url,
        "device_type_display": __fp.DEVICE_TYPE_DISPLAY,
        "view_mode": "v4",
        "subnet6_map": accessible_subnet6_map(),
        # Q206 (AV4): what the summary line inside the results partial says. The subnet's name is the FILTER's own - `subnet_filter` was reset to "all" above for a subnet the caller may
        # not see, so a hidden subnet's name never reaches the page.
        "subnet_filter_name": __view_prefs.subnet_filter_name(subnet_filter, accessible_subnet_map),
        "expiring_soon": expiring_soon,
        # Q249: the lease ROWS shown that carry the mark - what the link beside the number (?reserved=1) lists. It counted hardware addresses, so one reserved
        # client holding two leases read "1 reserved" above a filter that lists two.
        "reserved_count": sum(1 for lease in leases_list if lease.get("reserved")),
        "minutes_applied": minutes_applied,
        "reserved_only": reserved_only,
        "expiring_only": expiring_only,
    }
    if request.headers.get("HX-Request") == "true" and request.headers.get("HX-History-Restore-Request") != "true":
        # v4.4.6 fix: previously rendered only _lease_rows.html (the
        # <tbody> contents), leaving the sort-link headers and pagination
        # controls — both rendered outside the htmx swap target — stuck
        # with whatever subnet/minutes/search/per_page values were in the
        # URL at the last full page load. Any filter change made via the
        # form's htmx-triggered dropdowns/search box would silently go
        # stale on those, so clicking a sort header or a page number right
        # after changing a filter would "revert" it. Rendering the whole
        # results partial (headers + rows + pagination) keeps everything
        # in sync with the live filter state on every htmx update.
        # Q206 (AV4): the summary line is part of that partial now, for the same reason.
        return __view_prefs.remember(
            make_response(render_template("_leases_results.html", **template_vars), 200), request, remembered
        )
    return __view_prefs.remember(make_response(render_template("leases.html", **template_vars)), request, remembered)


def _leases_v6():
    """
    The IPv6 Leases list (`?view=v6`). A separate function from the v4 branch above: the columns (DUID, IAID and lease type in place of MAC and
    client id) and the read are different, and the v4 path is untouched by it.

    (Q276) ONE read, `kea_store.lease6_page`: the filtering, the sort, the cut and the counts are the store's, with the caller's IPv6 subnets as
    the scope of the read, so a lease of a subnet the caller may not see is never read, listed or counted. The route only turns the query string
    into a `Lease6Query` and hands the answer to the template.
    """
    visible6 = accessible_subnet6_map()
    if not visible6:
        # Should be unreachable via the UI — the segmented control itself
        # is hidden whenever SUBNET6_MAP is empty (see leases.html) — but
        # guard directly in case of a stale bookmark or direct URL hit.
        flash("No IPv6 subnets are configured.", "error")
        return redirect(url_for("leases.leases"))

    subnet_filter = request.args.get("subnet", "all")
    search = __auth.sanitize_search(request.args.get("search", "").strip())
    show_expired = request.args.get("expired", "0") == "1"
    # (Q276) the lease type: "na" is an address (0), "pd" a delegated prefix (2); anything else is every type
    type_filter = request.args.get("type", "")
    lease_type = {"na": 0, "pd": 2}.get(type_filter)
    if lease_type is None:
        type_filter = ""
    # the history has no "ends within the hour" mark, so the filter is the live list's only (as on the v4 list)
    expiring_only = request.args.get("expiring") == "1" and not show_expired
    # (Q277) the Reserved filter: only the leases of a client that has an IPv6 reservation in the lease's own subnet. The history has no such mark either.
    reserved_only = request.args.get("reserved") == "1" and not show_expired
    sort = request.args.get("sort", "address")
    sort = sort if sort in __store.LEASE6_SORTS else "address"  # the EFFECTIVE sort reaches the template
    direction = request.args.get("dir", "asc")
    if direction not in ("asc", "desc"):
        direction = "asc"
    per_page_param, remembered = __view_prefs.resolve("leases6", request.args, request.cookies)
    try:
        per_page = int(per_page_param) if per_page_param != "all" else None
    except ValueError:
        per_page = None
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    if per_page is None:
        page = 1  # no pagination = always page 1

    subnet_id = None
    if subnet_filter != "all":
        try:
            subnet_id = int(subnet_filter)
        except ValueError:
            subnet_filter = "all"
        else:
            # v5.68.0-beta.8 (Q143) — an explicit subnet the caller may not see (or that does not exist) is a 404, the same answer
            # for both. It used to fall back to "all", and "all" was never filtered, so the fallback was the leak.
            assert_subnet6_access(subnet_id)

    leases_list = []
    total = 0
    expiring_soon = 0
    not_read = False
    scope = scope6_for_user()
    try:
        # (Q277) the clients that have a reservation, asked once for the page: the filter's answer, and the mark of each row. A read of them that
        # was refused cannot decide the filter (the page says "Not read." with the store's sentence) and shows no mark (and says nothing about it)
        reserved = None
        try:
            reserved = __store.reserved6_clients(scope=scope)
        except __store.SAID_WHY:
            if reserved_only:
                raise
        found = __store.lease6_page(
            __store.Lease6Query(
                subnet_id=subnet_id,
                lease_type=lease_type,
                search=search,
                show_expired=show_expired,
                expiring=expiring_only,
                sort=sort,
                desc=direction == "desc",
                per_page=per_page,
                page=page,
                reserved=reserved if reserved_only else None,
            ),
            scope=scope,
        )
        leases_list = found.rows
        total, expiring_soon = found.total, found.expiring_soon
        is_admin = current_user.role in ("superadmin", "admin")
        for lease in leases_list:
            lease["subnet_name"] = extensions.SUBNET6_MAP.get(lease["subnet_id"], {}).get("name", "")
            lease["reservation_key"] = __store.lease6_reservation_key(lease, reserved) if reserved else None
            lease["reservation_link"] = bool(lease["reservation_key"]) and is_admin
    except __store.SAID_WHY as e:
        # (Q275) the store's own sentence (no database is configured for IPv6, kea-dhcp6 did not answer)
        logger.error(f"Could not load IPv6 leases: {e}")
        flash(e.sentence, "error")
        leases_list, total, expiring_soon, not_read = [], 0, 0, True
    except Exception as e:
        logger.error(f"Could not load IPv6 leases: {e}")
        flash("Could not load IPv6 leases. Check server logs for details.", "error")
        leases_list, total, expiring_soon, not_read = [], 0, 0, True

    pages = max(1, (total + per_page - 1) // per_page) if per_page else 1
    template_vars = {
        "leases6": leases_list,
        "total": total,
        "page": page,
        "pages": pages,
        "per_page": per_page_param,
        "sort": sort,
        "direction": direction,
        "type_filter": type_filter,
        "expiring_only": expiring_only,
        "reserved_only": reserved_only,
        "expiring_soon": expiring_soon,
        "subnet_filter": subnet_filter,
        "search": search,
        "show_expired": show_expired,
        "subnet6_map": visible6,
        "view_mode": "v6",
        # (Q276, BX4) the read could not be made: the page does not print a count or a pager, and its one row says so
        "not_read": not_read,
    }
    if request.headers.get("HX-Request") == "true" and request.headers.get("HX-History-Restore-Request") != "true":
        return __view_prefs.remember(
            make_response(render_template("_leases6_results.html", **template_vars), 200), request, remembered
        )
    return __view_prefs.remember(make_response(render_template("leases.html", **template_vars)), request, remembered)


@bp.route("/leases/delete-stale", methods=["POST"])
@login_required
@_admin_required
def delete_stale_leases():
    # v4.4.9: previously deleted stale leases across every subnet
    # system-wide regardless of the acting admin's subnet_access — a
    # subnet-restricted admin clicking this button on their own filtered
    # view was actually wiping stale leases everywhere, not just their
    # own subnets. Scoped to accessible subnets, same pattern as every
    # read-side subnet restriction elsewhere in the app.
    try:
        deleted = __store.delete_stale_leases(scope=scope_for_user())
        warning = getattr(deleted, "warning", "")
        # (Q269) where Kea's servers are a pair the delete went to each of them: a server that did not answer is ONE line, not one per lease
        flash(f"Deleted {_plural(deleted, 'expired/stale lease')}.", "success")
        if warning:
            flash(warning, "warning")
        __user.audit("DELETE_STALE_LEASES", "leases", f"Deleted {deleted}{_servers_audit(deleted)}")
    except __store.StoreUnavailable as e:
        # (Q266, BO5) the store said why: its own sentence. Where leases are read from Kea itself each one is deleted by a command of its own,
        # so the ones before a fault stand (`e.done`): the audit log has them, and the sentence says how many
        logger.error(f"Error deleting stale leases: {e}")
        if e.done:
            __user.audit("DELETE_STALE_LEASES", "leases", f"Deleted {e.done} Stopped=1")
        flash(e.sentence, "warning" if e.done else "error")
    except Exception as e:
        logger.error(f"Error deleting stale leases: {e}")
        flash("Error deleting stale leases. Check server logs for details.", "error")
    return redirect(url_for("leases.leases"))


#: (Q257) what a release of a reserved client's lease is answered: nothing was released
RELEASE_RESERVED = "The client that holds {ip} has a reservation, so its lease was not released: Kea would give it the reserved address again."


def _servers_audit(released) -> str:
    """(Q269) What the audit row adds when a delete went to more than one Kea server: ` Servers=<name>:<0|3|none>,...`. Nothing for one server or
    for a store that reads Kea's database (the `int` it returns carries no servers)."""
    servers = getattr(released, "servers", None) or []
    if len(servers) < 2:
        return ""
    return " Servers=" + ",".join(f"{s['name']}:{'none' if s['result'] is None else s['result']}" for s in servers)


def _holder_is_reserved(cur, row, statement: str = "leases_release_lease_1") -> bool:
    """Whether the client that holds a lease (`row`: `kea_store.active_lease_to_release`) has a reservation this account counts: by its hardware
    address (the rule of the row's menu and checkbox, `V4_RESERVATION`) or (Q266, BO26) by its client identifier, which the page's mark does
    not read and Kea honors the same way. `cur` is the holder's `statements(beside_leases=True)`."""
    try:
        __store.require_config_rows()  # (Q269, BR22) a file that cannot be read is not "this client has no reservation in it"
    except __store.StoreUnavailable as e:
        raise __store.StoreUnavailable(f"Jen could not tell whether this client has a reservation: {e.sentence}") from e
    getattr(cur, statement)(V4_RESERVATION=V4_RESERVATION, row=row)
    if any(sees_reservation_in(current_user, h["subnet_id"]) for h in cur.fetchall()):
        return True
    if not row.get("client_id_hex"):
        return False
    cur.reserved_subnets_of_client_id(row["client_id_hex"])
    return any(sees_reservation_in(current_user, h["subnet_id"]) for h in cur.fetchall())


@bp.route("/leases/release", methods=["POST"])
@login_required
@_admin_required
def release_lease():
    ip = request.form.get("ip", "").strip()
    if not ip:
        flash("No IP address specified.", "error")
        return redirect(url_for("leases.leases"))
    try:
        # v4.4.9: check which subnet this IP actually belongs to
        # before touching it — previously any admin could release
        # any lease system-wide by IP alone, no subnet check at all.
        # (every subnet: the row's subnet is judged on the lines below)
        row = __store.active_lease_to_release(ip, scope=__store.Scope.ALL)
        if not row:
            flash(f"No active lease found for {ip}.", "warning")
            return redirect(url_for("leases.leases"))
        if not current_user.can_access_subnet(row["subnet_id"]):
            # v5.69.0-beta.2 (Q171): the same sentence and status as an IP with no lease - a different one told a restricted admin which hidden addresses are leased
            flash(f"No active lease found for {ip}.", "warning")
            return redirect(url_for("leases.leases"))
        with __store.statements(beside_leases=True) as db, db.cursor() as cur:
            # (Q257) the rule of the row's menu, which offers no "Release lease" for a reserved client, and of the bulk release below: a hand-made post
            # released the lease of a client with a reservation.
            if _holder_is_reserved(cur, row):
                flash(RELEASE_RESERVED.format(ip=ip), "warning")
                return redirect(url_for("leases.leases"))
        # (the lease was read and its subnet judged above) (Q266) the lease is deleted: see `kea_store.release_lease`
        affected = __store.release_lease(ip, scope=__store.Scope.ALL)
        if affected:
            warning = getattr(affected, "warning", "")
            if warning:
                # (Q269) deleted on one Kea server, another did not answer and still holds it: the sentence names it
                flash(warning, "warning")
            else:
                flash(f"Lease for {ip} released.", "success")
            __user.audit(
                "RELEASE_LEASE", "leases", f"Released {ip} by {current_user.username}{_servers_audit(affected)}"
            )
        else:
            flash(f"No active lease found for {ip}.", "warning")
    except __store.SAID_WHY as e:
        # (Q266, BO5) the store said why: its own sentence, which carries no credential and no driver's text
        logger.error(f"Error releasing lease {ip}: {e}")
        flash(e.sentence, "error")
    except Exception as e:
        logger.error(f"Error releasing lease {ip}: {e}")
        flash("Error releasing lease. Check server logs for details.", "error")
    return redirect(url_for("leases.leases"))


@bp.route("/leases/bulk-release", methods=["POST"])
@login_required
@_admin_required
def bulk_release_leases():
    """
    Release multiple active, non-reserved leases at once — e.g.
    clearing a block of leases before subnet maintenance, or a bulk
    cleanup of devices that are clearly gone. Mirrors
    reservations.py's bulk_delete_reservations() in shape: per-item
    subnet-access check (a bulk action can't be used to touch a
    subnet a restricted admin couldn't touch one at a time), and a
    single summary flash rather than one per lease.

    Reserved leases are excluded here the same way they're excluded
    from the single-lease "Release lease" action (`release_lease`
    asks the same question since Q257) — releasing a
    reserved IP's active binding doesn't accomplish much, since Kea
    will just reissue the same reservation on the next renewal. The
    template only renders a checkbox for non-reserved rows in the
    first place, but this is re-checked server-side too, since a
    request here isn't required to have come from that exact form.
    """
    ips = request.form.getlist("ips[]")
    if not ips:
        flash("No leases selected.", "error")
        return redirect(url_for("leases.leases"))

    released = 0
    errors = 0
    missed: dict = {}  # (Q269) servers that did not answer a delete -> how many leases they still hold
    try:
        try:
            __store.require_config_rows()  # (Q269, BR22) nothing is released while whether a client is reserved cannot be told
        except __store.StoreUnavailable as e:
            flash(f"Jen could not tell whether these clients have a reservation: {e.sentence}", "error")
            return redirect(url_for("leases.leases"))
        with __store.statements(beside_leases=True) as db, db.cursor() as cur:
            for ip in ips:
                try:
                    # every subnet: the row's subnet is judged on the lines below
                    row = __store.active_lease_to_release(ip, scope=__store.Scope.ALL)
                    if not row:
                        errors += 1
                        continue
                    if not current_user.can_access_subnet(row["subnet_id"]):
                        errors += 1
                        continue
                    # (Q251) "reserved" is the rule of the row's checkbox (`sees_reservation_in` over the client's IPv4 `hosts` rows, the query of the
                    # list): this asked only for a reservation in the lease's OWN subnet, so a hand-made post released the lease of a client with a
                    # global reservation, whose box the page disables.
                    if _holder_is_reserved(cur, row, "leases_bulk_release_leases_1"):
                        errors += 1
                        continue
                    # a server that did not answer one delete is not waited for again in this request
                    result = __store.release_lease(ip, scope=__store.Scope.ALL, skip=tuple(missed))
                    for answer in getattr(result, "servers", None) or []:
                        if answer["result"] is None:
                            missed[answer["name"]] = missed.get(answer["name"], 0) + 1
                    if result:
                        released += 1
                    else:
                        errors += 1
                except Exception:
                    errors += 1
    except Exception as e:
        logger.error(f"Bulk release leases error: {e}")
        if released:
            # (Q265, BO14) each lease is released and saved as it is reached, so the ones before the failure stand: the page says so and the audit
            # log has them. It used to say only "failed", with no audit row, while they stood.
            flash(
                f"Released {_plural(released, 'lease')}, then the bulk release failed. Check server logs for details.",
                "warning",
            )
            __user.audit(
                "BULK_RELEASE_LEASES",
                "leases",
                f"Released={released} Errors={errors} Stopped=1 by {current_user.username}",
            )
        else:
            flash("Bulk release failed. Check server logs for details.", "error")
        return redirect(url_for("leases.leases"))

    flash(
        f"Released {_plural(released, 'lease')}." + (f" {errors} failed or skipped." if errors else ""),
        "success" if errors == 0 and not missed else "warning",
    )
    if missed:
        # (Q269) ONE line for the whole bulk release, naming each server that did not answer and how many of the leases it still holds
        names = ", ".join(f"{name} ({_plural(count, 'lease')})" for name, count in missed.items())
        flash(
            f"{names} did not answer, and still hold what they held: Kea's servers copy leases to each other, so those leases can come back. "
            "Release them again when the server answers.",
            "warning",
        )
    audit_servers = f" NotReached={','.join(missed)}" if missed else ""
    __user.audit(
        "BULK_RELEASE_LEASES",
        "leases",
        f"Released={released} Errors={errors}{audit_servers} by {current_user.username}",
    )
    return redirect(url_for("leases.leases"))


# ─────────────────────────────────────────
# IPv6 release (Q276)
# ─────────────────────────────────────────


def _require_ipv6():
    """(Q276) A v6 write answers 404 while IPv6 is off, whatever `[subnets6]` says (the lines of `reservations._require_ipv6`)."""
    if not __kea6.is_ipv6_enabled():
        abort(404)


def _lease6_label(row) -> str:
    """The address of an IPv6 lease as the page prints it: a delegated prefix with its length."""
    return f"{row['address']}/{row['prefix_len']}" if row["lease_type"] == 2 else row["address"]


def _lease6_to_release_of_mine(address):
    """(Q276) The current IPv6 lease at `address` when its subnet is one the signed-in account may see, else None. The read is of every subnet
    (the door's `lease6_to_release` answers for `Scope.ALL` only) and the row's subnet is judged HERE, before anything is sent to Kea."""
    row = __store.lease6_to_release(address, scope=__store.Scope.ALL)
    mine = accessible_subnet6_map()
    if not row or row["subnet_id"] not in mine:
        return None
    row["subnet_name"] = (
        mine[row["subnet_id"]].get("name") or row["subnet_id"]
    )  # the caller's own map: the name of a subnet it may see
    return row


@bp.route("/leases/release6", methods=["POST"])
@login_required
@_admin_required
def release_lease6():
    _require_ipv6()
    address = request.form.get("address", "").strip()
    back = url_for("leases.leases", view="v6")
    if not address:
        flash("No IPv6 address specified.", "error")
        return redirect(back)
    try:
        # (every subnet: the row's subnet is judged just below) the same sentence for an address with no lease and for one in a subnet the
        # caller may not see: a different one would tell a restricted admin which hidden addresses are leased (Q171)
        row = _lease6_to_release_of_mine(address)
        if not row:
            flash(f"No active lease found for {address}.", "warning")
            return redirect(back)
        label = _lease6_label(row)
        affected = __store.release_lease6(row["address"], scope=__store.Scope.ALL)
        if affected:
            warning = getattr(affected, "warning", "")
            if warning:
                # deleted on one Kea server, another did not answer and still holds it: the sentence names it
                flash(warning, "warning")
            else:
                flash(f"Lease for {label} released.", "success")
            __user.audit(
                "RELEASE_LEASE6",
                "leases",
                f"Released {label} in {row['subnet_name']} (DUID {row['duid_hex'] or 'none'}) by {current_user.username}{_servers_audit(affected)}",
            )
        else:
            flash(f"No active lease found for {address}.", "warning")
    except __store.SAID_WHY as e:
        logger.error(f"Error releasing IPv6 lease {address}: {e}")
        flash(e.sentence, "error")
    except Exception as e:
        logger.error(f"Error releasing IPv6 lease {address}: {e}")
        flash("Error releasing lease. Check server logs for details.", "error")
    return redirect(back)


@bp.route("/leases/bulk-release6", methods=["POST"])
@login_required
@_admin_required
def bulk_release_leases6():
    """Release several IPv6 leases at once, as `bulk_release_leases` does for IPv4: each address is read, its subnet judged against the caller's
    own IPv6 subnets one at a time (a bulk action cannot touch a subnet the caller could not touch singly), and one summary flash."""
    _require_ipv6()
    addresses = request.form.getlist("addresses")
    back = url_for("leases.leases", view="v6")
    if not addresses:
        flash("No leases selected.", "error")
        return redirect(back)

    released = 0
    errors = 0
    missed: dict = {}  # servers that did not answer a delete -> how many leases they still hold
    try:
        for address in addresses:
            try:
                row = _lease6_to_release_of_mine(address)
                if not row:
                    errors += 1
                    continue
                # a server that did not answer one delete is not waited for again in this request
                result = __store.release_lease6(row["address"], scope=__store.Scope.ALL, skip=tuple(missed))
                for answer in getattr(result, "servers", None) or []:
                    if answer["result"] is None:
                        missed[answer["name"]] = missed.get(answer["name"], 0) + 1
                if result:
                    released += 1
                else:
                    errors += 1
            except __store.SAID_WHY:
                raise  # the store said why it cannot be read or written: the rest would fail the same way
            except Exception as e:
                logger.error(f"Bulk release of IPv6 lease {address}: {e}")
                errors += 1
    except __store.SAID_WHY as e:
        logger.error(f"Bulk release IPv6 leases error: {e}")
        if released:
            # each lease is released as it is reached, so the ones before the failure stand: the page says so and the audit log has them
            flash(f"Released {_plural(released, 'lease')}, then it stopped: {e.sentence}", "warning")
            __user.audit(
                "BULK_RELEASE_LEASE6",
                "leases",
                f"Released={released} Errors={errors} Stopped=1 by {current_user.username}",
            )
        else:
            flash(e.sentence, "error")
        return redirect(back)

    flash(
        f"Released {_plural(released, 'lease')}." + (f" {errors} failed or skipped." if errors else ""),
        "success" if errors == 0 and not missed else "warning",
    )
    if missed:
        names = ", ".join(f"{name} ({_plural(count, 'lease')})" for name, count in missed.items())
        flash(
            f"{names} did not answer, and still hold what they held: Kea's servers copy leases to each other, so those leases can come back. "
            "Release them again when the server answers.",
            "warning",
        )
    audit_servers = f" NotReached={','.join(missed)}" if missed else ""
    __user.audit(
        "BULK_RELEASE_LEASE6",
        "leases",
        f"Released={released} Errors={errors}{audit_servers} by {current_user.username}",
    )
    return redirect(back)


MAX_IPMAP_ADDRESSES = 2048  # sanity cap so a misconfigured huge pool can't render tens of thousands of cells


def _get_pools(subnet_id):
    """Fetch ALL pool ranges (start, end) from live Kea config for a subnet.

    A subnet can have more than one pool stanza (very common on larger
    subnets, e.g. a /23 split into two /24-sized pools) — every pool must be
    returned, not just the first.
    """
    pools = []
    try:
        result = __kea.kea_command("config-get", server=__kea.get_active_kea_server())
        if result.get("result") == 0:
            from jen.services.kea_config_view import iter_subnet4

            for s, _sn in iter_subnet4(result["arguments"].get("Dhcp4", {})):
                if s["id"] == subnet_id:
                    for p in s.get("pools", []):
                        pool_str = p.get("pool", "") if isinstance(p, dict) else str(p)
                        # v5.69.0-beta.3 (Q172): what a pool IS is `jen.services.pools.parse_pool`'s question (`a - b`, `a-b` or a CIDR); this used to keep only
                        # the strings with a "-" in them, so a pool written as `10.0.0.0/25` - which Kea accepts - had no cells on the map at all
                        span = parse_pool(pool_str)
                        if span is not None:
                            pools.append((str(ipaddress.IPv4Address(span[0])), str(ipaddress.IPv4Address(span[1]))))
    except Exception:
        pass
    return pools


def _build_pool_blocks(pools):
    """Turn [(start, end), ...] into renderable blocks of individual IPs,
    handling ranges that cross octet boundaries (e.g. 10.0.0.250-10.0.1.10),
    and capping total size so a bad config can't blow up the page."""
    blocks = []
    truncated = False
    total = 0
    for start, end in pools:
        try:
            start_ip = ipaddress.IPv4Address(start)
            end_ip = ipaddress.IPv4Address(end)
        except ValueError:
            continue
        if int(end_ip) < int(start_ip):
            continue
        remaining_budget = MAX_IPMAP_ADDRESSES - total
        if remaining_budget <= 0:
            truncated = True
            break
        span = int(end_ip) - int(start_ip) + 1
        if span > remaining_budget:
            end_ip = ipaddress.IPv4Address(int(start_ip) + remaining_budget - 1)
            truncated = True
        ips = [str(ipaddress.IPv4Address(i)) for i in range(int(start_ip), int(end_ip) + 1)]
        blocks.append({"start": start, "end": str(end_ip), "ips": ips})
        total += len(ips)
        if truncated:
            break
    return blocks, truncated


@bp.route("/ipmap")
@login_required
def ipmap():
    # v4.4.9: subnet_filter was validated against the full SUBNET_MAP
    # only — the dropdown UI correctly only offered accessible subnets,
    # but the URL parameter itself wasn't enforced, so a restricted user
    # could edit the URL and view leases/reservations for any subnet.
    accessible_map = current_user.filter_subnet_map(extensions.SUBNET_MAP)
    if not accessible_map:
        # v5.68.0-beta.22 (Q157): a user who may see no subnet at all - a restricted account whose access list names only subnets that have since left
        # `[subnets]`, or an empty one - used to fall back to the FIRST CONFIGURED subnet, and the page then queried and printed that subnet's leases,
        # reservations and CIDR. Nothing is queried and nothing of any subnet is rendered.
        return render_template(
            "ipmap.html",
            no_subnets=True,
            leases={},
            reservations={},
            used={},
            pool_blocks=[],
            pool_truncated=False,
            max_ipmap_addresses=MAX_IPMAP_ADDRESSES,
            subnet_filter=None,
            subnet_id=None,
            subnet_map={},
            cidr="",
        )
    default_subnet = list(accessible_map.keys())[0]
    subnet_filter = request.args.get("subnet", default_subnet)
    try:
        subnet_filter = int(subnet_filter)
        if subnet_filter not in accessible_map:
            subnet_filter = default_subnet
    except (ValueError, IndexError):
        subnet_filter = default_subnet
    leases_by_ip = {}
    reservations_by_ip = {}
    cidr = extensions.SUBNET_MAP.get(subnet_filter, {}).get("cidr", "")
    try:
        # the one subnet this account was checked for above (`accessible_map`)
        for row in __store.active_leases_of_subnet(subnet_filter, scope=scope_for_user()):
            mac = ":".join(row["mac_hex"][i : i + 2] for i in range(0, 12, 2)) if row["mac_hex"] else ""
            leases_by_ip[row["ip"]] = {"hostname": row["hostname"] or "", "mac": mac, "type": "dynamic"}
        with __store.statements(beside_leases=True) as db, db.cursor() as cur:
            cur.leases_ipmap_1(subnet_filter=subnet_filter)
            for row in cur.fetchall():
                mac = ":".join(row["mac_hex"][i : i + 2] for i in range(0, 12, 2)) if row["mac_hex"] else ""
                reservations_by_ip[row["ip"]] = {"hostname": row["hostname"] or "", "mac": mac, "type": "reserved"}
    except __store.SAID_WHY as e:
        # (Q266, BO5) the store said why: its own sentence, which carries no credential and no driver's text
        logger.error(f"Could not load IP map: {e}")
        flash(e.sentence, "error")
    except Exception as e:
        logger.error(f"Could not load IP map: {e}")
        flash("Could not load IP map. Check server logs for details.", "error")

    pools = _get_pools(subnet_filter)
    pool_blocks, pool_truncated = _build_pool_blocks(pools)
    used = {}
    used.update(leases_by_ip)
    used.update(reservations_by_ip)  # a reservation on a leased IP shows as "reserved"

    return render_template(
        "ipmap.html",
        leases=leases_by_ip,
        reservations=reservations_by_ip,
        used=used,
        pool_blocks=pool_blocks,
        pool_truncated=pool_truncated,
        max_ipmap_addresses=MAX_IPMAP_ADDRESSES,
        subnet_filter=subnet_filter,
        subnet_id=subnet_filter,
        subnet_map=current_user.filter_subnet_map(extensions.SUBNET_MAP),
        cidr=cidr,
    )


# ─────────────────────────────────────────
# Reservations
# ─────────────────────────────────────────

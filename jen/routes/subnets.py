"""
jen/routes/subnets.py
──────────────────────
Subnet view and editing routes.
"""

import copy
import functools
import hashlib
import ipaddress
import json
import logging
import os
import re
import threading
import time
import uuid

from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required

import jen.config as __config
import jen.models.db as __db
import jen.models.user as __user
import jen.services.auth as __auth
import jen.services.dhcp6_import as __d6
import jen.services.dhcp_options as __opts
import jen.services.import_compare as __compare
import jen.services.ipv6_cards as __cards
import jen.services.isc_dhcp6_import as __isc6
import jen.services.isc_dhcp_import as __isc
import jen.services.kea as __kea
import jen.services.kea6 as __kea6
import jen.services.kea_api_config as __api
import jen.services.kea_changeset as __changeset
import jen.services.kea_classes as __classes
import jen.services.kea_config_edit as __edit
import jen.services.kea_config_view as __view
import jen.services.kea_host as __host
import jen.services.kea_store as __store
import jen.services.opened_form as __opened
import jen.services.pd_pools6 as __pd
import jen.services.pools as __pools
import jen.services.subnet_tones as __tones
import jen.services.win_dhcp6_import as __win6
import jen.services.win_dhcp_import as __win
from jen import extensions
from jen.services.access import (
    accessible_subnet6_map,
    assert_subnet6_access,
    can_access_subnet6,
    drop_subnet_from_grants,
    scope_for_user,
)
from jen.services.access import admin_required as _admin_required
from jen.services.access import assert_subnet_access as _assert_subnet_access
from jen.services.access import recent_auth_required as _recent_auth_required
from jen.services.access import superadmin_required as _superadmin_required
from jen.services.forms import flash_field
from jen.services.reltime import plural as _plural
from jen.services.text import is_whole, lifetime_error
from jen.services.text import whole as __whole

logger = logging.getLogger(__name__)
bp = Blueprint("subnets", __name__)


def _JEN_VERSION():
    from jen import JEN_VERSION

    return JEN_VERSION


# ── Optimistic concurrency (v5.16.0 — Q11; per-server v5.19.1 — Q14) ────────
#
# The edit forms carry one `base_sha_<server id>` per SSH-capable server —
# the SHA of kea-dhcp4/6.conf on THAT server as it was when the form was
# opened. On submit each is passed to kea_host.apply_config as
# expect_sha256 for that same server; a v2 helper refuses the write
# atomically if the file changed underneath, a v1 / legacy host gets a
# best-effort compare. The add / delete / move routes have no earlier
# form, so they pass the SHA read at the top of the same request (a much
# shorter window, still worth guarding) — those are unaffected here.
#
# v5.19.1 fix: this used to be ONE sha (the active server's) sent to
# EVERY SSH server. Two HA nodes never have a byte-identical
# kea-dhcp4.conf (this-server-name, peers, interfaces), so with helper v2
# on both, the second node conflicted on every single edit. Each server
# now gets its own sha, read from its own file.


def _form_base_sha(server):
    return (request.form.get(f"base_sha_{server['id']}") or "").strip() or None


def _opened_shas():
    """(Q291, B2-F7, B2-F8) `expected_sha_for` of a form drawn before its save: `_form_base_sha` where the post carries the digests of its page, else None (the
    change set then guards each write with what it has just read, as for a post that has no page)."""
    return _form_base_sha if any(name.startswith("base_sha_") for name in request.form) else None


def _config_shas(service):
    """{server id: sha | None} for every SSH-capable server's current
    kea-dhcp4/6.conf — one per row in the edit form's hidden fields. None
    for a v1/legacy host or any read error (that server's guard then
    degrades to a best-effort compare or, with no sha at all, no guard)."""
    shas = {}
    for server in extensions.KEA_SERVERS:
        if __changeset._transport(server, service) == "off":
            continue  # a read-only server: the form's guard sha is for the servers the change will be written to
        try:
            _cfg, sha = __host.read_via_transport(server, service)
        except Exception:
            sha = None
        shas[server["id"]] = sha
    return shas


NO_IMPORT_TARGET = "No Kea server takes configuration changes: every server is Read-only. Switch one under Settings → Kea → Write mode (or give it an SSH host) before you can preview or apply an import."
NO_WRITE_TARGET_ROW = {
    "name": "no server",
    "ok": False,
    "message": "no server takes this change: every server is Read-only (switch one under Settings → Kea → Write mode)",
}
NO_WRITE_TARGET_ROW6 = {
    "name": "no server",
    "ok": False,
    "message": "no server takes this change: none has an SSH host or kea-dhcp6 on Live API (dhcp6 is changed over SSH or the API; Settings → Kea → SSH or Write mode)",
}


def _preview_answer(diff, server_results, *, v6=False):
    """The JSON a subnet preview answers (Q218 BH6 g, AC26): the servers the change will be written to, each with its verdict. A fleet with NO write target has no verdict to give, and "all of none passed" is
    not a pass: it answers `all_passed: false` with one row that says why, so Apply stays disabled and the operator reads the reason."""
    rows = list(server_results) or [dict(NO_WRITE_TARGET_ROW6 if v6 else NO_WRITE_TARGET_ROW)]
    return jsonify(
        {"ok": True, "no_changes": False, "diff": diff, "servers": rows, "all_passed": all(r["ok"] for r in rows)}
    )


def _conflict_flash(server_name):
    return (
        f"The Kea config on {server_name} changed since you opened this form — "
        "your edit was NOT applied. Reload and try again."
    )


def _reword_edit_restart_lines(lines, summary, daemon_label="Kea"):
    """edit_subnet_post/edit_subnet6_post predate kea_changeset.py and have
    their own long-tested restart wording ("config validated, updated and
    restarted" — see tests/test_kea6_subnets.py::
    test_successful_apply_restarts_kea6) that doesn't match
    kea_changeset's generic "{summary}, {daemon_label} restarted" success
    line. Rewrite just those two known shapes back to the original text
    rather than teaching the shared module a per-caller template.
    v5.65.8 (Q97) - the "restart Kea manually" shape this once also rewrote
    is gone: since v5.65.1 a restart that fails rolls the change back, so
    only the success shape is reworded."""
    ok_old = f"{summary}, {daemon_label} restarted"
    out = []
    for style, text in lines:
        text = text.replace(ok_old, "config validated, updated and restarted")
        out.append((style, text))
    return out


@bp.route("/subnets")
@login_required
def subnets():
    subnet_data = []
    # Fetch Kea config for lease times, timers, pools
    kea_subnets = {}
    shared_networks = []
    kea_config_error = None
    try:
        result = __kea.kea_command("config-get", server=__kea.get_active_kea_server())
        if result.get("result") != 0:
            # v5.28.1 (Q26, D3) — this used to be swallowed silently, so
            # e.g. a direct-mode host answering as the wrong daemon
            # (D1) rendered an otherwise-normal-looking page with every
            # subnet's lease-time/pool/gateway/DNS fields just blank.
            kea_config_error = result.get("text")
        if result.get("result") == 0:
            cfg = result["arguments"]["Dhcp4"]
            shared_networks = __view.shared_networks4(cfg)
            global_lifetime = cfg.get("valid-lifetime", 0)
            global_renew = cfg.get("renew-timer", 0)
            global_rebind = cfg.get("rebind-timer", 0)
            for s, sn_name in __view.iter_subnet4(cfg):
                pools = []
                for p in s.get("pools", []):
                    pool_str = p.get("pool", "") if isinstance(p, dict) else str(p)
                    if pool_str:
                        pools.append(pool_str)
                routers = __opts.value_at(s, 3)
                dns_servers = __opts.value_at(s, 6)
                options_here, options_inherited = __opts.count_here_and_inherited(cfg, s["id"])
                # Q205 (AU7): the card's expandable list is read by the SAME service as the options page (`effective_options`: global -> shared network -> subnet, each row with where it comes from)
                option_rows = __opts.effective_options(cfg, s["id"])
                kea_subnets[s["id"]] = {
                    "pool_defs": s.get("pools", []),
                    "option_rows": option_rows,
                    "valid_lifetime": s.get("valid-lifetime", global_lifetime),
                    "renew_timer": s.get("renew-timer", global_renew),
                    "rebind_timer": s.get("rebind-timer", global_rebind),
                    "pools": pools,
                    "routers": routers,
                    "dns_servers": dns_servers,
                    "shared_network": sn_name,
                    "options_here": options_here,
                    "options_inherited": options_inherited,
                    "classes": __classes.guard_classes(s),
                }
    except Exception:
        pass
    from jen.services.setting_bounds import bounded_setting

    threshold = bounded_setting("alert_threshold_pct")  # (Q226, AL9)
    try:
        with __store.statements(beside_leases=True) as db:
            accessible_subnet_map = current_user.filter_subnet_map(extensions.SUBNET_MAP)
            subnet_scope = scope_for_user()
            active_by_subnet = __store.active_counts(list(accessible_subnet_map), scope=subnet_scope)
            with db.cursor() as cur:
                for subnet_id, info in accessible_subnet_map.items():
                    if subnet_id not in active_by_subnet:
                        continue  # (Q265, BO25) the subnet left the map, or this caller's scope, after the list above was made: it is not in the answer
                    active = active_by_subnet[subnet_id]
                    cur.subnets_subnets_1(subnet_id=subnet_id)
                    reserved = cur.fetchone()["cnt"]
                    kea = kea_subnets.get(subnet_id, {})
                    usage = _subnet_usage(subnet_scope, subnet_id, kea, active, threshold)
                    subnet_data.append(
                        {
                            "id": subnet_id,
                            "name": info["name"],
                            "cidr": info["cidr"],
                            "active": active,
                            "usage": usage,
                            "option_rows": kea.get("option_rows", []),
                            "reserved": reserved,
                            "valid_lifetime": kea.get("valid_lifetime", 0),
                            "renew_timer": kea.get("renew_timer", 0),
                            "rebind_timer": kea.get("rebind_timer", 0),
                            "pools": kea.get("pools", []),
                            "routers": kea.get("routers", ""),
                            "dns_servers": kea.get("dns_servers", ""),
                            "shared_network": kea.get("shared_network"),
                            "options_here": kea.get("options_here", 0),
                            "options_inherited": kea.get("options_inherited", 0),
                            "classes": kea.get("classes", []),
                        }
                    )
    except __store.SAID_WHY as e:
        # (Q266, BO5) the store said why: its own sentence, which carries no credential and no driver's text
        logger.error(f"Could not load subnet data: {e}")
        flash(e.sentence, "error")
    except Exception as e:
        logger.error(f"Could not load subnet data: {e}")
        flash("Could not load subnet data. Check server logs for details.", "error")

    # v5.15.0 — order the cards: top-level subnets first, then grouped by
    # shared network in the order Kea declares them. The template renders a
    # heading whenever `shared_network` changes.
    _net_order = {n["name"]: i for i, n in enumerate(shared_networks)}
    subnet_data.sort(key=lambda d: (d.get("shared_network") is not None, _net_order.get(d.get("shared_network"), 0)))

    ssh_ready = os.path.exists(extensions.SSH_KEY_PATH) and bool(extensions.KEA_SSH_HOST)
    subnet_notes = {}
    try:
        with __db.jen_db() as jdb, jdb.cursor() as jcur:
            jcur.execute("SELECT subnet_id, notes FROM subnet_notes")
            for row in jcur.fetchall():
                subnet_notes[row["subnet_id"]] = row["notes"] or ""  # (a row that holds only a badge tone has no note)
    except Exception:
        pass
    subnets6 = _get_subnets6_data(accessible_subnet6_map())
    # (Q281) a paired IPv6 subnet is drawn inside its IPv4 card only when that card is drawn for THIS caller; else it is drawn on its own
    _drawn_v4 = {d["id"] for d in subnet_data}
    for card in subnets6:
        card["pair_drawn"] = card["paired_v4_id"] in _drawn_v4
    # (Q280) where each IPv6 subnet sits: ONE `config-get` of kea-dhcp6, made only when there is an IPv6 card to place
    layout6 = {"networks": [], "by_subnet": {}, "error": None}
    if subnets6:
        layout6 = __kea6.get_layout6()
        for card in subnets6:
            card["shared_network"] = layout6["by_subnet"].get(card["id"])
        if not current_user.all_subnets:
            # (Q281, R2) a caller without every subnet sees a network (its heading, interface-id and relay, and the Move select's choices)
            # only when it holds an IPv6 subnet the caller sees, as the IPv4 half does
            seen_networks = {card["shared_network"] for card in subnets6 if card["shared_network"]}
            layout6 = {**layout6, "networks": [n for n in layout6["networks"] if n["name"] in seen_networks]}
        for n in layout6["networks"]:
            # (Q281) the relay is read aloud, not printed as the JSON of its object
            relay = n.get("relay")
            addresses = relay.get("ip-addresses") if isinstance(relay, dict) else None
            n["relay_text"] = ", ".join(str(a) for a in addresses) if isinstance(addresses, list) else ""
    return render_template(
        "subnets.html",
        write_modes=_write_modes("dhcp4"),  # (Q290, QQ)
        write_modes6=_write_modes("dhcp6"),
        subnets=subnet_data,
        ssh_ready=ssh_ready,
        ipv6_on=__kea6.is_ipv6_enabled(),
        ssh_ready6=_dhcp6_write_targets(),
        networks6=layout6["networks"],
        layout6_error=layout6["error"],
        subnet_notes=subnet_notes,
        badge_tones=__tones.TONES,
        subnets6=subnets6,
        shared_networks=shared_networks,
        can_manage_networks=current_user.all_subnets,
        kea_config_error=kea_config_error,
    )


def _subnet_usage(scope, subnet_id, kea, active, threshold) -> dict:
    """Q205 (AU2) - the card's live usage, by the SAME definitions as the dashboard's per-subnet stats (`api_stats`): active leases are DEF-001's (`ACTIVE_LEASE4`, counted by the caller), the pool is
    DEF-002's (`pools.total_pool_size`, the union of the subnet's pools) and pool use is `pools.consumption` (the active leases INSIDE the pools). `pool_used` / `pool_size` are None when Kea's
    config could not be read (the dashboard's own word for it is "unavailable") or the measurement failed; a subnet with no pool has size 0 and no bar. `level` is "ok", "warn" (at or past the
    alert threshold the operator set) or "full" (the pool is used up)."""
    pool_defs = kea.get("pool_defs")
    if pool_defs is None:
        return {"active": active, "pool_size": None, "pool_used": None, "pct": None, "level": "unknown"}
    size = __pools.total_pool_size(pool_defs)
    if not size:
        return {"active": active, "pool_size": 0, "pool_used": 0, "pct": None, "level": "ok"}
    try:
        used = __store.pool_use(subnet_id, pool_defs, scope=scope)
    except Exception as e:
        logger.warning(f"subnets: pool consumption for subnet {subnet_id} skipped: {type(e).__name__}")
        return {"active": active, "pool_size": size, "pool_used": None, "pct": None, "level": "unknown"}
    pct = round(100 * used / size)
    level = "full" if used >= size else "warn" if pct >= threshold else "ok"
    return {"active": active, "pool_size": size, "pool_used": used, "pct": pct, "level": level}


def _get_subnets6_data(visible6) -> list:
    """
    v5.0 Phase 2 — read-only IPv6 subnet summary for the Subnets page.
    Deliberately gated on is_ipv6_enabled() rather than only checking
    whether SUBNET6_MAP is non-empty: an admin who has since disabled v6
    shouldn't keep seeing v6 cards just because [subnets6] config entries
    are still on disk — matching the "display gate checked before
    SUBNET6_MAP is ever populated" principle from Phase 1.

    Each entry carries paired_v4_id (the config's pairing, read through access.paired_v4_id) so the template can nest it as a
    second block on the matching v4 card, or render it standalone when unpaired. Only the CALLER's v6 subnets are listed
    (`visible6` is access.accessible_subnet6_map(), v5.68.0-beta.8 / Q143) - it used to be every one.
    No live Kea config-get here (unlike the v4 branch above) — Phase 2 is
    read-only against Jen's own DB layer; pool/lifetime detail for v6
    subnets is a Phase 3 write-support item once the v6 config-editing
    path exists.
    """
    if not __kea6.is_ipv6_enabled() or not extensions.SUBNET6_MAP:
        return []
    # (Q276) the leases are one read over the caller's subnets; where the install cannot read IPv6 reservations the card still shows the leases
    # and an em dash for Reserved (the sentence as its title), and the page no longer flashes the sentence
    return __cards.subnet6_cards(dict(visible6))


def _edit_fields4(cfg, subnet_id):
    """The fields of the IPv4 edit page as a `Dhcp4` section has them, None when it has no such subnet."""
    for s, _sn in __view.iter_subnet4(cfg):
        if s["id"] != subnet_id:
            continue
        pools, held = [], []
        for p in s.get("pools", []):
            pool_str = p.get("pool", "") if isinstance(p, dict) else str(p)
            if pool_str:
                pools.append(pool_str.strip())
                held.append(__classes.also_holds(p))  # (Q291, E16) what the page has no field for
        return {
            "pools": pools,
            "pools_hold": held,
            "pool_str": pools[0] if pools else "",
            "valid_lifetime": s.get("valid-lifetime", cfg.get("valid-lifetime", 0)) or "",
            "renew_timer": s.get("renew-timer", cfg.get("renew-timer", 0)) or "",
            "rebind_timer": s.get("rebind-timer", cfg.get("rebind-timer", 0)) or "",
            # (Q291, RT) options 3 and 6 of dhcp4: a sub-option of the same name or code is not the form's value
            "routers": __opts.value_at(s, 3),
            "dns_servers": __opts.value_at(s, 6),
        }
    return None


def _get_subnet_kea_data(subnet_id):
    """Fetch current subnet config from Kea for pre-populating the edit form."""
    try:
        result = __kea.kea_command("config-get", server=__kea.get_active_kea_server())
        if result.get("result") == 0:
            fields = _edit_fields4(result["arguments"]["Dhcp4"], subnet_id)
            if fields is not None:
                return fields
    except Exception:
        pass
    return {
        "pools": [],
        "pool_str": "",
        "valid_lifetime": "",
        "renew_timer": "",
        "rebind_timer": "",
        "routers": "",
        "dns_servers": "",
    }


def _get_kea_subnet_ids():
    """Return the set of subnet IDs Kea actually has configured right now."""
    try:
        result = __kea.kea_command("config-get", server=__kea.get_active_kea_server())
        if result.get("result") == 0:
            return {s["id"] for s, _sn in __view.iter_subnet4(result["arguments"].get("Dhcp4", {}))}
    except Exception:
        pass
    return set()


_ADD_SUBNET_REFUSED = "Adding a subnet needs access to all subnets."


def _overlap_message(network, new_cidr, user=None):
    """The refusal sentence for a CIDR that overlaps a subnet Jen already knows, or None. A subnet the caller may not see is never named and its CIDR is
    never printed (docs/ARCHITECTURE.md section 2: naming a subnet is access to it); the route is all-subnets only today, so this is the second wall."""
    import ipaddress

    who = user if user is not None else current_user
    hidden = False
    for sid, info in extensions.SUBNET_MAP.items():
        try:
            existing_net = ipaddress.IPv4Network(info["cidr"], strict=False)
        except Exception:
            continue
        if not network.overlaps(existing_net):
            continue
        if who.can_access_subnet(sid):
            return f"CIDR {new_cidr} overlaps with existing subnet '{info['name']}' ({info['cidr']})."
        hidden = True
    if hidden:
        return f"CIDR {new_cidr} overlaps a subnet you do not have access to."
    return None


def _keeps_typed(family: str, add_endpoint: str):
    """(Q288, MU 5) A refused Add subnet goes back to its form with what was typed: the values are held in the session for the one next visit."""

    def wrap(view):
        @functools.wraps(view)
        def run(*args, **kwargs):
            response = view(*args, **kwargs)
            if getattr(response, "location", None) == url_for(add_endpoint):
                session[f"add_kept_{family}"] = {
                    name: value[:200] for name, value in request.form.items() if name != "csrf_token" and value
                }
            return response

        return run

    return wrap


@bp.route("/subnets/add")
@login_required
@_admin_required
def add_subnet():
    if not current_user.all_subnets:
        flash(_ADD_SUBNET_REFUSED, "error")
        return redirect(url_for("subnets.subnets"))
    existing_ids = _get_kea_subnet_ids() | set(extensions.SUBNET_MAP.keys())
    suggested_id = max(existing_ids, default=0) + 1
    ssh_ready = os.path.exists(extensions.SSH_KEY_PATH) and bool(extensions.KEA_SSH_HOST)
    if not ssh_ready:
        flash("Subnet creation requires SSH to be configured. Go to Settings → Kea → SSH to set it up.", "error")
        return redirect(url_for("subnets.subnets"))
    shared_networks = []
    try:
        _r = __kea.kea_command("config-get", server=__kea.get_active_kea_server())
        if _r.get("result") == 0:
            shared_networks = [n["name"] for n in __view.shared_networks4(_r["arguments"].get("Dhcp4", {}))]
    except Exception:
        pass
    return render_template(
        "add_subnet.html",
        write_modes=_write_modes("dhcp4"),  # (Q290, QQ)
        suggested_id=suggested_id,
        shared_networks=shared_networks,
        kept=session.pop("add_kept_v4", {}),
    )


@bp.route("/subnets/add", methods=["POST"])
@login_required
@_admin_required
@_keeps_typed("v4", "subnets.add_subnet")
def add_subnet_post():
    import ipaddress

    if not current_user.all_subnets:
        flash(_ADD_SUBNET_REFUSED, "error")
        return redirect(url_for("subnets.subnets"))

    def _valid_ip(addr):
        try:
            ipaddress.IPv4Address(addr.strip())
            return True
        except Exception:
            return False

    new_id = request.form.get("subnet_id", "").strip()
    new_name = request.form.get("name", "").strip()
    new_cidr = request.form.get("cidr", "").strip()
    new_pool = request.form.get("pool", "").strip()
    lifetime = request.form.get("valid_lifetime", "").strip()
    renew = request.form.get("renew_timer", "").strip()
    rebind = request.form.get("rebind_timer", "").strip()
    routers = ",".join(s.strip() for s in request.form.get("routers", "").split(",") if s.strip())
    dns = ",".join(s.strip() for s in request.form.get("dns_servers", "").split(",") if s.strip())
    shared_network = request.form.get("shared_network", "").strip()

    # ── Validation — catch everything before touching Kea or Jen's config ─────
    if shared_network and not __auth.valid_shared_network_name(shared_network):
        flash("Invalid shared network name.", "error")
        return redirect(url_for("subnets.add_subnet"))
    if not new_id or not is_whole(new_id) or int(new_id) <= 0:
        flash_field("id", "Subnet ID must be a positive whole number.")
        return redirect(url_for("subnets.add_subnet"))
    new_id = int(new_id)

    # (Q286, KA) an id only Kea holds, that Jen's own list still owes from a change it could not prove, is "make the change again": the change set
    # judges what the server holds (done where it is exactly this, refused where it is another object)
    if new_id in extensions.SUBNET_MAP or (new_id in _get_kea_subnet_ids() and not __changeset.owed_here(4, new_id)):
        flash_field("id", f"Subnet ID {new_id} is already in use.")
        return redirect(url_for("subnets.add_subnet"))

    name_reason = __config.invalid_subnet_name_reason(new_name)
    if name_reason:
        flash_field("name", name_reason)
        return redirect(url_for("subnets.add_subnet"))

    try:
        network = ipaddress.IPv4Network(new_cidr, strict=True)
    except Exception:
        flash_field("cidr", f"Invalid CIDR: {new_cidr} — e.g. 10.10.80.0/24")
        return redirect(url_for("subnets.add_subnet"))

    # Check for CIDR overlap against every subnet Jen already knows about
    overlap = _overlap_message(network, new_cidr)
    if overlap:
        flash_field("cidr", overlap)
        return redirect(url_for("subnets.add_subnet"))

    if not new_pool or not re.match(r"^\d+\.\d+\.\d+\.\d+\s*-\s*\d+\.\d+\.\d+\.\d+$", new_pool):
        flash_field("pool", "Pool range is required — format: start–end e.g. 10.10.80.50-10.10.80.250")
        return redirect(url_for("subnets.add_subnet"))

    pool_start, pool_end = [p.strip() for p in new_pool.split("-")]
    if not _valid_ip(pool_start) or not _valid_ip(pool_end):
        flash_field("pool", "Pool start/end must be valid IP addresses.")
        return redirect(url_for("subnets.add_subnet"))
    if ipaddress.IPv4Address(pool_start) not in network or ipaddress.IPv4Address(pool_end) not in network:
        flash_field("pool", f"Pool range must fall within the CIDR {new_cidr}.")
        return redirect(url_for("subnets.add_subnet"))

    if routers:
        bad = [ip for ip in routers.split(",") if not _valid_ip(ip)]
        if bad:
            flash_field("routers", f"Invalid router {'IP' if len(bad) == 1 else 'IPs'}: {', '.join(bad)}")
            return redirect(url_for("subnets.add_subnet"))

    if dns:
        bad = [ip for ip in dns.split(",") if not _valid_ip(ip)]
        if bad:
            flash_field("dns", f"Invalid DNS server {'IP' if len(bad) == 1 else 'IPs'}: {', '.join(bad)}")
            return redirect(url_for("subnets.add_subnet"))

    for t, label in [(lifetime, "Valid Lifetime"), (renew, "Renew Timer"), (rebind, "Rebind Timer")]:
        bad_lifetime = lifetime_error(t, label)  # (Q281) one check, at most 4294967295
        if bad_lifetime:
            flash(bad_lifetime, "error")
            return redirect(url_for("subnets.add_subnet"))
    # ─────────────────────────────────────────────────────────────────────────

    option_data = []
    if routers:
        option_data.append({"name": "routers", "code": 3, "space": "dhcp4", "csv-format": True, "data": routers})
    if dns:
        option_data.append(
            {"name": "domain-name-servers", "code": 6, "space": "dhcp4", "csv-format": True, "data": dns}
        )
    new_subnet_block = {
        "id": new_id,
        "subnet": new_cidr,
        "pools": [{"pool": new_pool}],
        "option-data": option_data,
    }
    if lifetime:
        new_subnet_block["valid-lifetime"] = int(lifetime)
    if renew:
        new_subnet_block["renew-timer"] = int(renew)
    if rebind:
        new_subnet_block["rebind-timer"] = int(rebind)

    result = __changeset.apply_change(
        "dhcp4",
        lambda cfg: __edit.add_subnet4(cfg, new_subnet_block, shared_network=shared_network or None),
        f"subnet {new_id} created",
        code_messages={
            "idexists": f"subnet ID {new_id} already exists on this server",
            "nonetwork": f'no shared network named "{shared_network}" on this server',
        },
        conflict_phrase=_conflict_flash,
    )
    for style, text in result.lines:
        flash(text, style)
    if result.status in __changeset.NOT_APPLIED:
        return redirect(url_for("subnets.add_subnet"))

    # Register the new subnet with Jen only after Kea accepted it
    new_map = dict(extensions.SUBNET_MAP)
    new_map[new_id] = {"name": new_name, "cidr": new_cidr}
    try:
        __config.write_subnets_config(new_map)
    except ValueError as e:
        # v5.67.0-beta.7 (Q119, item g) — Kea already has the real
        # change by this point; a flash here, not a 500, even though
        # new_name was already validated above (write_subnets_config
        # still validates every OTHER new/changed name in the map).
        flash(f"Subnet {new_id} was created in Kea, but Jen's own record could not be saved: {e}", "error")
        return redirect(url_for("subnets.subnets"))

    _net_note = f" network={shared_network}" if shared_network else ""
    __user.audit("ADD_SUBNET", str(new_id), f"name={new_name} cidr={new_cidr} pool={new_pool}{_net_note}")
    return redirect(url_for("subnets.subnets"))


def _grants_note(dropped: int) -> str:
    """What the audit row says of the accounts and keys that lost the deleted id."""
    return f" removed from {_plural(dropped, 'account or key grant')}" if dropped else ""


@bp.route("/subnets/delete/<int:subnet_id>", methods=["POST"])
@login_required
@_admin_required
def delete_subnet(subnet_id):
    if subnet_id not in extensions.SUBNET_MAP:
        flash("Subnet not found.", "error")
        return redirect(url_for("subnets.subnets"))
    if not current_user.can_access_subnet(subnet_id):
        flash("Subnet not found.", "error")
        return redirect(url_for("subnets.subnets"))

    subnet_name = extensions.SUBNET_MAP[subnet_id]["name"]

    # Block deletion if the subnet still has active leases or reservations —
    # deleting Kea config out from under live leases would orphan them.
    try:
        # the one subnet this account was checked for above; a count that cannot be made stops the delete (the `except` below)
        active_leases = __store.active_counts([subnet_id], scope=scope_for_user())[subnet_id]
        # (Q269, BR21) a subnet whose only reservations are in Kea's file is not "empty" while that file cannot be read
        __store.require_config_rows()
        with __store.statements(beside_leases=True) as db, db.cursor() as cur:
            cur.subnets_delete_subnet_1(subnet_id=subnet_id)
            reservations = cur.fetchone()["cnt"]
    except __store.SAID_WHY as e:
        # (Q266, BO5) the store said why: its own sentence, which carries no credential and no driver's text
        logger.error(f"Could not verify subnet {subnet_id} is safe to delete: {e}")
        flash(e.sentence, "error")
        return redirect(url_for("subnets.subnets"))
    except Exception as e:
        logger.error(f"Could not verify subnet {subnet_id} is safe to delete: {e}")
        flash("Could not verify subnet is safe to delete. Check server logs for details.", "error")
        return redirect(url_for("subnets.subnets"))

    if active_leases > 0 or reservations > 0:
        parts = []
        if active_leases:
            parts.append(f"{_plural(active_leases, 'active lease')}")
        if reservations:
            parts.append(f"{_plural(reservations, 'reservation')}")
        flash(
            f"Cannot delete '{subnet_name}' — it still has {' and '.join(parts)}. "
            f"Release the leases and remove the reservations first.",
            "error",
        )
        return redirect(url_for("subnets.subnets"))

    result = __changeset.apply_change(
        "dhcp4",
        lambda cfg: __edit.delete_subnet4(cfg, subnet_id),
        f"subnet {subnet_id} removed",
        code_messages={"notfound": f"subnet {subnet_id} was not in Kea's config"},
        conflict_phrase=_conflict_flash,
    )
    for style, text in result.lines:
        flash(text, style)
    if result.status in __changeset.NOT_APPLIED:
        return redirect(url_for("subnets.subnets"))

    # Remove from Jen's own subnet map now that Kea no longer has it
    from jen.services import access as _access

    new_map = dict(extensions.SUBNET_MAP)
    new_map.pop(subnet_id, None)
    try:
        # (Q286 JB; Q288 LL) the grants, the alert channel scopes and Jen's own list in one transaction: a list that cannot be saved leaves them
        # as they were. The v6 pairing is a config write of its own, made first (`access.forget_subnet4`).
        with __db.jen_db() as db, db.cursor() as cur:
            forgotten = _access.forget_subnet4(cur, subnet_id)
            __config.write_subnets_config(new_map)
    except ValueError as e:
        # v5.67.0-beta.7 (Q119, item g) — Kea already dropped the subnet
        # by this point; a flash here, not a 500.
        flash(f"Subnet {subnet_id} was removed from Kea, but Jen's own record could not be saved: {e}", "error")
        return redirect(url_for("subnets.subnets"))
    except Exception:
        logger.exception(f"the grants of deleted subnet {subnet_id} could not be saved")
        flash(
            f"Subnet {subnet_id} was removed from Kea, but Jen's own record could not be saved: its database did not answer. "
            "Delete it again once the database does.",
            "error",
        )
        return redirect(url_for("subnets.subnets"))

    for style, text in _access.forgotten_messages(forgotten, subnet_id):
        flash(text, style)
    __user.audit("DELETE_SUBNET", str(subnet_id), f"name={subnet_name}{_access.forgotten_note(forgotten, subnet_id)}")
    return redirect(url_for("subnets.subnets"))


@bp.route("/subnets/edit/<int:subnet_id>")
@login_required
@_admin_required
def edit_subnet(subnet_id):
    if subnet_id not in extensions.SUBNET_MAP:
        flash("Subnet not found.", "error")
        return redirect(url_for("subnets.subnets"))
    if not current_user.can_access_subnet(subnet_id):
        flash("Subnet not found.", "error")
        return redirect(url_for("subnets.subnets"))
    kea_data = _get_subnet_kea_data(subnet_id)
    kea_data["base_shas"] = _config_shas("dhcp4")
    kea_data["opened"] = _opened_json4(kea_data)
    return render_template(
        "edit_subnet.html",
        write_modes=_write_modes("dhcp4"),  # (Q290, QQ)
        family="v4",
        subnet_id=subnet_id,
        subnet=extensions.SUBNET_MAP[subnet_id],
        kea=kea_data,
        subnet_map=current_user.filter_subnet_map(extensions.SUBNET_MAP),
        has_note=_subnet_has_note(subnet_id),
    )


def _subnet_has_note(subnet_id) -> bool:
    """(Q288, LL) Whether Jen holds a note for the IPv4 subnet, which deleting the subnet removes with it: the delete's confirmation says so. A row
    that holds only a badge color is no note. A read that fails raises: it is never answered "no note"."""
    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute("SELECT notes FROM subnet_notes WHERE subnet_id=%s", (subnet_id,))
        row = cur.fetchone()
    return bool((row or {}).get("notes"))


def _opened_json4(kea_data):
    """(Q291, A5-2) What the IPv4 edit page shows in its fields, as one JSON string for its hidden `opened` field (`_opened_json6`'s twin)."""
    import json

    return json.dumps(
        {
            "pool": kea_data.get("pool_str") or "",
            "valid_lifetime": str(kea_data.get("valid_lifetime") or ""),
            "renew_timer": str(kea_data.get("renew_timer") or ""),
            "rebind_timer": str(kea_data.get("rebind_timer") or ""),
            "routers": kea_data.get("routers") or "",
            "dns_servers": kea_data.get("dns_servers") or "",
            OWN_ENTRIES: True,
        },
        sort_keys=True,
    )


#: (Q291, A5-2) in `opened`, on every edit page since 7.4.4: its option fields show the entry for every client and no other one
OWN_ENTRIES = "own_entries"


def _opened_form(form) -> dict:
    """The object of the hidden `opened` field (`opened_form.read`)."""
    return __opened.read(form)


def _stale_edit(form, cfg, subnet_id, fields, family="v4") -> bool:
    """(Q291, A5-2) Is this the post of an edit page drawn before 7.4.4 that would write a DNS or router field over a subnet with an entry of that
    option that page drew as if it were for everyone (`kea_config_edit.unseen_by_an_old_page`)? Then nothing is written: `OLD_PAGE`."""
    if _opened_form(form).get(OWN_ENTRIES) is True:
        return False
    codes = {23} if family == "v6" else {3 if fields.get("new_routers") else None, 6 if fields["new_dns"] else None}
    if family == "v6" and not fields["new_dns"]:
        return False
    return __edit.unseen_by_an_old_page(cfg, "subnet", subnet_id, codes - {None}, family)


def _servers_of_an_old_page4(form, subnet_id):
    """(Q291, B2-F7) `differs(cfg)` for the post of an IPv4 edit page. One that carries `opened` writes only what was changed and may meet servers that differ.
    One that does not (the page of 7.4.3 had none, a script) writes every field that is not empty: right only where the servers hold the same in all of
    them (`opened_form.Alike`). The IPv6 page has carried `opened` since it came."""
    if _opened_form(form):
        return lambda cfg: False

    def view(cfg):
        fields = _edit_fields4(cfg.get("Dhcp4") or {}, subnet_id)
        return fields and {k: str(v).replace(" ", "") for k, v in fields.items() if k != "pools_hold"}

    return __opened.Alike(view).differs


def _parse_and_validate_subnet_edit_form(form):
    """
    Parse and validate the subnet-edit form fields shared by
    edit_subnet_post() and the preview endpoint. Returns
    (fields_dict, None) on success or (None, error_message) on the
    first validation failure. Deliberately returns rather than
    flashing/redirecting itself — each caller decides how to present
    the error (flash+redirect for the real submit, JSON for the
    preview AJAX call) — so the two callers can't drift out of sync
    with each other the way the plugin registry version and the CSRF
    token fields did earlier.
    """
    import ipaddress

    new_pool = form.get("pool", "").strip()
    extra_pools = [p.strip() for p in form.get("extra_pools", "").split("|") if p.strip()]
    new_lifetime = form.get("valid_lifetime", "").strip()
    new_renew = form.get("renew_timer", "").strip()
    new_rebind = form.get("rebind_timer", "").strip()
    new_routers = ",".join(s.strip() for s in form.get("routers", "").split(",") if s.strip())
    new_dns = ",".join(s.strip() for s in form.get("dns_servers", "").split(",") if s.strip())

    # (Q291, A5-2, E16) as the IPv6 page since Q281: a field equal to what the page was opened with is not a change and is written to no server. The
    # pools beyond the first travel with a changed first pool. A post with no `opened` (an older page, a script) writes every field that is not empty
    opened = _opened_form(form)
    if new_pool and new_pool == opened.get("pool"):
        new_pool, extra_pools = "", []
    if new_lifetime == opened.get("valid_lifetime"):
        new_lifetime = ""
    if new_renew == opened.get("renew_timer"):
        new_renew = ""
    if new_rebind == opened.get("rebind_timer"):
        new_rebind = ""
    if new_routers == _dns_list(str(opened.get("routers") or "")):
        new_routers = ""
    if new_dns == _dns_list(str(opened.get("dns_servers") or "")):
        new_dns = ""
    if opened and not new_pool:
        extra_pools = []

    def _valid_ip(addr):
        try:
            ipaddress.IPv4Address(addr.strip())
            return True
        except Exception:
            return False

    if new_pool and not re.match(r"^\d+\.\d+\.\d+\.\d+\s*-\s*\d+\.\d+\.\d+\.\d+$", new_pool):
        return None, "Invalid pool format. Use start–end e.g. 10.0.0.1–10.0.0.250"

    if new_routers:
        bad = [ip for ip in new_routers.split(",") if not _valid_ip(ip)]
        if bad:
            return None, f"Invalid router {'IP' if len(bad) == 1 else 'IPs'}: {', '.join(bad)}"

    if new_dns:
        bad = [ip for ip in new_dns.split(",") if not _valid_ip(ip)]
        if bad:
            return (
                None,
                f"Invalid DNS server {'IP' if len(bad) == 1 else 'IPs'}: {', '.join(bad)} — enter one IP per entry, comma-separated (e.g. 9.9.9.9,149.112.112.112)",
            )

    for t, label in [(new_lifetime, "Valid Lifetime"), (new_renew, "Renew Timer"), (new_rebind, "Rebind Timer")]:
        bad_lifetime = lifetime_error(t, label)  # (Q281) one check, at most 4294967295
        if bad_lifetime:
            return None, bad_lifetime

    return {
        "new_pool": new_pool,
        "extra_pools": extra_pools,
        "new_lifetime": new_lifetime,
        "new_renew": new_renew,
        "new_rebind": new_rebind,
        "new_routers": new_routers,
        "new_dns": new_dns,
    }, None


def _compute_subnet_edit_diff(subnet_id, fields):
    """
    Build a human-readable list of {field, old, new} for the preview
    UI — only for fields the user actually submitted a new value for
    (empty means "don't change", per the same convention the rest of
    this form already uses), compared against the subnet's current
    live values from Kea.
    """
    current = _get_subnet_kea_data(subnet_id)
    diff = []
    if fields["new_pool"]:
        diff.append({"field": "Primary Pool", "old": current.get("pool_str") or "(none)", "new": fields["new_pool"]})
    if fields["extra_pools"]:
        old_extra = ", ".join(current.get("pools", [])[1:]) or "(none)"
        diff.append({"field": "Extra Pools", "old": old_extra, "new": ", ".join(fields["extra_pools"])})
    if fields["new_lifetime"]:
        diff.append(
            {
                "field": "Valid Lifetime",
                "old": str(current.get("valid_lifetime") or "(unset)"),
                "new": fields["new_lifetime"],
            }
        )
    if fields["new_renew"]:
        diff.append(
            {"field": "Renew Timer", "old": str(current.get("renew_timer") or "(unset)"), "new": fields["new_renew"]}
        )
    if fields["new_rebind"]:
        diff.append(
            {"field": "Rebind Timer", "old": str(current.get("rebind_timer") or "(unset)"), "new": fields["new_rebind"]}
        )
    if fields["new_routers"]:
        diff.append({"field": "Routers", "old": current.get("routers") or "(unset)", "new": fields["new_routers"]})
    if fields["new_dns"]:
        diff.append({"field": "DNS Servers", "old": current.get("dns_servers") or "(unset)", "new": fields["new_dns"]})
    return diff


@bp.route("/subnets/edit/<int:subnet_id>/preview", methods=["POST"])
@login_required
@_admin_required
def edit_subnet_preview(subnet_id):
    """
    Dry-run preview for a subnet edit: validates the form (via the exact
    same function edit_subnet_post() uses, so they can't drift), computes
    a human-readable diff against the subnet's current live config, and
    `kea-dhcp4 -t`s the candidate on each server WITHOUT touching the
    live file — jen.services.kea_host.test_config() (helper op
    `test-config`, or the legacy dry_run script) is the only mechanism
    and never writes the live config under any outcome.

    Never applies anything itself — edit_subnet_post() is the only route
    that writes.
    """
    if subnet_id not in extensions.SUBNET_MAP:
        return jsonify({"ok": False, "error": "Subnet not found."}), 404
    if not current_user.can_access_subnet(subnet_id):
        return jsonify({"ok": False, "error": "Subnet not found."}), 404

    fields, error = _parse_and_validate_subnet_edit_form(request.form)
    if error:
        return jsonify({"ok": False, "error": error}), 400

    if not any(fields.values()):
        return jsonify({"ok": True, "no_changes": True, "diff": [], "servers": [], "all_passed": True})

    diff = _compute_subnet_edit_diff(subnet_id, fields)

    server_results = []
    differs = _servers_of_an_old_page4(request.form, subnet_id)
    for server in extensions.KEA_SERVERS:
        if __changeset._transport(server, "dhcp4") == "off":
            continue  # the preview lists the servers the change will be written to - each read through its own transport (Q212)
        name = server.get("name") or server.get("ssh_host") or f"Server {server.get('id')}"
        try:
            cfg, live_sha = __host.read_via_transport(server, "dhcp4")
            if cfg is None:
                server_results.append({"name": name, "ok": False, "message": "kea-dhcp4.conf not found on this server"})
                continue
            base_sha = _form_base_sha(server)
            if base_sha and live_sha and base_sha != live_sha:
                server_results.append({"name": name, "ok": False, "message": _conflict_flash(name)})
                continue
            if _stale_edit(request.form, cfg, subnet_id, fields) or differs(cfg):
                server_results.append({"name": name, "ok": False, "message": OLD_PAGE})
                continue
            cfg, changed = __edit.patch_subnet4(
                cfg,
                subnet_id,
                fields["new_pool"],
                fields["extra_pools"],
                fields["new_lifetime"],
                fields["new_renew"],
                fields["new_rebind"],
                fields["new_routers"],
                fields["new_dns"],
            )
            if not changed:
                server_results.append({"name": name, "ok": True, "message": "No changes for this server"})
                continue
            res = __host.test_via_transport(server, "dhcp4", cfg)
            if res["ok"]:
                server_results.append({"name": name, "ok": True, "message": "Config test passed"})
            elif res["code"] == "missingbinary":
                server_results.append(
                    {
                        "name": name,
                        "ok": False,
                        "missing_binary": res["binary"],
                        "message": f"{__host.missing_binary_text(res)}.",
                    }
                )
            else:
                server_results.append({"name": name, "ok": False, "message": res["detail"] or "Unknown error"})
        except Exception:
            logger.exception("subnet edit check failed on %s", name)
            server_results.append({"name": name, "ok": False, "message": "The check failed - see the Jen log."})

    return _preview_answer(diff, server_results)


@bp.route("/subnets/edit/<int:subnet_id>", methods=["POST"])
@login_required
@_admin_required
def edit_subnet_post(subnet_id):
    if subnet_id not in extensions.SUBNET_MAP:
        flash("Subnet not found.", "error")
        return redirect(url_for("subnets.subnets"))
    if not current_user.can_access_subnet(subnet_id):
        flash("Subnet not found.", "error")
        return redirect(url_for("subnets.subnets"))

    fields, error = _parse_and_validate_subnet_edit_form(request.form)
    if error:
        flash(error, "error")
        return redirect(url_for("subnets.edit_subnet", subnet_id=subnet_id))
    new_pool = fields["new_pool"]
    extra_pools = fields["extra_pools"]
    new_lifetime = fields["new_lifetime"]
    new_renew = fields["new_renew"]
    new_rebind = fields["new_rebind"]
    new_routers = fields["new_routers"]
    new_dns = fields["new_dns"]

    differs = _servers_of_an_old_page4(request.form, subnet_id)

    def _mutate(cfg):
        if _stale_edit(request.form, cfg, subnet_id, fields) or differs(cfg):
            return cfg, "stale"
        new_cfg, changed = __edit.patch_subnet4(
            cfg, subnet_id, new_pool, extra_pools, new_lifetime, new_renew, new_rebind, new_routers, new_dns
        )
        return new_cfg, "ok" if changed else "nochange"

    summary = f"subnet {subnet_id} updated"
    result = __changeset.apply_change(
        "dhcp4",
        _mutate,
        summary,
        code_messages={"nochange": "nothing to change", "stale": OLD_PAGE},
        expected_sha_for=_form_base_sha,
        conflict_phrase=_conflict_flash,
    )
    for style, text in _reword_edit_restart_lines(result.lines, summary):
        flash(text, style)

    changes = []
    if new_pool:
        changes.append(f"pool={new_pool}")
    if new_lifetime:
        changes.append(f"valid-lifetime={new_lifetime}")
    if new_renew:
        changes.append(f"renew-timer={new_renew}")
    if new_rebind:
        changes.append(f"rebind-timer={new_rebind}")
    if new_routers:
        changes.append(f"routers={new_routers}")
    if new_dns:
        changes.append(f"dns={new_dns}")
    # gated like every other caller (v5.65.8, Q97): after a rollback nothing was edited, and the change
    # set's own outcome is audited by record_outcome
    if result.last_code == "ok":
        __user.audit("EDIT_SUBNET", str(subnet_id), ", ".join(changes) if changes else "no changes")

    return redirect(url_for("subnets.subnets"))


# ── Shared networks (v5.15.0) ───────────────────────────────────────────────


def _valid_interface(name) -> bool:
    """An interface name as the shared-network, subnet and import forms take it."""
    return bool(re.match(r"^[A-Za-z0-9_.:-]{1,32}$", name))


def _apply_dhcp4_change(mutate_fn, done_phrase, code_messages, summary=None, **kwargs):
    """v5.15.0 — read → mutate → apply → restart against every SSH-capable
    Kea server. `mutate_fn(cfg) -> (cfg, code)`; `code_messages` maps a
    non-"ok" code to its flash text. Flashes per-server results; returns
    the ChangeSetResult so the caller can pick a redirect/audit off
    `result.last_code`.
    v5.28.0 (Q24, C2) — a thin wrapper over kea_changeset.apply_change(),
    which owns the actual plan/preflight/commit-with-revert/restart logic
    shared with subnets.py's direct callers and ddns.py.
    v5.28.1 (Q26, A4) — returns the whole ChangeSetResult, not just
    `last_code`. (The "restart_failed" status that paragraph once described
    was retired in v5.65.1: a restart failure now rolls the change back, and
    record_outcome audits and persists that.)"""
    result = __changeset.apply_change(
        "dhcp4",
        mutate_fn,
        summary or done_phrase,
        code_messages=code_messages,
        conflict_phrase=_conflict_flash,
        **kwargs,
    )
    for style, text in result.lines:
        flash(text, style)
    return result


@bp.route("/subnets/shared-networks/add", methods=["POST"])
@login_required
@_admin_required
def add_shared_network():
    if not current_user.all_subnets:
        flash("Creating a shared network needs access to all subnets.", "error")
        return redirect(url_for("subnets.subnets"))
    name = request.form.get("name", "").strip()
    interface = request.form.get("interface", "").strip() or None
    if not __auth.valid_shared_network_name(name):
        flash("Invalid shared network name — letters, digits, and _.- only (1-64 chars).", "error")
        return redirect(url_for("subnets.subnets"))
    if interface and not _valid_interface(interface):
        flash("Invalid interface name.", "error")
        return redirect(url_for("subnets.subnets"))

    result = _apply_dhcp4_change(
        lambda cfg: __edit.create_shared_network4(cfg, name, interface),
        f'shared network "{name}" created',
        {"exists": f'a shared network named "{name}" already exists'},
    )
    if result.last_code == "ok":
        detail = f"interface={interface}" if interface else ""
        __user.audit("ADD_SHARED_NETWORK", name, detail)
    return redirect(url_for("subnets.subnets"))


@bp.route("/subnets/shared-networks/delete", methods=["POST"])
@login_required
@_admin_required
def delete_shared_network():
    if not current_user.all_subnets:
        flash("Deleting a shared network needs access to all subnets.", "error")
        return redirect(url_for("subnets.subnets"))
    name = request.form.get("name", "").strip()
    if not __auth.valid_shared_network_name(name):
        flash("Invalid shared network name.", "error")
        return redirect(url_for("subnets.subnets"))

    result = _apply_dhcp4_change(
        lambda cfg: __edit.delete_shared_network4(cfg, name),
        f'shared network "{name}" deleted',
        {
            "notfound": f'no shared network named "{name}"',
            "notempty": f'"{name}" still has subnets — move them out first',
        },
    )
    if result.last_code == "ok":
        __user.audit("DELETE_SHARED_NETWORK", name)
    return redirect(url_for("subnets.subnets"))


_NO_MOVE_TARGET = "That form does not say where to move the subnet, so nothing was moved."


@bp.route("/subnets/move/<int:subnet_id>", methods=["POST"])
@login_required
@_admin_required
def move_subnet(subnet_id):
    if subnet_id not in extensions.SUBNET_MAP:
        flash("Subnet not found.", "error")
        return redirect(url_for("subnets.subnets"))
    if not current_user.can_access_subnet(subnet_id):
        flash("Subnet not found.", "error")
        return redirect(url_for("subnets.subnets"))
    if "shared_network" not in request.form:
        # (Q286 JE) a form without the field used to mean "to the top level": it moves nothing now
        flash(_NO_MOVE_TARGET, "error")
        return redirect(url_for("subnets.subnets"))
    target = request.form.get("shared_network", "").strip()
    if target and not __auth.valid_shared_network_name(target):
        flash("Invalid shared network name.", "error")
        return redirect(url_for("subnets.subnets"))

    where = f'to "{target}"' if target else "to the top level"
    result = _apply_dhcp4_change(
        lambda cfg: __edit.move_subnet4(cfg, subnet_id, target),
        f"subnet {subnet_id} moved {where}",
        {
            "notfound": f"subnet {subnet_id} is not in the live Kea config",
            "nonetwork": f'no shared network named "{target}"',
            "nochange": f"subnet {subnet_id} is already there",
        },
    )
    if result.last_code == "ok":
        detail = f"network={target or '(top level)'}"
        __user.audit("MOVE_SUBNET", str(subnet_id), detail)
    return redirect(url_for("subnets.subnets"))


# ── DHCP options hierarchy (v5.18.0 — Q12) ──────────────────────────────────
#
# A catalog-driven editor for option-data at the global, shared-network,
# subnet and pool levels, plus an "effective options" view. Codes 3
# (routers) and 6 (domain-name-servers) at SUBNET level stay owned by the
# Edit Subnet form — jen.services.dhcp_options / kea_config_edit both
# refuse them there ("managed"). (Q281) `family=v6` is the IPv6 half of the same page.


def _parse_option_level_key(level, key_raw):
    """Normalize the level/key pair from a query string or form. Returns
    (level, key) — level in dhcp_options.LEVELS with key shaped the way
    kea_config_edit.set_option4/remove_option4 expect — or (None, None)
    if either is malformed."""
    if level == "global":
        return "global", None
    if level == "shared-network":
        return ("shared-network", key_raw) if key_raw else (None, None)
    if level == "subnet":
        return ("subnet", int(key_raw)) if is_whole(key_raw) else (None, None)
    if level == "pool":
        sid_str, sep, pool_str = (key_raw or "").partition(":")
        if sep and is_whole(sid_str) and pool_str:
            return "pool", (int(sid_str), pool_str)
        return None, None
    if level == "class":
        # v5.19.0 (Q13) — key is the class name, same shape as shared-network.
        return ("class", key_raw) if key_raw else (None, None)
    return None, None


def _option_key_display(level, key):
    """The form/query-string `key` value for a (level, key) pair — the
    inverse of _parse_option_level_key."""
    if level in ("shared-network", "class"):
        return key
    if level == "subnet":
        return str(key)
    if level == "pool":
        return f"{key[0]}:{key[1]}"
    return ""


def _family():
    """(Q281) "v6" when the request names the IPv6 half of a page, else "v4". IPv6 off is a 404 for the IPv6 half."""
    if (request.values.get("family") or "").strip() == "v6":
        _require_ipv6()
        return "v6"
    return "v4"


def _dhcp_options_check_access(level, key, family="v4"):
    """Flashes and returns False when the current user can't manage
    options at this level: global/shared-network/class need unrestricted
    subnet access (classes are global — v5.19.0 / Q13); subnet/pool are
    the usual per-subnet check. (Q281) An IPv6 subnet or pool is `assert_subnet6_access`: a 404 for a subnet the caller may not see."""
    if level in ("global", "shared-network", "class"):
        if current_user.all_subnets:
            return True
        flash("DHCP options at this level need access to all subnets.", "error")
        return False
    if family == "v6" and level in ("subnet", "pool"):
        assert_subnet6_access(key if level == "subnet" else key[0])
        return True
    if level == "subnet":
        return _assert_subnet_access(key)
    if level == "pool":
        return _assert_subnet_access(key[0])
    return False


def _dhcp_options_picker(cfg):
    """The level picker: global + each shared network (unrestricted
    admins only), then every subnet the user can access with its pools."""
    items = []
    if current_user.all_subnets:
        items.append({"kind": "global"})
        for sn in __view.shared_networks4(cfg):
            items.append({"kind": "shared-network", "name": sn["name"]})
    for s, sn_name in __view.iter_subnet4(cfg):
        sid = s.get("id")
        if sid is None or not current_user.can_access_subnet(sid):
            continue
        info = extensions.SUBNET_MAP.get(sid, {})
        pools = [p.get("pool") for p in (s.get("pools") or []) if isinstance(p, dict) and p.get("pool")]
        items.append(
            {
                "kind": "subnet",
                "id": sid,
                "name": info.get("name") or s.get("subnet") or f"subnet {sid}",
                "cidr": info.get("cidr") or s.get("subnet", ""),
                "shared_network": sn_name,
                "pools": pools,
            }
        )
    return items


def _dhcp_options_picker6(cfg):
    """(Q281) `_dhcp_options_picker` for kea-dhcp6: global and each shared network for an unrestricted admin, then each IPv6 subnet of
    `accessible_subnet6_map()` with its address pools (a prefix-delegation pool is not listed: its options are kept, not edited)."""
    items = []
    if current_user.all_subnets:
        items.append({"kind": "global"})
        for sn in __view.shared_networks6_raw(cfg):
            if sn.get("name"):
                items.append({"kind": "shared-network", "name": sn["name"]})
    visible = accessible_subnet6_map()
    for s, sn_name in __view.iter_subnet6(cfg):
        sid = s.get("id")
        info = visible.get(sid)
        if info is None:
            continue
        pools = [p.get("pool") for p in (s.get("pools") or []) if isinstance(p, dict) and p.get("pool")]
        items.append(
            {
                "kind": "subnet",
                "id": sid,
                "name": info.get("name") or s.get("subnet") or f"subnet {sid}",
                "cidr": info.get("cidr") or s.get("subnet", ""),
                "shared_network": sn_name,
                "pools": pools,
            }
        )
    return items


def _read_dhcp6_config():
    """(Q281) `(Dhcp6 section, None)` from ONE `config-get` of kea-dhcp6, or `({}, sentence)` when it could not be read: the page then says why
    and shows no options, never an empty list drawn as "none"."""
    try:
        result = __kea6.kea6_command("config-get")
    except Exception:
        return {}, "Kea's DHCPv6 configuration could not be read."
    if not isinstance(result, dict) or result.get("result") != 0:
        text = str(result.get("text") or "").strip() if isinstance(result, dict) else ""
        return (
            {},
            f"Kea's DHCPv6 configuration could not be read: {text}"
            if text
            else "Kea's DHCPv6 configuration could not be read.",
        )
    section = (result.get("arguments") or {}).get("Dhcp6")
    if not isinstance(section, dict):
        return {}, "Kea's DHCPv6 configuration could not be read: kea-dhcp6 sent no Dhcp6 section."
    return section, None


def _dhcp_options_redirect(level_raw, key_raw, family="v4"):
    if family == "v6":
        return redirect(url_for("subnets.dhcp_options_page", level=level_raw, key=key_raw, family="v6"))
    return redirect(url_for("subnets.dhcp_options_page", level=level_raw, key=key_raw))


def _dhcp_options_page_home(family):
    if family == "v6":
        return redirect(url_for("subnets.dhcp_options_page", family="v6"))
    return redirect(url_for("subnets.dhcp_options_page"))


@bp.route("/subnets/options")
@login_required
@_admin_required
def dhcp_options_page():
    family = _family()
    level, key = _parse_option_level_key(request.args.get("level", "global"), request.args.get("key", ""))
    if level is None:
        flash("Invalid DHCP options level.", "error")
        return _dhcp_options_page_home(family)
    if not _dhcp_options_check_access(level, key, family):
        return redirect(url_for("subnets.subnets"))

    if family == "v6":
        return _dhcp_options_page6(level, key)

    try:
        result = __kea.kea_command("config-get", server=__kea.get_active_kea_server())
        cfg = result["arguments"]["Dhcp4"] if result.get("result") == 0 else {}
    except Exception:
        cfg = {}

    rows = __opts.options_at(cfg, level, key)
    for r in rows:
        # (Q291, RT) sub-option 6 of a vendor's space is not the Edit form's DNS servers, and (E13) neither is an entry for named classes
        own = "space" not in r and "classes" not in r
        r["managed"] = own and level == "subnet" and r["code"] in __opts.MANAGED_AT_SUBNET
        r["custom"] = own and r["code"] not in __opts.V4_OPTIONS

    effective = []
    subnet_id = key[0] if level == "pool" else (key if level == "subnet" else None)
    pool_str = key[1] if level == "pool" else None
    subnet_label = None
    if subnet_id is not None:
        effective = __opts.effective_options(cfg, subnet_id, pool=pool_str)
        for r in effective:
            r["is_here"] = r["source"] == level
        info = extensions.SUBNET_MAP.get(subnet_id, {})
        subnet_label = info.get("name") or f"subnet {subnet_id}"

    return render_template(
        "dhcp_options.html",
        level=level,
        key=_option_key_display(level, key),
        picker=_dhcp_options_picker(cfg),
        rows=rows,
        catalog=__opts.catalog_choices(),
        effective=effective,
        show_effective=level in ("subnet", "pool"),
        subnet_label=subnet_label,
        pool_str=pool_str,
        option_defs=[d for d in (cfg.get("option-def") or []) if isinstance(d, dict)],
        can_manage_networks=current_user.all_subnets,
        family="v4",
        ipv6_on=__kea6.is_ipv6_enabled(),
        read_only=False,
        read_error=None,
        read_only_note=None,
        write_modes=_write_modes("dhcp4"),  # (Q290, QA 3)
    )


def _dhcp_options_page6(level, key):
    """(Q281) The IPv6 half of the options page: `family=v6`. With no server that takes a change to kea-dhcp6.conf the page is read-only and
    says why; a kea-dhcp6 that could not be read is a page that says so and offers nothing to change."""
    cfg, read_error = _read_dhcp6_config()
    rows = []
    effective = []
    subnet_label = None
    pool_str = key[1] if level == "pool" else None
    subnet_id = key[0] if level == "pool" else (key if level == "subnet" else None)
    if read_error is None:
        rows = __opts.options_at(cfg, level, key, family="v6")
        for r in rows:
            own = r["space"] == __opts.SPACE["v6"] and "classes" not in r
            r["managed"] = own and level == "subnet" and r["code"] in __opts.MANAGED_AT_SUBNET6
            r["custom"] = r["code"] not in __opts.V6_OPTIONS
        if subnet_id is not None:
            effective = __opts.effective_options(cfg, subnet_id, pool=pool_str, family="v6")
            for r in effective:
                r["is_here"] = r["source"] == level
    if subnet_id is not None:
        info = extensions.SUBNET6_MAP.get(subnet_id, {})
        subnet_label = info.get("name") or f"subnet {subnet_id}"
    no_target = not _dhcp6_write_targets()
    return render_template(
        "dhcp_options.html",
        level=level,
        key=_option_key_display(level, key),
        picker=_dhcp_options_picker6(cfg) if read_error is None else [],
        rows=rows,
        catalog=__opts.catalog_choices("v6"),
        effective=effective,
        show_effective=level in ("subnet", "pool") and read_error is None,
        subnet_label=subnet_label,
        pool_str=pool_str,
        option_defs=[d for d in (cfg.get("option-def") or []) if isinstance(d, dict)],
        can_manage_networks=current_user.all_subnets,
        family="v6",
        ipv6_on=True,
        read_only=no_target or read_error is not None,
        read_error=read_error,
        read_only_note=_NO_DHCP6_TARGET if no_target else None,
        write_modes=_write_modes("dhcp6"),  # (Q290, QA 3)
    )


@bp.route("/subnets/options/set", methods=["POST"])
@login_required
@_admin_required
def dhcp_options_set():
    family = _family()
    level_raw = request.form.get("level", "")
    key_raw = request.form.get("key", "")
    level, key = _parse_option_level_key(level_raw, key_raw)
    if level is None:
        flash("Invalid DHCP options level.", "error")
        return _dhcp_options_page_home(family)
    if not _dhcp_options_check_access(level, key, family):
        return redirect(url_for("subnets.subnets"))
    if family == "v6" and not _dhcp6_write_targets():
        flash(_NO_DHCP6_TARGET, "error")
        return _dhcp_options_redirect(level_raw, key_raw, family)

    code_raw = request.form.get("code", "").strip()
    if family == "v6":
        code = __whole(code_raw)
        if code is None or not 1 <= code <= 65535:
            flash("Invalid option code: a whole number from 1 to 65535.", "error")
            return _dhcp_options_redirect(level_raw, key_raw, family)
    else:
        try:
            code = int(code_raw)
        except ValueError:
            flash("Invalid option code.", "error")
            return _dhcp_options_redirect(level_raw, key_raw)

    catalog = __opts.V6_OPTIONS if family == "v6" else __opts.V4_OPTIONS
    engine_name = None
    if request.form.get("custom") == "1":
        if family == "v6":
            # (Q281, FACTS A4) a code the catalog knows is chosen from the list: written as hex Kea would cut it (7) or refuse it. A custom code is
            # written with no name, since Kea drops the name of an option it has no definition for.
            if code in __opts.V6_OPTIONS:
                flash(
                    f'Code {code} is "{__opts.V6_OPTIONS[code]["name"]}": choose it from the list of options, not as a custom code.',
                    "error",
                )
                return _dhcp_options_redirect(level_raw, key_raw, family)
            name = f"code {code}"
        else:
            name = (request.form.get("name", "").strip() or f"custom-{code}")[:64]
            engine_name = name
        if __opts.custom_code_refused(code, family, engine_name):
            # (Q282, C9) a code Kea refuses to hold as a custom option, whatever the body (`custom_code_refused`): the page says so, before the preflight does
            flash(f"Code {code} cannot be set as a custom option: Kea does not accept it.", "error")
            return _dhcp_options_redirect(level_raw, key_raw, family)
        opt_type = "hex"
        csv_format = False
    else:
        entry = catalog.get(code)
        if not entry:
            flash("Unknown catalog option — use Custom code for anything else.", "error")
            return _dhcp_options_redirect(level_raw, key_raw, family)
        name, opt_type, csv_format = entry["name"], entry["type"], True
        engine_name = name

    data_raw = request.form.get("data", "").strip()
    err = __opts.validate(opt_type, data_raw)
    if err:
        flash(f"{name}: {err}", "error")
        return _dhcp_options_redirect(level_raw, key_raw, family)
    too_long = __opts.length_error(
        opt_type, data_raw, family
    )  # (Q282, C9) of what was typed: `normalize` below escapes a text, which is not more bytes sent
    if too_long:
        flash(f"{name}: {too_long}", "error")
        return _dhcp_options_redirect(level_raw, key_raw, family)
    # (Q282, C3) `normalize` also writes a text option as Kea reads it (a comma and a backslash escaped), so it is sent as the operator typed it
    data = __opts.normalize(opt_type, data_raw, family=family)

    # (Q290, QV) an IPv6 custom code has no name: it read `"code 56" (code 56)`
    said = _option_said(None if name == f"code {code}" else name, code)
    managed = f"{said} is managed by the Edit Subnet form — edit the subnet instead."
    if family == "v6":
        apply_result = _apply_dhcp6_change(
            _of_this_page(
                lambda cfg: __edit.set_option6(cfg, level, key, code, engine_name, data, csv_format=csv_format),
                level,
                key,
                code,
                family,
            ),
            f"option {said} set at {level_raw}",
            {"managed": managed, "notfound": f"{level_raw} not found in the live Kea config", "stale": OLD_PAGE},
        )
        if apply_result.last_code == "ok" and apply_result.status == "ok":
            __user.audit("SET_OPTION6", name, f"level={level_raw} key={key_raw} code={code}")
        return _dhcp_options_redirect(level_raw, key_raw, family)

    apply_result = _apply_dhcp4_change(
        _of_this_page(
            lambda cfg: __edit.set_option4(cfg, level, key, code, name, data, csv_format=csv_format),
            level,
            key,
            code,
            family,
        ),
        f"option {said} set at {level_raw}",
        {
            "managed": managed,
            "notfound": f"{level_raw} not found in the live Kea config",
            "stale": OLD_PAGE,
        },
        summary=f"set option {name} ({code}) at {level_raw}",
    )
    if apply_result.last_code == "ok":
        detail = f"level={level_raw} key={key_raw} code={code}"
        __user.audit("SET_DHCP_OPTION", name, detail)
    return _dhcp_options_redirect(level_raw, key_raw)


OLD_PAGE = __opened.OLD_PAGE


def _of_this_page(mutate, level, key, code, family):
    """(Q291, E14) `mutate`, asked only when the post says which entry it means. Every page since 7.4.4 posts `space`; a post without it comes from
    a page drawn before, and is refused (`"stale"`, nothing written) where the level holds an entry of the code for named classes or in another
    option space (`kea_config_edit.unseen_by_an_old_page`), be it the only one (A5-6): that page drew it as the option for everyone."""
    if "space" in request.form:
        return mutate

    def asked(cfg):
        if __edit.unseen_by_an_old_page(cfg, level, key, {code}, family):
            return cfg, "stale"
        return mutate(cfg)

    return asked


def _option_said(name, code, quoted=True) -> str:
    """(Q290, QV) How a line names an option: `"routers" (code 3)`, and `code 82` alone for a number Jen has no name for (that read "code 82 (code 82)")."""
    if not name:
        return f"code {code}"
    return f'"{name}" (code {code})' if quoted else f"{name} (code {code})"


@bp.route("/subnets/options/remove", methods=["POST"])
@login_required
@_admin_required
def dhcp_options_remove():
    family = _family()
    level_raw = request.form.get("level", "")
    key_raw = request.form.get("key", "")
    level, key = _parse_option_level_key(level_raw, key_raw)
    if level is None:
        flash("Invalid DHCP options level.", "error")
        return _dhcp_options_page_home(family)
    if not _dhcp_options_check_access(level, key, family):
        return redirect(url_for("subnets.subnets"))
    if family == "v6" and not _dhcp6_write_targets():
        flash(_NO_DHCP6_TARGET, "error")
        return _dhcp_options_redirect(level_raw, key_raw, family)

    code_raw = request.form.get("code", "").strip()
    if family == "v6":
        code = __whole(code_raw)
        if code is None or not 1 <= code <= 65535:
            flash("Invalid option code.", "error")
            return _dhcp_options_redirect(level_raw, key_raw, family)
        name = __opts.V6_OPTIONS.get(code, {}).get("name", f"code {code}")
        known = __opts.V6_OPTIONS.get(code, {}).get("name")
        apply_result = _apply_dhcp6_change(
            _of_this_page(
                lambda cfg: __edit.remove_option6(cfg, level, key, code),
                level,
                key,
                code,
                family,
            ),
            f"option {_option_said(known, code)} removed from {level_raw}",
            {
                "notfound": f"{_option_said(known, code, quoted=False)} is not set at {level_raw}",
                "stale": OLD_PAGE,
            },
        )
        if apply_result.last_code == "ok" and apply_result.status == "ok":
            __user.audit("REMOVE_OPTION6", name, f"level={level_raw} key={key_raw} code={code}")
        return _dhcp_options_redirect(level_raw, key_raw, family)

    try:
        code = int(code_raw)
    except ValueError:
        flash("Invalid option code.", "error")
        return _dhcp_options_redirect(level_raw, key_raw)
    # (Q291, RT) a row of another option space posts its space: without it, removing sub-option 6 would remove the DNS servers beside it
    space = request.form.get("space", "")[:128]
    if space == __opts.SPACE["v4"]:
        space = ""
    known = None if space else __opts.V4_OPTIONS.get(code, {}).get("name")
    name = known or f"code {code}"
    where = f" of option space {space}" if space else ""

    apply_result = _apply_dhcp4_change(
        _of_this_page(
            lambda cfg: __edit.remove_option4(cfg, level, key, code, space=space or None),
            level,
            key,
            code,
            family,
        ),
        f"option {_option_said(known, code)}{where} removed from {level_raw}",
        {
            "notfound": f"{_option_said(known, code, quoted=False)}{where} is not set at {level_raw}",
            "stale": OLD_PAGE,
        },
        summary=f"remove option {known} ({code}) at {level_raw}"
        if known
        else f"remove option code {code}{where} at {level_raw}",
    )
    if apply_result.last_code == "ok":
        detail = f"level={level_raw} key={key_raw} code={code}" + (f" space={space}" if space else "")
        __user.audit("REMOVE_DHCP_OPTION", name, detail)
    return _dhcp_options_redirect(level_raw, key_raw)


# ── Client classes (v5.19.0 — Q13) ───────────────────────────────────────────
#
# Dhcp4.client-classes: a guided rule builder (or a raw expression) plus
# where each class is attached (subnet/pool/shared-network, as a guard or
# an additional class). Classes are global, so every route here needs
# unrestricted subnet access, same as the shared-network/global levels of
# the options page above.


def _live_dhcp4_cfg():
    """The live Dhcp4 config (inner map) via the Control Agent API,
    read-only — same source dhcp_options_page uses. {} on any failure."""
    try:
        result = __kea.kea_command("config-get", server=__kea.get_active_kea_server())
        return result["arguments"]["Dhcp4"] if result.get("result") == 0 else {}
    except Exception:
        return {}


def _classes_check_access():
    if current_user.all_subnets:
        return True
    flash("Client classes need access to all subnets.", "error")
    return False


def _only_additional_warning(name):
    return (
        f'"{name}" is marked only-in-additional-list but is not attached as an Additional class anywhere yet — '
        "Kea will never evaluate it until you tick Additional on a subnet, pool, or shared network."
    )


def _class_form_identity(form):
    """(name, is_new) from the shared new/edit form fields — editing an
    existing class keeps its name fixed to `orig_name` regardless of what
    a tampered `name` field might carry."""
    is_new = form.get("is_new") == "1"
    orig_name = form.get("orig_name", "").strip()
    name = form.get("name", "").strip() if is_new else orig_name
    return name, is_new


def _rules_of(builder):
    """The guided rules of a class as the form posts them (`_build_class_expression`), None for a class the page opens in Advanced."""
    if not isinstance(builder, dict):
        return None
    return {
        "rules": builder.get("rules") or [],
        "combinator": builder.get("combinator", "all"),
        "negate": bool(builder.get("negate")),
    }


def _class_url_args(family):
    """(Q281) The query a class page carries: `family=v6` on the IPv6 half and nothing on the IPv4 half, so an IPv4 URL is what it always was."""
    return {"family": "v6"} if family == "v6" else {}


def _class_edit_redirect(is_new, name, family="v4"):
    fq = _class_url_args(family)
    if is_new:
        return redirect(url_for("subnets.dhcp_class_new_page", **fq))
    return redirect(url_for("subnets.dhcp_class_edit_page", name=name, **fq))


def _class_list_redirect(family):
    return redirect(url_for("subnets.dhcp_classes_page", **_class_url_args(family)))


def _class_no_target6(family):
    """(Q281) True (after flashing the sentence) when `family` is IPv6 and no server takes a change to kea-dhcp6.conf: EVERY class POST says so."""
    if family == "v6" and not _dhcp6_write_targets():
        flash(_NO_DHCP6_TARGET, "error")
        return True
    return False


def _parse_guided_rules(form):
    fields = form.getlist("rule_field")
    ops = form.getlist("rule_op")
    values = form.getlist("rule_value")
    return [{"field": f, "op": o, "value": v} for f, o, v in zip(fields, ops, values, strict=False)]


def _build_class_expression(form, family="v4"):
    """(expression, user_context, error) from the shared new/edit form's
    Guided/Advanced fields — used by both the preview and save routes so
    they can never disagree about what a submission means."""
    if form.get("mode") == "advanced":
        expr = form.get("test", "").strip()
        if not expr:
            return None, None, "An expression is required."
        return expr, None, None

    rules = _parse_guided_rules(form)
    combinator = form.get("combinator", "all")
    negate = form.get("negate") == "1"
    try:
        expr = __classes.build_expression(rules, combinator, negate, family)
    except ValueError as e:
        return None, None, str(e)
    user_context = {"jen": {"builder": {"rules": rules, "combinator": combinator, "negate": negate}, "v": 1}}
    return expr, user_context, None


def _class_row(c, dhcp4_cfg, family="v4"):
    name = c.get("name")
    builtin = __classes.is_builtin(name, family)
    builder = ((c.get("user-context") or {}).get("jen") or {}).get("builder")
    guided = False
    if isinstance(builder, dict):
        try:
            expr = __classes.build_expression(
                builder.get("rules") or [], builder.get("combinator", "all"), bool(builder.get("negate")), family
            )
            guided = expr == (c.get("test") or "")
        except ValueError:
            guided = False
    return {
        "name": name,
        "builtin": builtin,
        "guided": guided,
        "test": c.get("test", ""),
        "options_count": len(c.get("option-data") or []),
        "next_server": c.get("next-server"),
        "server_hostname": c.get("server-hostname"),
        "boot_file_name": c.get("boot-file-name"),
        "only_additional": __classes.form_fields(c, "v6")["only_additional"],
        "references": [] if builtin else __classes.references(dhcp4_cfg, name, family),
    }


def _class_scope_rows(dhcp4_cfg, name, family="v4"):
    """Every subnet (incl. nested under a shared network), its pools, and
    every shared network — each carrying its current guard/additional
    state for `name`. The 'Applies to' checklist. (Q281) For `family="v6"` the IPv6 subnets,
    their address pools and the IPv6 shared networks; a prefix-delegation pool is not listed (its attachment is kept, not edited)."""
    rows = []
    v6 = family == "v6"
    subnets = __view.iter_subnet6(dhcp4_cfg) if v6 else __view.iter_subnet4(dhcp4_cfg)
    subnet_map = extensions.SUBNET6_MAP if v6 else extensions.SUBNET_MAP
    for s, _sn_name in subnets:
        sid = s.get("id")
        info = subnet_map.get(sid, {})
        label = info.get("name") or s.get("subnet") or f"subnet {sid}"
        rows.append(
            {
                "level": "subnet",
                "key": str(sid),
                "label": label,
                "guard": name in __classes.guard_classes(s),
                "additional": name in __classes.additional_classes(s),
            }
        )
        for p in s.get("pools") or []:
            if not isinstance(p, dict) or not p.get("pool"):
                continue
            rows.append(
                {
                    "level": "pool",
                    "key": f"{sid}:{p['pool']}",
                    "label": f"{label} — pool {p['pool']}",
                    "guard": name in __classes.guard_classes(p),
                    "additional": name in __classes.additional_classes(p),
                }
            )
    networks = __view.shared_networks6_raw(dhcp4_cfg) if v6 else __view.shared_networks4_raw(dhcp4_cfg)
    for sn in networks:
        rows.append(
            {
                "level": "shared-network",
                "key": sn.get("name"),
                "label": f"Shared network: {sn.get('name')}",
                "guard": name in __classes.guard_classes(sn),
                "additional": name in __classes.additional_classes(sn),
            }
        )
    return rows


@bp.route("/subnets/classes")
@login_required
@_admin_required
def dhcp_classes_page():
    family = _family()
    if not _classes_check_access():
        return redirect(url_for("subnets.subnets"))
    read_error = None
    if family == "v6":
        cfg, read_error = _read_dhcp6_config()
    else:
        cfg = _live_dhcp4_cfg()
    classes = [c for c in cfg.get("client-classes") or [] if isinstance(c, dict)]
    no_target = family == "v6" and not _dhcp6_write_targets()
    return render_template(
        "dhcp_classes.html",
        rows=[_class_row(c, cfg, family) for c in classes],
        family=family,
        write_modes=_write_modes("dhcp6" if family == "v6" else "dhcp4"),  # (Q290, QQ)
        ipv6_on=__kea6.is_ipv6_enabled(),
        read_error=read_error,
        read_only=no_target or read_error is not None,
        read_only_note=_NO_DHCP6_TARGET if no_target else None,
    )


@bp.route("/subnets/classes/new", endpoint="dhcp_class_new_page")
@bp.route("/subnets/classes/edit")
@login_required
@_admin_required
def dhcp_class_edit_page():
    family = _family()
    if not _classes_check_access():
        return redirect(url_for("subnets.subnets"))

    v6 = family == "v6"
    name = request.args.get("name", "").strip()
    read_error = None
    if v6:
        cfg, read_error = _read_dhcp6_config()
        if read_error:
            # (Q282, EH) no flash: the list page this redirects to draws `read_error` itself, so the operator reads one sentence, not two
            return _class_list_redirect(family)
    else:
        cfg = _live_dhcp4_cfg()
    existing = None
    if name:
        existing = next(
            (c for c in cfg.get("client-classes") or [] if isinstance(c, dict) and c.get("name") == name), None
        )
        if existing is None:
            flash(f'No class named "{name}" in the live config.', "error")
            return _class_list_redirect(family)
        if __classes.is_builtin(name, family):
            flash(f'"{name}" is a built-in class and cannot be edited.', "error")
            return _class_list_redirect(family)

    builder = None
    advanced_notice = False
    advanced_test = ""
    if existing is not None:
        advanced_test = existing.get("test", "")
        raw_builder = ((existing.get("user-context") or {}).get("jen") or {}).get("builder")
        if isinstance(raw_builder, dict):
            try:
                expr = __classes.build_expression(
                    raw_builder.get("rules") or [],
                    raw_builder.get("combinator", "all"),
                    bool(raw_builder.get("negate")),
                    family,
                )
            except ValueError:
                expr = None
            if expr == advanced_test:
                builder = raw_builder
            else:
                advanced_notice = True

    rows = []
    if existing is not None:
        rows = __opts.options_at(cfg, "class", name, family=family)
        for r in rows:
            r["managed"] = False
            r["custom"] = (v6 or "space" not in r) and r["code"] not in (__opts.V6_OPTIONS if v6 else __opts.V4_OPTIONS)

    shown = __classes.form_fields(existing, family)
    only_additional = shown["only_additional"]
    only_additional_unattached = bool(
        existing is not None and only_additional and not __classes.attached_as_additional(cfg, name, family)
    )
    no_target = v6 and not _dhcp6_write_targets()

    return render_template(
        "dhcp_class_edit.html",
        name=name,
        existing=existing,
        is_new=existing is None,
        fields=__classes.FIELDS6 if v6 else __classes.FIELDS,
        builder=builder,
        advanced_notice=advanced_notice,
        advanced_test=advanced_test,
        initial_mode="advanced" if (existing is not None and builder is None) else "guided",
        only_additional=only_additional,
        # (Q291, B2-F8) what each server's configuration and each field was when this page was opened (`opened_form`)
        base_shas=_config_shas("dhcp6" if v6 else "dhcp4") if existing is not None else {},
        opened=json.dumps({**shown, "builder": _rules_of(builder)}, sort_keys=True),
        only_additional_warning=_only_additional_warning(name) if only_additional_unattached else None,
        rows=rows,
        catalog=__opts.catalog_choices("v6") if v6 else __opts.catalog_choices(),
        level="class",
        key=name,
        scope_rows=_class_scope_rows(cfg, name, family) if existing is not None else [],
        family=family,
        ipv6_on=__kea6.is_ipv6_enabled(),
        read_only=no_target,
        read_error=read_error,
        read_only_note=_NO_DHCP6_TARGET if no_target else None,
        write_modes=_write_modes("dhcp6" if v6 else "dhcp4"),  # (Q290, QA 3, QQ)
    )


@bp.route("/subnets/classes/preview", methods=["POST"])
@login_required
@_admin_required
def dhcp_class_preview():
    family = _family()
    service = "dhcp6" if family == "v6" else "dhcp4"
    section_key = "Dhcp6" if family == "v6" else "Dhcp4"
    upsert = __edit.upsert_class6 if family == "v6" else __edit.upsert_class4
    if not current_user.all_subnets:
        return render_template("_class_preview.html", expression="", error="Access denied.", test_result=None), 403

    name, _is_new = _class_form_identity(request.form)
    expr, _user_context, error = _build_class_expression(request.form, family)

    if not error and not __auth.valid_class_name(name):
        error = "A valid class name is required to preview."
    if not error and __classes.is_builtin(name, family):
        error = f'"{name}" is a built-in class name and cannot be used.'

    test_result = None
    no_target = not any(__changeset._transport(s, service) != "off" for s in extensions.KEA_SERVERS or [])
    if not error and no_target:
        # (Q219 BI4, AD14) a fleet with no write target answers as the two subnet previews do (`_preview_answer`): the same row, and it is not a pass
        row = NO_WRITE_TARGET_ROW6 if family == "v6" else NO_WRITE_TARGET_ROW
        test_result = {"ok": False, "no_target": True, "detail": row["message"]}
    if not error and not no_target:
        # (Q216 AA18) `read_kind` is never falsy for dhcp4 - an `off` server with no SSH still reads over its API - so "a server to validate against" is one a change could reach: a write target, or a
        # host with SSH. The branch that says there is none is reachable again.
        candidates = [
            s
            for s in extensions.KEA_SERVERS
            if __host.read_kind(s, service) and (s.get("ssh_host") or __changeset._transport(s, service) != "off")
        ]
        # (Q217, second pass row 9) a write target is validated against before a Read-only host that merely has SSH
        ssh_server = next((s for s in candidates if __changeset._transport(s, service) != "off"), None) or next(
            iter(candidates), None
        )
        if ssh_server is None:
            test_result = {
                "ok": None,
                "detail": "No Kea server to validate against: none is reachable over SSH or its own API.",
            }
        else:
            try:
                full_cfg, _sha = __host.read_via_transport(ssh_server, service)
                if full_cfg is None:
                    test_result = {"ok": None, "detail": "Couldn't read the live config on that server."}
                else:
                    existing = next(
                        (
                            c
                            for c in (full_cfg.get(section_key, {}).get("client-classes") or [])
                            if isinstance(c, dict) and c.get("name") == name
                        ),
                        None,
                    )
                    candidate = __classes.merge_class_fields(existing, name, expr, family=family)
                    preview_cfg, _code = upsert(full_cfg, candidate)
                    test_result = __host.test_via_transport(ssh_server, service, preview_cfg)
                    if (
                        test_result.get("code") == "skipped"
                    ):  # a Read-only server writes nothing: there is nothing to validate it against (Q217 AB7)
                        test_result = {
                            "ok": None,
                            "detail": "That server is Read-only, so this was not validated against it; switch its Write mode to validate.",
                        }
            except Exception:
                # v5.19.1 (14G) — an SSH failure on a legacy-path host used
                # to raise straight out of this route, showing a 500 in the
                # htmx preview target instead of an error row.
                logger.warning(
                    f"class preview validation failed against {ssh_server.get('name') or ssh_server.get('ssh_host')}",
                    exc_info=True,
                )
                server_label = ssh_server.get("name") or ssh_server.get("ssh_host")
                test_result = {"ok": None, "detail": f"Couldn't validate against {server_label} — see server logs."}

    return render_template("_class_preview.html", expression=expr or "", error=error, test_result=test_result)


@bp.route("/subnets/classes/save", methods=["POST"])
@login_required
@_admin_required
def dhcp_class_save():
    family = _family()
    if not _classes_check_access():
        return redirect(url_for("subnets.subnets"))

    name, is_new = _class_form_identity(request.form)
    if _class_no_target6(family):
        return _class_edit_redirect(is_new, name, family)
    if not __auth.valid_class_name(name):
        flash("Invalid class name — letters, digits, _ and - only, must start with a letter, max 64 chars.", "error")
        return _class_edit_redirect(is_new, name, family)
    if __classes.is_builtin(name, family):
        flash(f'"{name}" is a built-in class name and cannot be used.', "error")
        return _class_edit_redirect(is_new, name, family)

    expr, user_context, error = _build_class_expression(request.form, family)
    if error:
        flash(error, "error")
        return _class_edit_redirect(is_new, name, family)

    next_server = request.form.get("next_server", "").strip() or None
    server_hostname = request.form.get("server_hostname", "").strip() or None
    boot_file_name = request.form.get("boot_file_name", "").strip() or None
    only_additional = request.form.get("only_additional") == "1"
    v6 = family == "v6"
    section_key = "Dhcp6" if v6 else "Dhcp4"
    upsert = __edit.upsert_class6 if v6 else __edit.upsert_class4

    # (Q291, B2-F8) a field left as the page showed it is written to no server: the page is drawn from one of them, and another may hold another value
    posted = {
        "test": expr,
        "only_additional": only_additional,
        "builder": ((user_context or {}).get("jen") or {}).get("builder"),
        **(
            {}
            if v6
            else {
                "next_server": next_server or "",
                "server_hostname": server_hostname or "",
                "boot_file_name": boot_file_name or "",
            }
        ),
    }
    opened = {} if is_new else _opened_form(request.form)
    left = frozenset(posted) - __opened.changed(posted, opened)

    def _class_in(cfg):
        found = (cfg.get(section_key) or {}).get("client-classes") or []
        return next((c for c in found if isinstance(c, dict) and c.get("name") == name), None)

    def _fields(cfg):
        # a file Kea wrote itself says `next-server 0.0.0.0` where one written by hand says nothing
        held = _class_in(cfg)
        fields = (
            __classes.form_fields(held, family) if held is not None else None
        )  # (None: this server has no such class, and gets it whole)
        return fields and {k: "" if k == "next_server" and v == "0.0.0.0" else v for k, v in fields.items()}  # nosec B104 - the text Kea writes for "no next-server", compared and never bound to

    servers = __opened.Alike(_fields)

    def _mutate(cfg):
        if not is_new and not opened and servers.differs(cfg):
            return cfg, "stale"
        # (Q281; Q291, B2-F3: IPv4 too) a NEW class never replaces one of that name: `upsert` answers "exists"
        existing = None if is_new else _class_in(cfg)
        if existing is None and len(left) == len(posted):
            return cfg, "nochange"
        merged = __classes.merge_class_fields(
            existing,
            name,
            expr,
            user_context=user_context,
            next_server=next_server,
            server_hostname=server_hostname,
            boot_file_name=boot_file_name,
            only_key=__classes.NEW_ONLY,
            only_additional=only_additional,
            family=family,
            # (a server without the class gets it whole)
            keep=left if existing is not None else frozenset(),
        )
        if merged == existing:
            return cfg, "nochange"
        return upsert(cfg, merged, new=is_new)

    messages = {
        "exists": f'A class named "{name}" already exists: edit it instead.',
        "nochange": "nothing to change",
        "stale": OLD_PAGE,
    }
    # v5.19.1 — read before the push: Kea restarts right after a
    # successful apply, so a fresh API read here could lag or fail, and
    # the attachment state a save is checking against doesn't change
    # during the save itself.
    if v6:
        pre_push_cfg, _read_error = _read_dhcp6_config()
        result = _apply_dhcp6_change(
            _mutate, f'class "{name}" saved', messages, expected_sha_for=None if is_new else _opened_shas()
        )
        saved = result.last_code == "ok" and result.status == "ok"
    else:
        pre_push_cfg = _live_dhcp4_cfg()
        result = _apply_dhcp4_change(
            _mutate,
            f'class "{name}" saved',
            messages,
            summary=f'save class "{name}"',
            expected_sha_for=None if is_new else _opened_shas(),
        )
        saved = result.last_code == "ok" and result.status == "ok"
    if saved:
        detail = "new" if is_new else "edit"
        __user.audit("SAVE_CLASS6" if v6 else "SAVE_DHCP_CLASS", name, detail)
        if only_additional and not __classes.attached_as_additional(pre_push_cfg, name, family):
            flash(_only_additional_warning(name), "warning")
    return redirect(url_for("subnets.dhcp_class_edit_page", name=name, **_class_url_args(family)))


@bp.route("/subnets/classes/delete", methods=["POST"])
@login_required
@_admin_required
def dhcp_class_delete():
    family = _family()
    if not _classes_check_access():
        return redirect(url_for("subnets.subnets"))
    if _class_no_target6(family):
        return _class_list_redirect(family)

    name = request.form.get("name", "").strip()
    if family == "v6":
        refs = __classes.references(_read_dhcp6_config()[0], name, family)
        ref_msg = (
            f'"{name}" is still referenced by: {", ".join(refs)} — detach it first.'
            if refs
            else f'"{name}" is still referenced on a Kea server — detach it first.'
        )
        result = _apply_dhcp6_change(
            lambda cfg: __edit.delete_class6(cfg, name),
            f'class "{name}" deleted',
            {
                "builtin": f'"{name}" is a built-in class and cannot be deleted.',
                "notfound": f'"{name}" is not in the live Kea config.',
                "referenced": ref_msg,
            },
        )
        if result.last_code == "ok" and result.status == "ok":
            __user.audit("DELETE_CLASS6", name)
        return _class_list_redirect(family)

    refs = __classes.references(_live_dhcp4_cfg(), name)
    ref_msg = f'"{name}" is still referenced by: {", ".join(refs)} — detach it first.'

    result = _apply_dhcp4_change(
        lambda cfg: __edit.delete_class4(cfg, name),
        f'class "{name}" deleted',
        {
            "builtin": f'"{name}" is a built-in class and cannot be deleted.',
            "notfound": f'"{name}" is not in the live Kea config.',
            "referenced": ref_msg,
        },
        summary=f'delete class "{name}"',
    )
    if result.last_code == "ok":
        __user.audit("DELETE_DHCP_CLASS", name)
    return redirect(url_for("subnets.dhcp_classes_page"))


@bp.route("/subnets/classes/reorder", methods=["POST"])
@login_required
@_admin_required
def dhcp_class_reorder():
    family = _family()
    if not _classes_check_access():
        return redirect(url_for("subnets.subnets"))
    if _class_no_target6(family):
        return _class_list_redirect(family)

    name = request.form.get("name", "").strip()
    direction = request.form.get("direction", "")
    if direction not in ("up", "down"):
        flash("Invalid reorder direction.", "error")
        return _class_list_redirect(family)

    messages = {
        "notfound": f'"{name}" is not in the live Kea config.',
        "boundary": f'"{name}" is already at the {"top" if direction == "up" else "bottom"}.',
    }
    if family == "v6":
        result = _apply_dhcp6_change(
            lambda cfg: __edit.reorder_class6(cfg, name, direction), f'class "{name}" moved {direction}', messages
        )
        if result.last_code == "ok" and result.status == "ok":
            __user.audit("REORDER_CLASS6", name, direction)
        return _class_list_redirect(family)

    result = _apply_dhcp4_change(
        lambda cfg: __edit.reorder_class4(cfg, name, direction),
        f'class "{name}" moved {direction}',
        messages,
        summary=f'reorder class "{name}" {direction}',
    )
    if result.last_code == "ok":
        detail = direction
        __user.audit("REORDER_DHCP_CLASS", name, detail)
    return redirect(url_for("subnets.dhcp_classes_page"))


@bp.route("/subnets/classes/attach", methods=["POST"])
@login_required
@_admin_required
def dhcp_class_attach():
    family = _family()
    if not _classes_check_access():
        return redirect(url_for("subnets.subnets"))

    name = request.form.get("name", "").strip()
    if _class_no_target6(family):
        return _class_edit_redirect(False, name, family)
    scope_level, scope_key = _parse_option_level_key(
        request.form.get("scope_level", ""), request.form.get("scope_key", "")
    )
    mode = request.form.get("mode", "guard")
    attach = request.form.get("attach") == "1"

    if (
        scope_level not in ("subnet", "pool", "shared-network")
        or scope_key is None
        or mode
        not in (
            "guard",
            "additional",
        )
    ):
        flash("Invalid attachment target.", "error")
        return _class_edit_redirect(False, name, family)

    verb = "attached to" if attach else "detached from"
    scope_display = _option_key_display(scope_level, scope_key)
    if family == "v6":
        result = _apply_dhcp6_change(
            lambda cfg: __edit.attach_class6(cfg, name, scope_level, scope_key, mode=mode, attach=attach),
            f'class "{name}" {verb} {scope_level} {scope_display}',
            {
                "notfound": f"{scope_level} {scope_display} not found in the live Kea config",
                "noclass": f'class "{name}" is not defined in the live Kea config',
            },
        )
        if result.last_code == "ok" and result.status == "ok":
            detail = f"{scope_level}={scope_display} mode={mode} attach={attach}"
            __user.audit("ATTACH_CLASS6", name, detail)
        return _class_edit_redirect(False, name, family)

    result = _apply_dhcp4_change(
        lambda cfg: __edit.attach_class4(cfg, name, scope_level, scope_key, mode=mode, attach=attach),
        f'class "{name}" {verb} {scope_level} {scope_display}',
        {"notfound": f"{scope_level} {scope_display} not found in the live Kea config"},
        summary=f'{verb} class "{name}" {scope_level} {scope_display}',
    )
    if result.last_code == "ok":
        detail = f"{scope_level}={scope_display} mode={mode} attach={attach}"
        __user.audit("ATTACH_DHCP_CLASS", name, detail)
    return redirect(url_for("subnets.dhcp_class_edit_page", name=name))


# ── v6 subnet editing (Phase 3) ──────────────────────────────────────────────


def _opened_values6(form):
    """(Q281) The values the IPv6 edit page was opened with, from its hidden `opened` field (JSON, built by `_opened_json6`), or None when the post
    carries none or it does not read as the object `_opened_json6` writes. A forged one only decides which fields are NOT written."""
    import json

    try:
        data = json.loads(form.get("opened") or "")
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    out = {}
    for key in ("pool", "preferred_lifetime", "valid_lifetime", "renew_timer", "rebind_timer", "dns_servers"):
        if not isinstance(data.get(key), str):
            return None
        out[key] = data[key]
    if not isinstance(data.get("pd_pools"), list):
        return None
    out["pd_pools"] = data["pd_pools"]
    out["interface"] = data["interface"] if isinstance(data.get("interface"), str) else ""
    return out


def _opened_json6(kea_data):
    """(Q281) What the edit page shows in its fields, as one JSON string for the hidden `opened` field: the subnet's OWN values (a value it
    inherits from the global section is blank here and in the input), and its PD pools as `pd_pools6.validate` writes them."""
    import json

    return json.dumps(
        {
            "pool": kea_data.get("pool_str") or "",
            "preferred_lifetime": str(kea_data.get("own_preferred_lifetime") or ""),
            "valid_lifetime": str(kea_data.get("own_valid_lifetime") or ""),
            "renew_timer": str(kea_data.get("own_renew_timer") or ""),
            "rebind_timer": str(kea_data.get("own_rebind_timer") or ""),
            "dns_servers": kea_data.get("dns_servers") or "",
            "pd_pools": _pd_of(kea_data),
            "interface": kea_data.get("interface") or "",
            OWN_ENTRIES: True,
        },
        sort_keys=True,
    )


def _dns_list(text):
    """(Q282, EF) A DNS server list as the edit page writes it: the parts of the comma list, each stripped, empty ones dropped, joined with a comma. The
    posted field and the `opened` value are both read through this one function; Kea holds a list as it was written (`2001:db8::53, 2001:db8::54`,
    a trailing comma), and an untouched field must not be a change because of its spelling."""
    return ",".join(s.strip() for s in text.split(",") if s.strip())


def _parse_and_validate_subnet6_edit_form(form):
    """
    v5.0 Phase 3 — v6 counterpart of _parse_and_validate_subnet_edit_form().
    Deliberately a separate function rather than a shared one with a v4/v6
    branch inside it: the field sets genuinely differ (preferred-lifetime
    exists only for v6; routers exists only for v4), and a shared function
    trying to cover both would need per-field "does this apply to this
    protocol" conditionals scattered through it — harder to read than two
    small, honest functions.
    """
    import ipaddress

    new_pool = form.get("pool", "").strip()
    extra_pools = [p.strip() for p in form.get("extra_pools", "").split("|") if p.strip()]
    new_preferred = form.get("preferred_lifetime", "").strip()
    new_valid = form.get("valid_lifetime", "").strip()
    new_renew = form.get("renew_timer", "").strip()
    new_rebind = form.get("rebind_timer", "").strip()
    new_dns = _dns_list(form.get("dns_servers", ""))
    new_interface = form.get("interface", "").strip()
    drop_interface = False

    # (Q281) A field equal to the value the page was OPENED with is not a change and is not written (DN, DM): the page carries what it showed in
    # `opened`, and a post without it (an older page, a script) keeps the earlier meaning, every non-empty field is written
    opened = _opened_values6(form)
    if opened is not None:
        if new_pool == opened["pool"]:
            new_pool, extra_pools = "", []
        if new_preferred == opened["preferred_lifetime"]:
            new_preferred = ""
        if new_valid == opened["valid_lifetime"]:
            new_valid = ""
        if new_renew == opened["renew_timer"]:
            new_renew = ""
        if new_rebind == opened["rebind_timer"]:
            new_rebind = ""
        # (Q282, EF) both sides are read the same way: a list the file holds with a space or a trailing comma is the same list
        if new_dns == _dns_list(opened["dns_servers"]):
            new_dns = ""
        # (Q286 JQ) a box emptied of the interface the page opened with removes it; one left as it was is not written
        drop_interface = "interface" in form and not new_interface and bool(opened["interface"])
        if new_interface == opened["interface"]:
            new_interface = ""
    if new_interface and not _valid_interface(new_interface):
        return None, "Invalid interface name."
    if not new_pool:
        extra_pools = []  # the extra pools travel with a new primary pool only

    def _valid_ip6(addr):
        try:
            ipaddress.IPv6Address(addr.strip())
            return True
        except Exception:
            return False

    if new_pool:
        parts = [p.strip() for p in new_pool.split("-")]
        if len(parts) == 2:
            if not (_valid_ip6(parts[0]) and _valid_ip6(parts[1])):
                return None, f"Invalid pool range: {new_pool}"
        else:
            # Not a range — must be a valid CIDR (Kea v6 pools also accept
            # CIDR notation, unlike v4's start-end-only convention).
            try:
                ipaddress.IPv6Network(new_pool, strict=False)
            except ValueError:
                return (
                    None,
                    f"Invalid pool — use a range (2001:db8::10-2001:db8::20) or CIDR (2001:db8::/64): {new_pool}",
                )

    if new_dns:
        bad = [ip for ip in new_dns.split(",") if not _valid_ip6(ip)]
        if bad:
            return None, f"Invalid DNS server {'address' if len(bad) == 1 else 'addresses'}: {', '.join(bad)}"

    for t, label in [
        (new_preferred, "Preferred Lifetime"),
        (new_valid, "Valid Lifetime"),
        (new_renew, "Renew Timer"),
        (new_rebind, "Rebind Timer"),
    ]:
        bad_lifetime = lifetime_error(t, label)  # (Q281) one check, at most 4294967295
        if bad_lifetime:
            return None, bad_lifetime

    if new_preferred and new_valid:
        try:
            if int(new_preferred) > int(new_valid):
                return None, "Preferred Lifetime cannot exceed Valid Lifetime."
        except ValueError:
            pass  # already caught above

    # (Q280) the prefix delegation rows: a page that shows them posts `pd_rows_present` and the rows are the subnet's whole list; a post without it
    # leaves the PD pools as they are (None)
    pd_pools, pd_opened = None, []
    if form.get(__pd.PRESENT):
        pd_pools, pd_error = __pd.validate(__pd.rows_from_form(form))
        if pd_error:
            return None, pd_error
        if opened is not None and __pd.same(pd_pools, opened["pd_pools"]):
            pd_pools = None  # (Q281) the rows the page opened with: the PD pools are not written, on any server
        elif opened is not None:
            pd_opened = __pd.opened_as(form, opened["pd_pools"])  # (Q291, E16) which pool each row was

    return {
        "pd_pools": pd_pools,
        "pd_opened": pd_opened,
        "new_interface": new_interface,
        "drop_interface": drop_interface,
        "new_pool": new_pool,
        "extra_pools": extra_pools,
        "new_preferred": new_preferred,
        "new_valid": new_valid,
        "new_renew": new_renew,
        "new_rebind": new_rebind,
        "new_dns": new_dns,
    }, None


def _compute_subnet6_edit_diff(subnet_id, fields):
    """v6 counterpart of _compute_subnet_edit_diff() — only for fields the
    user actually submitted a new value for, against the subnet's current
    live Kea config."""
    current = __kea6.get_subnet6_kea_data(subnet_id)
    diff = []
    if fields["new_pool"]:
        diff.append({"field": "Primary Pool", "old": current.get("pool_str") or "(none)", "new": fields["new_pool"]})
    if fields["extra_pools"]:
        old_extra = ", ".join(current.get("pools", [])[1:]) or "(none)"
        diff.append({"field": "Extra Pools", "old": old_extra, "new": ", ".join(fields["extra_pools"])})
    if fields["new_preferred"]:
        diff.append(
            {
                "field": "Preferred Lifetime",
                "old": str(current.get("preferred_lifetime") or "(unset)"),
                "new": fields["new_preferred"],
            }
        )
    if fields["new_valid"]:
        diff.append(
            {
                "field": "Valid Lifetime",
                "old": str(current.get("valid_lifetime") or "(unset)"),
                "new": fields["new_valid"],
            }
        )
    if fields["new_renew"]:
        diff.append(
            {"field": "Renew Timer", "old": str(current.get("renew_timer") or "(unset)"), "new": fields["new_renew"]}
        )
    if fields["new_rebind"]:
        diff.append(
            {"field": "Rebind Timer", "old": str(current.get("rebind_timer") or "(unset)"), "new": fields["new_rebind"]}
        )
    if fields["new_dns"]:
        diff.append({"field": "DNS Servers", "old": current.get("dns_servers") or "(unset)", "new": fields["new_dns"]})
    if fields.get("new_interface") or fields.get("drop_interface"):
        diff.append(
            {
                "field": "Interface",
                "old": _subnet6_interface(subnet_id) or "(unset)",
                "new": fields.get("new_interface") or "(removed)",
            }
        )
    if _pd_changed(fields, current):
        diff.append(
            {
                "field": "Prefix Delegation Pools",
                "old": __pd.describe(_pd_of(current)),
                "new": __pd.describe(fields["pd_pools"]),
            }
        )
    return diff


def _subnet6_interface(subnet_id) -> str:
    """The `interface` the active server's kea-dhcp6 configuration gives the subnet itself, or ""."""
    section, _error = _read_dhcp6_config()
    for subnet, _name in __view.iter_subnet6(section):
        if subnet.get("id") == subnet_id:
            return str(subnet.get("interface") or "")
    return ""


def _set_interface6(cfg, subnet_id, fields):
    """(Q286 JQ) Write or remove the subnet's `interface`. `(cfg, changed)`."""
    if not (fields.get("new_interface") or fields.get("drop_interface")):
        return cfg, False
    cfg = copy.deepcopy(cfg)
    for subnet, _name in __view.iter_subnet6(cfg.get("Dhcp6") or {}):
        if subnet.get("id") != subnet_id:
            continue
        before = subnet.get("interface")
        if fields.get("new_interface"):
            subnet["interface"] = fields["new_interface"]
        else:
            subnet.pop("interface", None)
        return cfg, before != subnet.get("interface")
    return cfg, False


def _pd_of(current):
    """The subnet's PD pools as `pd_pools6.validate` writes them, from the rows `get_subnet6_kea_data` made."""
    pools = []
    for row in current.get("pd_pools") or []:
        pool = {
            "prefix": row["prefix"],
            "prefix-len": int(row["prefix_len"]),
            "delegated-len": int(row["delegated_len"]),
        }
        if row.get("excluded_prefix"):
            pool["excluded-prefix"] = row["excluded_prefix"]
            pool["excluded-prefix-len"] = int(row["excluded_len"])
        pools.append(pool)
    return pools


def _pd_changed(fields, current):
    """True when the form carries a PD list that is not the one the subnet has now."""
    return fields.get("pd_pools") is not None and not __pd.same(fields["pd_pools"], _pd_of(current))


def _patch_subnet6_fields(cfg, subnet_id, fields):
    """(Q280) The edit page's whole save on one config: the scalar fields (`patch_subnet6`), then the PD pool rows when the page posted them
    (`set_pd_pools6`). `(cfg, changed, pd_changed)`; one change set carries both."""
    cfg, changed = __edit.patch_subnet6(
        cfg,
        subnet_id,
        fields["new_pool"],
        fields["extra_pools"],
        fields["new_preferred"],
        fields["new_valid"],
        fields["new_renew"],
        fields["new_rebind"],
        fields["new_dns"],
    )
    pd_changed = False
    if fields.get("pd_pools") is not None:
        cfg, code = __edit.set_pd_pools6(cfg, subnet_id, fields["pd_pools"], fields.get("pd_opened"))
        pd_changed = code == "ok"
    cfg, iface_changed = _set_interface6(cfg, subnet_id, fields)
    return cfg, changed or pd_changed or iface_changed, pd_changed


def _require_ipv6():
    """A v6 subnet edit answers 404 while IPv6 is off, whatever `[subnets6]` says (v5.69.0-beta.2, Q171): these routes rewrite kea-dhcp6.conf."""
    if not __kea6.is_ipv6_enabled():
        abort(404)


@bp.route("/subnets/edit6/<int:subnet_id>")
@login_required
@_admin_required
def edit_subnet6(subnet_id):
    _require_ipv6()
    assert_subnet6_access(subnet_id)
    kea_data = __kea6.get_subnet6_kea_data(subnet_id)
    if kea_data.get("error"):
        flash(kea_data["error"], "warning")
    kea_data["base_shas"] = _config_shas("dhcp6")
    for own in ("own_preferred_lifetime", "own_valid_lifetime", "own_renew_timer", "own_rebind_timer"):
        kea_data.setdefault(own, "")
    kea_data["interface"] = _subnet6_interface(subnet_id)
    kea_data["opened"] = _opened_json6(
        kea_data
    )  # (Q281) what the fields show, posted back so an untouched field is not written
    return render_template(
        "edit_subnet.html",
        family="v6",
        subnet_id=subnet_id,
        subnet=extensions.SUBNET6_MAP[subnet_id],
        kea=kea_data,
        write_modes=_write_modes("dhcp6"),  # (Q290, QQ)
    )


@bp.route("/subnets/edit6/<int:subnet_id>/preview", methods=["POST"])
@login_required
@_admin_required
def edit_subnet6_preview(subnet_id):
    """Dry-run preview for a v6 subnet edit — same guarantee as the v4
    preview endpoint: kea_host.test_config() `kea-dhcp6 -t`s the
    candidate on each server and never touches the live kea-dhcp6.conf
    under any outcome."""
    _require_ipv6()
    if not can_access_subnet6(subnet_id):
        return jsonify({"ok": False, "error": "IPv6 subnet not found."}), 404

    fields, error = _parse_and_validate_subnet6_edit_form(request.form)
    if error:
        return jsonify({"ok": False, "error": error}), 400

    if not any(v for k, v in fields.items() if k != "pd_pools") and fields["pd_pools"] is None:
        return jsonify({"ok": True, "no_changes": True, "diff": [], "servers": [], "all_passed": True})

    diff = _compute_subnet6_edit_diff(subnet_id, fields)
    if not diff:  # (Q280) a page that shows the PD rows posts them every time: the same rows are no change
        return jsonify({"ok": True, "no_changes": True, "diff": [], "servers": [], "all_passed": True})

    server_results = []
    for server in extensions.KEA_SERVERS:
        if __changeset._transport(server, "dhcp6") == "off":
            continue
        name = server.get("name") or server.get("ssh_host") or f"Server {server.get('id')}"
        try:
            cfg, live_sha = __host.read_via_transport(server, "dhcp6")
            if cfg is None:
                server_results.append({"name": name, "ok": False, "message": "kea-dhcp6.conf not found on this server"})
                continue
            base_sha = _form_base_sha(server)
            if base_sha and live_sha and base_sha != live_sha:
                server_results.append({"name": name, "ok": False, "message": _conflict_flash(name)})
                continue
            if _stale_edit(request.form, cfg, subnet_id, fields, "v6"):
                server_results.append({"name": name, "ok": False, "message": OLD_PAGE})
                continue
            cfg, changed, _pd = _patch_subnet6_fields(cfg, subnet_id, fields)
            if not changed:
                server_results.append({"name": name, "ok": True, "message": "No changes for this server"})
                continue
            res = __host.test_via_transport(server, "dhcp6", cfg)
            if res["ok"]:
                server_results.append({"name": name, "ok": True, "message": "Config test passed"})
            elif res["code"] == "missingbinary":
                server_results.append(
                    {
                        "name": name,
                        "ok": False,
                        "missing_binary": res["binary"],
                        "message": f"{__host.missing_binary_text(res)}.",
                    }
                )
            else:
                server_results.append({"name": name, "ok": False, "message": res["detail"] or "Unknown error"})
        except Exception:
            logger.exception("subnet edit check failed on %s", name)
            server_results.append({"name": name, "ok": False, "message": "The check failed - see the Jen log."})

    return _preview_answer(diff, server_results, v6=True)


@bp.route("/subnets/edit6/<int:subnet_id>", methods=["POST"])
@login_required
@_admin_required
def edit_subnet6_post(subnet_id):
    _require_ipv6()
    assert_subnet6_access(subnet_id)

    fields, error = _parse_and_validate_subnet6_edit_form(request.form)
    if error:
        flash(error, "error")
        return redirect(url_for("subnets.edit_subnet6", subnet_id=subnet_id))
    if not _dhcp6_write_targets():
        flash(_NO_DHCP6_TARGET, "error")  # (Q281, DM) told why nothing happened
        return redirect(url_for("subnets.subnets"))

    def _mutate(cfg):
        if _stale_edit(request.form, cfg, subnet_id, fields, "v6"):
            return cfg, "stale"
        new_cfg, changed, pd_changed = _patch_subnet6_fields(cfg, subnet_id, fields)
        pd_done.append(pd_changed)
        return new_cfg, "ok" if changed else "nochange"

    pd_done = []

    summary = f"subnet {subnet_id} updated"
    result = __changeset.apply_change(
        "dhcp6",
        _mutate,
        summary,
        code_messages={"nochange": "nothing to change", "stale": OLD_PAGE},
        expected_sha_for=_form_base_sha,
        conflict_phrase=_conflict_flash,
    )
    for style, text in _reword_edit_restart_lines(result.lines, summary):
        flash(text, style)

    changes = []
    if fields["new_pool"]:
        changes.append(f"pool={fields['new_pool']}")
    if fields["new_preferred"]:
        changes.append(f"preferred-lifetime={fields['new_preferred']}")
    if fields["new_valid"]:
        changes.append(f"valid-lifetime={fields['new_valid']}")
    if fields["new_renew"]:
        changes.append(f"renew-timer={fields['new_renew']}")
    if fields["new_rebind"]:
        changes.append(f"rebind-timer={fields['new_rebind']}")
    if fields["new_dns"]:
        changes.append(f"dns={fields['new_dns']}")
    if fields.get("new_interface"):
        changes.append(f"interface={fields['new_interface']}")
    if fields.get("drop_interface"):
        changes.append("interface removed")
    if any(pd_done):
        changes.append(f"pd-pools={__pd.describe(fields['pd_pools'])}")
    if result.last_code == "ok":
        __user.audit("EDIT_SUBNET6", str(subnet_id), ", ".join(changes) if changes else "no changes")

    return redirect(url_for("subnets.subnets"))


# ── v6 subnet add, delete, move, shared networks (Q280) ──────────────────────────────────────────────────────


def _dhcp6_write_targets() -> bool:
    """True when at least one Kea server takes a change to kea-dhcp6.conf (the transport asks, never the SSH flag)."""
    return any(__changeset._transport(server, "dhcp6") != "off" for server in extensions.KEA_SERVERS)


# (Q282, T8) ONE definition: every IPv6 write route, `ddns.py`, `host6_writes` and the reservations routes say this when no server takes a change to kea-dhcp6, over SSH or over the API
_NO_DHCP6_TARGET = (
    "No Kea server takes a change to kea-dhcp6: give a server an SSH host under Settings → Kea → SSH, "
    "or switch its kea-dhcp6 to Live API on its Write mode card."
)
_ADD_SUBNET6_REFUSED = "Adding an IPv6 subnet needs access to all subnets."


def _overlap_message6(network, new_cidr):
    """`_overlap_message` for IPv6: the refusal sentence for a prefix that overlaps an IPv6 subnet Jen already knows, or None. A subnet the caller
    may not see is never named and its prefix is never printed."""
    import ipaddress

    hidden = False
    for sid, info in extensions.SUBNET6_MAP.items():
        try:
            existing_net = ipaddress.IPv6Network(info["cidr"], strict=False)
        except Exception:
            continue
        if not network.overlaps(existing_net):
            continue
        if can_access_subnet6(sid):
            return f"Prefix {new_cidr} overlaps with existing IPv6 subnet '{info['name']}' ({info['cidr']})."
        hidden = True
    if hidden:
        return f"Prefix {new_cidr} overlaps an IPv6 subnet you do not have access to."
    return None


def _apply_dhcp6_change(mutate_fn, done_phrase, code_messages, **kwargs):
    """`_apply_dhcp4_change` for kea-dhcp6.conf: flashes every line, returns the ChangeSetResult."""
    result = __changeset.apply_change(
        "dhcp6",
        mutate_fn,
        done_phrase,
        code_messages=code_messages,
        conflict_phrase=_conflict_flash,
        **kwargs,
    )
    for style, text in result.lines:
        flash(text, style)
    return result


def _address_pool6(text, network):
    """`(pool, None)` or `(None, sentence)` for the optional address pool of a new IPv6 subnet: a range `a-b` of two addresses inside the prefix,
    or a prefix inside it. The pool is stored as the text of the range with no spaces, or as the prefix."""
    import ipaddress

    parts = [p.strip() for p in text.split("-")]
    try:
        if len(parts) == 2:
            first, last = ipaddress.IPv6Address(parts[0]), ipaddress.IPv6Address(parts[1])
            if first not in network or last not in network:
                return None, f"The pool must fall within the prefix {network}."
            if first > last:
                return None, "The pool starts after it ends."
            return f"{first}-{last}", None
        if len(parts) == 1:
            pool = ipaddress.IPv6Network(parts[0], strict=True)
            if not pool.subnet_of(network):
                return None, f"The pool must fall within the prefix {network}."
            return str(pool), None
    except ValueError:
        pass
    return None, "Pool must be a range (2001:db8::10-2001:db8::20) or a prefix (2001:db8::/80)."


@bp.route("/subnets/add6")
@login_required
@_admin_required
def add_subnet6():
    _require_ipv6()
    if not current_user.all_subnets:
        flash(_ADD_SUBNET6_REFUSED, "error")
        return redirect(url_for("subnets.subnets"))
    if not _dhcp6_write_targets():
        flash(_NO_DHCP6_TARGET, "error")
        return redirect(url_for("subnets.subnets"))
    layout = __kea6.get_layout6()
    suggested_id = max(layout["ids"] | set(extensions.SUBNET6_MAP.keys()), default=0) + 1
    return render_template(
        "add_subnet6.html",
        write_modes=_write_modes("dhcp6"),  # (Q290, QQ)
        suggested_id=suggested_id,
        shared_networks=[n["name"] for n in layout["networks"]],
        layout_error=layout["error"],
        subnets4=current_user.filter_subnet_map(extensions.SUBNET_MAP),
        kept=session.pop("add_kept_v6", {}),
    )


@bp.route("/subnets/add6", methods=["POST"])
@login_required
@_admin_required
@_keeps_typed("v6", "subnets.add_subnet6")
def add_subnet6_post():
    import ipaddress

    _require_ipv6()
    if not current_user.all_subnets:
        flash(_ADD_SUBNET6_REFUSED, "error")
        return redirect(url_for("subnets.subnets"))
    if not _dhcp6_write_targets():
        flash(
            _NO_DHCP6_TARGET, "error"
        )  # (Q281, DM) a post from a page opened before the SSH host went away is told why nothing happened
        return redirect(url_for("subnets.subnets"))

    def _again(field, message):
        flash_field(field, message)
        return redirect(url_for("subnets.add_subnet6"))

    def _valid_ip6(addr):
        try:
            ipaddress.IPv6Address(addr.strip())
            return True
        except ValueError:
            return False

    new_id = request.form.get("subnet_id", "").strip()
    new_name = request.form.get("name", "").strip()
    new_cidr = request.form.get("cidr", "").strip()
    new_pool = request.form.get("pool", "").strip()
    preferred = request.form.get("preferred_lifetime", "").strip()
    lifetime = request.form.get("valid_lifetime", "").strip()
    renew = request.form.get("renew_timer", "").strip()
    rebind = request.form.get("rebind_timer", "").strip()
    dns = ",".join(s.strip() for s in request.form.get("dns_servers", "").split(",") if s.strip())
    shared_network = request.form.get("shared_network", "").strip()
    paired_text = request.form.get("paired_v4_id", "").strip()
    interface = request.form.get("interface", "").strip()

    # ── Validation: everything before Kea or Jen's config is touched ─────────
    if shared_network and not __auth.valid_shared_network_name(shared_network):
        flash("Invalid shared network name.", "error")
        return redirect(url_for("subnets.add_subnet6"))
    if not new_id or not is_whole(new_id) or int(new_id) <= 0 or int(new_id) >= 4294967295:
        return _again("id", "Subnet ID must be a positive whole number below 4294967295.")
    new_id = int(new_id)
    # (Q286, KA) as on the IPv4 form: an id only kea-dhcp6 holds that Jen's list still owes is for the change set to answer
    if new_id in extensions.SUBNET6_MAP or (
        new_id in __kea6.get_layout6()["ids"] and not __changeset.owed_here(6, new_id)
    ):
        return _again("id", f"Subnet ID {new_id} is already in use.")
    name_reason = __config.invalid_subnet_name_reason(new_name)
    if name_reason:
        return _again("name", name_reason)
    try:
        if "%" in new_cidr:
            raise ValueError("a zone id is no part of a prefix")  # (Q281, DL) Kea reads `fe80::%eth0/64` as `fe80::/64`
        network = ipaddress.IPv6Network(new_cidr, strict=True)
        new_cidr = str(network)  # (Q281, R6) stored and written in the canonical spelling Kea reports back
    except ValueError:
        return _again("cidr", f"Invalid prefix: {new_cidr} — e.g. 2001:db8:80::/64")
    overlap = _overlap_message6(network, new_cidr)
    if overlap:
        return _again("cidr", overlap)

    pool = None
    if new_pool:
        pool, why = _address_pool6(new_pool, network)
        if why:
            return _again("pool", why)

    pd_pools, why = __pd.validate(__pd.rows_from_form(request.form))
    if why:
        return _again("pd_prefix", why)

    if dns:
        bad = [ip for ip in dns.split(",") if not _valid_ip6(ip)]
        if bad:
            return _again("dns", f"Invalid DNS server {'address' if len(bad) == 1 else 'addresses'}: {', '.join(bad)}")
    for t, label in [
        (preferred, "Preferred Lifetime"),
        (lifetime, "Valid Lifetime"),
        (renew, "Renew Timer"),
        (rebind, "Rebind Timer"),
    ]:
        bad_lifetime = lifetime_error(t, label)  # (Q281) one check, at most 4294967295
        if bad_lifetime:
            flash(bad_lifetime, "error")
            return redirect(url_for("subnets.add_subnet6"))
    if preferred and lifetime and int(preferred) > int(lifetime):
        flash("Preferred Lifetime cannot exceed Valid Lifetime.", "error")
        return redirect(url_for("subnets.add_subnet6"))

    if interface and not _valid_interface(interface):
        return _again("interface", "Invalid interface name.")

    paired = None
    if paired_text:
        if not is_whole(paired_text) or int(paired_text) not in extensions.SUBNET_MAP:
            return _again("paired", "Choose one of the listed IPv4 subnets, or none.")
        if not current_user.can_access_subnet(int(paired_text)):
            return _again("paired", "Choose one of the listed IPv4 subnets, or none.")
        paired = int(paired_text)
    # ─────────────────────────────────────────────────────────────────────────

    block = {"id": new_id, "subnet": new_cidr}
    if interface:
        block["interface"] = interface
    if pool:
        block["pools"] = [{"pool": pool}]
    if pd_pools:
        block["pd-pools"] = pd_pools
    if dns:
        block["option-data"] = [{"name": "dns-servers", "code": 23, "space": "dhcp6", "csv-format": True, "data": dns}]
    if preferred:
        block["preferred-lifetime"] = int(preferred)
    if lifetime:
        block["valid-lifetime"] = int(lifetime)
    if renew:
        block["renew-timer"] = int(renew)
    if rebind:
        block["rebind-timer"] = int(rebind)

    def _finalize(_result):
        # (Q280, D7) Jen's own record is written INSIDE the change set: one that cannot be saved puts every server's file back
        __config.write_subnets6_config(
            __config.subnets6_with(dict(extensions.SUBNET6_MAP), new_id, new_name, new_cidr, paired)
        )

    result = __changeset.apply_change(
        "dhcp6",
        lambda cfg: __edit.add_subnet6(cfg, block, shared_network=shared_network or None),
        f"subnet {new_id} created",
        code_messages={
            "idexists": f"subnet ID {new_id} already exists on this server",
            "nonetwork": f'no shared network named "{shared_network}" on this server',
        },
        conflict_phrase=_conflict_flash,
        finalize=_finalize,
    )
    for style, text in result.lines:
        flash(text, style)
    if result.status != "ok":
        return redirect(url_for("subnets.add_subnet6"))

    detail = f"name={new_name} cidr={new_cidr}"
    if pool:
        detail += f" pool={pool}"
    if pd_pools:
        detail += f" pd={__pd.describe(pd_pools)}"
    if shared_network:
        detail += f" network={shared_network}"
    if interface:
        detail += f" interface={interface}"
    if paired is not None:
        detail += f" paired={paired}"
    __user.audit("ADD_SUBNET6", str(new_id), detail)
    return redirect(url_for("subnets.subnets"))


@bp.route("/subnets/delete6/<int:subnet_id>", methods=["POST"])
@login_required
@_admin_required
def delete_subnet6(subnet_id):
    _require_ipv6()
    assert_subnet6_access(subnet_id)
    if not _dhcp6_write_targets():
        flash(
            _NO_DHCP6_TARGET, "error"
        )  # (Q281, DM) a post from a page opened before the SSH host went away is told why nothing happened
        return redirect(url_for("subnets.subnets"))
    subnet_name = extensions.SUBNET6_MAP[subnet_id]["name"]

    # A subnet with a current lease or a reservation is not removed: the counts are the door's (`kea_store`), and a count that could not be made
    # stops the delete, it is never read as zero.
    try:
        leases = sum(__kea6.count_lease6_by_subnet([subnet_id]).get(subnet_id, {}).values())
        reservations = sum(__kea6.count_reservations6_by_subnet([subnet_id]).get(subnet_id, {}).values())
    except __store.SAID_WHY as e:
        logger.error(f"Could not verify IPv6 subnet {subnet_id} is safe to delete: {e}")
        flash(e.sentence, "error")
        return redirect(url_for("subnets.subnets"))
    except Exception as e:
        logger.error(f"Could not verify IPv6 subnet {subnet_id} is safe to delete: {e}")
        flash("Could not verify subnet is safe to delete. Check server logs for details.", "error")
        return redirect(url_for("subnets.subnets"))

    if leases > 0 or reservations > 0:
        parts = []
        if leases:
            parts.append(_plural(leases, "active lease"))
        if reservations:
            parts.append(_plural(reservations, "reservation"))
        flash(
            f"Cannot delete '{subnet_name}' — it still has {' and '.join(parts)}. "
            f"Release the leases and remove the reservations first.",
            "error",
        )
        return redirect(url_for("subnets.subnets"))

    dropped = []

    def _finalize(_result):
        # (Q286 JB) the grants and Jen's own list in one transaction, inside the change set: either failing puts every server back
        with __db.jen_db() as db, db.cursor() as cur:
            dropped.append(drop_subnet_from_grants(cur, "v6", subnet_id))
            __config.write_subnets6_config(__config.subnets6_without(dict(extensions.SUBNET6_MAP), subnet_id))

    result = __changeset.apply_change(
        "dhcp6",
        lambda cfg: __edit.delete_subnet6(cfg, subnet_id),
        f"subnet {subnet_id} removed",
        code_messages={"notfound": f"subnet {subnet_id} was not in Kea's config"},
        conflict_phrase=_conflict_flash,
        finalize=_finalize,
    )
    for style, text in result.lines:
        flash(text, style)
    if result.status == "nothing" and result.last_code == "notfound":
        # every server already lacks the subnet: nothing to put back, Jen's record is what is stale
        try:
            _finalize(result)
        except Exception as e:
            logger.error(f"Jen's record of IPv6 subnet {subnet_id} could not be removed: {type(e).__name__}")
            flash(
                f"Subnet {subnet_id} is not in Kea, but Jen's own record could not be removed. Check server logs for details.",
                "error",
            )
            return redirect(url_for("subnets.subnets"))
    elif result.status != "ok":
        return redirect(url_for("subnets.subnets"))

    __user.audit("DELETE_SUBNET6", str(subnet_id), f"name={subnet_name}{_grants_note(sum(dropped))}")
    return redirect(url_for("subnets.subnets"))


@bp.route("/subnets/shared-networks6/add", methods=["POST"])
@login_required
@_admin_required
def add_shared_network6():
    _require_ipv6()
    if not current_user.all_subnets:
        flash("Creating a shared network needs access to all subnets.", "error")
        return redirect(url_for("subnets.subnets"))
    if not _dhcp6_write_targets():
        flash(
            _NO_DHCP6_TARGET, "error"
        )  # (Q281, DM) a post from a page opened before the SSH host went away is told why nothing happened
        return redirect(url_for("subnets.subnets"))
    name = request.form.get("name", "").strip()
    interface = request.form.get("interface", "").strip() or None
    if not __auth.valid_shared_network_name(name):
        flash("Invalid shared network name — letters, digits, and _.- only (1-64 chars).", "error")
        return redirect(url_for("subnets.subnets"))
    if interface and not _valid_interface(interface):
        flash("Invalid interface name.", "error")
        return redirect(url_for("subnets.subnets"))

    result = _apply_dhcp6_change(
        lambda cfg: __edit.create_shared_network6(cfg, name, interface),
        f'IPv6 shared network "{name}" created',
        {"exists": f'a shared network named "{name}" already exists'},
    )
    if result.last_code == "ok" and result.status == "ok":
        __user.audit("ADD_SHARED_NETWORK6", name, f"interface={interface}" if interface else "")
    return redirect(url_for("subnets.subnets"))


@bp.route("/subnets/shared-networks6/delete", methods=["POST"])
@login_required
@_admin_required
def delete_shared_network6():
    _require_ipv6()
    if not current_user.all_subnets:
        flash("Deleting a shared network needs access to all subnets.", "error")
        return redirect(url_for("subnets.subnets"))
    if not _dhcp6_write_targets():
        flash(
            _NO_DHCP6_TARGET, "error"
        )  # (Q281, DM) a post from a page opened before the SSH host went away is told why nothing happened
        return redirect(url_for("subnets.subnets"))
    name = request.form.get("name", "").strip()
    if not __auth.valid_shared_network_name(name):
        flash("Invalid shared network name.", "error")
        return redirect(url_for("subnets.subnets"))

    result = _apply_dhcp6_change(
        lambda cfg: __edit.delete_shared_network6(cfg, name),
        f'IPv6 shared network "{name}" deleted',
        {
            "notfound": f'no shared network named "{name}"',
            "notempty": f'"{name}" still has subnets — move them out first',
        },
    )
    if result.last_code == "ok" and result.status == "ok":
        __user.audit("DELETE_SHARED_NETWORK6", name)
    return redirect(url_for("subnets.subnets"))


@bp.route("/subnets/move6/<int:subnet_id>", methods=["POST"])
@login_required
@_admin_required
def move_subnet6(subnet_id):
    _require_ipv6()
    assert_subnet6_access(subnet_id)
    if not _dhcp6_write_targets():
        flash(
            _NO_DHCP6_TARGET, "error"
        )  # (Q281, DM) a post from a page opened before the SSH host went away is told why nothing happened
        return redirect(url_for("subnets.subnets"))
    if "shared_network" not in request.form:
        # (Q286 JE) a form without the field used to mean "to the top level": it moves nothing now
        flash(_NO_MOVE_TARGET, "error")
        return redirect(url_for("subnets.subnets"))
    target = request.form.get("shared_network", "").strip()
    if target and not __auth.valid_shared_network_name(target):
        flash("Invalid shared network name.", "error")
        return redirect(url_for("subnets.subnets"))

    where = f'to "{target}"' if target else "to the top level"
    result = _apply_dhcp6_change(
        lambda cfg: __edit.move_subnet6(cfg, subnet_id, target),
        f"IPv6 subnet {subnet_id} moved {where}",
        {
            "notfound": f"subnet {subnet_id} is not in the live Kea config",
            "nonetwork": f'no shared network named "{target}"',
            "nochange": f"subnet {subnet_id} is already there",
        },
    )
    if result.last_code == "ok" and result.status == "ok":
        __user.audit("MOVE_SUBNET6", str(subnet_id), f"network={target or '(top level)'}")
    return redirect(url_for("subnets.subnets"))


@bp.route("/subnets/save-note", methods=["POST"])
@login_required
@_admin_required
def save_subnet_note():
    try:
        subnet_id = int(request.form.get("subnet_id"))
    except (ValueError, TypeError):
        return jsonify({"ok": False, "error": "Invalid subnet ID"}), 400
    if subnet_id not in extensions.SUBNET_MAP or not current_user.can_access_subnet(subnet_id):
        # v5.69.0-beta.2 (Q171 fixup, G8): one answer for a hidden subnet and one that is not there - and (Q174) a note is never stored for an id Jen does not list
        return jsonify({"ok": False, "error": "Subnet not found."}), 404
    notes = request.form.get("notes", "").strip()[:1000]
    try:
        with __db.jen_db() as db:
            with db.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO subnet_notes (subnet_id, notes) VALUES (%s, %s)
                    ON DUPLICATE KEY UPDATE notes=%s, updated_at=NOW()
                """,
                    (subnet_id, notes, notes),
                )
            db.commit()
        __user.audit("SAVE_SUBNET_NOTE", str(subnet_id), "Note updated")
        return jsonify({"ok": True})
    except Exception as e:
        logger.error(f"Error saving note for subnet {subnet_id}: {e}")
        return jsonify({"ok": False, "error": "Could not save note."}), 500


@bp.route("/subnets/save-badge-color", methods=["POST"])
@login_required
@_admin_required
def save_subnet_badge_color():
    """v5.70.0-beta.1 (Q205, AU1 d) - the tone of a subnet's badge, one of seven (`jen.services.subnet_tones.TONES`). Jen-only data beside the subnet's note, so it is NOT an Edit (Edit writes Kea's
    config and restarts the daemon). The note route's rule: an id Jen does not list and one the caller may not see are the ONE 404 (RBAC-002); a value that is not one of the seven is a 400."""
    from jen.services import subnet_tones as __tones

    try:
        subnet_id = int(request.form.get("subnet_id"))
    except (ValueError, TypeError):
        return jsonify({"ok": False, "error": "Invalid subnet ID"}), 400
    if subnet_id not in extensions.SUBNET_MAP or not current_user.can_access_subnet(subnet_id):
        return jsonify({"ok": False, "error": "Subnet not found."}), 404
    tone = request.form.get("tone", "").strip()
    if not __tones.valid_tone(tone):
        return jsonify({"ok": False, "error": "Choose one of: " + ", ".join(__tones.TONES) + "."}), 400
    try:
        with __db.jen_db() as db:
            with db.cursor() as cur:
                cur.execute(
                    "INSERT INTO subnet_notes (subnet_id, badge_color) VALUES (%s, %s) ON DUPLICATE KEY UPDATE badge_color=%s, updated_at=NOW()",
                    (subnet_id, tone, tone),
                )
            db.commit()
        __tones.forget()
        __user.audit("SAVE_SUBNET_BADGE_COLOR", str(subnet_id), f"tone={tone}")
        return jsonify({"ok": True, "tone": tone})
    except Exception as e:
        logger.error(f"Error saving badge color for subnet {subnet_id}: {type(e).__name__}")
        return jsonify({"ok": False, "error": "Could not save the color."}), 500


def _diff_rows(diff_lines):
    """Tag each unified-diff line with a CSS class for the preview template.
    Text is escaped by Jinja autoescaping — never rendered raw. Mirrors
    jen/routes/servers.py's _diff_rows (config history); duplicated rather
    than imported across blueprints for one small pure helper."""
    rows = []
    for ln in diff_lines:
        if ln.startswith(("+++", "---")):
            cls = "meta"
        elif ln.startswith("@@"):
            cls = "hunk"
        elif ln.startswith("+"):
            cls = "add"
        elif ln.startswith("-"):
            cls = "del"
        else:
            cls = "ctx"
        rows.append({"cls": cls, "text": ln})
    return rows


# ── Windows DHCP migration wizard (v5.24.0 — Q20) ───────────────────────────
#
# A single gunicorn worker (-w 1, see docs/ARCHITECTURE.md §6) makes a
# module-level in-memory store safe for this: no cross-process races to
# guard against, and the documented tradeoff is that an in-flight import
# is lost on a Jen restart — acceptable for a wizard nobody leaves
# half-finished for 30 minutes. Never applies to more than the PRIMARY
# server's config — an HA partner gets it the same way the operator
# already syncs config today (stated on the page, not automated here).

_WIN_IMPORT_PLANS: dict[str, dict] = {}
_WIN_IMPORT_TTL_SECONDS = 30 * 60
_WIN_IMPORT_PLANS_PER_ACCOUNT = 5  # (Q288, LO) each holds the parsed file and one candidate per server
_WIN_IMPORT_MAX_BYTES = 5 * 1024 * 1024

# (Q286 JH, JT, JU) The states of a plan. A plan has an id, which the pages carry; it belongs to the account that uploaded it; and once its
# subnets are written it is never discarded or previewed again: it waits (on its own page) until its reservations are written or it expires.
_PLAN_UPLOADED = "uploaded"
_PLAN_PREVIEWED = "previewed"
_PLAN_RESTART_FAILED = (
    "config_applied_restart_failed"  # the subnets are in the file; the daemon did not restart on them; nothing else
)
_PLAN_SUBNETS_WRITTEN = "subnets_written"  # the subnets are written; some or all reservations are not
_PLAN_DONE = "complete"
_PLAN_WAITING = (_PLAN_RESTART_FAILED, _PLAN_SUBNETS_WRITTEN)

# v5.37.0 (Q36) — the same wizard serves two sources. Everything after
# the upload (review → preview → apply → retry) is one set of routes,
# registered under both /subnets/import-windows/… and
# /subnets/import-isc/… ; the plan entry records which importer produced
# it and the templates word themselves from this table.
# (Q285) what a family of the wizard is: the daemon it writes, and the routes of its steps after the upload
_IMPORT_FAMILY4 = {
    "family": "v4",
    "service": "dhcp4",
    "review_endpoint": "subnets.import_windows_review",
    "preview_endpoint": "subnets.import_windows_preview",
    "apply_endpoint": "subnets.import_windows_apply",
    "retry_endpoint": "subnets.import_windows_apply_reservations",
}
_IMPORT_FAMILY6 = {
    "family": "v6",
    "service": "dhcp6",
    "review_endpoint": "subnets.import6_review",
    "preview_endpoint": "subnets.import_windows_preview",
    "apply_endpoint": "subnets.import_windows_apply",
    "retry_endpoint": "subnets.import_windows_apply_reservations",
}

_IMPORT_SOURCES = {
    "windows": {
        "key": "windows",
        "label": "Windows DHCP",
        "icon": "app-window",
        "file": "export",
        "thing": "scope",
        "classes_label": "Policies",
        "network_label": "Superscope",
        "upload_endpoint": "subnets.import_windows",
        "audit": "IMPORT_WINDOWS_DHCP",
        **_IMPORT_FAMILY4,
    },
    "isc": {
        "key": "isc",
        "label": "ISC DHCP",
        "icon": "file-text",
        "file": "dhcpd.conf",
        "thing": "subnet",
        "classes_label": "Pool classes",
        "network_label": "Shared network",
        "upload_endpoint": "subnets.import_isc",
        "audit": "IMPORT_ISC_DHCP",
        **_IMPORT_FAMILY4,
    },
    # (Q285) the same five steps for kea-dhcp6: its own upload pages and routes (404 with IPv6 off), the same templates after the review
    "isc6": {
        "key": "isc6",
        "label": "ISC DHCPv6",
        "icon": "file-text",
        "file": "dhcpd6.conf",
        "thing": "subnet",
        "classes_label": "Guarded pools",
        "network_label": "Shared network",
        "upload_endpoint": "subnets.import_isc6",
        "audit": "IMPORT_ISC_DHCP6",
        **_IMPORT_FAMILY6,
    },
    "windows6": {
        "key": "windows6",
        "label": "Windows DHCPv6",
        "icon": "app-window",
        "file": "export",
        "thing": "scope",
        "classes_label": "Guarded pools",
        "network_label": "Shared network",
        "upload_endpoint": "subnets.import_windows6",
        "audit": "IMPORT_WINDOWS_DHCP6",
        **_IMPORT_FAMILY6,
    },
}


def _import_src(entry, url_source="windows"):
    key = (entry or {}).get("source") or url_source
    return _IMPORT_SOURCES.get(key, _IMPORT_SOURCES["windows"])


def _import_family(source) -> str:
    """The family of a wizard step, from the source its URL names (never from a form). An IPv6 step does not exist with IPv6 off: 404."""
    family = _IMPORT_SOURCES[source]["family"]
    if family == "v6":
        _require_ipv6()
    return family


def _prune_win_import_plans():
    now = time.time()
    for token in [t for t, entry in _WIN_IMPORT_PLANS.items() if entry["expires"] < now]:
        _WIN_IMPORT_PLANS.pop(token, None)


def _get_import_plan(family="v4", plan_id=None):
    """`(token, entry)` of ONE import. (Q286 JT, JU) `plan_id` names it: every form that writes carries it, so a second tab, an upload of the other
    family and a later upload never change which plan a button acts on. `None` (a GET of the review page with no id) is this session's newest. A plan
    belongs to the account that uploaded it. (Q285) An import of the other family is no import here."""
    _prune_win_import_plans()
    token = session.get("win_import_token") if plan_id is None else plan_id
    entry = _WIN_IMPORT_PLANS.get(token) if token else None
    if entry is not None and (
        _IMPORT_SOURCES.get(entry.get("source"), {}).get("family") != family or entry.get("owner") != current_user.id
    ):
        entry = None
    return token, entry


def _renew(token, entry) -> None:
    """(Q288, LO) A step on a plan starts its thirty minutes again, and a plan that ran out while its own step ran is the step's plan still."""
    entry["expires"] = time.time() + _WIN_IMPORT_TTL_SECONDS
    _WIN_IMPORT_PLANS[token] = entry


def _too_many_waiting():
    """(Q288, LO) The redirect that refuses a new upload when the account's waiting imports fill its allowance, else None. A waiting plan holds
    reservations nobody has written yet, so it is never discarded to make room."""
    _prune_win_import_plans()
    waiting = [
        e for e in _WIN_IMPORT_PLANS.values() if e.get("owner") == current_user.id and e.get("state") in _PLAN_WAITING
    ]
    if len(waiting) < _WIN_IMPORT_PLANS_PER_ACCOUNT:
        return None
    flash(
        f"{len(waiting)} of your imports are still waiting. Add their reservations or discard one before you upload another.",
        "error",
    )
    return redirect(url_for("subnets.import_waiting"))


def _store_import_plan(plan, source, extra=None):
    # (Q288, LO) room is made from this account's oldest uploads that wrote nothing
    mine = [t for t, e in _WIN_IMPORT_PLANS.items() if e.get("owner") == current_user.id]
    for old in mine:
        if len(mine) < _WIN_IMPORT_PLANS_PER_ACCOUNT:
            break
        if _WIN_IMPORT_PLANS[old].get("state") not in _PLAN_WAITING:
            _WIN_IMPORT_PLANS.pop(old)
            mine = [t for t in mine if t != old]
    token = uuid.uuid4().hex
    entry = {
        "id": token,
        "owner": current_user.id,
        "plan": plan,
        "source": source,
        "expires": time.time() + _WIN_IMPORT_TTL_SECONDS,
        "subnet_names": None,
        "selections": None,
        "form": None,
        # v5.28.1 (Q26, B1) — an explicit plan state, so apply/retry can refuse a call that's out of sequence.
        "state": _PLAN_UPLOADED,
        "leases": None,
    }
    entry.update(extra or {})
    _WIN_IMPORT_PLANS[token] = entry
    session["win_import_token"] = token
    return token


def _drop_import_plan(token):
    _WIN_IMPORT_PLANS.pop(token, None)
    if session.get("win_import_token") == token:
        session.pop("win_import_token", None)


def _waiting_plans() -> list:
    """The signed-in account's plans whose subnets are written and whose reservations still wait, oldest first. IPv6 ones only with IPv6 on."""
    _prune_win_import_plans()
    out = []
    for entry in _WIN_IMPORT_PLANS.values():
        if entry.get("owner") != getattr(current_user, "id", None) or entry.get("state") not in _PLAN_WAITING:
            continue
        if _IMPORT_SOURCES.get(entry.get("source"), {}).get("family") == "v6" and not __kea6.is_ipv6_enabled():
            continue
        out.append(entry)
    return out


@bp.app_context_processor
def _waiting_imports_context():
    """`waiting_imports()` for any template (the Servers banner links to the waiting page where this account has one)."""
    return {"waiting_imports": lambda: len(_waiting_plans()) if current_user.is_authenticated else 0}


def _import_target_name(target) -> str:
    """The server an import goes to, by its own name (Q219 BI4, AD4): the first server that takes changes, never "the primary"."""
    return (target or {}).get("name") or "the first server that takes changes"


def _names_of(targets) -> str:
    return _join_names([_import_target_name(t) for t in targets])


def _join_names(names) -> str:
    if len(names) < 2:
        return names[0] if names else _import_target_name(None)
    return f"{', '.join(names[:-1])} and {names[-1]}"


def _import_write_targets(service) -> list:
    """(Q286 JH) Every server an import of `service` is written to: each one whose write mode is not Read-only, the same set every other change goes to."""
    return [s for s in extensions.KEA_SERVERS or [] if __changeset._transport(s, service) != "off"]


def _write_modes(service) -> list:
    """(Q290, QA 3, QQ) How each server a change of `service` goes to is written, "api" or "file": what a page says of a restart (`templates/_restarts.html`)."""
    return [__changeset._transport(s, service) for s in _import_write_targets(service)]


def _import_confirmed_targets(targets, service) -> list:
    """(Q286 JT) What the preview confirms of each server it goes to: who, how it is written, and where it is (a hash of the address and file a write uses)."""
    return [
        {
            "id": t.get("id"),
            "name": _import_target_name(t),
            "transport": __changeset._transport(t, service),
            "binding": __api._bound(t, service),
        }
        for t in targets
    ]


def _targets_refusal(entry, service) -> str:
    """(Q286 JT) "" when the servers an import would be written to NOW are the ones its preview confirmed, else the true sentence that says what changed."""
    confirmed = entry.get("targets") or []
    now = _import_confirmed_targets(_import_write_targets(service), service)
    if not now:
        return _NO_DHCP6_TARGET if service == "dhcp6" else NO_IMPORT_TARGET
    was = {t["id"]: t for t in confirmed}
    are = {t["id"]: t for t in now}
    if set(was) != set(are):
        return f"You confirmed {_names_of(confirmed)}, and Jen would now write {_names_of(now)}. Nothing was written."
    for sid, old in was.items():
        new = are[sid]
        if old["transport"] != new["transport"]:
            return f"{new['name']}'s write mode changed since you previewed this import. Nothing was written."
        if old["binding"] != new["binding"]:
            return (
                f"The address or configuration file of {new['name']} changed since you previewed this import, so it may not be the "
                "server you confirmed. Nothing was written."
            )
    return ""


def _import_apply_confirm(targets, kind: str, reservations: int) -> str:
    """The one confirm sentence of the import's Apply button (Q219 BI4, Decided 10), built from the targets' modes and passed to the template - never two spellings of it."""
    name = _names_of(targets)
    count = f"{reservations} reservation{'' if reservations == 1 else 's'}"
    if len(targets) > 1:
        how = {"api": "live over their APIs (no restart)", "file": "restart them"}.get(
            kind, "restart the ones changed over SSH (the ones on Live API take it live)"
        )
        return f"Apply this import to {name}, {how}, and add {count}? This is a live change."
    if kind == "api":
        return f"Apply this import to {name} live over its API (no restart), and add {count}? This is a live change."
    return f"Apply this import to {name}, restart it, and add {count}? This is a live change."


def _no_plan(src):
    flash(f"Your {src['label']} import expired or was never started — upload the {src['file']} again.", "error")
    return redirect(url_for(src["upload_endpoint"]))


def _review_url(src, entry) -> str:
    return url_for(src["review_endpoint"], source=src["key"], plan=entry["id"])


def _upload_page_context(service) -> dict:
    """What an upload page says about where the import goes, and whether an earlier import of this account still waits."""
    targets = _import_write_targets(service)
    if len(targets) <= 1:
        single = __changeset.first_write_target(service)
        targets = [single] if single else []
    first = targets[0] if targets else None
    return {
        "import_target_name": _names_of(targets) if targets else _import_target_name(None),
        # Q248 (V22): with no name of its own the server IS "the first server that takes changes", and the page said the phrase twice
        "import_target_named": bool((first or {}).get("name")),
        "import_target_count": len(targets),
        "import_target_transport": __changeset._transport(first, service) if first else "off",
        "waiting_count": len(_waiting_plans()),
    }


@bp.route("/subnets/import-windows", methods=["GET", "POST"])
@login_required
@_superadmin_required
def import_windows():
    _prune_win_import_plans()
    if request.method == "GET":
        return render_template("import_windows.html", **_upload_page_context("dhcp4"))
    full = _too_many_waiting()
    if full is not None:
        return full

    file = request.files.get("xml_file")
    if not file or not file.filename:
        flash("No file selected.", "error")
        return redirect(url_for("subnets.import_windows"))

    data = file.read(_WIN_IMPORT_MAX_BYTES + 1)
    if len(data) > _WIN_IMPORT_MAX_BYTES:
        flash("That file is larger than the 5 MB limit for a DHCP export.", "error")
        return redirect(url_for("subnets.import_windows"))

    try:
        plan = __win.parse_export(data)
    except Exception as e:
        logger.warning(f"Windows DHCP export failed to parse: {e}")
        flash(
            "Could not parse that file as a Windows DHCP export — make sure it's the genuine XML output "
            "of Export-DhcpServer, not something else.",
            "error",
        )
        return redirect(url_for("subnets.import_windows"))

    token = _store_import_plan(plan, "windows")
    __user.audit(
        "IMPORT_WINDOWS_DHCP",
        "upload",
        f"{_plural(len(plan.scopes), 'scope')} parsed, {_plural(len(plan.warnings), 'warning')}",
    )
    return redirect(url_for("subnets.import_windows_review", source="windows", plan=token))


@bp.route("/subnets/import-isc", methods=["GET", "POST"])
@login_required
@_superadmin_required
def import_isc():
    """v5.37.0 (Q36) — ISC dhcpd.conf upload; the rest of the wizard is
    shared with the Windows importer (jen/services/isc_dhcp_import.py
    produces the same Plan)."""
    _prune_win_import_plans()
    if request.method == "GET":
        return render_template("import_isc.html", src=_IMPORT_SOURCES["isc"], **_upload_page_context("dhcp4"))
    full = _too_many_waiting()
    if full is not None:
        return full

    file = request.files.get("conf_file")
    if not file or not file.filename:
        flash("No file selected.", "error")
        return redirect(url_for("subnets.import_isc"))
    data = file.read(_WIN_IMPORT_MAX_BYTES + 1)
    if len(data) > _WIN_IMPORT_MAX_BYTES:
        flash("That file is larger than the 5 MB limit for a dhcpd.conf.", "error")
        return redirect(url_for("subnets.import_isc"))

    plan = __isc.parse_config(data)
    if not plan.scopes:
        flash(
            "No `subnet … netmask … { … }` declarations found in that file — is it really a dhcpd.conf? "
            + (plan.warnings[0] if plan.warnings else ""),
            "error",
        )
        return redirect(url_for("subnets.import_isc"))

    leases = None
    leases_file = request.files.get("leases_file")
    if leases_file and leases_file.filename:
        leases_data = leases_file.read(_WIN_IMPORT_MAX_BYTES + 1)
        if len(leases_data) > _WIN_IMPORT_MAX_BYTES:
            flash("The dhcpd.leases file is larger than the 5 MB limit — the config was read without it.", "warning")
        else:
            leases = __isc.active_leases_in_ranges(__isc.parse_leases(leases_data), plan)

    token = _store_import_plan(plan, "isc", {"leases": leases})
    __user.audit(
        "IMPORT_ISC_DHCP",
        "upload",
        f"{_plural(len(plan.scopes), 'subnet')} parsed, {_plural(len(plan.warnings), 'warning')}",
    )
    return redirect(url_for("subnets.import_windows_review", source="isc", plan=token))


def _suggested_subnet_names(plan):
    """{scope_id: {"id": <next free>, "name": <sanitized scope name>}} —
    computed fresh every time the review page renders, so ids stay
    contiguous even if the operator unticks/reticks scopes between
    loads (this is a suggestion, not a commitment until Apply)."""
    existing_ids = _get_kea_subnet_ids() | set(extensions.SUBNET_MAP.keys())
    next_id = max(existing_ids, default=0) + 1
    out = {}
    for scope in plan.scopes:
        name = (
            scope.name if __auth.valid_shared_network_name(scope.name) else re.sub(r"[^A-Za-z0-9_.-]", "_", scope.name)
        )
        out[scope.scope_id] = {"id": next_id, "name": name[:64] or scope.scope_id}
        next_id += 1
    return out


@bp.route("/subnets/import-windows/review", defaults={"source": "windows"})
@bp.route("/subnets/import-isc/review", defaults={"source": "isc"})
@login_required
@_superadmin_required
def import_windows_review(source):
    token, entry = _get_import_plan("v4", request.args.get("plan"))
    src = _import_src(entry, source)
    if entry is None:
        return _no_plan(src)
    if entry["state"] in _PLAN_WAITING:
        return _to_waiting(entry, src)
    plan = entry["plan"]
    suggested = _suggested_subnet_names(plan)
    rows = []
    for scope in plan.scopes:
        try:
            mapped = __win.scope_to_subnet(scope, suggested[scope.scope_id]["id"])
        except Exception as e:
            logger.warning(f"Windows import: scope {scope.name!r} could not be mapped: {e}")
            flash(f"scope {scope.name} could not be mapped — see the server log", "error")
            continue
        rows.append(
            {
                "scope": scope,
                "suggested_id": suggested[scope.scope_id]["id"],
                "suggested_name": suggested[scope.scope_id]["name"],
                "cidr": mapped.subnet["subnet"],
                "pool_count": len(mapped.subnet["pools"]),
                "option_count": len(mapped.subnet["option-data"]),
                "reservation_count": len(scope.reservations),
                "policy_total": len(scope.policies),
                "policy_importable": len(mapped.classes),
            }
        )
    return render_template(
        "import_windows_review.html",
        plan=plan,
        rows=rows,
        server_options_count=len(plan.server_options),
        src=src,
        plan_id=token,
        kept=entry.get("form"),
        leases=entry.get("leases"),
        global_class_count=len(plan.global_classes),
    )


def _read_review_form(plan, form):
    """The review/preview form's fields -> (subnet_names, selections),
    the exact shapes win_dhcp_import.to_kea expects."""
    subnet_names = {}
    scope_selected = {}
    for scope in plan.scopes:
        sid = scope.scope_id
        scope_selected[sid] = form.get(f"include_{sid}") == "1"
        try:
            chosen_id = int(form.get(f"id_{sid}", "").strip())
        except (TypeError, ValueError):
            chosen_id = None
        chosen_name = form.get(f"name_{sid}", "").strip() or scope.name
        subnet_names[sid] = {"id": chosen_id, "name": chosen_name}
    selections = {"scopes": scope_selected, "server_options": form.get("server_options") == "1"}
    # v5.37.0 (Q36) — the checkbox is only rendered when the plan has
    # global classes (ISC); a Windows plan never has any.
    selections["classes"] = form.get("classes") == "1" if plan.global_classes else True
    return subnet_names, selections


def _taken_ids(cfg, service) -> dict:
    """`{subnet id: its prefix}` of every subnet of one server's configuration, at the top level or inside a shared network."""
    section = (cfg or {}).get("Dhcp6" if service == "dhcp6" else "Dhcp4") or {}
    walk = __view.iter_subnet6 if service == "dhcp6" else __view.iter_subnet4
    return {s.get("id"): __view.prefix_text(s.get("subnet")) for s, _name in walk(section)}


def _scope_prefix(scope, family) -> str:
    """A scope's prefix as Kea would write it, or "" when the scope cannot be mapped (the mapper says why)."""
    try:
        if family == "v6":
            return str(ipaddress.IPv6Network(scope.prefix, strict=False))
        return str(ipaddress.ip_network(__win.scope_to_subnet(scope, 1).subnet["subnet"], strict=False))
    except (ValueError, KeyError, TypeError):
        return ""


def _refused_ids(plan, family, service, subnet_names, selections, reads) -> str:
    """(Q286 KV) "" or the sentence for an id a ticked subnet asks for that the daemon already gives to ANOTHER prefix. It was found one page late,
    by the mapper, with Confirm left enabled. A subnet whose prefix the daemon already has is skipped whatever its id, so it is not asked about.

    (Q288, MG) And for IPv4 an id Jen's `[subnets]` gives to another prefix while the daemon lacks it: the import wrote over Jen's entry (the IPv6 ids
    are refused by the route before the hosts are read). Jen's entry for the SAME prefix is not refused: `_still_to_declare` leaves it as it is."""
    for server, cfg, _sha in reads:
        taken = _taken_ids(cfg, service)
        prefixes = set(taken.values())
        for scope in plan.scopes:
            key = scope.key if family == "v6" else scope.scope_id
            if not selections["scopes"].get(key):
                continue
            chosen = (subnet_names.get(key) or {}).get("id")
            listed = extensions.SUBNET_MAP.get(chosen) if family == "v4" else None
            if chosen not in taken and not listed:
                continue
            prefix = _scope_prefix(scope, family)
            if prefix in prefixes:
                continue
            if chosen in taken:
                return (
                    f"Subnet ID {chosen} is already used by {_import_target_name(server)}'s kea-{service} for {taken[chosen]}. "
                    "Choose another ID. Nothing was written."
                )
            if __view.prefix_text(listed.get("cidr")) != prefix:
                return (
                    f"Subnet ID {chosen} is already {listed.get('cidr')} in Jen's subnet list, which "
                    f"{_import_target_name(server)}'s kea-{service} does not have. Choose another ID. Nothing was written."
                )
    return ""


def _refusals(plan, selections) -> list:
    """(Q286 JR) The parser's sentences for the ticked subnets kea-dhcp6 refuses as the file has them (`Scope6.refusal`): shown beside Kea's red error."""
    return [
        scope.refusal
        for scope in plan.scopes
        if getattr(scope, "refusal", "") and selections["scopes"].get(getattr(scope, "key", None))
    ]


def _reservations_go_to(family) -> tuple:
    """`(where, sentence)`: "database" or "config" (`host_writes.new_goes_to`), or `(None, why)` when Kea cannot be asked."""
    from jen.services.kea_store import host6_writes, host_writes

    try:
        return (host6_writes.new_goes_to6() if family == "v6" else host_writes.new_goes_to()), ""
    except __store.StoreUnavailable as e:
        return None, e.sentence


def _add_to_config(cfg, service, reservations) -> tuple:
    """`(cfg, code)`: the reservations added to one server's candidate, by the function `host_writes.config_add` gives its change set."""
    items = [(res["subnet-id"], {k: v for k, v in res.items() if k != "subnet-id"}) for res in reservations]
    add = __edit.add_reservations6 if service == "dhcp6" else __edit.add_reservations4
    return add(cfg, items)


def _dropped_options_note(reservations) -> str:
    """(Q286 JV) The sentence about IPv6 reservation options that a hosts database does not take, said BEFORE Apply."""
    dropped = sum(1 for res in reservations if res.get("option-data"))
    if not dropped:
        return ""
    return (
        f"{_plural(dropped, 'reservation')} had options of their own in the file: kea-dhcp6 keeps its reservations in a database here, "
        "and Jen does not write an IPv6 reservation's options to a database. Those options will not be imported; the reservations themselves will be."
    )


def _item(res) -> tuple:
    """`(subnet id, reservation)` as `add_reservations4`/`6` takes one."""
    return res["subnet-id"], {k: v for k, v in res.items() if k != "subnet-id"}


def _who(res) -> str:
    """One reservation of the file, named: its host name, its identifier and what it reserves."""
    name = res.get("hostname") or "a host with no name"
    identifier = res.get("hw-address") or res.get("duid") or res.get("client-id") or ""
    held = (
        [res.get("ip-address")]
        if res.get("ip-address")
        else (res.get("ip-addresses") or []) + (res.get("prefixes") or [])
    )
    return f"{name} ({identifier}, {', '.join(str(a) for a in held) or 'no address'})"


def _partners(res, earlier) -> list:
    """The earlier reservations of the file that `res` cannot stand beside: one client, or one address, in one subnet."""
    held = {res.get("ip-address"), *(res.get("ip-addresses") or []), *(res.get("prefixes") or [])} - {None}
    found = []
    for other in earlier:
        if other.get("subnet-id") != res.get("subnet-id"):
            continue
        theirs = {other.get("ip-address"), *(other.get("ip-addresses") or []), *(other.get("prefixes") or [])}
        same_client = any(
            res.get(k) and str(res.get(k)).lower() == str(other.get(k)).lower()
            for k in ("hw-address", "duid", "client-id")
        )
        if held & theirs or same_client:
            found.append(other)
    return found


def _clashes(cfg, service, reservations, limit: int = 5) -> list:
    """(Q288, LK) The reservations of the file that cannot be added to `cfg`, each named with what it collides with. Found by halving, so a file of
    thousands stays cheap."""
    rest = list(reservations)
    out: list[str] = []
    while rest and len(out) < limit:
        if _add_to_config(cfg, service, rest)[1] == "ok":
            break
        low, high = 1, len(rest)  # the shortest beginning of `rest` that is refused
        while low < high:
            middle = (low + high) // 2
            if _add_to_config(cfg, service, rest[:middle])[1] == "ok":
                low = middle + 1
            else:
                high = middle
        bad = rest.pop(low - 1)
        partners = _partners(bad, rest[: low - 1])
        against = _who(partners[0]) if partners else "a reservation that is already in the configuration"
        out.append(f"{_who(bad)} collides with {against} in subnet {bad.get('subnet-id')}")
    return out


def _build_candidates(src, plan, targets, subnet_names, selections, reads):
    """One candidate per server the import goes to, mapped from THAT server's own configuration. Returns
    `(candidates, reservations, declare, reports, where, blocked, notes)`: `candidates` is `{server id: config}`, `reports` is `[(server name,
    its lines)]`, `blocked` is "" or the true sentence why Jen will not write any of them (the servers would not end with the same import, or the
    reservations cannot be placed), `where` is "config" only when the reservations are in the candidates (two or more servers)."""
    family, service = src["family"], src["service"]
    mapper = __d6.to_kea6 if family == "v6" else __win.to_kea
    results = []
    for server, cfg, _sha in reads:
        new_cfg, reservations, declare, report = mapper(plan, cfg, subnet_names, selections)
        if src["key"] == "isc":
            # to_kea's summary lines say "scope" (the Windows word); a dhcpd.conf has subnets
            report = [("subnet " + line[len("scope ") :]) if line.startswith("scope ") else line for line in report]
        # (Q288, LJ) what the import changes of what the server has is said of that server
        report = list(report) + [
            f"{__compare.label(key, service)} that {_import_target_name(server)} has now is replaced by the one in the {src['file']}"
            for key in __compare.replaced(cfg, new_cfg, service)
        ]
        results.append((server, new_cfg, reservations, declare, report))

    first_server, _cfg, reservations, declare, _report = results[0]
    candidates = {server.get("id"): new_cfg for server, new_cfg, *_rest in results}
    reports = [(_import_target_name(server), report) for server, _c, _r, _d, report in results]
    where, blocked, notes = None, "", []
    if len(results) > 1:
        blocked = _servers_differ(src, plan, subnet_names, selections, reads, results)
    if not blocked and reservations:
        where, why = _reservations_go_to(family)
        if where is None:
            if len(targets) > 1:
                blocked = f"Jen cannot tell where kea-{service} keeps reservations, so nothing will be written: {why}"
            else:
                notes.append(
                    f"Jen cannot tell where kea-{service} keeps reservations, so it could not check the file's reservations: {why}"
                )
        elif where == "config":
            # (Q288, LK) checked for ONE server too, before anything is written
            for server, new_cfg, *_rest in results:
                added, code = _add_to_config(new_cfg, service, reservations)
                if code != "ok":
                    from jen.services.kea_store import host_writes

                    collisions = "; ".join(_clashes(new_cfg, service, reservations))
                    blocked = (
                        f"{_import_target_name(server)}: {host_writes.CONFIG_CODES.get(code, code)}{': ' + collisions if collisions else ''}. "
                        + (
                            "Jen writes the subnets and the reservations together to every server it changes, so nothing will be written."
                            if len(targets) > 1
                            else f"The subnets would be written and these reservations could not be added, so nothing will be written. "
                            f"Take one of them out of the {src['file']} and upload it again, or leave its {src['thing']} unticked."
                        )
                    )
                    break
                if len(targets) > 1:
                    candidates[server.get("id")] = added
        if len(targets) <= 1:
            where = None
    return candidates, reservations, declare, reports, where, blocked, notes


# (Q291, RM, D-I6) the two ways out of a refused import, each done as it is written here on real daemons with two and with three servers
IMPORT_WAYS_OUT = (
    "Either make what is named here the same on these servers and preview again, or take a server out of this import: set its Write mode to "
    "Read-only under Settings → Kea → Write mode, preview again, and bring that server in line afterward."
)


def _servers_differ(src, plan, subnet_names, selections, reads, results) -> str:
    """(Q288, LJ) "" when every server would end with the same import, else the sentence that names the servers and what differs between them."""
    family, service = src["family"], src["service"]
    mapper = __d6.to_kea6 if family == "v6" else __win.to_kea
    names = [_import_target_name(server) for server, *_rest in results]
    kinds = [__changeset._transport(server, service) == "api" for server, *_rest in results]
    # (Q289, NK) every server's daemon, whatever its transport: a file Kea wrote itself holds what Kea writes out, and so do two servers on Live API
    daemons = [__api.defaults_for(server, service) for server, *_rest in results]
    reference = mapper(plan, {}, subnet_names, selections)[0]
    found = __compare.differences(
        [cfg for _server, cfg, _sha in reads],
        [r[1] for r in results],
        reference,
        service,
        [paths for paths, _facts in daemons],
        versions=[facts.get("version", "") for _paths, facts in daemons],
    )
    first = results[0]
    same_rest = all(r[2] == first[2] and r[3] == first[3] for r in results[1:])
    if not found and same_rest:
        return ""
    parts = []
    if found:
        parts.append(f"They would end different in {__compare.describe(found, names, service, over_api=kinds)}.")
        parts.extend(_import_compare_notes(found, names, daemons))
    for name, report in [(names[at], results[at][4]) for at in range(len(results))]:
        others = [set(r[4]) for at, r in enumerate(results) if names[at] != name]
        own = [line for line in report if any(line not in other for other in others)]
        if own:
            parts.append(f"On {name}: {'; '.join(own[:6])}{'; ...' if len(own) > 6 else ''}.")
    if not same_rest and not found:
        parts.append(
            "They would not be given the same reservations and subnets: "
            + "; ".join(f"{names[at]}: {len(r[2])} reservations, {len(r[3])} subnets" for at, r in enumerate(results))
            + "."
        )
    return (
        f"{_names_of([server for server, *_rest in results])} would not take the same import. {' '.join(parts)} "
        "Jen writes an import to every server it changes, so nothing will be written. " + IMPORT_WAYS_OUT
    )


def _import_compare_notes(found, names, daemons) -> list:
    """(Q290) The sentences that stand beside the differences: what to do about two orders of client classes, and which server's Kea version Jen
    could not use. `daemons` are `kea_api_config.defaults_for`'s `(defaults, facts)`, one per server."""
    notes = []
    if any(key[0] == "class-order" for key, _values in found):
        notes.append(
            "Kea tries client classes in the order they stand. Put these classes in one order in the client-classes list of each server's Kea "
            "configuration file and restart Kea there (the arrows on the Client Classes page move a class on every server at once, so they may not "
            "bring two orders together)."
        )
    silent = [name for name, (_paths, facts) in zip(names, daemons, strict=True) if not facts.get("version")]
    if silent:
        notes.append(
            f"Jen got no Kea version from {_join_names(silent)}, so it does not know what Kea does there with a setting the configuration does not "
            "state. Check that Kea answers Jen there, then preview again."
        )
    notes.extend(
        f"Jen has no record of what Kea {facts['version']} does by itself, so a setting the configuration of {name} does not state cannot be compared."
        for name, (paths, facts) in zip(names, daemons, strict=True)
        if paths is None and facts.get("version")
    )
    return notes


def _merged_report(reports) -> list:
    """(Q288, LJ) Every server's lines: what all of them say once, and after it what only some of them say, each with its server's name."""
    first = reports[0][1]
    common = [line for line in first if all(line in other for _name, other in reports[1:])]
    out = list(common)
    for name, lines in reports:
        out.extend(f"{name}: {line}" for line in lines if line not in common)
    return out


def _preview_digest(candidates, reservations, declare) -> str:
    """(Q288, LN) What a preview showed, as one hash: the Confirm button carries it, and Apply writes only the plan that still has it."""
    held = [
        sorted((str(sid), cfg) for sid, cfg in candidates.items()),
        reservations,
        sorted((str(sid), info) for sid, info in declare.items()),
    ]
    return hashlib.sha256(json.dumps(held, sort_keys=True, default=str).encode()).hexdigest()


@bp.route("/subnets/import-windows/preview", methods=["POST"], defaults={"source": "windows"})
@bp.route("/subnets/import-isc/preview", methods=["POST"], defaults={"source": "isc"})
@bp.route("/subnets/import-isc6/preview", methods=["POST"], defaults={"source": "isc6"})
@bp.route("/subnets/import-windows6/preview", methods=["POST"], defaults={"source": "windows6"})
@login_required
@_superadmin_required
def import_windows_preview(source):
    # (Q285) the preview step of either family: the same reads, the same test and the same stored candidate; the URL's source picks the daemon and the mapper
    family = _import_family(source)
    token, entry = _get_import_plan(family, request.form.get("plan_id", ""))
    src = _import_src(entry, source)
    service = src["service"]
    if entry is None:
        return _no_plan(src)
    if entry["state"] in _PLAN_WAITING:
        # (Q286 JU) a second preview used to replace the waiting reservations with none
        return _to_waiting(entry, src)
    plan = entry["plan"]
    review_url = _review_url(src, entry)
    _renew(token, entry)  # (Q288, LO) the thirty minutes count from the last step, not from the upload
    entry["form"] = request.form.to_dict()  # (Q286 KV) a refused form is shown again with what was in it
    entry["refused"] = None

    subnet_names, selections = (
        _read_review_form6(plan, request.form) if family == "v6" else _read_review_form(plan, request.form)
    )
    bad_ids = [
        sid for sid, sel in selections["scopes"].items() if sel and (subnet_names.get(sid) or {}).get("id") is None
    ]
    if bad_ids:
        flash(f"Every included {src['thing']} needs a valid whole-number subnet ID.", "error")
        return redirect(review_url)
    chosen_ids = [v["id"] for k, v in subnet_names.items() if selections["scopes"].get(k) and v["id"] is not None]
    if len(chosen_ids) != len(set(chosen_ids)):
        flash(f"Two included {src['thing']}s were given the same subnet ID — make them unique.", "error")
        return redirect(review_url)
    if family == "v6":
        bad_iface = [
            k
            for k, v in subnet_names.items()
            if selections["scopes"].get(k) and v.get("interface") and not _valid_interface(v["interface"])
        ]
        if bad_iface:
            row = next(scope for scope in plan.scopes if scope.key == bad_iface[0])
            entry["refused"] = (
                f"iface_{bad_iface[0]}"  # (Q288, MU 1) the review page puts the cursor in the field it refused
            )
            flash(f"Invalid interface name: {subnet_names[bad_iface[0]]['interface']} ({row.prefix})", "error")
            return redirect(review_url)
        # the IPv6 numbering is its own: an id Jen's `[subnets6]` already holds, or one Kea does not take, is refused here (kea-dhcp6's own ids are met below)
        refused = sorted(i for i in chosen_ids if i in extensions.SUBNET6_MAP or not 0 < i < 4294967295)
        if refused:
            flash(
                f"Subnet ID {refused[0]} is already an IPv6 subnet of Jen's, or is not a subnet ID Kea takes. Choose another.",
                "error",
            )
            return redirect(review_url)

    entry["subnet_names"] = subnet_names
    entry["selections"] = selections

    # (Q218 BH6 h, AC27; Q286 JH) every server that takes changes - not `KEA_SERVERS[0]`, which may be Read-only while the next one is on Live API
    targets = _import_write_targets(service)
    if not targets:
        flash(_NO_DHCP6_TARGET if family == "v6" else NO_IMPORT_TARGET, "error")
        return redirect(review_url)

    reads = []
    for server in targets:
        cfg, sha = __host.read_via_transport(server, service)
        if cfg is None:
            flash(f"Could not read the Kea configuration of {_import_target_name(server)}.", "error")
            return redirect(review_url)
        reads.append((server, cfg, sha))

    refused = _refused_ids(plan, family, service, subnet_names, selections, reads)
    if refused:
        flash(refused, "error")
        return redirect(review_url)

    candidates, reservations, declare, reports, where, blocked, notes = _build_candidates(
        src, plan, targets, subnet_names, selections, reads
    )
    test_results = []
    for server, _cfg, _sha in reads:
        result = __host.test_via_transport(server, service, candidates[server.get("id")])
        test_results.append(
            {"name": _import_target_name(server), "ok": result.get("ok"), "detail": result.get("detail")}
        )

    # v5.28.0 (Q24, C4) — preview==apply: Apply pushes exactly these candidate configs (never a fresh mapper call) and refuses unless
    # they were test_config()-clean and no live config has moved since its sha was read.
    entry["targets"] = _import_confirmed_targets(targets, service)
    entry["shas"] = {server.get("id"): sha for server, _cfg, sha in reads}
    entry["candidates"] = candidates
    entry["reservations_in"] = where
    entry["reservation_rows"] = reservations
    entry["subnets_to_declare"] = declare
    entry["report"] = _merged_report(reports)
    entry["previewed"] = _preview_digest(candidates, reservations, declare)  # (Q288, LN) what this page shows
    entry["preview_ok"] = not blocked and all(r["ok"] for r in test_results)
    # v5.28.1 (Q26, B1) — set alongside preview_ok regardless of its value; apply() still checks preview_ok separately for a failed test.
    entry["state"] = _PLAN_PREVIEWED

    if family == "v6" and reservations and _reservations_go_to(family)[0] == "database":
        note = _dropped_options_note(reservations)
        if note:
            notes.append(note)

    from jen.services import config_revisions as _rev

    # (Q288, LJ) every server's own lines and changes; the ones that are the same are shown once, under every name they belong to
    lines_by: dict = {}
    for name, lines in reports:
        lines_by.setdefault(tuple(lines), []).append(name)
    diffs_by: dict = {}
    for server, cfg, _sha in reads:
        diff = tuple(
            _rev.diff(_rev.canonical(cfg), _rev.canonical(candidates[server.get("id")]), "current", "after import")
        )
        diffs_by.setdefault(diff, []).append(_import_target_name(server))
    kinds = {t["transport"] for t in entry["targets"]}
    return render_template(
        "import_windows_preview.html",
        report_groups=[(_join_names(names), list(lines)) for lines, names in lines_by.items()],
        diff_groups=[(_join_names(names), _diff_rows(diff)) for diff, names in diffs_by.items()],
        previewed=entry["previewed"],
        notes=notes,
        refusals=_refusals(plan, selections),
        blocked=blocked,
        what_was_compared=__compare.WHAT_WAS_COMPARED,
        test_results=test_results,
        apply_ok=not blocked and all(r["ok"] is True for r in test_results),
        reservation_count=len(reservations),
        subnet_count=len(declare),
        src=src,
        plan_id=token,
        import_target_name=_names_of(targets),
        import_target_count=len(targets),
        import_apply_confirm=_import_apply_confirm(
            targets, kinds.pop() if len(kinds) == 1 else "mixed", len(reservations)
        ),
    )


def _finish_windows_import(token, entry, *, written=False):
    """The reservation-add + Jen SUBNET_MAP write + audit tail shared by import_windows_apply's happy path and
    import_windows_apply_reservations (v5.28.0, Q24, C4). Returns `(report, complete)`. `written` says the reservations already went into the
    configuration files with the subnets (one change set to two or more servers)."""
    reservation_rows = entry["reservation_rows"]
    subnets_to_declare = entry["subnets_to_declare"]
    report = _result_report(entry)

    added, errors, pending = (len(reservation_rows) if written else 0), [], []
    # (Q268) a reservation is written where Kea keeps reservations: its hosts database through Kea's own command, one at a time, or
    # its configuration file through ONE change set for all of them (KEASTORE-016)
    from jen.services.kea_store import host_writes as __writes

    target = None
    if not written and reservation_rows:
        target, why = _reservations_go_to("v4")
        if target is None:
            errors.append(why)
            pending = list(reservation_rows)
    if target == __writes.CONFIG:
        items = [(res["subnet-id"], {k: v for k, v in res.items() if k != "subnet-id"}) for res in reservation_rows]
        applied, lines, _code = __writes.config_add(items, f"{_plural(len(items), 'reservation')} imported")
        if applied:
            added = len(items)
        else:
            errors.extend(text for _style, text in lines)
            pending = list(reservation_rows)
    elif target == __writes.DATABASE:
        for res in reservation_rows:
            # (Q283, E6) the importers build `option-data` for Kea's FILE reader; the hosts database takes another form of a text
            sent = (
                dict(res, **{"option-data": __opts.database_form(res["option-data"])})
                if res.get("option-data")
                else res
            )
            result = __writes.kea_add(sent)
            if result.get("result") == 0:
                added += 1
            else:
                pending.append(res)
                errors.append(f"{res['ip-address']} / {res['hw-address']}: {result.get('text', 'unknown error')}")
    # (Q286) the counts are RESERVATIONS: three hundred that a change set refused are three hundred that failed, not one sentence
    report.append(f"Reservations: {added} added, {len(pending)} failed.")
    report.extend(f"Reservation {e}" for e in errors)

    complete = not pending
    declare = _still_to_declare(entry, extensions.SUBNET_MAP)
    if declare:
        new_map = dict(extensions.SUBNET_MAP)
        new_map.update(declare)
        try:
            __config.write_subnets_config(new_map)
            entry["declared_written"] = True
            report.append(f"{_plural(len(declare), 'subnet')} registered with Jen.")
        except ValueError as e:
            # v5.67.0-beta.7 (Q119, item g) — Kea already has the real
            # subnets/reservations by this point (win_dhcp_import's own
            # _sanitize_subnet_name should make this unreachable for the
            # names THIS import introduces, but write_subnets_config
            # still validates every other new/changed name in the map).
            report.append(f"Subnets were added to Kea, but Jen's own record could not be saved: {e}")
            complete = False

    _close_import(token, entry, pending)
    __user.audit(
        _import_src(entry)["audit"],
        "apply",
        f"{_plural(len(subnets_to_declare), 'subnet')}, {_plural(added, 'reservation')}",
    )
    return report, complete


def _finish_import6(token, entry, *, written=False):
    """(Q285) `_finish_windows_import` for kea-dhcp6: the reservations, written where kea-dhcp6 keeps reservations (its hosts database through its own command, one
    at a time, or its configuration file through ONE change set: `kea_store.host6_writes`, the path of the IPv6 Reservations page), then the new entries of
    `[subnets6]`, then the audit row."""
    from jen.services.kea_store import host6_writes as __writes6

    reservation_rows = entry["reservation_rows"]
    subnets_to_declare = entry["subnets_to_declare"]
    report = _result_report(entry)
    added, errors, pending = (len(reservation_rows) if written else 0), [], []
    target = None
    if not written and reservation_rows:
        target, why = _reservations_go_to("v6")
        if target is None:
            errors.append(why)
            pending = list(reservation_rows)
    if target == __writes6.CONFIG:
        items = [(res["subnet-id"], {k: v for k, v in res.items() if k != "subnet-id"}) for res in reservation_rows]
        applied, lines, _code = __writes6.config_add6(items, f"{_plural(len(items), 'reservation')} imported")
        if applied:
            added = len(items)
        else:
            errors.extend(text for _style, text in lines)
            pending = list(reservation_rows)
    elif target == __writes6.DATABASE:
        # a hosts database's `dhcp6_options` was not measured (Q283, E6): Jen writes no option of its own to an IPv6 reservation there, and says so
        dropped = sum(1 for res in reservation_rows if res.get("option-data"))
        if dropped:
            report.append(
                f"{_plural(dropped, 'reservation')} had options of their own in the file: kea-dhcp6 keeps its reservations in a database here, "
                "and Jen does not write an IPv6 reservation's options to a database. Not imported; the reservations themselves are."
            )
        for res in reservation_rows:
            sent = {k: v for k, v in res.items() if k != "option-data"}
            result = __writes6.kea_add6(sent)
            if result.get("result") == 0:
                added += 1
            else:
                pending.append(res)
                errors.append(
                    f"{', '.join((res.get('ip-addresses') or []) + (res.get('prefixes') or []))} / "
                    f"{res.get('duid') or res.get('hw-address')}: {result.get('text', 'unknown error')}"
                )
    report.append(f"Reservations: {added} added, {len(pending)} failed.")
    report.extend(f"Reservation {e}" for e in errors)

    complete = not pending
    declare = _still_to_declare(entry, extensions.SUBNET6_MAP)
    if declare:
        new_map = dict(extensions.SUBNET6_MAP)
        for subnet_id, info in declare.items():
            new_map = __config.subnets6_with(new_map, subnet_id, info["name"], info["cidr"], None)
        try:
            __config.write_subnets6_config(new_map)
            entry["declared_written"] = True
            report.append(f"{_plural(len(declare), 'IPv6 subnet')} registered with Jen.")
        except ValueError as e:
            report.append(f"Subnets were added to Kea, but Jen's own record could not be saved: {e}")
            complete = False

    _close_import(token, entry, pending)
    __user.audit(
        _import_src(entry)["audit"],
        "apply",
        f"{_plural(len(subnets_to_declare), 'subnet')}, {_plural(added, 'reservation')}",
    )
    return report, complete


def _still_to_declare(entry, held: dict) -> dict:
    """(Q288, LO) The subnets of this import that Jen's own list still has to get: all of them once, never again on a later retry, and never over
    an entry a person has since made for the same subnet (its name, its IPv6 pairing)."""
    if entry.get("declared_written"):
        return {}
    return {
        sid: info
        for sid, info in entry["subnets_to_declare"].items()
        if __view.prefix_text((held.get(sid) or {}).get("cidr")) != __view.prefix_text(info.get("cidr"))
    }


def _result_report(entry) -> list:
    """What the result page says first: the mapper's own lines of what was written. The notes about the FILE were shown at review and preview; repeated
    on the result page they read as things done ("imported, unticked by default" for a scope that was not imported)."""
    notes = set(getattr(entry["plan"], "warnings", None) or [])
    return [line for line in entry.get("report") or [] if line not in notes]


def _close_import(token, entry, pending) -> None:
    """A finished import is forgotten. One with reservations left keeps them (only them) as a WAITING plan, with a fresh 30 minutes."""
    if not pending:
        entry["state"] = _PLAN_DONE
        _drop_import_plan(token)
        return
    entry["declared"] = entry.get("declared") or dict(entry["subnets_to_declare"])
    entry["reservation_rows"] = pending
    entry["report"] = []
    entry["state"] = _PLAN_SUBNETS_WRITTEN
    entry["candidates"] = None
    _renew(token, entry)


def _result_page(src, entry, report, *, complete, restart_failed=False):
    return render_template(
        "import_windows_result.html",
        report=report,
        src=src,
        complete=complete and not restart_failed,
        waiting=entry["state"] in _PLAN_WAITING,
        plan_id=entry["id"],
    )


def _to_waiting(entry, src):
    """A step that must not run on a plan whose subnets are already written: say so, and go to the page where it waits."""
    flash(
        f"This import's subnets are already written to {_names_of(entry.get('targets') or [])}; its reservations still wait. "
        f"Add them below, or upload the {src['file']} again for a new import.",
        "error",
    )
    return redirect(url_for("subnets.import_waiting"))


@bp.route("/subnets/import-waiting")
@login_required
@_superadmin_required
def import_waiting():
    """(Q286 JU) The imports whose subnets are written and whose reservations wait: a real page to come back to, with their Retry."""
    now = time.time()
    plans = [
        {
            "id": entry["id"],
            "src": _import_src(entry),
            "servers": _names_of(entry.get("targets") or []),
            "reservations": len(entry.get("reservation_rows") or []),
            "rows": _waiting_rows(entry),
            "restart_failed": _daemon_still_down(entry),
            "minutes": max(1, int((entry["expires"] - now) // 60)),
        }
        for entry in _waiting_plans()
    ]
    return render_template("import_waiting.html", plans=plans)


@bp.route("/subnets/import-waiting/discard", methods=["POST"])
@login_required
@_superadmin_required
def import_waiting_discard():
    """(Q288, LO) Forget one waiting import. Nothing on a Kea server changes: its subnets stay, its reservations are not added."""
    wanted = request.form.get("plan_id", "")
    entry = next((e for e in _waiting_plans() if e["id"] == wanted), None)
    if entry is None:
        flash("That import is not waiting any more.", "error")
        return redirect(url_for("subnets.import_waiting"))
    src = _import_src(entry)
    count = len(entry.get("reservation_rows") or [])
    _drop_import_plan(wanted)
    __user.audit(src["audit"], "discard", f"{_plural(count, 'reservation')} not added")
    flash(
        f"Discarded. {_plural(count, 'reservation')} of that {src['label']} import will not be added; its subnets stay.",
        "success",
    )
    return redirect(url_for("subnets.import_waiting"))


def _waiting_rows(entry) -> list:
    """(Q288, MK) The reservations that wait, as a person would add them by hand."""
    rows = []
    for res in entry.get("reservation_rows") or []:
        held = (
            [res.get("ip-address")]
            if res.get("ip-address")
            else (res.get("ip-addresses") or []) + (res.get("prefixes") or [])
        )
        rows.append(
            {
                "address": ", ".join(str(a) for a in held),
                "identifier": res.get("hw-address") or res.get("duid") or "",
                "hostname": res.get("hostname") or "",
                "subnet": res.get("subnet-id"),
                "options": len(res.get("option-data") or []),
            }
        )
    return rows


def _daemon_still_down(entry) -> bool:
    """(Q288, MU 7) Whether the daemon these subnets were written for still has not restarted on them: Jen's own note says so until a restart from
    Jen works. Where the note could not be stored, or cannot be read, the plan's own memory of the failed restart is what there is."""
    if not entry.get("restart_failed"):
        return False
    if not entry.get("restart_noted"):
        return True
    service = _import_src(entry)["service"]
    ids = {str(t.get("id")) for t in entry.get("targets") or []}
    try:
        incidents = __changeset.recovery_incidents(strict=True)
    except ValueError:
        return True
    return any(
        i.get("category") == "config-restart-failed" and i.get("service") == service and str(i.get("server_id")) in ids
        for i in incidents
    )


def _one_at_a_time(token, entry):
    """(Q288, LO) The lock of one plan: a second Apply or Retry of it while one runs is told so, not run beside it."""
    lock = entry.setdefault("running", threading.Lock())
    if lock.acquire(blocking=False):
        return lock
    flash("This import is being written now. Wait for it to finish, then look at the waiting imports page.", "error")
    return None


def _write_candidates(src, entry, targets, *, restart):
    """(Q286 JH; Q288 MQ) One change set for one server or several (preflight, commit, read-back of a lost answer, restart and rollback): each
    server's candidate built from its own file."""
    candidates, shas = entry["candidates"], entry["shas"]
    return __changeset.apply_change(
        src["service"],
        None,
        f"{src['label']} import",
        servers=targets,
        candidate_for=lambda server, _cfg: (copy.deepcopy(candidates[server.get("id")]), "ok"),
        expected_sha_for=lambda server: shas[server.get("id")],
        conflict_phrase=_conflict_flash,
        restart=restart,
    )


def _not_applied(src, entry, result):
    for style, text in result.lines:
        flash(text, style)
    if result.status == "rollback_failed":
        flash("Jen recorded nothing of this import. Read the lines above: a server may still hold part of it.", "error")
    else:
        flash("The import was not applied: nothing of it is recorded in Jen.", "error")
    return redirect(_review_url(src, entry))


@bp.route("/subnets/import-windows/apply", methods=["POST"], defaults={"source": "windows"})
@bp.route("/subnets/import-isc/apply", methods=["POST"], defaults={"source": "isc"})
@bp.route("/subnets/import-isc6/apply", methods=["POST"], defaults={"source": "isc6"})
@bp.route("/subnets/import-windows6/apply", methods=["POST"], defaults={"source": "windows6"})
@login_required
@_superadmin_required
@_recent_auth_required(
    minutes=10
)  # Q203 AS2: it writes the daemon's whole config file and restarts it - the gate every other writer of that file carries
def import_windows_apply(source):
    # (Q285) the apply step of either family: the URL's source picks the daemon and what finishes the import; every check and every sentence is one
    family = _import_family(source)
    token, entry = _get_import_plan(family, request.form.get("plan_id", ""))
    src = _import_src(entry, source)
    service = src["service"]
    finish = _finish_import6 if family == "v6" else _finish_windows_import
    if entry is None or entry.get("selections") is None:
        flash(f"Your {src['label']} import expired — upload the {src['file']} again.", "error")
        return redirect(url_for(src["upload_endpoint"]))
    review_url = _review_url(src, entry)
    if entry["state"] in _PLAN_WAITING:
        return _to_waiting(entry, src)
    # v5.28.0 (Q24, C4) — preview==apply: apply pushes exactly the configs import_windows_preview already ran test_config() against, and
    # refuses if either that test failed or a live config has moved since — never a fresh, unvalidated mapper call.
    # v5.28.1 (Q26, B1) — a state check catches a SECOND Apply too.
    if entry.get("state") != _PLAN_PREVIEWED:
        flash(
            "This import has already been applied — use the retry option to add reservations, or start a new import.",
            "error",
        )
        return redirect(review_url)
    if not entry.get("preview_ok"):
        flash("Preview the import — with a passing config test — before applying it.", "error")
        return redirect(review_url)
    # (Q288, LN) the button belongs to the preview its page showed: a second tab's preview of the same upload replaces the plan, not that page
    if request.form.get("previewed", "") != entry.get("previewed"):
        flash(
            "This upload was previewed again after the page you confirmed, so that page no longer shows what would be written. "
            "Nothing was written. Preview it again.",
            "error",
        )
        return redirect(review_url)

    lock = _one_at_a_time(token, entry)
    if lock is None:
        return redirect(url_for("subnets.import_waiting"))
    try:
        _renew(token, entry)
        # (Q286 JT) the servers confirmed at preview, by id, write mode and address: never "whichever is first now"
        refusal = _targets_refusal(entry, service)
        if refusal:
            flash(f"{refusal} Preview it again.", "error")
            return redirect(review_url)
        targets = _import_write_targets(service)

        for server in targets:
            cfg, sha = __host.read_via_transport(server, service)
            if cfg is None:
                flash(f"Could not read the Kea configuration of {_import_target_name(server)}.", "error")
                return redirect(review_url)
            if sha != entry["shas"].get(server.get("id")):
                flash(
                    f"The Kea config on {_import_target_name(server)} changed since you previewed this import — preview it again.",
                    "error",
                )
                return redirect(review_url)

        if len(targets) > 1:
            result = _write_candidates(src, entry, targets, restart=True)
            if result.status != "ok":
                return _not_applied(src, entry, result)
            entry["report"] = list(entry["report"]) + [text for _style, text in result.lines]
            for server in targets:
                __changeset.resolve_attention(
                    server.get("id"), service, categories=("config-api-unverified", "config-restart-failed")
                )
            report, complete = finish(token, entry, written=entry.get("reservations_in") == "config")
            return _result_page(src, entry, report, complete=complete)

        primary = targets[0]
        kind = __changeset._transport(primary, service)
        # one server: the change set writes it (and reads it back when the answer is lost), and this route restarts it, so that a restart that
        # fails leaves the written subnets with their reservations waiting instead of putting the file back
        result = _write_candidates(src, entry, targets, restart=False)
        if result.status != "ok":
            return _not_applied(src, entry, result)

        if kind == "api":
            entry["report"].extend(text for _style, text in result.lines)
            __changeset.resolve_attention(
                primary.get("id"), service, categories=("config-api-unverified", "config-restart-failed")
            )
            report, complete = finish(token, entry)
            return _result_page(src, entry, report, complete=complete)

        restart = __host.service_action(primary, service, "restart")
        if restart.get("waited"):
            flash(__host.waited_sentence(_import_target_name(primary), f"kea-{service}", restart["waited"]), "warning")
        if not restart["ok"]:
            # Config is live on disk but Kea hasn't picked it up — don't add
            # reservations against a server that may still be serving the OLD
            # subnets, and keep the plan around so the operator can retry
            # once Kea is actually restarted.
            # v5.28.1 (Q26, B1/B2) — an explicit state (so a second Apply is
            # refused and the retry route can require it) and a fresh 30-minute
            # window measured from THIS moment, not from the original
            # upload. Re-importing the export is NOT a recovery path for a
            # missed window: to_kea() skips a scope whose CIDR already
            # exists in Kea before it ever reaches that scope's reservation
            # loop, so a second import would add none of them back.
            # Q203 (second pass G2): and a durable fact, like a restore's - the plan state above lives in this session's cache, the Servers page and Health read Jen's own note
            # Q204 AT7: and the answer is read - the restore says so when the store refused ("Jen could not record that the daemon is unproved"), and so does the import, in the flash and in the report
            stored = __changeset.record_attention(
                primary.get("id"),
                service,
                f"{src['label']} import",
                "config-restart-failed",
                server_name=primary.get("name", ""),
            )
            not_recorded = "" if stored else " Jen could not record that the daemon is unproved; check it on the host."
            entry["state"] = _PLAN_RESTART_FAILED
            entry["restart_failed"], entry["restart_noted"] = True, bool(stored)
            entry["candidates"] = None
            _renew(token, entry)
            report = _result_report(entry)
            report.append(f"Config applied, but Kea did not restart cleanly: {restart['detail']}{not_recorded}")
            report.append(
                f"You have 30 minutes to add the reservations. Re-importing the {src['file']} after that is "
                "not a recovery path — the subnet's CIDR would already exist in Kea, so its reservations "
                "would be skipped too. Add them by hand if you miss the window."
            )
            flash(
                "The config was applied but Kea did not restart cleanly. Fix that on the server, then come back "
                "to the waiting imports page to add the reservations within 30 minutes." + not_recorded,
                "error",
            )
            return _result_page(src, entry, report, complete=False, restart_failed=True)
        entry["report"].append(f"Kea restarted on {_import_target_name(primary)}.")
        __changeset.resolve_attention(primary.get("id"), service, categories=("config-restart-failed",))

        report, complete = finish(token, entry)
        return _result_page(src, entry, report, complete=complete)
    finally:
        lock.release()


def _missing_subnets(entry, service, asked=None) -> str:
    """ "" when every server still holds every subnet the waiting reservations go into, else the sentence that says which server lacks what.
    `asked`, a set of server ids, narrows the question to those servers."""
    declared = entry.get("declared") or entry.get("subnets_to_declare") or {}
    for server in _import_write_targets(service):
        if asked is not None and str(server.get("id")) not in asked:
            continue
        cfg, _sha = __host.read_via_transport(server, service)
        if cfg is None:
            return f"Could not read the Kea configuration of {_import_target_name(server)}. No reservation was added."
        held = _taken_ids(cfg, service)
        for sid, info in declared.items():
            if held.get(sid) != __view.prefix_text(info.get("cidr")):
                return (
                    f"{_import_target_name(server)} has no subnet {sid} ({info.get('cidr')}), so no reservation was added. "
                    "Put it back (Servers → Config history), or add the reservations by hand."
                )
    return ""


@bp.route("/subnets/import-windows/apply-reservations", methods=["POST"], defaults={"source": "windows"})
@bp.route("/subnets/import-isc/apply-reservations", methods=["POST"], defaults={"source": "isc"})
@bp.route("/subnets/import-isc6/apply-reservations", methods=["POST"], defaults={"source": "isc6"})
@bp.route("/subnets/import-windows6/apply-reservations", methods=["POST"], defaults={"source": "windows6"})
@login_required
@_superadmin_required
def import_windows_apply_reservations(source):
    """v5.28.0 (Q24, C4) — the retry path after apply's restart failed, and the reservations a finished apply could not write: the subnets are
    already written, this finishes the reservation-add, Jen's subnet list and the audit that apply deferred.

    (Q285) The retry step of either family: the URL's source picks the daemon. (Q288, MK) What has to be true is that the subnets are THERE, on
    every server a change goes to - not that the files or the list of servers are as they were: the page that waits asks its operator to fix the
    server, and a fixed file is a changed one. Where the reservations go to a hosts database, the servers asked are those the preview confirmed that a
    change still goes to: a server added since then is not given them by this step."""
    family = _import_family(source)
    token, entry = _get_import_plan(family, request.form.get("plan_id", ""))
    src = _import_src(entry, source)
    service = src["service"]
    if entry is None or entry.get("reservation_rows") is None:
        flash(f"Your {src['label']} import expired — upload the {src['file']} again.", "error")
        return redirect(url_for(src["upload_endpoint"]))
    if entry.get("state") not in _PLAN_WAITING:
        flash("The imported config hasn't been applied yet — use Apply.", "error")
        return redirect(_review_url(src, entry))
    waiting_url = url_for("subnets.import_waiting")

    lock = _one_at_a_time(token, entry)
    if lock is None:
        return redirect(waiting_url)
    try:
        _renew(token, entry)
        if not _import_write_targets(service):
            flash(f"{_NO_DHCP6_TARGET if service == 'dhcp6' else NO_IMPORT_TARGET} No reservation was added.", "error")
            return redirect(waiting_url)
        where, _why = _reservations_go_to(
            family
        )  # where it cannot be told, the finish says why and keeps every reservation waiting
        asked = {str(t.get("id")) for t in entry.get("targets") or []} if where == "database" else None
        missing = _missing_subnets(entry, service, asked) if where else ""
        if missing:
            flash(missing, "error")
            return redirect(waiting_url)
        report, complete = (_finish_import6 if family == "v6" else _finish_windows_import)(token, entry)
        return _result_page(src, entry, report, complete=complete)
    finally:
        lock.release()


# ── the import wizard for kea-dhcp6 (Q285, 7.4.0) ────────────────────────────
#
# The five steps of the IPv4 wizard (upload, review, preview, apply, and the retry of the reservations after a restart that failed) for a `dhcpd6.conf` and for the
# `<IPv6>` section of a Windows export. Every route is superadmin only and answers 404 while Jen's IPv6 switch is off; apply carries the recent-auth gate the IPv4
# apply carries. The preview, the apply and the retry are the IPv4 route functions under IPv6 URLs of their own (`_import_family` reads the family from the URL's source):
# the candidate is read from, tested on and written to every server that takes a change to kea-dhcp6, the way the IPv4 wizard writes kea-dhcp4.


def _import6_upload_page(template, src):
    context = _upload_page_context("dhcp6")
    return render_template(
        template,
        src=src,
        no_target=None if context["import_target_count"] else _NO_DHCP6_TARGET,
        unchecked=__win6.UNCHECKED,
        **context,
    )


def _import6_file(field, upload_endpoint, what):
    """`(bytes, None)` of the uploaded file, or `(None, the redirect)` with the reason flashed."""
    file = request.files.get(field)
    if not file or not file.filename:
        flash("No file selected.", "error")
        return None, redirect(url_for(upload_endpoint))
    data = file.read(_WIN_IMPORT_MAX_BYTES + 1)
    if len(data) > _WIN_IMPORT_MAX_BYTES:
        flash(f"That file is larger than the 5 MB limit for {what}.", "error")
        return None, redirect(url_for(upload_endpoint))
    return data, None


@bp.route("/subnets/import-isc6", methods=["GET", "POST"])
@login_required
@_superadmin_required
def import_isc6():
    _require_ipv6()
    _prune_win_import_plans()
    src = _IMPORT_SOURCES["isc6"]
    if request.method == "GET":
        return _import6_upload_page("import_isc6.html", src)
    full = _too_many_waiting()
    if full is not None:
        return full
    data, refused = _import6_file("conf_file", "subnets.import_isc6", "a dhcpd6.conf")
    if refused is not None:
        return refused
    plan = __isc6.parse_config6(data)
    if not plan.scopes:
        flash(
            "No `subnet6 prefix/length { ... }` declarations found in that file. Is it a dhcpd6.conf? "
            + (plan.warnings[0] if plan.warnings else ""),
            "error",
        )
        return redirect(url_for("subnets.import_isc6"))
    token = _store_import_plan(plan, "isc6")
    __user.audit(
        src["audit"],
        "upload",
        f"{_plural(len(plan.scopes), 'subnet')} parsed, {_plural(len(plan.warnings), 'warning')}",
    )
    return redirect(url_for("subnets.import6_review", source="isc6", plan=token))


@bp.route("/subnets/import-windows6", methods=["GET", "POST"])
@login_required
@_superadmin_required
def import_windows6():
    _require_ipv6()
    _prune_win_import_plans()
    src = _IMPORT_SOURCES["windows6"]
    if request.method == "GET":
        return _import6_upload_page("import_windows6.html", src)
    full = _too_many_waiting()
    if full is not None:
        return full
    data, refused = _import6_file("xml_file", "subnets.import_windows6", "a DHCP export")
    if refused is not None:
        return refused
    try:
        plan = __win6.parse_export6(data)
    except Exception as e:
        logger.warning(f"Windows DHCP export (IPv6) failed to parse: {type(e).__name__}")
        flash(
            "Could not parse that file as a Windows DHCP export. It must be the XML that Export-DhcpServer wrote.",
            "error",
        )
        return redirect(url_for("subnets.import_windows6"))
    if not plan.scopes:
        flash("That export holds no IPv6 scope, so there is nothing to import for kea-dhcp6.", "error")
        return redirect(url_for("subnets.import_windows6"))
    token = _store_import_plan(plan, "windows6")
    __user.audit(
        src["audit"], "upload", f"{_plural(len(plan.scopes), 'scope')} parsed, {_plural(len(plan.warnings), 'warning')}"
    )
    return redirect(url_for("subnets.import6_review", source="windows6", plan=token))


def _suggested_subnet_names6(plan):
    """`{Scope6.key: {"id", "name"}}`: the next free ids of the IPv6 numbering (kea-dhcp6's own ids and `[subnets6]`), never an IPv4 id."""
    existing = set(__kea6.get_layout6()["ids"]) | set(extensions.SUBNET6_MAP.keys())
    next_id = max(existing, default=0) + 1
    out = {}
    for scope in plan.scopes:
        name = __win._sanitize_subnet_name(scope.name, next_id)
        out[scope.key] = {"id": next_id, "name": name[:64] or scope.prefix}
        next_id += 1
    return out


def _read_review_form6(plan, form):
    """`_read_review_form` for a Plan6: the rows are named by `Scope6.key`."""
    subnet_names = {}
    selected = {}
    for scope in plan.scopes:
        selected[scope.key] = form.get(f"include_{scope.key}") == "1"
        chosen = __whole(form.get(f"id_{scope.key}", "").strip())
        subnet_names[scope.key] = {
            "id": chosen,
            "name": form.get(f"name_{scope.key}", "").strip() or scope.name,
            "interface": form.get(f"iface_{scope.key}", "").strip(),
        }
    selections = {"scopes": selected, "server_options": form.get("server_options") == "1"}
    selections["classes"] = form.get("classes") == "1" if plan.classes else True
    return subnet_names, selections


@bp.route("/subnets/import-isc6/review", defaults={"source": "isc6"})
@bp.route("/subnets/import-windows6/review", defaults={"source": "windows6"})
@login_required
@_superadmin_required
def import6_review(source):
    _require_ipv6()
    token, entry = _get_import_plan("v6", request.args.get("plan"))
    src = _import_src(entry, source)
    if entry is None:
        flash(f"Your {src['label']} import expired or was never started. Upload the {src['file']} again.", "error")
        return redirect(url_for(src["upload_endpoint"]))
    if entry["state"] in _PLAN_WAITING:
        return _to_waiting(entry, src)
    plan = entry["plan"]
    suggested = _suggested_subnet_names6(plan)
    rows = []
    for scope in plan.scopes:
        mapped = __d6.scope_to_subnet6(scope, suggested[scope.key]["id"])
        rows.append(
            {
                "scope": scope,
                "refusal": getattr(scope, "refusal", ""),
                "suggested_id": suggested[scope.key]["id"],
                "suggested_name": suggested[scope.key]["name"],
                "pool_count": len(mapped.subnet.get("pools") or []),
                "pd_count": len(mapped.subnet.get("pd-pools") or []),
                "option_count": len(mapped.subnet.get("option-data") or []),
                "reservation_count": len(scope.reservations),
                "guard_count": len(mapped.pool_guards) + len(mapped.pd_guards),
                "preferred": mapped.subnet.get("preferred-lifetime"),
                "valid": mapped.subnet.get("valid-lifetime"),
            }
        )
    return render_template(
        "import6_review.html",
        plan=plan,
        rows=rows,
        server_options_count=len(plan.server_options),
        src=src,
        plan_id=token,
        kept=entry.get("form"),
        refused=entry.get("refused"),
        class_names=[c.name for c in plan.classes],
    )

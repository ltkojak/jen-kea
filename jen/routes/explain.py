"""
jen/routes/explain.py
─────────────────────
v5.35.0 (Q34) — "Why did this client get this?" — /tools/explain. Thin:
read the client attributes from the query string, look up the client's
reservations and current lease, hand everything to
jen/services/dhcp_explain.py, render.

Subnet-restricted users only ever see the decision for subnets they can
access: the answer reveals a subnet's pools and options.

v5.63.0 (Q82) — the reservation/lease lookups are
`jen.services.client_subject`'s `load_reservations4`/`load_leases4` now
(the same queries, moved verbatim) — Explain's own private resolver is
gone; `_hex_identifier` stays here since Trace still imports it for its
own mac-only lookups.
"""

import logging

from flask import Blueprint, flash, render_template, request
from flask_login import current_user, login_required

import jen.services.auth as __auth
from jen.services import client_subject as __subject
from jen.services import explain_context as __ctx
from jen.services import kea6 as __kea6
from jen.services.access import (
    accessible_subnet6_map,
    diagnostic_surface,
    get_accessible_subnet_map,
    session_subnets,
    subnet6_visible,
)
from jen.services.dhcp_explain import INPUT_LABELS
from jen.services.dhcp_explain6 import INPUT_LABELS as INPUT_LABELS6
from jen.services.explain_inputs import TYPED6
from jen.services.subnet_context import dhcp4_config, dhcp6_config
from jen.services.text import is_whole

logger = logging.getLogger(__name__)
bp = Blueprint("explain", __name__)

FIELDS = (
    "mac",
    "client_id",
    "vendor_class",
    "user_class",
    "user_class_bytes",
    "hostname",
    "circuit_id",
    "circuit_id_hex",
    "remote_id",
    "giaddr",
)


def _client_from_args(args) -> dict:
    return {f: (args.get(f) or "").strip()[:255] for f in FIELDS}


def _may_read_kea_log() -> bool:
    """The Kea log has no per-line subnet boundary Jen can trust, so, as for Trace, only an admin who may see every
    subnet gets the inputs Explain can read out of it (docs/ARCHITECTURE.md section 2)."""
    return bool(current_user.role in ("superadmin", "admin") and current_user.all_subnets)


def _hex_identifier(value: str) -> str:
    """aa:bb:… / aabb… → uppercase hex for HEX() comparisons, or ''."""
    body = "".join(ch for ch in (value or "") if ch.isalnum()).upper()
    return body if body and all(c in "0123456789ABCDEF" for c in body) and len(body) % 2 == 0 else ""


def _load_reservations(mac_hex: str, cid_hex: str) -> list[dict]:
    return __subject.load_reservations4(mac_hex, cid_hex)


def _load_lease(mac_hex: str) -> dict | None:
    """The newest active lease for this hw-address hex, or None — the
    single-object shape this route (and Trace, which imports this) has
    always used; client_subject.load_leases4 returns every active lease."""
    if not mac_hex:
        return None
    leases = __subject.load_leases4(__subject.hex_to_mac(mac_hex))
    return leases[0] if leases else None


def _lease_subnet_name(lease, subnet_map) -> str | None:
    """The name of the subnet the current lease is in, from the caller's own subnet map: None for no lease, and for a subnet that map does not hold (Q248, V20)."""
    try:
        sid = int((lease or {}).get("subnet_id") or 0)
    except (TypeError, ValueError):
        return None
    return (subnet_map.get(sid) or {}).get("name") or None


#: (Q283) the DHCPv6 form's inputs ride the query string under their own names, so a subject with a MAC and a DUID can carry both forms
V6_PREFIX = "d6_"
NO_SUBNET6 = (
    "Jen has no IPv6 subnet you can see for this client, so it evaluates nothing. Choose a subnet to evaluate against."
)


def typed6_from_args(args) -> dict:
    """What the person typed into the DHCPv6 form: {field of TYPED6: value}, blanks left out."""
    return {f: (args.get(V6_PREFIX + f) or "").strip()[:255] for f in TYPED6 if (args.get(V6_PREFIX + f) or "").strip()}


def _duid_of(args, say) -> str:
    """The DUID the request names: `duid=` itself, or the client of the current lease at `address6=`. '' when there is none (the
    reason is said). An address whose lease the caller may not see names nobody, in the words used for an address with no lease."""
    raw = (args.get("duid") or "").strip()[:400]
    if raw:
        kind, value = __subject.detect_kind(raw if raw.lower().startswith("duid:") else "duid:" + raw)
        if kind == "duid" and 2 <= len(value) // 2 <= 130:
            return value
        say("That isn't a DUID (expected hex bytes, for example 00:03:00:01:aa:bb:cc:dd:ee:ff).")
        return ""
    address = (args.get("address6") or "").strip()[:64]
    if address:
        caller = session_subnets()
        leases = [
            lease
            for lease in _leases6(address=address)
            if subnet6_visible(lease.get("subnet_id"), caller if caller is not None else (), all_subnets=caller is None)
        ]
        if leases and leases[0].get("duid_hex"):
            return leases[0]["duid_hex"]
        say("No current IPv6 lease at that address names a client. Give the DUID.")
    return ""


def _leases6(duid: str = "", address: str = "") -> list:
    try:
        return __subject.load_leases6_for(duid_hex=duid, address=address)
    except Exception as e:
        logger.warning(f"explain: IPv6 leases could not be read: {type(e).__name__}: {e}")
        return []


def explain6_context(args, say) -> dict | None:
    """(Q283) The DHCPv6 half of this page: None when IPv6 is off or the request names no DHCPv6 client, else the context of
    `_explain_result6.html` (`v6` is the result or None).

    Scope, as the IPv6 pages apply it since Q280 (`subnet6_visible`: a subnet paired with an IPv4 subnet of the caller's, or given by its
    own id): a caller who does not have every subnet is given an evaluation only against an IPv6 subnet it may see - the one it chose,
    the client's lease or a reservation - and only when that is the subnet the evaluation ends in. A client in a subnet the caller
    may not see and a client nobody has ever seen get one and the same sentence."""
    if not __kea6.is_ipv6_enabled():
        return None
    if not ((args.get("duid") or "").strip() or (args.get("address6") or "").strip()):
        return None
    subnet6_map = accessible_subnet6_map()
    out = {
        "v6": None,
        "v6_duid": "",
        "v6_values": dict.fromkeys(TYPED6, ""),
        "v6_subnet_id": None,
        "v6_how": "",
        "v6_subnet_map": subnet6_map,
        "v6_provenance": [],
        "v6_hint": "",
        "v6_exchange": None,
        "v6_log_server": "",
        "v6_log_view": {},
        "v6_labels": INPUT_LABELS6,
        "v6_fields": TYPED6,
        "v6_prefix": V6_PREFIX,
        "v6_cannot_tell": [],
    }
    duid = _duid_of(args, say)
    if not duid:
        return out
    out["v6_duid"] = ":".join(duid[i : i + 2] for i in range(0, len(duid), 2))
    everything = bool(current_user.all_subnets)
    caller = session_subnets()

    def visible(subnet_id) -> bool:
        return subnet6_visible(subnet_id, caller if caller is not None else (), all_subnets=everything)

    auto = args.get("auto") != "0"
    leases = [lease for lease in _leases6(duid=duid) if visible(lease.get("subnet_id"))]
    log_view = __ctx.read_log6(duid, allowed=_may_read_kea_log() and auto)
    built = __ctx.build_inputs6(duid, given=typed6_from_args(args), leases=leases, log=log_view, auto=auto)
    try:
        loaded = __subject.load_reservations6(duid_hex=duid, mac=built["client"].get("mac") or "")
    except Exception as e:
        logger.warning(f"explain: IPv6 reservations could not be read: {type(e).__name__}: {e}")
        say("IPv6 reservations could not be read; the decision below is made without them.")
        loaded = []
    reservations = [r for r in loaded if not r.get("subnet_id") or visible(r.get("subnet_id"))]
    raw_subnet = (args.get("subnet6") or "").strip()
    subnet_id, how = None, ""
    if is_whole(raw_subnet):
        subnet_id, how = int(raw_subnet), "chosen"
    elif leases and leases[0].get("subnet_id"):
        subnet_id, how = int(leases[0]["subnet_id"]), "from the current lease"
    elif any(r.get("subnet_id") for r in reservations):
        subnet_id, how = int(next(r["subnet_id"] for r in reservations if r.get("subnet_id"))), "from a reservation"
    if subnet_id is not None and subnet_id not in subnet6_map:
        # a denial and a not-found are one message (docs/ARCHITECTURE.md section 2)
        say("You do not have access to that subnet.")
        return out
    if subnet_id is None and not everything:
        say(NO_SUBNET6)
        return out
    cfg = dhcp6_config()
    if not cfg:
        say("Could not read kea-dhcp6's configuration (config-get failed) — see Settings → Kea → Probe.")
        return out
    result = __ctx.run6(
        cfg,
        built,
        subnet_id=subnet_id,
        leases=leases,
        reservations=reservations,
        accessible_ids=caller,
        lease_subnet_name=(subnet6_map.get(int(leases[0]["subnet_id"])) or {}).get("name") if leases else None,
    )
    if not result.get("ok"):
        say(result.get("error", "Could not explain this client."))
        return out
    if not everything:
        # the evaluation names the subnet it ends in and the one Kea would select: both must be the caller's
        named = {(result.get("subnet") or {}).get("id"), (result.get("selection") or {}).get("subnet_id")} - {None}
        if not named or not all(visible(sid) for sid in named):
            say(NO_SUBNET6)
            return out
    transaction = (log_view or {}).get("transaction")
    server = ((log_view or {}).get("server") or {}).get("name", "")
    out.update(
        v6=result,
        v6_values={f: built["values"].get(f, "") for f in TYPED6},
        v6_subnet_id=(result.get("subnet") or {}).get("id"),
        v6_how=how,
        v6_provenance=__ctx.provenance6(built),
        v6_hint=__ctx.hint_for6(result, log_view),
        v6_exchange={**transaction, "server": server} if transaction else None,
        v6_log_server=server,
        v6_log_view=log_view or {},
        v6_cannot_tell=list(result.get("cannot_tell") or []),
    )
    return out


@bp.route("/tools/explain")
@login_required
@diagnostic_surface(subject="client")
def explain_page():
    subnet_map = get_accessible_subnet_map()
    client = _client_from_args(request.args)
    result = None
    subnet_id = None
    chosen_how = ""
    raw_subnet = (request.args.get("subnet") or "").strip()
    is_hx = request.headers.get("HX-Request") == "true"
    notes = []

    def say(message):
        """A sentence for the person. A page flashes it; an htmx partial carries it IN the partial - a flash queued by a partial is shown on the NEXT full page, about something else."""
        if is_hx:
            notes.append(message)
        else:
            flash(message, "error")

    if client["mac"] and not __auth.valid_mac(client["mac"].lower()):
        say("That isn't a MAC address (expected aa:bb:cc:dd:ee:ff).")
        client["mac"] = ""

    # (Q283) a DHCPv6 client, named by `duid=` or `address6=`: nothing below reads either, and with IPv6 off this is None
    six = explain6_context(request.args, say)
    if six is not None and is_hx and not client["mac"]:
        embed_q = (request.args.get("embed_q") or "").strip()[:255]
        return render_template(
            "_explain_result6.html",
            notes=notes,
            link_q=embed_q or six["v6_duid"],
            v6_form={"action": "/client", "hidden": {"q": embed_q, "tab": "explain"}} if embed_q else None,
            can_changes=_may_read_kea_log(),
            **six,
        )

    typed = dict(client)
    built = None
    log_view = None
    if client["mac"]:
        client["mac"] = client["mac"].lower()
        mac_hex = _hex_identifier(client["mac"])
        lease = _load_lease(mac_hex)
        # v5.68.0-beta.2 (Q135): the client Explain evaluates is the MAC, the lease row's client id and hostname, what Kea's
        # own log says (for a caller allowed to read it), and what was typed - each input labeled by where it came from.
        # `auto=0` is the old behavior: the MAC and what was typed, nothing inferred.
        auto = request.args.get("auto") != "0"
        log_view = __ctx.read_log(client["mac"], allowed=_may_read_kea_log() and auto)
        # a lease in a subnet the caller may not see contributes nothing: its client id and hostname are that client's.
        # v5.68.0-beta.10 (Q145): and from here on it is not "the lease" at all - `usable_lease` is the ONLY lease this route knows,
        # for the subnet it picks, for the engine and for the wording. (It used to be filtered for the inputs and then the
        # unfiltered one chose the subnet, was refused, and still reached the engine.)
        usable_lease = (
            lease if lease and (not lease.get("subnet_id") or int(lease["subnet_id"]) in subnet_map) else None
        )
        lease = usable_lease
        built = __ctx.build_inputs(client["mac"], typed=typed, lease=usable_lease, log=log_view, auto=auto)
        client = built["client"]
        cid_hex = _hex_identifier(client["client_id"])
        # v5.68.0-beta.21 (Q156): only the reservations the caller may see - global ones, or in a subnet of theirs - exist for this route, and they are
        # chosen from BEFORE the subnet is. It filtered them after: a MAC whose only reservation sat in a hidden subnet picked that subnet, was refused
        # ("You do not have access to that subnet") and got a different page from a MAC nobody has ever seen - an existence oracle. A denial and a
        # not-found are one message (docs/ARCHITECTURE.md section 2).
        loaded = _load_reservations(mac_hex, cid_hex)
        if __subject.unread_of(loaded):
            # (Q269, BR17) the decision below is made without them: the page says so, and never reads "no reservation" into it
            say(f"Reservations could not be read: {__subject.unread_of(loaded)}")
        reservations = [r for r in loaded if r["subnet_id"] == 0 or r["subnet_id"] in subnet_map]
        if is_whole(raw_subnet):
            subnet_id = int(raw_subnet)
            chosen_how = "chosen"
        elif lease and lease.get("subnet_id"):
            subnet_id = int(lease["subnet_id"])
            chosen_how = "from the current lease"
        elif reservations and any(r["subnet_id"] for r in reservations):
            subnet_id = next(r["subnet_id"] for r in reservations if r["subnet_id"])
            chosen_how = "from a reservation"
        elif subnet_map:
            subnet_id = next(iter(subnet_map))
            chosen_how = "first subnet you can see — pick one above if that's wrong"
        if subnet_id is not None and subnet_id not in subnet_map:
            say("You do not have access to that subnet.")
            subnet_id = None
        cfg = dhcp4_config() if subnet_id is not None else None
        if subnet_id is not None and not cfg:
            say("Could not read the Kea configuration (config-get failed) — see Settings → Kea → Probe.")
        elif subnet_id is not None:
            result = __ctx.run(
                cfg,
                built,
                subnet_id=subnet_id,
                lease=lease,
                reservations=reservations,
                accessible_ids=None if current_user.all_subnets else set(subnet_map),
                # Q248 (V20): `lease` is the usable one (a subnet this account may see), and `subnet_map` holds only such subnets, so the name is one the caller may read
                lease_subnet_name=_lease_subnet_name(lease, subnet_map),
            )
            if not result.get("ok"):
                say(result.get("error", "Could not explain this client."))
                result = None

    # v5.63.0 (Q82) — the Investigation page's Explain tab embeds this
    # exact result via htmx (the same result-only partial, no duplicated
    # subnet-selection/reservation-filtering logic), same pattern as
    # Trace's own HX-partial branch below.
    extra = _result_context(built, log_view, result, subnet_id)
    if request.headers.get("HX-Request") == "true":
        # the Investigation page's Explain tab: the same result, plus the form that re-runs it THERE (it names the
        # identifier the person typed, so the form goes back to /client, not to this tool's own page)
        embed_q = (request.args.get("embed_q") or "").strip()[:255]
        form = (
            {"action": "/client", "hidden": {"q": embed_q, "tab": "explain", "subnet": subnet_id or ""}}
            if embed_q and client["mac"]
            else None
        )
        return render_template(
            "_explain_result.html",
            client=client,
            chosen_how=chosen_how,
            result=result,
            form=form,
            link_q=embed_q,
            notes=notes,
            **extra,
        )
    return render_template(
        "explain.html",
        client=client,
        subnet_map=subnet_map,
        subnet_id=subnet_id,
        chosen_how=chosen_how,
        result=result,
        form=None,
        link_q=client["mac"],
        **extra,
        **(_page6(six) if six is not None or __kea6.is_ipv6_enabled() else {}),
    )


def _page6(six) -> dict:
    """What explain.html is given for its DHCPv6 form and result, only while IPv6 is on."""
    base = {
        "explain6": True,
        "v6": None,
        "v6_duid": "",
        "v6_values": dict.fromkeys(TYPED6, ""),
        "v6_subnet_id": None,
        "v6_subnet_map": accessible_subnet6_map(),
        "v6_labels": INPUT_LABELS6,
        "v6_fields": TYPED6,
        "v6_prefix": V6_PREFIX,
        "v6_form": None,
    }
    return {**base, **(six or {}), "explain6": True}


def _result_context(built, log_view, result, subnet_id) -> dict:
    """What the result partial shows besides the decision: where each input came from, what is still missing and how to
    unlock it, and whether the viewer may follow a why-not to the Changes tab (an admin who may see every subnet)."""
    transaction = (log_view or {}).get("transaction")
    log_server = ((log_view or {}).get("server") or {}).get("name", "")
    return {
        "exchange": {**transaction, "server": log_server} if transaction else None,
        "log_server": log_server,
        "other_complete": list((log_view or {}).get("other_complete") or []),
        "not_checked": list((log_view or {}).get("not_checked") or []),
        "read_failures": list((log_view or {}).get("read_failures") or []),
        "ha_order": (log_view or {}).get("ha_order") or "",
        "provenance": __ctx.provenance(built) if built else [],
        "source_hint": __ctx.hint_for(result, log_view) if result else "",
        "can_changes": _may_read_kea_log(),
        "input_labels": INPUT_LABELS,
        "form_fields": FIELDS[1:],
    }

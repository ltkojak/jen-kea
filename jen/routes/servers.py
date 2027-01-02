"""
jen/routes/servers.py
──────────────────────
Kea server management routes.
"""

import json
import logging
from datetime import datetime, timezone

from flask import Blueprint, Response, abort, flash, jsonify, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required

import jen.models.db as __db
import jen.models.user as __user
import jen.services.capabilities as __caps
import jen.services.dhcp_options as __options
import jen.services.ha_maintenance as __maint
import jen.services.investigation_logging as __inv
import jen.services.kea as __kea
import jen.services.kea6 as __kea6
import jen.services.kea_api_config as __api
import jen.services.kea_authoring as __authoring
import jen.services.kea_changeset as __changeset
import jen.services.kea_ha as __ha
import jen.services.kea_host as __host
import jen.services.kea_readiness as __readiness
import jen.services.kea_tls as __tls
import jen.services.packet_health as __packet_health
import jen.services.unreported_keep as __keep
import jen.services.write_mode as __write_mode
from jen import extensions
from jen.services import config_revisions as __rev
from jen.services.access import admin_required as _admin_required
from jen.services.access import diagnostic_surface
from jen.services.access import is_admin_or_above as _is_admin_or_above
from jen.services.access import is_superadmin as _is_superadmin
from jen.services.access import recent_auth_required as _recent_auth_required
from jen.services.access import refusal_sentence as _refusal_sentence
from jen.services.access import superadmin_required as _superadmin_required
from jen.services.crypto import SecretDecryptError

logger = logging.getLogger(__name__)
bp = Blueprint("servers", __name__)

_HISTORY_SERVICES = ("dhcp4", "dhcp6")


def _find_server(server_id):
    return next((s for s in extensions.KEA_SERVERS if s["id"] == server_id), None)


# Named for the block's "received / offered / ACK / NAK / dropped /
# parse-failed / allocation-failed" rate rows — every other pkt4-*/v4-*
# key the server reports still shows up in the "all counters" table.
_PACKET_HEALTH_NAMED_KEYS = (
    ("pkt4-received", "Received"),
    ("pkt4-offer-sent", "Offered"),
    ("pkt4-ack-sent", "ACK"),  # Q248 (V24): the two replies by their names - "Naked" read as the English word
    ("pkt4-nak-sent", "NAK"),
    ("pkt4-receive-drop", "Dropped"),
    ("pkt4-parse-failed", "Parse failed"),
)


def _packet_health_for_server(server_id, window_minutes=60):
    """None until a server has two snapshots (see
    jen.services.alerts.take_server_stats_snapshot / migration 26)."""
    try:
        with __db.jen_db() as db, db.cursor() as cur:
            cur.execute(
                "SELECT snapshot_time, stats FROM server_stats WHERE server_id=%s "
                "AND snapshot_time > DATE_SUB(NOW(), INTERVAL 90 MINUTE) ORDER BY snapshot_time",
                (server_id,),
            )
            raw_rows = cur.fetchall()
    except Exception as e:
        logger.warning(f"packet health for server {server_id}: {e}")
        return None

    rows = []
    for r in raw_rows:
        stats = r["stats"]
        if isinstance(stats, str):
            stats = json.loads(stats)
        rows.append({"snapshot_time": r["snapshot_time"], "stats": stats})
    if len(rows) < 2:
        return None

    deltas = __packet_health.deltas(rows)
    rates = __packet_health.rates(deltas, window_minutes=window_minutes)
    assessment = __packet_health.assess(rates)

    totals = rates["totals"]
    alloc_fail_total = sum(v for k, v in totals.items() if k.startswith("v4-allocation-fail"))
    named = [{"label": label, "key": key, "total": totals.get(key, 0)} for key, label in _PACKET_HEALTH_NAMED_KEYS]
    named.append({"label": "Allocation failed", "key": "v4-allocation-fail*", "total": alloc_fail_total})
    named_keys = {key for key, _label in _PACKET_HEALTH_NAMED_KEYS}
    # Kea 3.2's extra drop reasons: shown only when the server actually
    # reports the key (3.0 reports none of them — a row of zeros there
    # would read as "checked and clean").
    for key, label in __packet_health.DROP_REASON_LABELS.items():
        if key in totals:
            named.append({"label": label, "key": key, "total": totals[key]})
            named_keys.add(key)
    other_counters = sorted((k, v) for k, v in totals.items() if k not in named_keys)

    return {
        "status": assessment["status"],
        "notes": assessment["notes"],
        "window_minutes": round(rates["window_minutes"]),
        "named": named,
        "other_counters": other_counters,
        "sparkline": [{"ts": d["ts"].isoformat(), "received": d["delta"].get("pkt4-received", 0)} for d in deltas],
    }


def _service_is_here(service):
    """(Q283, R2) The one definition: kea-dhcp6 is not there while IPv6 is off. A page, a download or a restore that names it, by the query or by a stored revision, is a not-found."""
    return not (service == "dhcp6" and not __kea6.is_ipv6_enabled())


def _revision_is_here(rev, server_id):
    """(Q283, R2) A stored revision is there when it is this server's and its service is."""
    return bool(rev) and rev["server_id"] == server_id and _service_is_here(rev["service"])


def _history_service(raw):
    if not _service_is_here(raw):
        abort(404)
    return raw if raw in _HISTORY_SERVICES else "dhcp4"


def _diff_rows(diff_lines):
    """Tag each unified-diff line with a CSS class. The text itself is
    escaped by Jinja autoescaping in the template — never rendered raw."""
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


def _JEN_VERSION():
    from jen import JEN_VERSION

    return JEN_VERSION


def _end_restart_notes(attention, statuses):
    """(Q286, KY) A "did not restart" note ends when the daemon is found running AGAIN - started by hand, not only by Jen's button: its `status-get` says it has been up for less time than the
    note is old. A daemon that never stopped (still on the old configuration) has been up longer and keeps its note."""
    from datetime import datetime, timezone

    by_id = {s["server"].get("id"): s["server"] for s in statuses}
    ended = False
    for i in (attention or {}).get("incidents", []):
        server, service = by_id.get(i.get("server_id")), i.get("service")
        if i.get("category") != "config-restart-failed" or server is None:
            continue
        if not (service == "dhcp4" or (service == "dhcp6" and __kea6.is_ipv6_enabled())):
            continue
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(i.get("at"))).total_seconds()
        except (TypeError, ValueError):
            continue
        reply = __kea.kea_command("status-get", service=service, server=server, timeout=3)
        uptime = (reply.get("arguments") or {}).get("uptime") if reply.get("result") == 0 else None
        if isinstance(uptime, int) and uptime < age:
            ended = (
                bool(__changeset.resolve_attention(server["id"], service, categories=("config-restart-failed",)))
                or ended
            )
    return __changeset.attention() if ended else attention


@bp.route("/servers")
@login_required
@diagnostic_surface(subject="client")
def servers():
    statuses = __kea.get_all_server_status()
    # Get version info for each server
    for s in statuses:
        if s["up"]:
            ver = __kea.kea_command("version-get", server=s["server"])
            s["version"] = (ver.get("arguments") or {}).get("extended", ver.get("text", ""))
            s["version"] = s["version"].splitlines()[0] if s["version"] else ""
            # Get lease stats per server
            stats_result = __kea.kea_command("stat-lease4-get", server=s["server"])
            s["lease_stats"] = (
                (stats_result.get("arguments") or {}).get("result-set", {}) if stats_result.get("result") == 0 else {}
            )
            s["packet_health"] = _packet_health_for_server(s["server"]["id"])
        else:
            s["version"] = ""
            s["lease_stats"] = {}
            s["packet_health"] = None
    # Q212 (BB5): how a change reaches each server - ONE word for one state (`api | file | off`), from the same derivation the capability, the change set and the card use
    for s in statuses:
        caps = __caps.from_status(s)
        probe = __api.stored_probe(s["server"].get("id")) or {}
        s["transport"] = caps.config_transport
        s["transport_word"] = __write_mode.mode_word(
            caps.config_transport
        )  # (Q217 BG1) what the operator picks, not the config value
        s["transport_blocked"] = (
            caps.transport_blocked
        )  # (Q216 AA13) the gate's own state: the badge never says "healthy" over a gate that refuses
        # (second pass, row 1) the gate's sentences name host paths (an include), the daemon's account and a file mode: an admin's to read, as the incident detail lines on this page are
        s["transport_why"] = caps.transport_why_for(
            bool(getattr(current_user, "is_superadmin", False))
        )  # (Q218 BH4 a) the gate's words - the daemon's account, a file's mode, an include's path - are a superadmin's, on this page as on the card
        # (Q217 BG4 a, AB5) whether a named endpoint has no authentication is an admin's to read, like the two lines around it
        s["transport_unauthenticated"] = (
            current_user.is_admin_or_above and caps.config_transport == "api" and probe.get("auth") == "none"
        )
        s["transport_refused"] = (
            __api.refusal_sentence(s["server"])
            if current_user.is_admin_or_above and caps.config_transport == "api"
            else ""
        )  # (Q219 BI3 b, AD3) a remembered refusal of `config-write` belongs to Live API: a server in another mode never tells its operator to fix it
        # (Q282, T6) kea-dhcp6's own write mode, a twin of the keys above: only while IPv6 is on and the server has a kea-dhcp6 address (`write_gate_for6` answers None otherwise), so with IPv6
        # off the row carries no new key and the page is what it was. A settings read and pure rules: no Kea call.
        caps6 = __caps.write_gate_for6(s["server"])
        if caps6 is not None:
            s["transport6"] = caps6.config_transport
            s["transport6_word"] = __write_mode.mode_word(caps6.config_transport)
            s["transport6_blocked"] = caps6.transport_blocked
            s["transport6_why"] = caps6.transport_why_for(bool(getattr(current_user, "is_superadmin", False)), "dhcp6")
            s["transport6_refused"] = (
                __api.refusal_sentence(s["server"], service="dhcp6")
                if current_user.is_admin_or_above and caps6.config_transport == "api"
                else ""
            )
    single_server = len(extensions.KEA_SERVERS) == 1
    ha_mode = extensions.cfg.get("kea", "ha_mode", fallback="")

    # v4.4.17 — HA status view. Two things derived here rather than in
    # the template, both bugs/gaps found while building this:
    #
    # 1. "Active" server detection previously only ever checked
    #    role == 'primary' — meaning if the primary genuinely goes
    #    offline and the standby takes over (the entire point of HA),
    #    no server would ever show as active, since standby's role is
    #    never 'primary'. The correct rule depends on the reported
    #    state, not a blanket "always trust role":
    #      - load-balancing: both nodes serve simultaneously — both
    #        active, regardless of role.
    #      - hot-standby (both partners mutually healthy): only the
    #        primary actually serves traffic — standby is genuinely
    #        idle, ready but not active. (Tested this specific case
    #        directly before trusting it — an earlier draft of this
    #        fix marked BOTH nodes active whenever either reported
    #        hot-standby, which is wrong for the normal, healthy case.)
    #      - partner-down: THIS server is now serving solo, regardless
    #        of its configured role — this is the actual scenario the
    #        old role-only check got wrong.
    #
    # 2. "Healthy backup" vs "no backup" — hot-standby/load-balancing
    #    beside a partner that ANSWERS (Q284: the state alone does not
    #    say so, a survivor keeps it; `kea_ha.healthy`, below) mean a
    #    partner is genuinely ready to take over. Everything
    #    else (partner-down, terminated, waiting, syncing, or no
    #    ha_state at all because a server is offline) means the backup
    #    isn't confirmed working right now. This is a persistent,
    #    always-current status — complementary to the ha_failover
    #    alert (which only fires once, at the moment of a state
    #    transition, and says nothing about the current state to
    #    someone loading this page hours later).
    for s in statuses:
        state = s["ha_state"]
        role = s["server"].get("role", "")
        if state == "load-balancing":
            s["is_active"] = True
        elif state == "hot-standby":
            s["is_active"] = role == "primary"
        elif state == "partner-down":
            s["is_active"] = True
        else:
            s["is_active"] = False
    attention = _end_restart_notes(__changeset.attention(), statuses)
    waits = __rev.waiting_changes()  # (Q290, PZ) the same answer the Updates line and Health have
    history_allowed = current_user.all_subnets
    history_counts = {s["server"]["id"]: __rev.count(s["server"]["id"]) for s in statuses} if history_allowed else {}

    # v5.21.0 (Q16) — the HA console. status-get / config-get are only
    # worth the extra round trips on a genuine multi-server deployment;
    # a single-server install never has an HA hook to report.
    compare_rows = []
    dhcp4_maps: list = []
    dhcp6_maps: list = []
    if not single_server:
        for s in statuses:
            if s["up"]:
                s["ha_status"] = __ha.ha_status(s["server"])
                cfg_result = __kea.kea_command("config-get", server=s["server"])
                dhcp4_cfg = (
                    (cfg_result.get("arguments") or {}).get("Dhcp4", {}) if cfg_result.get("result") == 0 else {}
                )
                s["ha_config"] = __ha.ha_config(dhcp4_cfg)
                # (Q286, JK) kept out of the row the template gets: a Kea config holds passwords
                dhcp4_maps.append(dhcp4_cfg)
                # (Q282) kea-dhcp6's own status block, read only for a server whose kea-dhcp6 named an HA state a moment ago (`status-get` of service dhcp6)
                # (Q283, R3) and only for a server that is up: a server that does not answer is not asked, for a view waits ten seconds on every question
                s["ha6_status"] = __ha.ha_status(s["server"], "dhcp6") if s.get("ha6_member") else None
            else:
                s["ha_status"] = None
                s["ha_config"] = None
                s["ha6_status"] = None
            # (Q288, LT) the grouping question is asked of kea-dhcp6 too, of every server that answered the loop's last question a moment ago
            if (
                s["up"]
                and s.get("ha6_asked")
                and s.get("ha6_member") is not None
                and any(o.get("ha6_member") for o in statuses)
            ):
                dhcp6_maps.append(__ha.config_map(s["server"], "dhcp6"))
            # (Q283, F2) the page asks the one definition of what it has just read, so a badge is never green beside a partner that does not answer
            # (Q284, FI) a `status-get` nobody answered is not "the partner answers": `reading` then says what the alert loop last learned
            # (Q284, GC) and the sentence beside the badge says who is answered, from the server's own `scopes`
            if s["ha_state"] in __ha.PARTNER_ASKED_STATES:
                read = __ha.reading(s["server"], "dhcp4", s["ha_status"])
                s["ha_partner_unreachable"] = read["unreachable"]
                s["ha_answering"] = read["answering"] if read["unreachable"] else ""
                s["ha_partner_sentence"] = __ha.partner_sentence(read["answering"]) if read["unreachable"] else ""
            if s.get("ha6_state") in __ha.PARTNER_ASKED_STATES:
                read = __ha.reading(s["server"], "dhcp6", s["ha6_status"])
                if s["ha6_status"] is None:
                    # what the status row carries is the loop's own reading; `reading` adds who is answered
                    read = {**read, "unreachable": bool(s.get("ha6_partner_unreachable"))}
                s["ha6_partner_unreachable"] = read["unreachable"]
                s["ha6_answering"] = read["answering"] if read["unreachable"] else ""
                s["ha6_partner_sentence"] = __ha.partner_sentence(read["answering"]) if read["unreachable"] else ""
        if any(s["ha_status"] for s in statuses):
            compare_rows = __ha.compare_assigned(
                [s["server"] for s in statuses if s["up"]], subnet_filter=current_user.can_access_subnet
            )

    # (Q284, D15, D16) the two "no working backup" banners, after the status blocks are read. They were counted from the heartbeat's state alone, so a
    # survivor still in `hot-standby` beside a dead partner drew no banner until `partner-down`.
    # (Q285, HM) the question is the PAIR's (`kea_ha.pair_works`): a server in a steady state beside a partner that answers, or a passive-backup pair
    # whose every member names its state. `backup` is nobody's working backup: counted by name it kept the banner away from a pair whose only answering
    # server was dead.
    # (Q285, IN) and the banner's second sentence is about what IS: over a standby that answers nobody, "if the active server fails" has already happened.
    # (Q286, JJ) the question is asked of EVERY member: a standby that answers nobody beside a primary that answers is what a standby is (a cut HA link
    # said "no server answers clients" while the primary answered every one). And where nobody answers and no server said Kea will take over, say that.
    IF_IT_FAILS = "If the active {what} fails right now, there is nothing to fail over to."
    HAS_FAILED = "The active {what} is not answering, and no server answers clients until Kea takes over."
    NOBODY_ANSWERS = "No {what} that Jen can reach is answering clients."

    def _after(members, what):
        """`members` is `(may be answering, kind)` for every member: `kea_ha.member_answers` and `kea_ha.answering`."""
        members = list(members)
        if any(answers for answers, _kind in members):
            return IF_IT_FAILS.format(what=what)
        return (HAS_FAILED if __ha.NOBODY in {k for _a, k in members} else NOBODY_ANSWERS).format(what=what)

    def _said(state, unreachable):
        return state + (__ha.PARTNER_UNAVAILABLE_SUFFIX if unreachable and state in __ha.STEADY_STATES else "")

    ha_degraded = False
    ha_degraded_reason = ""
    if not single_server and ha_mode:
        any_healthy = __ha.pair_works((s["ha_state"], s.get("ha_partner_unreachable")) for s in statuses)
        any_offline = any(not s["up"] for s in statuses)
        if not any_healthy:
            ha_degraded = True
            if any_offline:
                ha_degraded_reason = "at least one configured server is unreachable"
            else:
                reported = {_said(s["ha_state"], s.get("ha_partner_unreachable")) for s in statuses if s["ha_state"]}
                ha_degraded_reason = (
                    f"reported state: {', '.join(sorted(reported))}"
                    if reported
                    else "no server has reported an HA state yet"
                )

    # (Q282) kea-dhcp6's own HA, shown and not operated: the banner for a kea-dhcp6 pair with no working backup (it needs no `ha_mode`, which is kea-dhcp4's
    # setting: a row says kea-dhcp6 is an HA member when its own heartbeat named a state)
    ha6_degraded = False
    ha6_degraded_reason = ""
    # (Q285, HM) every server is a member of the question except one whose kea-dhcp6 SAID it runs no HA hook (`ha6_member` False)
    if any(s.get("ha6_member") for s in statuses) and not __ha.pair_works(
        (s.get("ha6_state"), s.get("ha6_partner_unreachable")) for s in statuses if s.get("ha6_member") is not False
    ):
        ha6_degraded = True
        reported6 = {_said(s["ha6_state"], s.get("ha6_partner_unreachable")) for s in statuses if s.get("ha6_state")}
        ha6_degraded_reason = f"reported state: {', '.join(sorted(reported6))}"

    # (Q288, MU 8) with every kea-dhcp6 of a pair down nothing names a state and `ha6_degraded` has no member to speak of: the page said nothing of
    # kea-dhcp6 while Health did. Said from Jen's own record of the pair and the probes of the loop; asks no daemon
    ha6_gone: list = []
    if not single_server and __kea6.is_ipv6_enabled() and not any(s.get("ha6_member") for s in statuses):
        members = [s for s in statuses if s.get("ha6_member") is not False]
        if members and all(__kea6.cached_kea6_health(s["server"])["up"] is False for s in members):
            from jen.services import alerts

            recorded = alerts.ha6_members_recorded()
            ha6_gone = [s["server"]["name"] for s in members if s["server"].get("id") in recorded]

    # (Q286, JK) servers of more than one HA relationship, or a pair beside a server with other subnets, are read as one group: said, not supported
    ha_ungrouped = not single_server and (
        __ha.unsupported_grouping(dhcp4_maps) or __ha.unsupported_grouping(dhcp6_maps)
    )

    return render_template(
        "servers.html",
        ends_box=session.pop(__inv.ENDS_BOX, None),  # (Q291, E26) the box of a turn-on that was declined, shown once
        statuses=statuses,
        ha_ungrouped=ha_ungrouped,
        single_server=single_server,
        ha_mode=ha_mode,
        ha_degraded=ha_degraded,
        ha_degraded_reason=ha_degraded_reason,
        ha_degraded_after=_after(
            (
                (
                    __ha.member_answers(s["up"], s["ha_state"], s.get("ha_partner_unreachable"), s.get("ha_answering")),
                    s.get("ha_answering"),
                )
                for s in statuses
            ),
            "server",
        ),
        ha6_degraded_after=_after(
            (
                (
                    __ha.member_answers(
                        # kea-dhcp6 has no `up` of its own in the status row: the last probe of it says it (nothing is asked)
                        __kea6.cached_kea6_health(s["server"])["up"] is not False,
                        s.get("ha6_state"),
                        s.get("ha6_partner_unreachable"),
                        s.get("ha6_answering"),
                    ),
                    s.get("ha6_answering"),
                )
                for s in statuses
                if ha6_degraded and s.get("ha6_member") is not False
            ),
            "kea-dhcp6",
        ),
        ha6_degraded=ha6_degraded,
        ha6_degraded_reason=ha6_degraded_reason,
        ha6_gone=ha6_gone,
        ha6_shown=any(s.get("ha6_state") for s in statuses),
        subnet_map=current_user.filter_subnet_map(extensions.SUBNET_MAP),
        history_allowed=history_allowed,
        history_counts=history_counts,
        ha_actions=__ha.HA_ACTIONS,
        compare_rows=compare_rows,
        changeset_attention=attention,
        waiting_unread=__rev.waiting_sentences([w for w in waits if w["state"] == "unreadable"]),
        gone_servers=[str(w["server_id"]) for w in waits if w["state"] == "removed"],
        no_dhcp6_card=[
            str(w["server_id"]) for w in waits if w["service"] == "dhcp6" and w["state"] != "removed" and not w["card"]
        ],
        no_dhcp6_card_words=__rev.NO_DHCP6_CARD,
        superadmin_settles=__rev.A_SUPERADMIN_SETTLES,
        recovery_record_unreadable=current_user.role == "superadmin" and __changeset.note_state() == "malformed",
        # (Q283) {server id: {"dhcp4": row, "dhcp6": row}}: each daemon of a server has a session of its own
        investigation=__inv.by_server(),
        investigation_orphans=[{**e, "by_hand": __inv.by_hand(e)} for e in __inv.active() if e.get("removed")],
        investigation_damaged=[
            {**e, "by_hand": __inv.by_hand_damaged(e)}
            for e in __inv.active()
            if e.get("marker_invalid") and not e.get("removed")
        ],
        investigation_record=__inv.record_banner(),
        # fixup 4 (F1/F3/F5): an entry whose config file is restored and whose running Kea is at neither level, or that Jen has stopped trying to move, is
        # for a PERSON - with the Forget button, which looks before it lets go. (Q288, MF) A step that restarted nothing and proved nothing is a person's too
        investigation_hand=[
            {**e, "text": __inv.hand_text(e)}
            for e in __inv.active()
            if (e.get("needs_hand") or e.get("not_restarted")) and not e.get("removed") and not e.get("marker_invalid")
        ],
        packet_health_sparklines={
            s["server"]["id"]: s["packet_health"]["sparkline"] for s in statuses if s["packet_health"]
        },
    )


@bp.route("/servers/changeset-attention/dismiss", methods=["POST"])
@login_required
@_admin_required
def dismiss_changeset_attention():
    """v5.65.1 (Q90) - clear the "a change was rolled back / a rollback failed" banner."""
    note = __changeset.attention()
    if (
        not __changeset.dismiss_rollback_notes()
    ):  # Q187: an unproved recovery is acknowledged by a superadmin (below), not dismissed with the rollback notes
        flash(_RECORD_NOT_UPDATED, "error")
        return redirect(url_for("servers.servers"))
    if note:
        incidents = [i for i in note["incidents"] if i.get("kind") != __changeset.ATTENTION_KIND]
        if incidents:
            __user.audit(
                "DISMISS_CHANGESET_NOTICE",
                ", ".join(sorted({i.get("status", "") for i in incidents})),
                "; ".join(i.get("summary", "") for i in incidents)[:500],
            )
    return redirect(url_for("servers.servers"))


@bp.route("/servers/recovery-incident/acknowledge", methods=["POST"])
@login_required
@_superadmin_required
def acknowledge_recovery_incident():
    """v5.69.0-beta.18 (Q187, AC3) - a superadmin acknowledges an unproved direct-socket recovery (a restore the route could not prove: the daemon may still carry the failed change). The
    note also goes away by itself when a later operation on that server and service probes the endpoint and gets its answer. Nothing is sent to the Kea host."""
    server_id = request.form.get("server_id", "").strip() or None
    service = request.form.get("service", "").strip() or None
    category = request.form.get("category", "").strip() or None
    if category is not None and category not in __changeset.ATTENTION_CATEGORIES:
        flash("Unknown incident category.", "error")
        return redirect(url_for("servers.servers"))
    if category == "rotation-pending":
        # Q202 (AR7): a `rotation-pending` note is Jen's own bookkeeping of what a rotation owes; acknowledging it would drop the obligation (the `tls-superseded` fact for that daemon would never be written)
        flash(
            "A rotation note is Jen's own bookkeeping - it cannot be acknowledged. The next Rotate, or Forget stale records, finishes it from Jen's files.",
            "info",
        )
        return redirect(url_for("servers.servers"))
    if service is not None and service not in ("dhcp4", "dhcp6", "d2"):
        flash("Unknown Kea service.", "error")  # (Q188, AD9) validated before the audit row, like the category
        return redirect(url_for("servers.servers"))
    # Q189 (second pass, finding 2): acknowledging a note that says Jen does not know (or doubts) which certificate a host holds must not make the live copy the host's pair again - the fact
    # goes to a FILE first; when Jen cannot write it the acknowledgment is refused (the directory has to be fixed, which is the point of the note)
    from jen.services import kea_tls as __tls

    try:
        wanted = [
            i
            for i in __changeset.recovery_incidents(strict=True)
            if i.get("category") in ("remote-unknown", "tls-not-restored", "tls-local-stale")
            and (server_id is None or str(i.get("server_id")) == str(server_id))
            and (service is None or i.get("service") == service)
            and (category is None or i.get("category") == category)
        ]
    except ValueError:
        wanted = []
    for incident in wanted:
        if __tls.is_stale(incident.get("server_id"), incident.get("service")):
            continue  # the file layer already says which pair it is
        try:
            __tls.mark_unknown(incident.get("server_id"), incident.get("service"))
        except OSError:
            flash(
                "Not acknowledged: Jen's SSL folder is not writable, so it cannot remember that it does not know which certificate the host holds. Fix the folder's permissions, then acknowledge.",
                "error",
            )
            return redirect(url_for("servers.servers"))
    cleared = __changeset.acknowledge_recovery(server_id, service, category)
    if cleared is None:
        flash(
            "The acknowledgment could not be saved - the incident is still shown. " + _RECORD_NOT_UPDATED,
            "error",
        )
    elif cleared == 0:
        flash("Already cleared - nothing matched (another request or a verified recovery got there first).", "info")
    else:
        __user.audit(
            "ACKNOWLEDGE_RECOVERY_INCIDENT",
            service or "all",
            f"server={server_id or 'all'} category={category or 'all'} cleared={cleared}",
        )
        flash("Acknowledged. The daemon was not touched: check it before relying on it.", "success")
    return redirect(url_for("servers.servers"))


@bp.route("/servers/recovery-record/set-aside", methods=["POST"])
@login_required
@_superadmin_required
def set_aside_recovery_note():
    """Q189 (AE3) - the stored recovery note is text Jen cannot read as a note. Every writer refuses it (it is never written over), Health says 'unknown', and this is the way out: a superadmin
    sets it aside - the raw value is copied to a settings row of its own, the note is cleared, and the audit row carries the length and that key, never the text. Nothing is sent to a Kea host."""
    status, key, length = __changeset.set_aside_unreadable_note()
    if status == "done":
        __user.audit("CLEAR_RECOVERY_RECORD", "changeset_attention", f"length={length} set_aside_key={key}")
        flash(
            f"The unreadable recovery record was set aside (kept in the setting {key}) and cleared. Anything it held is gone from Servers and Health: check each daemon you changed recently.",
            "success",
        )
    elif status == "not-needed":
        flash("The recovery record reads fine now; nothing was set aside.", "info")
    elif status == "changed":
        flash(
            f"The recovery record changed while it was being set aside, so nothing was cleared (the earlier text is kept in the setting {key}). Look at Servers again.",
            "warning",
        )
    else:
        flash("The recovery record could not be set aside - it was left as it was. " + _RECORD_NOT_UPDATED, "error")
    return redirect(url_for("servers.servers"))


_RECORD_NOT_UPDATED = (
    "The recovery record could not be updated; Health shows it as unknown. The reason is in the Jen log."
)


@bp.route("/servers/<int:server_id>/investigation-logging/<action>", methods=["POST"])
@login_required
@_admin_required
def investigation_logging(server_id, action):
    """v5.68.0-beta.3 (Q138) - turn investigation logging (the kea-dhcp4 logger at DEBUG 55) on for 5, 15 or 60 minutes on ONE server,
    or off now. The Kea host puts it back by itself when the time is up (Q165). Needs an admin with access to every subnet - the same rule as Trace and
    config history: the log this turns on spans every client. Never reachable by API key or `--unattended`: this is a session POST."""
    back = request.form.get("back")
    mac = (request.form.get("mac") or "").strip().lower()[:17]
    # (Q284, T7) the DHCPv6 client the Trace page was showing (its field's own text: DUIDs or IPv6 addresses); it goes back to that page as it came, and
    # the page reads it as it reads anything typed there
    duid = (request.form.get("duid") or "").strip()[:600]
    server = _find_server(server_id)
    # (Q283, D9) the daemon: exactly `dhcp4` or `dhcp6`, kea-dhcp4 when the form names none (every form made before kea-dhcp6 had a session)
    service = request.form.get("service", "dhcp4")
    if service not in ("dhcp4", "dhcp6"):
        abort(400)
    daemon = {} if service == "dhcp4" else {"service": service}

    def done():
        if back == "trace" and server:
            return redirect(
                url_for("trace.trace_page", mac=mac, server=server["id"], **({"duid": duid} if duid else {}))
            )
        return redirect(url_for("servers.servers"))

    if action not in ("on", "off"):
        abort(404)
    if action == "on" and not __inv.enabled():
        # v5.68.0-beta.30 (Q167): opt-in. Only TURNING ON is gated - turning off, the sweep, forget and Health are never
        flash(
            "Investigation logging is not switched on (early access in 5.68, off by default). A superadmin turns it on under Settings → Kea.",
            "error",
        )
        return done()
    if not current_user.all_subnets:
        flash("Investigation logging needs access to all subnets: the log it turns on names every client.", "error")
        return done()
    if not server or not server.get("ssh_host"):
        flash("Investigation logging needs a Kea server with SSH configured.", "error")
        return done()
    try:
        if action == "on":
            try:
                minutes = int(request.form.get("minutes", ""))
            except ValueError:
                minutes = 0
            # (Q291, E26) the box "Kea runs these and its file does not hold them": a superadmin's to tick, and read from nobody else
            consent = request.form.get(__api.ENDS_FIELD, "").strip() if _is_superadmin() else ""
            if consent:
                daemon["consent"] = consent
            session.pop(__inv.ENDS_BOX, None)
            result = __inv.turn_on(server, minutes, actor=current_user.username, **daemon)
            if result.get("box") and _is_superadmin():
                session[__inv.ENDS_BOX] = {
                    **result["box"],
                    "server": str(server["id"]),
                    "service": service,
                    "minutes": minutes,
                }
        else:
            result = __inv.turn_off(server, actor=current_user.username, **daemon)
    except Exception as e:
        logger.error(f"investigation logging {action} on {server.get('name')} failed: {e}")
        flash("Could not change the log level - check server logs for details.", "error")
        return done()
    # (Q285, IN) a line that says "the daemon" says which one: the flash can stand under a banner about the other daemon of the host
    whose = (
        f"{server['name']} ({'kea-dhcp4' if service == 'dhcp4' else 'kea-dhcp6'}): "
        if result.get("left_stopped")
        else ""
    )
    for line in result["lines"]:
        flash(whose + line, "success" if result["ok"] else "error")
    if result["ok"] and action == "on":
        flash(
            f"Investigation logging is on for {server['name']}{'' if service == 'dhcp4' else ' (kea-dhcp6)'} until {result['until']}; the Kea host puts the log level back by itself.",
            "success",
        )
    return done()


@bp.route("/servers/investigation-logging/acknowledge-damaged", methods=["POST"])
@login_required
@_admin_required
def investigation_logging_acknowledge_damaged():
    """v5.68.0-beta.26 (Q161, item 2) - the explicit decision. Jen's record of investigation logging is unreadable and its rebuild could not examine every
    Kea server (none has SSH, or one was unreachable); an admin with access to every subnet who has checked each Kea's kea-dhcp4 logger by hand says so, and
    the record is replaced by an empty one (the old value is kept, the decision is audited)."""
    if not current_user.all_subnets:
        flash("Only an admin with access to all subnets can do this.", "error")
    elif __inv.acknowledge_damaged(current_user.username, all_subnets=current_user.all_subnets):
        flash(
            "Done. Jen's record of investigation logging was replaced by an empty one; the old value is kept in the settings table.",
            "success",
        )
    else:
        flash(
            "Nothing to acknowledge: the record is readable, or the rebuild has not recorded a server it could not examine.",
            "error",
        )
    return redirect(url_for("servers.servers"))


@bp.route("/servers/investigation-logging/forget/<int:server_id>", methods=["POST"])
@login_required
@_admin_required
def investigation_logging_forget(server_id):
    """v5.68.0-beta.9 (Q144) - an admin who restored a removed server's Kea by hand tells Jen to stop failing its Health row. Only an entry
    marked removed, or one whose marker is damaged and whose config no longer carries it (v5.68.0-beta.14, Q149), can be forgotten; a
    server Jen can reach with a readable marker is put back with the Turn it off button."""
    service = request.form.get("service", "dhcp4")  # (Q283) the daemon whose entry is forgotten, as in the route above
    if service not in ("dhcp4", "dhcp6"):
        abort(400)
    if not current_user.all_subnets:
        flash("Only an admin with access to all subnets can do this.", "error")
    elif __inv.forget(server_id, actor=current_user.username, **({} if service == "dhcp4" else {"service": service})):
        flash("Forgotten. Jen no longer expects investigation logging to be on there.", "success")
    else:
        flash(
            "Nothing to forget for that server: Kea is still running investigation DEBUG, or its config still carries the marker, or Jen has not "
            "been able to look.",
            "error",
        )
    return redirect(url_for("servers.servers"))


@bp.route("/servers/restart/<int:server_id>", methods=["POST"])
@login_required
@_admin_required
def restart_kea_server(server_id):
    # (Q286, KY) the daemon the form names: kea-dhcp4 unless it says kea-dhcp6 (which needs IPv6 on in Jen)
    service = request.form.get("service", "dhcp4")
    if service not in ("dhcp4", "dhcp6") or (service == "dhcp6" and not __kea6.is_ipv6_enabled()):
        flash("That daemon cannot be restarted from here.", "error")
        return redirect(url_for("servers.servers"))
    what = "Kea" if service == "dhcp4" else "kea-dhcp6"
    server = next((s for s in extensions.KEA_SERVERS if s["id"] == server_id), None)
    if not server:
        flash("Server not found.", "error")
        return redirect(url_for("servers.servers"))
    if not server["ssh_host"]:
        flash("SSH not configured for this server.", "error")
        return redirect(url_for("servers.servers"))
    try:
        # v5.11.0 — via jen.services.kea_host (helper op `service`, or the
        # legacy dual-name systemctl). Both unit names are tried inside it.
        res = __host.service_action(server, service, "restart")
        if res.get("waited"):
            flash(__host.waited_sentence(server["name"], f"kea-{service}", res["waited"]), "warning")
        if res["ok"]:
            flash(f"{what} restarted on {server['name']}.", "success")
            __changeset.resolve_attention(server_id, service, categories=("config-restart-failed",))
            __user.audit("RESTART_KEA", server["name"], f"Remote restart via jen-kea-helper ({service})")
        else:
            flash(f"Restart failed on {server['name']}: {res['detail']}", "error")
    except Exception as e:
        logger.error(f"SSH error restarting Kea on {server['name']}: {e}")
        flash(f"Could not reach {server['name']} — check server logs for details.", "error")
    return redirect(url_for("servers.servers"))


# ── HA console (v5.21.0 — Q16) ────────────────────────────────────────────
#
# Every HA command Jen can send is in kea_ha.HA_ACTIONS — nothing outside
# that allowlist ever reaches kea_command(). "heartbeat" is a read-only
# state check (admin); everything else changes HA state (superadmin).


def _ha_role_denied(role: str) -> bool:
    if role == "superadmin":
        return not _is_superadmin()
    return not _is_admin_or_above()


@bp.route("/servers/ha/<int:server_id>/<action>", methods=["POST"])
@login_required
def ha_action(server_id, action):
    spec = __ha.HA_ACTIONS.get(action)
    if not spec:
        abort(404)
    if _ha_role_denied(spec["role"]):
        # (Q249) the sentence the decorators answer with: who is needed, and the fixed part of the address that refused
        message = _refusal_sentence("Superadmin" if spec["role"] == "superadmin" else "Admin")
        return render_template("error.html", code=403, message=message), 403

    server = _find_server(server_id)
    if not server:
        flash("Server not found.", "error")
        return redirect(url_for("servers.servers"))

    args = {}
    if action == "sync":
        cfg_result = __kea.kea_command("config-get", server=server)
        dhcp4_cfg = (cfg_result.get("arguments") or {}).get("Dhcp4", {}) if cfg_result.get("result") == 0 else {}
        ha_cfg = __ha.ha_config(dhcp4_cfg)
        partner = __ha.partner_name(ha_cfg) if ha_cfg else None
        if not partner:
            flash(f"Could not determine {server['name']}'s HA partner from its config — not syncing.", "error")
            return redirect(url_for("servers.servers"))
        args = {"server-name": partner, "max-period": 60}
    elif action == "scopes":
        scopes = request.form.getlist("scopes")
        if not scopes:
            flash("Select at least one scope to serve.", "error")
            return redirect(url_for("servers.servers"))
        args = {"scopes": scopes}

    result = __kea.kea_command(spec["command"], "dhcp4", args, server=server)
    text = result.get("text") or ("Done." if result.get("result") == 0 else "Failed.")
    level = "success" if result.get("result") == 0 else "error"
    flash(f"{server['name']}: {text}", level)
    __user.audit("ha_" + action, server["name"], text)
    return redirect(url_for("servers.servers"))


# ── Planned maintenance (v5.38.0 — Q37) ────────────────────────────────────
#
# A guided page around the HA maintenance commands, using no new Kea
# command: pick the server to TAKE DOWN (A); Jen resolves its partner B
# from both servers' own HA configs, runs the relevant Health checks as
# a preflight, sends `ha-maintenance-start` to B (the server that keeps
# serving — see kea_ha.HA_ACTIONS), polls both until Kea reports the
# handover, and then waits for A to come back. State lives in the
# session (nothing new in the DB); every transition is audited on both
# server names. The page polls a partial every 5 s — no auto-advance
# past "do your work": the operator clicks Back.

_MAINT_KEY = "ha_maint"


def _maint_state():
    return session.get(_MAINT_KEY)


def _maint_save(state):
    session[_MAINT_KEY] = state
    session.modified = True


def _maint_clear():
    session.pop(_MAINT_KEY, None)


def _maint_servers(state):
    """(down, up) server dicts for a stored state, or (None, None) when
    either has been removed from Settings → Kea since."""
    if not state:
        return None, None
    return _find_server(state.get("down")), _find_server(state.get("up"))


def _ha_configs_for_all():
    out = {}
    for s in extensions.KEA_SERVERS:
        r = __kea.kea_command("config-get", server=s)
        dhcp4 = (r.get("arguments") or {}).get("Dhcp4", {}) if r.get("result") == 0 else None
        out[s["id"]] = __ha.ha_config(dhcp4) if dhcp4 is not None else None
    return out


def _ha6_in_play() -> bool:
    """(Q282) Is a kea-dhcp6 HA state shown on /servers right now: IPv6 is on and the alert loop has recorded an HA state for the kea-dhcp6 of a configured
    server. It reads Jen's own record and asks no daemon, so the maintenance page (which polls) adds no request to Kea for it."""
    from jen.services import alerts as __alerts

    return __alerts.ha6_members_seen()


def _maint_status(server, service="dhcp4"):
    try:
        if service != "dhcp4":
            return __ha.ha_status(server, service)
        return __ha.ha_status(server)
    except Exception as e:
        logger.warning(f"ha maintenance: status of {server.get('name')}: {e}")
        return None


def _maint_audit(step, state, detail=""):
    __user.audit(f"ha_maintenance_{step}", f"{state.get('down_name')} / {state.get('up_name')}", detail)


def _maint_view(state):
    """Everything the status partial needs; advances the stored step when
    the stepper says so."""
    down, up = _maint_servers(state)
    if down is None or up is None:
        return None
    view = __maint.next_step(state, _maint_status(down), _maint_status(up))
    if view["advance"]:
        state["step"] = view["advance"]
        state["step_at"] = datetime.now(timezone.utc).isoformat()
        _maint_save(state)
        _maint_audit(view["advance"], state, view["message"])
        view["step"] = state["step"]
    view["down"] = down
    view["up"] = up
    view["state"] = state
    view["step_index"] = __maint.STEPS.index(state["step"])
    return view


@bp.route("/servers/ha/maintenance")
@login_required
@_superadmin_required
@_recent_auth_required(10)
def ha_maintenance():
    state = _maint_state()
    if state:
        view = _maint_view(state)
        if view is None:
            _maint_clear()
            flash("A server in the running maintenance flow is no longer configured — starting over.", "error")
            return redirect(url_for("servers.ha_maintenance"))
        return render_template(
            "ha_maintenance.html",
            state=state,
            view=view,
            steps=__maint.STEPS,
            servers=None,
            ha6_note=_ha6_in_play(),
        )
    try:
        preselect = int(request.args.get("down", "0") or 0)
    except ValueError:
        preselect = 0
    return render_template(
        "ha_maintenance.html",
        state=None,
        view=None,
        steps=__maint.STEPS,
        servers=list(extensions.KEA_SERVERS),
        preselect=preselect,
        ha_mode=extensions.cfg.get("kea", "ha_mode", fallback=""),
        ha6_note=_ha6_in_play(),
    )


@bp.route("/servers/ha/maintenance/begin", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(10)
def ha_maintenance_begin():
    try:
        down_id = int(request.form.get("down", ""))
    except ValueError:
        flash("Pick the server to take down.", "error")
        return redirect(url_for("servers.ha_maintenance"))
    down = _find_server(down_id)
    if down is None:
        flash("Server not found.", "error")
        return redirect(url_for("servers.ha_maintenance"))
    configs = _ha_configs_for_all()
    up, reason = __maint.resolve_partner(down, extensions.KEA_SERVERS, configs)
    if up is None:
        flash(reason, "error")
        return redirect(url_for("servers.ha_maintenance"))

    from jen.services import health as _health

    checks = _health.run_checks({"subnet_filter": lambda _sid: True})
    wanted = {c.id: c for c in checks if c.id in __maint.PREFLIGHT_CHECK_IDS}
    preflight = [
        {"id": cid, "title": wanted[cid].title, "status": wanted[cid].status, "detail": wanted[cid].detail[:160]}
        for cid in __maint.PREFLIGHT_CHECK_IDS
        if cid in wanted
    ]
    state = {
        "down": down["id"],
        "up": up["id"],
        "down_name": down["name"],
        "up_name": up["name"],
        "step": "preflight",
        "step_at": datetime.now(timezone.utc).isoformat(),
        "leases_shared": __maint.leases_shared(configs.get(down["id"])),
        "preflight": preflight,
        "preflight_ok": not any(p["status"] == "fail" for p in preflight),
    }
    _maint_save(state)
    _maint_audit("preflight", state, "; ".join(f"{p['id']}={p['status']}" for p in preflight))
    return redirect(url_for("servers.ha_maintenance"))


@bp.route("/servers/ha/maintenance/status")
@login_required
@_superadmin_required
def ha_maintenance_status():
    state = _maint_state()
    view = _maint_view(state) if state else None
    if request.args.get("partial") == "1":
        if view is None:
            return render_template("_ha_maintenance_status.html", view=None)
        return render_template("_ha_maintenance_status.html", view=view)
    if view is None:
        return jsonify({"active": False})
    return jsonify(
        {
            "active": True,
            "step": view["step"],
            "down": {"id": view["down"]["id"], "name": view["down"]["name"], "state": view["down_state"]},
            "up": {"id": view["up"]["id"], "name": view["up"]["name"], "state": view["up_state"]},
            "can_cancel": view["can_cancel"],
            "timed_out": view["timed_out"],
            "message": view["message"],
        }
    )


def _maint_send(server, action):
    spec = __ha.HA_ACTIONS[action]
    result = __kea.kea_command(spec["command"], "dhcp4", {}, server=server)
    ok = result.get("result") == 0
    text = result.get("text") or ("Done." if ok else "Failed.")
    return ok, text


@bp.route("/servers/ha/maintenance/handover", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(10)
def ha_maintenance_handover():
    state = _maint_state()
    down, up = _maint_servers(state)
    if not state or state.get("step") != "preflight" or up is None:
        flash("Start the maintenance flow first.", "error")
        return redirect(url_for("servers.ha_maintenance"))
    if not state.get("preflight_ok"):
        flash("A preflight check failed — fix it (or start over) before handing over.", "error")
        return redirect(url_for("servers.ha_maintenance"))
    # ha-maintenance-start goes to the server that KEEPS serving: B.
    ok, text = _maint_send(up, "maintenance-start")
    _maint_audit("handover", state, f"ha-maintenance-start → {up['name']}: {text}")
    if not ok:
        flash(f"{up['name']} refused ha-maintenance-start: {text}", "error")
        return redirect(url_for("servers.ha_maintenance"))
    state["step"] = "handover"
    state["step_at"] = datetime.now(timezone.utc).isoformat()
    _maint_save(state)
    flash(f"{up['name']} is taking over; waiting for {down['name']} to enter in-maintenance.", "success")
    return redirect(url_for("servers.ha_maintenance"))


@bp.route("/servers/ha/maintenance/cancel", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(10)
def ha_maintenance_cancel():
    state = _maint_state()
    down, up = _maint_servers(state)
    if not state or up is None:
        flash("No maintenance flow is running.", "error")
        return redirect(url_for("servers.ha_maintenance"))
    ok, text = _maint_send(up, "maintenance-cancel")
    _maint_audit("cancel", state, f"ha-maintenance-cancel → {up['name']}: {text}")
    if not ok:
        flash(f"{up['name']} refused ha-maintenance-cancel: {text}", "error")
        return redirect(url_for("servers.ha_maintenance"))
    _maint_clear()
    flash(f"Handover canceled — {down['name']} and {up['name']} return to their previous states.", "success")
    return redirect(url_for("servers.servers"))


@bp.route("/servers/ha/maintenance/back", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(10)
def ha_maintenance_back():
    state = _maint_state()
    if not state or state.get("step") != "work":
        flash("Nothing to bring back yet.", "error")
        return redirect(url_for("servers.ha_maintenance"))
    state["step"] = "back"
    state["step_at"] = datetime.now(timezone.utc).isoformat()
    _maint_save(state)
    _maint_audit("back", state)
    return redirect(url_for("servers.ha_maintenance"))


@bp.route("/servers/ha/maintenance/finish", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(10)
def ha_maintenance_finish():
    state = _maint_state()
    if state:
        _maint_audit("finish", state, f"ended at step {state.get('step')}")
    _maint_clear()
    return redirect(url_for("servers.servers"))


@bp.route("/servers/ha/<int:server_id>/status.json")
@login_required
@_admin_required
def ha_status_json(server_id):
    server = _find_server(server_id)
    if server is None:
        return jsonify({"error": "not found"}), 404
    # (Q282) `?service=dhcp6` reads kea-dhcp6's own HA status (admin, as the kea-dhcp4 one is); it is a 404 while IPv6 is off, and for any other value
    service = request.args.get("service", "dhcp4")
    if service not in ("dhcp4", "dhcp6") or (service == "dhcp6" and not __kea6.is_ipv6_enabled()):
        abort(404)
    status = _maint_status(server, service)
    if status is None:
        return jsonify({"reachable": False, "id": server_id, "name": server["name"]})
    return jsonify({"reachable": True, "id": server_id, "name": server["name"], **status})


# ── Config history (v5.16.0 — Q11) ─────────────────────────────────────────
#
# Every config Jen writes to a Kea host is recorded in kea_config_revisions
# (jen/services/config_revisions.py). These pages show that history and let a
# superadmin restore a prior revision. The full config for a server is
# visible here — including subnets a restricted admin can't otherwise see —
# so all three pages require unrestricted subnet access, not just admin.


def _history_gate(server_id):
    """(server, None) when the caller may view this server's history, or
    (None, redirect) when they may not."""
    server = _find_server(server_id)
    if not server:
        flash("Server not found.", "error")
        return None, redirect(url_for("servers.servers"))
    if not current_user.all_subnets:
        flash("Config history needs access to all subnets.", "error")
        return None, redirect(url_for("servers.servers"))
    return server, None


def _get_revision_or_flash(server_id, rev_id):
    """(rev, None) or (None, redirect). v5.20.0 — a revision's config is
    encrypted at rest; SecretDecryptError (the wrong /etc/jen/mfa_key for
    this row, typically after restoring a DB from a different install)
    is Jen's own text, so it becomes a flash here instead of a 500."""
    try:
        rev = __rev.get(rev_id)
    except SecretDecryptError as exc:
        flash(str(exc), "error")
        return None, redirect(url_for("servers.config_history", server_id=server_id))
    if not _revision_is_here(rev, server_id):
        flash("Revision not found.", "error")
        return None, redirect(url_for("servers.config_history", server_id=server_id))
    return rev, None


@bp.route("/servers/<int:server_id>/config-history")
@login_required
@_admin_required
def config_history(server_id):
    server, deny = _history_gate(server_id)
    if deny:
        return deny
    service = _history_service(request.args.get("service", "dhcp4"))
    revisions = __rev.list_revisions(server_id, service, limit=200)
    return render_template(
        "config_history.html",
        server=server,
        service=service,
        revisions=revisions,
        hash_words=__rev.HASH_KIND_WORDS,  # (Q228, F4) which kind of hash a row shows
        ended_prefix=__rev.ENDED_BY_SWITCH,  # (Q290, PC) a row ended on purpose is not one that could not be read
        superseded_prefix=__rev.SUPERSEDED,  # (Q290, QP) nor is one a restore was placed over
        ipv6_enabled=__kea6.is_ipv6_enabled(),
    )


@bp.route("/servers/<int:server_id>/config-history/<int:rev_id>")
@login_required
@_admin_required
def config_history_detail(server_id, rev_id):
    server, deny = _history_gate(server_id)
    if deny:
        return deny
    rev, deny = _get_revision_or_flash(server_id, rev_id)
    if deny:
        return deny
    service = rev["service"]
    rows = []
    is_latest = False
    unreported = ""  # (Q290, QO) what a revision taken from Kea's API cannot hold the bytes of
    # (Q291) where a revision of a FILE holds a character Jen before 7.4.4 may have read otherwise than Kea
    misread = ""
    try:
        prev = __rev.previous(rev_id, server_id, service)
        # v5.20.0 (15E) — the diff shows MASKED bodies on both sides;
        # secrets never appear in an admin-visible diff, only via the
        # step-up-gated raw download below.
        prev_masked = __rev.canonical(__authoring.redact_secrets(json.loads(prev["config"]))) if prev else ""
        rev_masked = __rev.canonical(__authoring.redact_secrets(json.loads(rev["config"])))
        if rev["hash_kind"] == "kea":
            unreported = __keep.named(json.loads(rev["config"]), service)
        else:
            misread = __readiness.place_of_a_character(json.loads(rev["config"]), 0x7F)
        rows = _diff_rows(
            __rev.diff(
                prev_masked,
                rev_masked,
                a_label=f"#{prev['id']}" if prev else "(nothing before this)",
                b_label=f"#{rev_id}",
            )
        )
        latest = __rev.latest(server_id, service)
        is_latest = bool(latest and latest["id"] == rev_id)
    except SecretDecryptError as exc:
        flash(str(exc), "error")
    return render_template(
        "config_history_detail.html",
        server=server,
        rev=rev,
        hash_words=__rev.HASH_KIND_WORDS,  # (Q228, F4) the second page that prints a revision's hash
        rows=rows,
        is_latest=is_latest,
        can_restore=current_user.is_superadmin and __changeset._transport(server, rev["service"]) != "off",
        can_download_raw=current_user.is_superadmin,
        ended_prefix=__rev.ENDED_BY_SWITCH,  # (Q290, PC)
        superseded_prefix=__rev.SUPERSEDED,  # (Q290, QP)
        # (Q290, QA 3) what the question says about a restart
        restore_over_api=__changeset._transport(server, service) == "api",
        unreported=unreported,
        misread=misread,
    )


@bp.route("/servers/<int:server_id>/config-history/<int:rev_id>/download")
@login_required
@_admin_required
def config_history_download(server_id, rev_id):
    """Masked download — secrets replaced with "********", same as the
    diff view. See config_history_download_raw for the real body."""
    server, deny = _history_gate(server_id)
    if deny:
        return deny
    try:
        rev = __rev.get(rev_id)
    except SecretDecryptError as exc:
        flash(str(exc), "error")
        return redirect(url_for("servers.config_history", server_id=server_id))
    if not _revision_is_here(rev, server_id):
        abort(404)
    masked = __rev.canonical(__authoring.redact_secrets(json.loads(rev["config"])))
    return Response(
        masked,
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="config-{rev["service"]}-rev{rev_id}.json"'},
    )


@bp.route("/servers/<int:server_id>/config-history/<int:rev_id>/download-raw")
@login_required
@_superadmin_required
@_recent_auth_required(minutes=10)
def config_history_download_raw(server_id, rev_id):
    """Unmasked download — the real secrets, for a superadmin who has
    authenticated recently (Q6's step-up pattern). Every download is
    audited."""
    server, deny = _history_gate(server_id)
    if deny:
        return deny
    try:
        rev = __rev.get(rev_id)
    except SecretDecryptError as exc:
        flash(str(exc), "error")
        return redirect(url_for("servers.config_history", server_id=server_id))
    if not _revision_is_here(rev, server_id):
        abort(404)
    __user.audit("DOWNLOAD_KEA_CONFIG_RAW", server["name"], f"service={rev['service']} revision={rev_id}")
    return Response(
        rev["config"],
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="config-{rev["service"]}-rev{rev_id}-unmasked.json"'},
    )


def _restore_over_api(server, server_id, rev_id, service, cfg, back, jens_own=False):
    """Q212 (BB7 a): a revision put back into a daemon over its own API - `config-test`, then `kea_api_config.apply` with the LIVE digest read in THIS request (never a stored row's: after a failed
    undo no row was recorded and the stored baseline is not what the daemon runs), no restart. A revision from before "Set up direct socket" (or one naming other TLS material) is refused by the module's
    API-only guard with the file-path sentence. The change lock is held, as for every change."""
    name = server["name"]
    try:
        with __changeset.change_lock():
            errors, notes = [], []
            live_cfg, live_hash = __api.read(server, service, errors=errors, capture=False, notes=notes)
            if live_cfg is None:
                flash(
                    f"Restore aborted - {name} did not answer over its API ({errors[0] if errors else 'no answer'}).",
                    "error",
                )
                return back
            tested = __host.test_via_transport(server, service, cfg)
            if not tested["ok"]:
                flash(
                    f"Restore aborted — {name} rejected revision #{rev_id}: {tested.get('detail') or 'unknown error'}",
                    "error",
                )
                return back
            res = __api.apply(
                server,
                service,
                cfg,
                live_hash,
                f"restore of #{rev_id}",
                source="restore",
                before_cfg=live_cfg,
                jens_own=jens_own,
            )
    except __changeset.ChangeBusy:
        flash(__changeset.BUSY_SENTENCE[:1].upper() + __changeset.BUSY_SENTENCE[1:] + ".", "error")
        return back
    except __rev.RevisionStoreUnreadable:  # (Q219 BI2 c, AD9) a store that cannot be asked is a sentence, never a 500
        flash(__api.unreadable_sentence(server) + ".", "error")
        return back
    if res.get("code") == "conflict":
        flash(
            f"The configuration on {name} changed while this restore was being made - it was NOT applied. Reload and try again.",
            "error",
        )
        return back
    if not res.get("ok"):
        detail = res.get("detail") or "unknown error"
        if detail.startswith("live in the daemon on "):
            flash(
                detail[:1].upper() + detail[1:] + ".", "warning"
            )  # (Q219 BI2 d, AD18) the change stood: it is live and its file waits - never "failed"
        else:
            flash(f"Restore failed on {name}: {detail}", "error")
        if res.get("needs_hands"):
            stored = __changeset.record_attention(
                server_id,
                service,
                f"restore of revision #{rev_id}",
                "config-api-unverified",
                server_name=name,
                # (Q288, MD 2) nothing of this restore reached the file: a settlement that finds the daemon without it ends the notice
                file_untouched=bool(res.get("file_untouched") or res.get("sent") is False),
            )
            if not stored:
                flash("Jen could not record that the daemon is unproved; check it on the host.", "warning")
        return back
    __changeset.resolve_attention(server_id, service, categories=("config-api-unverified", "config-restart-failed"))
    __changeset.settled(
        server, service, None
    )  # (Q286, KU) a restore over the API puts the daemon where it was asked: the unproved change is over
    flash(
        f"Restored revision #{rev_id} to {name} over the API; no restart was needed (the daemon runs digest {str(res.get('sha256') or '')[:12]}).",
        "success",
    )
    if res.get("left_out"):  # (Q289, D6) the revision holds an option Kea did not report when it was stored
        flash(f"{name}: {res['left_out']}.", "warning")
    if res.get("note"):  # (Q291, B1-5) what the write could not do after the restore stood
        flash(f"{name}: {res['note']}.", "warning")
    __user.audit("RESTORE_KEA_CONFIG", name, f"service={service} revision={rev_id} transport=api")
    return back


def _restore_answer_lost(server, server_id, rev_id, service, cfg, before_cfg, expect, tls_paths) -> bool:
    """(Q288, MQ; the pass on Q286) The answer to a restore's write over SSH was lost: the file is read back with the change set's own question (`kea_changeset._file_state`), never assumed.
    True when the file holds the revision, so the restore goes on to its restart. Otherwise it says what Jen read, and a file it cannot speak for leaves a notice on Servers and in Health."""
    name = server["name"]
    target = __changeset.Target(server, name, before_cfg, expect, after_cfg=cfg, tls_paths=tls_paths)
    state, sha = __changeset._file_state(target, service)
    if state in ("new", "both"):
        flash(f"The answer to the write on {name} was lost, and its file holds revision #{rev_id}.", "warning")
        raw = sha if sha and not sha.startswith("canonical:") else None
        __host._record_revision_after_apply(server, service, cfg, raw, f"restore of #{rev_id}", "restore")
        return True
    if state == "old":
        flash(
            f"Restore failed on {name}: the answer to the write was lost, and its file was read back unchanged.",
            "error",
        )
        return False
    line = f"NOT KNOWN for {name}: the answer to the write of revision #{rev_id} was lost and " + (
        "its file, as read afterward, is neither that revision nor what it had before. "
        if state == "neither"
        else "its file could not be read back, so it may carry that revision. "
    )
    line += "Check that file on the host before Kea restarts there."
    flash(line, "error")
    result = __changeset.ChangeSetResult(
        "rollback_failed", "error", [("error", line)], needs_hands=[name], needs_hands_ids=[server_id]
    )
    result.file_unknown = [name]
    if not __changeset.record_outcome(result, service, f"restore of revision #{rev_id}"):
        flash("Jen could not record that the file is not known; check it on the host.", "warning")
    return False


@bp.route("/servers/<int:server_id>/config-history/<int:rev_id>/restore", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(
    minutes=10
)  # Q203 AS2: the unmasked download of the same revision asks for it; the write of that revision into the daemon's file asks no less
def config_history_restore(server_id, rev_id):
    server, deny = _history_gate(server_id)
    if deny:
        return deny
    rev, deny = _get_revision_or_flash(server_id, rev_id)
    if deny:
        return deny
    service = rev["service"]
    back = redirect(url_for("servers.config_history", server_id=server_id, service=service))

    transport = __changeset._transport(server, service)
    if __api.server_is_read_only(server):
        flash(f"{server['name']} is Read-only: pick File over SSH or Live API on its Write mode card first.", "error")
        return back
    if transport == "off":
        flash("SSH is not configured for this server.", "error")
        return back
    try:
        cfg = json.loads(rev["config"])
    except ValueError:
        flash("This revision's stored config is not valid JSON — cannot restore.", "error")
        return back
    if transport == "api":
        return _restore_over_api(
            server, server_id, rev_id, service, cfg, back, jens_own=rev.get("source") not in __api.NOT_JENS
        )

    # (Q219 BI2 e, AD-Q2) the file branch takes the change lock as the api branch does: a restore never runs beside a change, a switch or an import
    try:
        with __changeset.change_lock():
            # (Q290, PW) a revision of kind `kea` is Kea's `config-get` answer, which says "" for the bytes of some values whether it has none or does not report them: the file as it stands
            # keeps those it has (`unreported_keep`). A `raw` revision is a file's own content and is written exactly. Before the test, so the document tested is the document written
            losses, kept_from, kept_sha = [], None, None
            if rev.get("hash_kind") == "kea":
                errors: list = []
                kept_from, kept_sha = __host.read_config_versioned(server, service, errors=errors, capture=False)
                # (no error and nothing read: the file is not there, or is empty, so it has no bytes to keep)
                if kept_from is None and errors:
                    flash(
                        f"Restore aborted - Jen could not read the configuration file on {server['name']} ({errors[0].rstrip('.')}). This revision was taken from Kea's API, which does "
                        "not report the bytes of some values, so Jen writes it only with that file in front of it. Nothing was written.",
                        "error",
                    )
                    return back
                cfg, losses = __keep.keep(cfg, kept_from, service)
            kept_words = __options.lost_words(losses)
            kept_note = (
                f" The bytes of {kept_words} were kept as the file had them: this revision was taken from Kea's API, which does not report them."
                if losses
                else ""
            )
            # Q203 AS2: the material-before-reference preflight every other writer of a control socket runs - a revision that names Jen's certificate files is refused while they are absent,
            # and not restarted into a config the daemon cannot load.
            tls_paths = __authoring.referenced_tls_paths(cfg, __tls.remote_tls_paths(service))
            test = __host.test_via_transport(server, service, cfg, tls_paths=tls_paths)
            if not test["ok"]:
                flash(
                    f"Restore aborted — {server['name']} rejected revision #{rev_id}: {test.get('detail') or 'unknown error'}",
                    "error",
                )
                return back

            try:
                latest = __rev.latest(server_id, service)
            except SecretDecryptError as exc:
                flash(str(exc), "error")
                return back
            # v5.20.0 — a "raw" latest sha is directly comparable to what a
            # helper v2 apply-config will re-hash; a "canonical"/"legacy" one is
            # NOT (it hashes a different thing entirely, so comparing it would
            # either always mismatch or coincidentally "match" nothing real).
            # With no raw baseline to check against yet, read the LIVE sha right
            # before the write instead of skipping the guard outright — the same
            # short-window pattern the add/delete routes already use.
            if latest and latest.get("hash_kind") == "raw":
                # (Q288, MQ) the file is this revision's, or the write is refused as a conflict: what it had, for a lost answer
                expect, before_cfg = latest["sha256"], json.loads(latest["config"])
            else:
                before_cfg, expect = __host.read_config_versioned(server, service)
            conflict = (
                f"The Kea config on {server['name']} changed since this page loaded — restore was NOT applied. "
                "Reload and try again."
            )
            # (Q290, PW) the kept values are the file's as it was read above: the write is over that file or it is not made. (A host whose helper no longer answers a raw digest answers a
            # sentinel, which is not comparable with a recorded one: `apply_config` judges that itself)
            if kept_sha and expect != kept_sha and not str(kept_sha).startswith("canonical:"):
                flash(conflict, "error")
                return back
            # (Q288, MQ) a raised write is a result, as in a change set: the file is asked what it holds
            res = __changeset._safe(
                __host.apply_config,
                server,
                service,
                cfg,
                expect_sha256=expect,
                summary=f"restore of #{rev_id}",
                source="restore",
                tls_paths=tls_paths,
            )
            if res.get("raised"):
                landed = _restore_answer_lost(server, server_id, rev_id, service, cfg, before_cfg, expect, tls_paths)
                if not landed:
                    return back
                res = {"ok": True}
            if res.get("code") == "conflict":
                flash(conflict, "error")
                return back
            if not res.get("ok"):
                flash(f"Restore failed on {server['name']}: {res.get('detail') or 'unknown error'}", "error")
                return back

            restart = __host.service_action(server, service, "restart")
            if restart.get("waited"):
                flash(__host.waited_sentence(server["name"], f"kea-{service}", restart["waited"]), "warning")
            if restart["ok"]:
                flash(f"Restored revision #{rev_id} to {server['name']} and restarted Kea.{kept_note}", "success")
                # Q203 AS2: a restart that worked ends an earlier restore's unproved restart of THIS daemon
                __changeset.resolve_attention(server_id, service, categories=("config-restart-failed",))
            else:
                # Q203 AS2: the revision is on the host and the daemon did not start on it - it may be stopped, or still running what it had. That is a durable fact (the Servers banner and Health's
                # row read it from Jen's own note), not a flash that is gone with the next page; the next restart that works, or a superadmin's acknowledgment, ends it.
                stored = __changeset.record_attention(
                    server_id,
                    service,
                    f"restore of revision #{rev_id}",
                    "config-restart-failed",
                    server_name=server.get("name", ""),
                )
                conf = __authoring.conf_path_for(server, service)
                flash(
                    f"Restored revision #{rev_id} to {server['name']} — restart Kea manually ({restart.get('detail') or ''})."
                    + (
                        f" If it does not start, run `sudo cp {conf}.jen_backup {conf}` on the Kea host, wait ten seconds and restart it again: that is the file as it was before this restore."
                        if before_cfg
                        else ""
                    )
                    + ("" if stored else " Jen could not record that the daemon is unproved; check it on the host.")
                    + kept_note,
                    "warning",
                )
            __user.audit(
                "RESTORE_KEA_CONFIG",
                server["name"],
                f"service={service} revision={rev_id}" + (f"; kept the file's bytes of {kept_words}" if losses else ""),
            )
            return back
    except __changeset.ChangeBusy:
        flash(__changeset.BUSY_SENTENCE[:1].upper() + __changeset.BUSY_SENTENCE[1:] + ".", "error")
        return back

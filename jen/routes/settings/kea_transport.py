"""
jen/routes/settings/kea_transport.py
────────────────────────────────────
Q212 - the per-server card's five routes: how a change reaches a Kea server (the probe, the switch, the helper's grant and its inverse, and the operator's "I have fixed it"). Thin: parse the
request, call `kea_api_config` / `kea_transport_switch` / `kea_host`, flash, audit. Every one is a SUPERADMIN's: it changes who may write a root-owned file or which path a configuration
takes to a daemon. The switch, the two helper ops and "I have fixed it" also ask for a recent confirmation of the password.

Q249 - and the Kea logging card's one route (`save_kea_logging`): where a server's kea-dhcp4 writes its log. It asks for the recent confirmation too.
"""

import logging

from flask import abort, flash, jsonify, redirect, request, url_for
from flask_login import current_user, login_required

import jen.models.user as __user
import jen.services.capabilities as __caps
import jen.services.forms as __forms
import jen.services.kea as __kea
import jen.services.kea6 as __kea6
import jen.services.kea_api_config as __api
import jen.services.kea_changeset as __cs
import jen.services.kea_host as __host
import jen.services.kea_log_trace as __klt
import jen.services.kea_settings_names as __names
import jen.services.kea_transport_switch as __switch
import jen.services.text as __text
import jen.services.write_mode as __write_mode
from jen import extensions
from jen.routes.settings import bp
from jen.services.access import recent_auth_required as _recent_auth_required
from jen.services.access import superadmin_required as _superadmin_required

logger = logging.getLogger(__name__)

SWITCH_CONSENTS = (
    __api.CONSENTS
)  # (Q222, AG10) the one list; `tests/test_kea_consent.py` holds it equal to the card's texts


def _server(server_id):
    return next((s for s in extensions.KEA_SERVERS if s.get("id") == server_id), None)


def _back():
    return redirect(url_for("settings.settings_kea"))


def _gone():
    flash("That server is not configured.", "error")
    return _back()


def _daemon() -> str:
    """(Q282, T5) The daemon a Write mode action is about: the form's `service`, `dhcp4` when it carries none. `dhcp6` is a 404 while IPv6 is off (nothing is asked of any daemon), and so is a value that is neither."""
    service = (request.form.get("service") or "dhcp4").strip()
    if service == "dhcp4":
        return "dhcp4"
    if service != "dhcp6" or not __kea6.is_ipv6_enabled():
        abort(404)
    return "dhcp6"


def _no_dhcp6_address(server) -> str:
    """The refusal sentence of an action on kea-dhcp6 of a server that has no address for it, else ""."""
    if __api.dhcp6_address(server):
        return ""
    return f"{server.get('name') or 'The server'} has no kea-dhcp6 address (set one under {__names.no_dhcp6_address_where(__kea.is_first_server(server))}); nothing was changed."


def _replace() -> str:
    """(Q289, D7) The box that lets a settlement leave out a value Kea does not report: its value names the options the card showed, and a yes for those is a yes for no more."""
    return request.form.get(__api.REPLACE_FIELD, "").strip()


def _audited(service: str, detail: str) -> str:
    """(Q282, T5) An audit detail names the daemon when it is kea-dhcp6; kea-dhcp4's rows are what they always were."""
    return detail if service == "dhcp4" else f"{detail} kea-dhcp6"


#: (Q290, PI) the most one audit detail holds before it is continued in another row
AUDIT_DETAIL_LIMIT = 500
CONTINUED = "(continued) "


def _audit_all(action: str, name: str, service: str, detail: str) -> None:
    """(Q290, PI) Write `detail` whole: what is longer than one row is continued in further rows of the same action, each starting `(continued) `, cut between two places where it can be, so that
    every place a settlement left out is named."""
    limit = AUDIT_DETAIL_LIMIT - (0 if service == "dhcp4" else len(" kea-dhcp6"))
    prefix = ""
    while True:
        room = limit - len(prefix)
        if len(detail) <= room:
            __user.audit(action, name, _audited(service, prefix + detail))
            return
        part = detail[:room]
        cut = max(part.rfind(", "), part.rfind("; "))
        if cut <= 0:
            cut = part.rfind(" ")
        part = part[: cut + 1] if cut > 0 else part
        __user.audit(action, name, _audited(service, prefix + part.rstrip()))
        detail, prefix = detail[len(part) :].lstrip(), CONTINUED


@bp.route("/settings/infrastructure/probe-kea-config/<int:server_id>", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(minutes=10, fetch=True)
def probe_kea_config(server_id):
    """The readiness check of the Write mode card (`kea_api_config.probe`): what an operator reads before switching to Live API, stored for the capability, the card and the gate. A consent
    is not given here (Q217 BG2: the switch POST is the consent act, for the facts whose time the form carries). It is not only a read (Q222, AG9): it reaches the Kea host, stores the result
    the gate answers from and clears a remembered `config-write` refusal on the helper's evidence - so it carries the step-up its four siblings carry and leaves an audit row. JSON, for `jenFetch`."""
    service = _daemon()
    server = _server(server_id)
    if server is None:
        return jsonify({"ok": False, "error": "That server is not configured."}), 404
    refused = _no_dhcp6_address(server) if service == "dhcp6" else ""
    if refused:
        return jsonify({"ok": False, "error": refused}), 400
    facts = __api.probe(server, service)
    __caps.invalidate(server_id)
    __user.audit(
        "KEA_READINESS_CHECKED",
        f"server:{server_id}",
        _audited(
            service,
            f"{server.get('name') or server_id}: readiness check; daemon over the API: {'yes' if facts.get('config_api') else 'no'}; file is the daemon's: {facts.get('agree')}",
        ),
    )
    return jsonify({"ok": True, "probe": facts, "transport": __api.declared_transport(server, service)})


@bp.route("/settings/infrastructure/kea-transport/<int:server_id>", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(minutes=10)
def switch_kea_transport(server_id):
    """The write mode of one server: `api | file | off` (BB8; Live API, File over SSH, Read-only on the card). THIS POST is the consent act (Q217 BG2, CFG-003): the named consents arrive as fields, are
    given for the facts whose time the form carries (`probe_at`), and need the recent confirmation this route already asks for; `kea_transport_switch` applies `consent_gap`'s table."""
    service = _daemon()
    server = _server(server_id)
    if server is None:
        return _gone()
    if service == "dhcp6" and _no_dhcp6_address(server):
        flash(_no_dhcp6_address(server), "error")
        return _back()
    target = request.form.get("transport", "").strip()
    consents = {name for name in SWITCH_CONSENTS if request.form.get(name) == __write_mode.CONSENT_VALUE}
    if target == "api" or consents:
        # (Q218 BH3 c, AC18) a consent is given for the facts whose time the form carries, whatever the target: the one the card showed is the one that was read, or nothing is changed
        stored = __api.stored_probe(server_id, **__api._for(service)) or {}
        if not stored:
            # (Q219 BI3 c, AD7) a tick with nothing stored has no facts to be given for: the sentence names the way out
            flash(
                f"{server.get('name') or 'The server'}{'' if service == 'dhcp4' else ' (kea-dhcp6)'}: run the readiness check first (press {__write_mode.CHECK_BUTTON} under {__write_mode.CHECK_ROW} on the card), then tick what you accept; nothing was changed.",
                "error",
            )
            return _back()
        if request.form.get("probe_at", "") != str(stored.get("at") or ""):
            flash(
                f"{server.get('name') or 'The server'}{'' if service == 'dhcp4' else ' (kea-dhcp6)'}: the readiness check was refreshed since you read it - read the card again and accept what it shows; nothing was changed.",
                "error",
            )
            return _back()
    # (Q284, S4) the switch reads the server again inside the change lock: whoever held the lock may have changed it
    result = __switch.switch(
        server,
        target,
        consents=consents,
        actor=current_user.username,
        lookup=lambda: _server(server_id),
        replace=_replace(),
        **__api._for(service),
    )
    flash(result["line"], result["level"])
    if result.get("settled_lines"):
        # (Q290, PU) what the switch sent or ended on its way is on the record whether or not the switch came about
        _audit_all(
            "KEA_PENDING_CHANGE_SETTLED",
            server.get("name") or str(server_id),
            service,
            f"by the switch to {__write_mode.mode_word(target)}, "
            + "; ".join(result["settled_lines"])
            + ("" if result["ok"] else "; the switch was refused"),
        )
        __caps.invalidate(server_id)
    if result["ok"] and not result.get("unchanged"):
        __user.audit(
            "KEA_TRANSPORT_SWITCHED",
            server.get("name") or str(server_id),
            _audited(
                service,
                f"write mode {__write_mode.mode_word(result.get('from'))} -> {__write_mode.mode_word(result.get('to'))}; consents: {', '.join(result.get('consents') or []) or 'none'}"
                + (f"; ignored: {', '.join(result['ignored'])}" if result.get("ignored") else "")
                + ("; refusal cleared" if result.get("refusal_cleared") else "")
                + (f"; settled {result['left_out']}" if result.get("left_out") else "")
                + ("; the file was kept as it is" if result.get("kept") else "")
                + ("; ended the unfinished change: discard_file_edit" if result.get("dropped") else "")
                + (f"; baseline revision #{result['revision']}" if result.get("revision") else ""),
            ),
        )
        __caps.invalidate(server_id)
    return _back()


@bp.route("/settings/infrastructure/settle-pending-change/<int:server_id>", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(minutes=10)
def settle_pending_change(server_id):
    """Settle a change Jen's own process left half-done (Q216 AA19): a read only SAYS what it would be settled as; the settlement - a `config-set` of the configuration the daemon shows, then
    `config-write` and the record on Kea's answer - is made here and by the Plan of the next change, both under the change lock. Audited, with what was done.

    (Q284, S4; the pass on Q283, FK 4) The server is looked up AGAIN inside the change lock, and the settlement judges that one: whoever held the lock may have made the server Read-only, switched
    its write mode or changed its address, and a settlement judged on the settings read before the wait sent a `config-set` to a server just made Read-only."""
    service = _daemon()
    server = _server(server_id)
    if server is None:
        return _gone()
    if service == "dhcp6" and _no_dhcp6_address(server):
        flash(_no_dhcp6_address(server), "error")
        return _back()
    name = server.get("name") or str(server_id)
    # (Q221, AE11) the box beside the button: the operator's word, on this act, that the file's edit is discarded (it is kept in Config history) and the change is kept
    discard = request.form.get("discard_file_edit") == __write_mode.CONSENT_VALUE
    replace = _replace()
    try:
        with __cs.change_lock():
            server = _server(server_id)
            if server is None:
                return _gone()
            if service == "dhcp6" and _no_dhcp6_address(server):
                flash(_no_dhcp6_address(server), "error")
                return _back()
            name = server.get("name") or str(server_id)
            lines, settled = __api.settle_pending(server, service, discard=discard, replace=replace)
    except __cs.ChangeBusy:
        flash(__cs.BUSY_SENTENCE, "error")
        return _back()
    _audit_all(
        "KEA_PENDING_CHANGE_SETTLED",
        name,
        service,
        ("discard_file_edit ticked; " if discard else "")
        + (f"{__api.REPLACE_FIELD} ticked; " if replace else "")
        + "; ".join(lines),
    )
    __caps.invalidate(server_id)
    flash(
        f"{name}: {' '.join(lines)}", "success" if settled else "warning"
    )  # (Q217 AB13) by what happened, not by the words in the lines
    return _back()


def _grant(server_id, op, verb, action):
    service = _daemon()
    server = _server(server_id)
    if server is None:
        return _gone()
    if not server.get("ssh_host"):
        flash(
            f"{server.get('name') or 'This server'} has no SSH host: the file's owner and mode are changed on the host (Settings → Kea → SSH).",
            "error",
        )
        return _back()
    if service == "dhcp6" and _no_dhcp6_address(server):
        flash(_no_dhcp6_address(server), "error")
        return _back()
    result = op(server, service)
    if not result["ok"]:
        flash(f"{server.get('name') or 'The server'}: {result.get('detail') or 'the helper refused'}", "error")
        return _back()
    if result.get("changed") is False:
        flash(f"{server.get('name') or 'The server'}: {result.get('detail') or 'nothing to change'}", "success")
        __user.audit(  # (Q216 AA24) a press of the button is on the record whether or not it changed anything
            action,
            server.get("name") or str(server_id),
            _audited(service, f"no change: {result.get('detail') or 'already as asked'}"),
        )
        return _back()
    after = result.get("after") or {}
    flash(
        f"{server.get('name') or 'The server'}: {verb} (the file is now {after.get('mode')}, group {after.get('gid')}); run the readiness check to read it back.",
        "success",
    )
    __user.audit(
        action,
        server.get("name") or str(server_id),
        _audited(service, f"{(result.get('before') or {}).get('mode')} -> {after.get('mode')}"),
    )
    return _back()


@bp.route("/settings/infrastructure/allow-config-write/<int:server_id>", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(minutes=10)
def allow_config_write(server_id):
    """Make the daemon's `-c` FILE writable by the account its unit runs as (its group, 0660; never the directory, never an `o` bit)."""
    return _grant(server_id, __host.allow_config_write, "the daemon may write its file", "KEA_CONFIG_WRITE_ALLOWED")


@bp.route("/settings/infrastructure/deny-config-write/<int:server_id>", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(minutes=10)
def deny_config_write(server_id):
    """The way back: 0640, the group kept (the daemon can read its file, not write it)."""
    return _grant(
        server_id, __host.deny_config_write, "the daemon may no longer write its file", "KEA_CONFIG_WRITE_DENIED"
    )


@bp.route("/settings/infrastructure/config-write-fixed/<int:server_id>", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(minutes=10)
def config_write_fixed(server_id):
    """ "I have fixed it": clears a remembered refusal for a server with no SSH, where no probe can prove the permission. Nothing proves it - the audit row says who said so."""
    service = _daemon()
    server = _server(server_id)
    if server is None:
        return _gone()
    if service == "dhcp6" and _no_dhcp6_address(server):
        flash(_no_dhcp6_address(server), "error")
        return _back()
    stored = __api.stored_probe(server_id, **__api._for(service)) or {}
    if not stored.get("refused"):
        flash(f"{server.get('name') or 'The server'} has no remembered refusal.", "info")
        return _back()
    if (
        server.get("ssh_host") and isinstance(stored.get("write"), dict) and "may_write" in stored["write"]
    ):  # (row 11) a helper that did not answer is not a proof
        # (Q216 AA9) the host can PROVE the permission: a claim is for a server where nothing can
        flash(
            f"{server.get('name') or 'The server'}: run the readiness check instead - the host can prove whether the daemon may write its file.",
            "error",
        )
        return _back()
    __api.clear_refusal(server_id, **__api._for(service))
    __user.audit(
        "KEA_CONFIG_WRITE_FIXED_CLAIM",
        server.get("name") or str(server_id),
        _audited(service, "the operator said the daemon's write permission was fixed; nothing proved it"),
    )
    __caps.invalidate(server_id)
    flash(
        f"{server.get('name') or 'The server'}: the refusal is cleared on your word; the next change will find out.",
        "success",
    )
    return _back()


# ── the Kea logging card (Q249) ───────────────────────────────────────────────────────────────────────────────────────

_MB = 1024 * 1024


def _back_to_logging():
    return redirect(url_for("settings.settings_kea") + "#kea-logging")


@bp.route("/settings/infrastructure/kea-logging/<int:server_id>", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(minutes=10)
def save_kea_logging(server_id):
    """Where ONE server's kea-dhcp4 writes its log: the journal, a file Jen can read, or both (Settings → Kea → Kea logging). Thin: the fields are read and judged here so an
    error lands under its field; everything that touches a Kea - the refusals, the change, the proof and the put-back - is `kea_log_trace.change_log_output` (INV-017)."""
    server = _server(server_id)
    if server is None:
        return _gone()
    name = server.get("name") or str(server_id)
    choice = request.form.get("output", "").strip()
    path = request.form.get("log_file", "").strip()
    size, kept = request.form.get("rotate_mb", "").strip(), request.form.get("old_files", "").strip()
    maxsize = maxver = 0
    if choice in ("file", "both"):
        refused = False
        if not (__klt.LOG_OUTPUT_PATH.fullmatch(path) and __klt.host_log_path(path)):
            __forms.flash_field(
                f"log_file_{server_id}",
                "The file must be a .log file directly in /var/log/kea, for example /var/log/kea/kea-dhcp4.log.",
            )
            refused = True
        low, high = __klt.LOG_OUTPUT_MB
        if not (__text.is_whole(size) and low <= int(size) <= high):
            __forms.flash_field(f"rotate_mb_{server_id}", f"Rotate at (MB) is a whole number from {low} to {high}.")
            refused = True
        low, high = __klt.LOG_OUTPUT_KEPT
        if not (__text.is_whole(kept) and low <= int(kept) <= high):
            __forms.flash_field(f"old_files_{server_id}", f"Old files kept is a whole number from {low} to {high}.")
            refused = True
        if refused:
            return _back_to_logging()
        maxsize, maxver = int(size) * _MB, int(kept)
    result = __klt.change_log_output(server, choice, path, maxsize, maxver)
    for line in result["lines"]:
        flash(line, result["level"])
    if result["ok"]:
        __user.audit("KEA_LOG_OUTPUT", name, f"{name}: {result['old']} -> {result['new']}{result.get('note', '')}")
    elif result["code"] == "put-back":
        # (Q250) Kea ran the new output for the seconds of the proof, and config history holds both revisions: the audit log says so too
        __user.audit(
            "KEA_LOG_OUTPUT",
            name,
            f"{name}: {result['old']} -> {result['new']} was accepted by Kea and not proven; "
            "the previous logging was already in place, so nothing was put back"
            if result.get("already")
            else f"{name}: {result['old']} -> {result['new']} was accepted by Kea, not proven, and put back",
        )
    elif result["code"] == "put-back-failed":
        __user.audit(
            "KEA_LOG_OUTPUT",
            name,
            f"{name}: {result['old']} -> {result['now']} (the change was not proven and could not be put back)",
        )
    elif result["code"] == "change-failed":
        # (Q251) the change set failed part way and could not undo itself: its own CONFIG_ROLLBACK_FAILED row says so, and this row says what the logging is now
        __user.audit(
            "KEA_LOG_OUTPUT",
            name,
            f"{name}: {result['old']} -> {result['now']} (the change failed part way, was not proven and could not be undone)",
        )
    if result["code"] not in ("bad-choice", "nochange", "busy", "no-write-path"):
        __caps.invalidate(server_id)
    return _back()  # the top of the page, where the message is; a field error goes back to the card, where the field is

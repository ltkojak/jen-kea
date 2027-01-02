"""
jen/services/kea_transport_switch.py
────────────────────────────────────
Q212 (BB8) - the switch of a server's configuration transport, in both directions, as a short transaction with preconditions, a baseline and a result line. There is no data to convert: the
configuration lives in the daemon on either transport and the revision store keeps every kind. `api | file | off`, six transitions:

    file -> api, off -> api   the probe passed and is fresh (it is run HERE, now), no include, the file and the daemon agree (or a named consent to discard the file's edit), the daemon may write its
                              file, the operator has been told that comments and key order go, an endpoint with no authentication has its own confirmation; then ONE `config-write` makes the file the
                              daemon's configuration in Kea's own form, `config-get` is recorded as a `kea`-kind baseline (`source="switch"`) and the setting is written.
    api -> file, off -> file  SSH and the helper are there and the file and the daemon AGREE (a `config-write` is sent first, best effort, to make them so: a daemon never granted the write must still be
                              able to leave `api`); a `raw` baseline is recorded from the file and the setting is written.
    * -> off                  the setting and nothing else: the daemon keeps serving and Jen stops writing.

The switch takes the same lock a change takes (`kea_changeset.change_lock`), so a set past its Plan completes on the transport it planned with and the next set sees the new one.

(Q282, T5) Each daemon has its own switch: `switch(server, target, service="dhcp6")` is the same transaction for kea-dhcp6 - its own readiness check and consents (a record of its own, `kea_api_config.probe_key`), its own
`config-write`, baseline and rendering row - and writes `config_transport6 = api` (switching back removes the key: kea-dhcp6's file mode is the absence of it). kea-dhcp6 has no Read-only of its own: the server's
Read-only, which is set on the server's kea-dhcp4 block, covers both daemons, and a switch of kea-dhcp6 on a Read-only server says so and changes nothing.
"""

from __future__ import annotations

import logging

from jen.services import config_revisions as _rev
from jen.services import kea_api_config as _api
from jen.services import kea_changeset as _cs
from jen.services import kea_host as _host
from jen.services import write_mode as _words

logger = logging.getLogger(__name__)

PROBE_FRESH_SECONDS = 300
SERVICES = ("dhcp4", "dhcp6")  # the daemons a server's write mode is chosen for
KEY6 = "config_transport6"


def section_for(server: dict) -> str:
    """The config section a server's settings live in: `[kea]` for the primary, `[kea_server_N]` for the rest."""
    return "kea" if server.get("id") == 1 else f"kea_server_{server.get('id')}"


def _label(name: str, service: str) -> str:
    """The name a line of the switch calls the thing it switched: the server for kea-dhcp4, `<server> (kea-dhcp6)` for kea-dhcp6."""
    return name if service == "dhcp4" else f"{name} (kea-dhcp6)"


def _refuse(text: str, **extra) -> dict:
    return {"ok": False, "level": "error", "line": text, **extra}


def _done(text: str, **extra) -> dict:
    return {"ok": True, "level": "success", "line": text, **extra}


def _short(digest) -> str:
    return str(digest or "unknown")[:12]


def _write_guard(server: dict, name: str, live: dict | None, service: str = "dhcp4") -> str:
    """A refusal sentence when a `config-write` of what the daemon runs must not be sent now, else "" (Q216 AA10/AA16): the switch's two `config-write` calls ask the same two questions every other
    writer of this server's file asks first - INV-005 (a write that would erase the investigation marker) and the host's restore window (BB9 d)."""
    from jen.services import investigation_logging as _inv

    refusal = _host.guard_kea_write(server, live or {}, service)
    if refusal:
        return f"{name}: {refusal}; nothing was changed"
    window = (
        _inv.restore_window(server) if service == "dhcp4" else _inv.restore_window_for(server, service)
    )  # (Q283) each daemon has a session, and a window, of its own
    if window:
        return f"{name}: {window}; nothing was changed"
    return ""


def _consents_cover(server: dict, consents: set, service: str = "dhcp4") -> tuple[dict, dict | None]:
    """(Q284, S5) The readiness check, run NOW for the server as it is, and THE one definition of "the operator's consents cover the facts" (Q216 AA1, shared with `probe(consent=True)` and the gate)
    asked of this request's consents: `(facts, None)` when they do, `(facts, refusal)` when they do not. Nothing is sent that changes a daemon: the check reads (`config-get`, `config-test`)."""
    name = _label(server.get("name") or f"Server {server.get('id')}", service)
    facts = _api.probe(server, service)  # the facts, now: the stored result a switch relies on is fresh by construction
    gap, needs = _api.consent_gap(name, facts, consents, has_ssh=bool(server.get("ssh_host")))
    return facts, (_refuse(gap, **({"needs": needs} if needs else {})) if gap else None)


def _to_api(
    server: dict, current: str, consents: set, actor: str, service: str = "dhcp4", *, facts: dict | None = None
) -> dict:
    """`facts` is the readiness result `switch` read in this request when nothing was settled since (one check a switch, as before); with none it is read here, and the consents are judged
    against it either way."""
    name = _label(server.get("name") or f"Server {server.get('id')}", service)
    sid = server.get("id")
    unreadable = _api.record_unreadable(server, service)
    if unreadable:
        return _refuse(f"{name}: {unreadable}; nothing was changed")
    has_ssh = bool(server.get("ssh_host"))
    if facts is None:
        facts, refusal = _consents_cover(server, consents, service)
        if refusal is not None:
            return refusal
    live, digest, why = _api._get(server, service)
    if live is None:
        return _refuse(f"{name}: the daemon did not answer before the write ({why}); nothing was switched")
    blocked = _write_guard(server, name, live, service)
    if blocked:
        return _refuse(blocked)
    # (Q218 BH1 a, d) the discard is a consent of THIS act for a fact the facts called for; the file must be one the daemon has loaded or Jen rendered (`file_proof`, Q219) or the discard says otherwise
    called_before = set(_api.consents_called_for(facts, has_ssh=has_ssh))
    discard = "discard_file_edit" in (set(consents) & called_before)
    discarded_at = None
    wrote_a_file = True
    nothing_to_discard = ""
    if current == "api":
        # a server already in Live API RECORDS a consent; it renders nothing, unless the file carries an edit and the operator said to discard it
        wrote_a_file = False
        if has_ssh and discard:
            proof = _api.file_proof(server, service)
            if proof["how"] == "none":
                wrote_a_file = True
                newest = _rev.latest(sid, service, exclude_kind="kea") if sid is not None else None
                discarded_at = (newest or {}).get("id")
            elif not proof["ok"]:
                # (Q225, AK6) a file that could not be read is not proved and not "nothing to discard": the switch is refused, as every write over such a file is (CFG-005)
                return _refuse(f"{name}: {proof.get('why') or 'the file could not be read'}; nothing was changed")
            else:
                # (Q224, AJ6) the box was ticked for a fact the stored result carried and the file no longer has (the daemon loaded it, or Jen rendered it since): nothing is discarded, the
                # consent is given for the facts as they ARE, and the line says so. (Q225, AK6) `NOTHING_TO_DISCARD` names every `how` a proof that is `ok` can carry; a test holds it total
                nothing_to_discard = "; nothing was discarded - the file is " + NOTHING_TO_DISCARD[proof["how"]]
                facts = _api.probe(server, service)
    discarded_an_edit = False
    if wrote_a_file:
        lost = _api.unreported_guard(
            service, live, live, server, over="file"
        )  # (Q288) `config-write` would put the daemon's "" over the file's bytes
        if lost:
            return _refuse(f"{name}: {lost.rstrip('.')}; nothing was switched")
        # (Q290, PN) BEFORE the write: the file is still the one the daemon started from, where it is, and after the write no file says what the daemon holds
        _api.note_the_start(server, service, live, digest)
        wrote = _api.write_file(server, service, discard=discard)
        discarded_an_edit = bool(
            wrote.get("discarded")
        )  # (Q226, AL28) in every direction, the write says whether it discarded
        if not wrote["ok"]:
            if (
                wrote.get("code") == "unloaded-edit"
            ):  # nothing was sent and Kea refused nothing: no refusal is remembered
                return _refuse(f"{name}: {wrote.get('detail')}; nothing was switched")
            _api.remember_refusal(server, wrote.get("detail", ""), **_api._for(service))
            return _refuse(
                f"{name}: the daemon refused to write its file ({wrote.get('detail') or 'no answer'}); nothing was switched"
            )
        cfg, digest, why = _api._get(server, service)
        if cfg is None:
            return _refuse(
                f"{name}: the daemon did not confirm its configuration after the write ({why}); nothing was switched"
            )
        revision = (
            _rev.record(
                sid,
                service,
                cfg,
                digest,
                f"transport switched {current} -> api by {actor}",
                hash_kind="kea",
                source="switch",
            )
            if sid is not None
            else None
        )
        rendering_recorded = _api.record_rendering_after_write(
            server, service, f"transport switched {current} -> api by {actor}{_api.RENDERED_WHOLE}"
        )  # (Q218 D8, Q219; Q289: the guard above asked the file) Jen's own rendering is not "changed outside Jen", and it is the file `file_proof`'s (R) accepts
        # (Q219 BI3 a, AD2) the act itself changed the facts: the file IS the daemon's rendering now. The consent is written over THESE facts, never over the ones read before the write
        facts = _api.probe(server, service)
    else:
        revision = None
        rendering_recorded = True
    # (Q223, AH6) a rendering row the store refused is the one fact that closes the gate this act opens (the re-probe finds a file written after the daemon's last load and no row to prove it by):
    # the switch says so in its own line instead of an unqualified success
    not_recorded = (
        "" if rendering_recorded or not has_ssh else f" ({_api.RENDERING_NOT_RECORDED.format(host=name)})"
    )  # (Q224, AJ7) a server with no SSH host has no file Jen can read: there is no rendering to record and nothing to say
    # the operator's consent is on record from this moment: the gate in `apply` reads it
    # (Q218 BH3 a, AC4) what is USED is what the facts the switch was given for called for - `consents_called_for` is the one table - never every name the form happened to send: a stray box is
    # dropped and named. (Q219 Decided 7) what is STORED is what the facts AFTER the act still call for: a consent the act used up (the discard) is never left on record to open the gate on a later edit
    used = sorted(set(consents) & called_before)
    ignored = sorted(set(consents) - called_before)
    recorded = sorted(set(used) & set(_api.consents_called_for(facts, has_ssh=has_ssh)))
    recorded = [
        c for c in recorded if c != "discard_file_edit"
    ]  # (Q219 E4) a discard the act made is USED, whatever the facts afterward say - it is never left on record to open the gate on a later edit; (Q224, AJ6) and a discard that found
    # nothing to discard is used up the same way: the facts it was given for are gone, and a consent stored over them would stop the gate refusing a LATER edit
    stored = _api.stored_probe(sid, **_api._for(service)) or facts
    stored["consented_at"] = _api._now_iso()
    stored["consents"] = recorded
    stored.pop("consent_refused", None)
    _api.store_probe(sid, stored, **_api._for(service))
    if current == "api":  # (Q218 BH1 d) a consent recorded in place says so, and says what it discarded
        line = f"{name}: consent recorded for Live API"
        if discarded_an_edit:
            line += (
                f", and the file's edit was discarded (Config history #{discarded_at})"
                if discarded_at
                else ", and the file's edit was discarded"
            )
        elif wrote_a_file:
            # (Q227, AM11) the sentence asks the write, as the result and the audit row do (AL28). The first proof found an edit and the write's own proof did not (the daemon loaded
            # the file between the two reads): the flash said "discarded" while the audit row's consents said none was
            line += NOTHING_LEFT_TO_DISCARD
        if not discarded_an_edit:
            used = [
                c for c in used if c != "discard_file_edit"
            ]  # (Q225, AK6) the audit row names a discard only when one was made
        return _done(
            line + nothing_to_discard, revision=revision, discarded=discarded_an_edit, consents=used, ignored=ignored
        )
    return _done(
        (
            f"{name}: switched to Live API; Kea rendered its file; revision #{revision} is the baseline"
            if revision
            else f"{name}: switched to Live API; Kea rendered its file"
        )
        + not_recorded,
        revision=revision,
        consents=[
            c for c in used if c != "discard_file_edit" or discarded_an_edit
        ],  # (Q226, AL28) `file -> api` and `off -> api` too
        ignored=ignored,
    )


#: (Q227, AM11) the write was sent for a discard and its own proof found no edit left
NOTHING_LEFT_TO_DISCARD = "; nothing was discarded - the file no longer carried an edit when the write was sent"

# (Q224, AJ6) what the file turned out to be when a discard found nothing to discard, by `file_proof`'s `how`
NOTHING_TO_DISCARD = {
    "loaded": "one the daemon has loaded",
    "rendering": "Jen's own rendering of what the daemon runs",
    "planned": "the file an unfinished change was planned over",
    "no-file": "not there: the server has no file Jen reads",  # (Q225, AK6) total over the `ok` answers of `file_proof`; unreachable here (the branch is under `has_ssh`), named anyway
}


def restart_words(service: str) -> str:
    """Where the restart is that makes a daemon run its file: Jen's button restarts kea-dhcp4; kea-dhcp6 has one only while Jen has a failed restart of it on record."""
    if service == "dhcp6":
        return "Kea can run something else than that file until its next restart: restart kea-dhcp6 on that host, or make a change in Jen, which restarts it"
    return "Kea can run something else than that file until its next restart: press Restart Kea for this server on the Servers page"


def _no_ssh(name: str) -> str:
    return f"{name}: File over SSH needs an SSH host (Settings → Kea → SSH); nothing was changed"


def _no_file(name: str) -> str:
    return f"{name}: the file on the host could not be read (is the helper installed? Settings → Kea → SSH); nothing was changed"


def _silent(name: str, why: str) -> str:
    return f"{name}: the daemon did not answer ({why}), so the file cannot be compared with it; nothing was changed"


def _differ(server: dict, name: str, current: str, service: str, digest, raw, proof: dict, lost: str) -> dict:
    """The refusal of a switch to File over SSH whose file and daemon differ and that was not told to discard the file's edit. (Q291, E26) Where only the running Kea has what differs, a restart
    of Kea is no way out: it ends that, or, where Kea only answers another value than the file has, changes nothing."""
    overwrite = (
        "take the file as it is (it holds a value Kea does not report over its API, so it is not overwritten)"
        if lost
        else "overwrite {it} with what the daemon runs"
    )
    # (Q222, AG7) the card renders the box only once a readiness result is stored; the sentence names a control the page offers in the state it is read in
    way_out = (
        f"tick '{_words.CONSENT_TEXTS['discard_file_edit']}' on the server's card to {overwrite.format(it='it')}"
        if _api.stored_probe(server.get("id"), **_api._for(service))
        else (
            f"press {_words.CHECK_BUTTON} under {_words.CHECK_ROW} on the server's card, select File over SSH and tick '{_words.CONSENT_TEXTS['discard_file_edit']}' to {overwrite.format(it='the file')}"
            if current == "api"
            # (Q223, AH5) the readiness check is a control of the Live API panel, which the card shows for the mode that is selected: a Read-only server's card opens on Read-only
            else f"select Live API on the server's card to show {_words.CHECK_ROW}, press {_words.CHECK_BUTTON}, select File over SSH again and tick '{_words.CONSENT_TEXTS['discard_file_edit']}' to {overwrite.format(it='the file')}"
        )
    )  # (Q223, AH4) the box is named by its label: the quoted name is the one the card prints
    ways = (
        f"{way_out}. A restart of Kea there ends what only the running Kea has"
        if proof.get("only_running")
        else f"restart Kea there, restore from Config history, or {way_out}"
    )
    return _refuse(
        f"{name}: the file and the daemon differ (the daemon {_short(digest)}, the file {_short(raw)}): {proof['why']}; they must agree before the file becomes the thing Jen edits - {ways}",
        needs="discard_file_edit",
        before_hash=digest,
        after_hash=raw,
    )


def _proof_for_the_file(server: dict, service: str, proof: dict, file_cfg: dict | None, live: dict | None) -> dict:
    """(Q291, E24) `proof`, or - where it holds and what the daemon runs is still not what the file says - a proof that does not. From this switch on the file is what Jen edits and restarts
    Kea on, so what another program set over Kea's API and never wrote would end at the first save with no word. A proof says what the FILE is (Jen's own last rendering, say), not that the
    daemon still runs it."""
    if not proof["ok"]:
        return proof
    places = _api.only_running(server, service, file_cfg, live)
    if not places:
        return proof
    why = f"Kea runs what its file does not hold: {_api._places_in_words(places)}"
    return dict(proof, ok=False, how="none", why=why, only_running=True)


def _would_refuse(
    server: dict, current: str, consents: set, service: str, target: str, effect: str, facts: dict | None
) -> dict | None:
    """(Q290, PU) What the switch would refuse once the waiting change is out of the way, asked BEFORE anything of it is sent or ended: the refusal, or None. `effect` is what the settlement
    would do (`kea_api_config.settlement_effect`), "ends" for a change ended with nothing sent. Only where the settlement leaves Kea's file as it is ("sends", "ends"): one that writes the file
    leaves nothing of these to refuse, and one that waits sends nothing."""
    if effect not in ("sends", "ends"):
        return None
    name = _label(server.get("name") or f"Server {server.get('id')}", service)
    has_ssh = bool(server.get("ssh_host"))
    if target == "file":
        if not has_ssh:
            return _refuse(_no_ssh(name))
        file_cfg, raw = _host.read_config_versioned(server, service, capture=False)
        if file_cfg is None:
            return _refuse(_no_file(name))
    live, digest, why = _api._get(server, service)
    if live is None:
        if target == "api":
            return _refuse(f"{name}: the daemon did not answer before the write ({why}); nothing was switched")
        return _refuse(_silent(name, why)) if current == "api" else None
    proof = (
        _api.file_once_settled(server, service, live, sends=effect == "sends")
        if has_ssh
        else {"ok": True, "how": "no-file", "why": ""}
    )
    if target == "file":
        proof = _proof_for_the_file(server, service, proof, file_cfg, live)
        if proof["ok"]:
            return None
        if "discard_file_edit" not in consents:
            lost = _api.unreported_guard(service, live, live, server, over="file")
            return _differ(server, name, current, service, digest, raw, proof, lost)
        blocked = _write_guard(server, name, live, service)
        return _refuse(blocked) if blocked else None
    blocked = _write_guard(server, name, live, service)
    if blocked:
        return _refuse(blocked)
    discard = "discard_file_edit" in (set(consents) & set(_api.consents_called_for(facts or {}, has_ssh=has_ssh)))
    writes = current != "api"
    if not writes and has_ssh and discard:
        if proof["how"] == "none":
            writes = True
        elif not proof["ok"]:
            return _refuse(f"{name}: {proof['why']}; nothing was changed")
    if not writes:
        return None
    lost = _api.unreported_guard(service, live, live, server, over="file")
    if lost:
        return _refuse(f"{name}: {lost.rstrip('.')}; nothing was switched")
    if not proof["ok"] and not (discard and proof["how"] == "none"):
        return _refuse(f"{name}: {proof['why']}; nothing was switched")
    return None


def _to_file(
    server: dict, current: str, consents: set, actor: str, service: str = "dhcp4", *, dropped: bool = False
) -> dict:
    """`dropped` (Q289, D8): the switch ended an unfinished change to get here, so the daemon can run what the file does not say."""
    name = _label(server.get("name") or server.get("ssh_host") or "the server", service)
    sid = server.get("id")
    if not server.get("ssh_host"):
        return _refuse(_no_ssh(name))
    unreadable = _api.record_unreadable(server, service)
    if unreadable:
        return _refuse(f"{name}: {unreadable}; nothing was changed")
    acted: list[
        str
    ] = []  # the consents this act USED (Q218 BH3 e): the audit row prints what was done, not what was submitted
    # (Q227, AM12) the consents the facts called for: one that was called for and discarded nothing is not named and is not "ignored" either
    called_for: set[str] = set()
    kept, kept_file = "", False  # (Q289, D8) said when the file was taken as it is
    file_cfg, raw = _host.read_config_versioned(server, service, capture=False)
    if file_cfg is None:
        return _refuse(_no_file(name))
    live, digest, why = _api._get(server, service)
    proof = (
        _proof_for_the_file(server, service, _api.file_proof(server, service), file_cfg, live)
        if live is not None
        else None
    )
    if proof is not None and not proof["ok"]:
        # (fix row 5, Q219) the proof FIRST: the file is not one the daemon has loaded or Jen rendered (a hand edit, or a change the daemon never wrote). Overwriting it is a named consent; a daemon that
        # was never granted the write (so `config-write` is refused) still leaves `api` once the proof holds, and it is asked again after the best-effort write
        lost = _api.unreported_guard(
            service, live, live, server, over="file"
        )  # (Q288) the file holds the bytes; the write would replace them with ""
        if "discard_file_edit" not in consents:
            return _differ(server, name, current, service, digest, raw, proof, lost)
        blocked = _write_guard(server, name, live, service)
        if blocked:
            return _refuse(blocked)
        called_for.add("discard_file_edit")
        if lost:
            # (Q289, D8) refusing here left a server with SSH no way to File over SSH at all. The file is what that mode edits and restarts Kea on, so it is taken as it is: nothing is written, the
            # edit that was to be discarded stays in it, and the line says so
            kept_file = True
            kept = (
                f"; the file was taken as it is and nothing in it was discarded, because Kea does not report {_api.unreported_words(service, live, server)} over its API "
                "and writing the file from what it reports could lose a value"
            )
        else:
            wrote = _api.write_file(
                server, service, discard=True
            )  # (Q218 BH1 b) `discard_file_edit` is in THIS act's consents (the refusal above); the sender's capturing read puts the edit in Config history first
            if wrote.get("discarded"):
                # (Q227, AM12; AL28 in THIS direction) the consent is named when the write discarded an edit. It was appended before the write, so a `config-write` Kea refused, followed by
                # a second proof that passed, succeeded with the consent in the audit row and nothing discarded
                acted.append("discard_file_edit")
            if wrote.get("ok"):
                _api.record_rendering_after_write(
                    server, service, f"transport switched {current} -> file by {actor}{_api.RENDERED_WHOLE}"
                )
            file_cfg, raw = _host.read_config_versioned(server, service, capture=False)
            again = _api.file_proof(server, service, capture=False)
            if file_cfg is None or not again["ok"]:
                return _refuse(
                    f"{name}: the file still differs from the daemon after the write was tried (the daemon {_short(digest)}, the file {_short(raw)}); nothing was changed",
                    before_hash=digest,
                    after_hash=raw,
                )
    elif live is None and current == "api":
        return _refuse(_silent(name, why))
    revision = None
    if sid is not None and raw and not str(raw).startswith(_host._CANONICAL_SENTINEL_PREFIX):
        revision = _rev.record(
            sid,
            service,
            file_cfg,
            raw,
            f"transport switched {current} -> file by {actor}",
            hash_kind="raw",
            source="switch",
        )
    if dropped:
        kept += f"; {ENDED_UNSENT}"
    if kept:
        kept += f". {restart_words(service)}"
    # (Q290, PV) on File over SSH the next save restarts Kea on the file: a value only the running Kea may hold is said before that happens
    unknown, may_save, count = (
        _api.unknown_in_file(server, service, live, digest) if live is not None else ("", False, 0)
    )
    if unknown:
        way = FILE_MODE_NO_SAVE if not may_save else FILE_MODE_SAVE if count == 1 else FILE_MODE_SAVE_EACH
        kept += FILE_MODE_UNKNOWN.format(what=unknown) + way
    return _done(
        (
            f"{name}: switched to File over SSH; revision #{revision} is the baseline"
            if revision
            else f"{name}: switched to File over SSH"
        )
        + kept,
        revision=revision,
        kept=kept_file,
        consents=acted,
        ignored=sorted(set(consents) - called_for),
    )


def _after_settling(result: dict, name: str, said: list, done: list) -> dict:
    """(Q290, PU) `result`, a refusal of the switch, with what its settlement had already done said in front of it: once anything was sent or ended, the line never says nothing was."""
    if not done:
        return result
    refusal = str(result.get("line") or "").removeprefix(f"{name}: ")
    for claim in ("; nothing was changed", "; nothing was sent"):
        refusal = refusal.replace(claim, "")
    what = "; ".join(said) or "see Config history"
    result["line"] = (
        f"{name}: an unsettled change was settled first ({what}); the switch itself was then refused: {refusal}"
    )
    result["settled_lines"] = said
    return result


def _write_setting(server: dict, service: str, target: str) -> None:
    """The setting a switch changes. kea-dhcp4's is `config_transport`, written as chosen. kea-dhcp6's is `config_transport6`: `api` is written, and `file` REMOVES the key (its file mode is the absence of it,
    `kea_api_config.declared_transport`)."""
    from jen import config as _config

    section = section_for(server)
    if service == "dhcp4":
        _config.app_config.write_value(section, "config_transport", target)
    elif target == "api":
        _config.app_config.write_value(section, KEY6, "api")
    else:
        _config.app_config.mutate(
            lambda parser: parser.remove_option(section, KEY6) if parser.has_section(section) else None
        )


#: (Q290, PV) the end of the line of a switch to File over SSH
FILE_MODE_UNKNOWN = "; Kea shows {what} with no value and its file has none there: a value the running Kea serves there is in no file and ends at its next restart or reload, which the next save on File over SSH and turning investigation logging on make"
# what follows it: the way to keep the value, by whether the Options page can save one at every one of those places on File over SSH (`kea_api_config._may_save_on_file`). (Q290, QX) It read
# "Jen cannot save a value there" for options 82 and 56, which the page does save on File over SSH (measured), in the mode the refusal over the API had sent the operator to for that
FILE_MODE_SAVE = ". Save that option again on the Options page first to keep it"
FILE_MODE_SAVE_EACH = (
    ". Write each value down, then save those options again on the Options page: the first save restarts Kea"
)
FILE_MODE_NO_SAVE = ". The Options page does not save a value there: if the value is needed, write it down before the next save and put it in Kea's file"
ENDED_UNSENT = "the unfinished change was ended with nothing sent and stays in Config history"
SETTLED_FIRST = "an unsettled change was settled first; "
SETTLED_FIRST_WITHOUT = "an unsettled change was settled first without the bytes of {what}; "  # (Q289, D7)


def switch(
    server: dict, target: str, *, consents=(), actor: str = "", service: str = "dhcp4", lookup=None, replace: str = ""
) -> dict:
    """Switch `server`'s write mode for `service` to `target` (`api | file | off`; kea-dhcp6 has no `off` of its own, below). A result dict `{"ok", "level", "line", ...}`; the caller flashes the line, audits and
    re-derives the capabilities. A refusal that a named consent would answer carries `needs` (the field to tick).

    (Q284, S4) `lookup` is the route's way to the server's settings (`() -> dict | None`): the switch waits for the change lock, and whoever held it may have changed this server, so the settings
    are read again INSIDE the lock and every judgment below (the mode it is in, Read-only, the address) is made on them. A caller with none (a test, a script) is judged on the dict it passed.

    (Q289, D7) `replace` is the box of the File over SSH panel that lets an unfinished change settle first although its settlement leaves out a value Kea does not report
    (`kea_api_config.pending_replace`). (D8) With the discard ticked instead, a switch to File over SSH ends such a change without sending anything: it stays in Config history."""
    consents = set(consents or ())
    if service not in SERVICES:
        return _refuse("the daemon must be dhcp4 or dhcp6")
    if target not in _api.TRANSPORTS:
        return _refuse("the transport must be api, file or off")
    try:
        with _cs.change_lock():
            if lookup is not None:
                server = lookup()
                if server is None:
                    return _refuse("That server is not configured; nothing was changed")
            current = _api.declared_transport(server, service)
            name = _label(server.get("name") or "the server", service)
            if service == "dhcp6":
                # (Q282, T5) the server's Read-only covers both daemons and is set on the kea-dhcp4 block; kea-dhcp6 is not made Read-only by itself
                if target == "off":
                    return _refuse(
                        f"{name}: kea-dhcp6 has no Read-only of its own - make the server Read-only on its kea-dhcp4 block, which covers both daemons; nothing was changed"
                    )
                if _api.server_is_read_only(server):
                    return _refuse(
                        f"{name}: the server is Read-only, which covers kea-dhcp6 - change the server's write mode on its kea-dhcp4 block first; nothing was changed"
                    )
            if target == current and not (target == "api" and consents):
                return _done(f"{name} is already in write mode {_words.mode_word(target)}", unchanged=True)
            facts = None
            settled_first = ""
            loss = None
            dropped = None  # (Q289, D8) the record of an unfinished change this switch ended
            had_pending = False
            said: list = []  # (Q290, PU) the settlement's lines, and what it did: said and audited whatever the switch's end
            done: list = []
            if target in ("api", "file"):
                # (Q219 Decided 7) a switch over an unsettled change is refused with the pending sentence: the daemon may run a change whose file write never happened, and a switch would render over it
                unreadable = _api.record_unreadable(server, service)
                if unreadable:
                    return _refuse(f"{name}: {unreadable}; nothing was changed")
                if target == "api":
                    # (Q284, S5; the pass on Q283, FK 5 and FS) the readiness check and the consents of THIS request are judged FIRST: a switch refused for a consent it was not given has sent no
                    # `config-set` and written no file. And once they cover the facts, the settlement below is let through on them (`consented`): the stored consent is bound to the address
                    # and the paths the server had, so after one of them changed no control could settle the record - the one that records consent again is this one, and it settles first
                    facts, refusal = _consents_cover(server, consents, service)
                    if refusal is not None:
                        return refusal
                try:
                    pending_row = _rev.pending(server["id"], service) if server.get("id") is not None else None
                    had_pending = pending_row is not None
                    loss = _api.pending_replace(server, service) if had_pending else None
                except _rev.RevisionStoreUnreadable:
                    return _refuse(f"{name}: {_api.unreadable_sentence(server)}; nothing was changed")
                # (Q283, lane S) the switch TO Live API settles a pending row of this daemon as part of the switch: the settlement's first question reads the mode the switch is going to
                # (a row left on a daemon in File over SSH or Read-only could not be settled, and this refusal kept it there). A switch to File over SSH asks the stored mode, as before
                may_drop = (
                    target == "file"
                    and server.get("ssh_host")
                    and "discard_file_edit" in consents
                    and _api._row_age_seconds(pending_row or {}) >= _api.PENDING_SETTLE_SECONDS
                )
                drops = bool(loss and may_drop and replace != loss["token"])
                if had_pending:
                    # (Q290, PU) every check of the switch's own BEFORE the waiting change is touched: a switch that is going to be refused sends nothing and ends nothing
                    live, digest, _why = _api._get(server, service)
                    effect = "ends" if drops else ""
                    if live is not None and not drops:
                        effect = _api.settlement_effect(server, service, pending_row, live, digest)
                    early = _would_refuse(server, current, consents, service, target, effect, facts)
                    if early is not None:
                        return early
                if drops:
                    # (Q289, D8) the settlement would send Kea a configuration that leaves a value out, and the file has it: the change is ended here with nothing sent, and the file is taken as
                    # it is. The record is put back when the switch does not come about (`unsettled_again`)
                    dropped = pending_row
                    if not _api.end_unsettled(dropped):
                        return _refuse(
                            f"{name}: the record of the unfinished change could not be ended; nothing was changed"
                        )
                else:
                    blocked = _api.pending_block(
                        server,
                        service,
                        switching_to="api" if target == "api" else None,
                        consented=target == "api",
                        replace=replace,
                        notes=said,
                        sent=done,
                    )
                    if blocked:
                        if not done:
                            return _refuse(f"{name}: {blocked.rstrip('.')}; nothing was changed")
                        return _refuse(f"{name}: {blocked.rstrip('.')}; the switch was not made", settled_lines=said)
                if had_pending and dropped is None:
                    facts = None  # the settlement wrote the file: the facts are read again
                    settled_first = SETTLED_FIRST_WITHOUT.format(what=loss["what"]) if loss else SETTLED_FIRST
            if target == "api":
                result = _to_api(server, current, consents, actor, service, facts=facts)
            elif target == "file":
                result = _to_file(server, current, consents, actor, service, dropped=dropped is not None)
            else:
                result = _done(
                    f"{name}: now Read-only; the daemon keeps serving", consents=[], ignored=sorted(consents)
                )
            if not result["ok"]:
                _api.unsettled_again(dropped)
                return _after_settling(result, name, said, done)
            if settled_first:
                # (Q284, S5) what was sent before this line is said in it, whatever the switch then did
                head, sep, tail = result["line"].partition(": ")
                result["line"] = f"{head}{sep}{settled_first}{tail}" if sep else settled_first + result["line"]
            try:
                _write_setting(server, service, target)
            except Exception as e:  # (Q216 AA10) the file was rendered and the setting could not be written: say so, never a 500 over a half-done switch
                _api.unsettled_again(dropped)
                logger.warning("kea_transport_switch: the setting could not be written: %s", type(e).__name__)
                failed = _refuse(
                    f"{name}: the switch was done but the setting could not be saved ({type(e).__name__}); the transport did not change - run the switch again"
                )  # (Q226, AL25) the exception's class, never its text, in a line an operator reads (LEAK-001's shape)
                return _after_settling(failed, name, said, done)
            if dropped is not None:
                _api._settled(server, service, None)
            if current == "api" and target != "api":
                # (Q219 BI3 b, AD3) a remembered refusal of `config-write` belongs to Live API: it is cleared when the server leaves it, after the setting is written
                had = bool((_api.stored_probe(server.get("id"), **_api._for(service)) or {}).get("refused"))
                result["refusal_cleared"] = bool(_api.clear_refusal(server.get("id"), **_api._for(service))) and had
    except _cs.ChangeBusy:
        return _refuse(_cs.BUSY_SENTENCE)
    if loss and dropped is None:
        result["left_out"] = f"without the bytes of {loss['what']}"
    if done:
        result["settled_lines"] = said
    if dropped is not None:
        result["dropped"] = True
        result["settled_lines"] = [ENDED_UNSENT]
        # (Q290, QA) the box was USED: it is what ended the change
        result["ignored"] = [c for c in result.get("ignored") or [] if c != "discard_file_edit"]
    result.setdefault("from", current)
    result["to"] = target
    result.setdefault(
        "consents", []
    )  # (Q218 BH3 e) each transition says what it RECORDED or USED; this is the fallback for one that said nothing
    result.setdefault("ignored", [])
    return result

"""
jen/services/config_revisions.py
────────────────────────────────
v5.16.0 — a history of every Kea config Jen writes to a host, plus the
external changes it notices, stored in `kea_config_revisions` (migration
20). Each row is `(server_id, service, sha256, hash_kind, config,
summary, username, source, created_at)` where `config` is stored as
`encrypt_secret(canonical(cfg))` (v5.20.0 — a "v1:"-prefixed Fernet
token; `canonical()` is indent=2/sort_keys=True JSON so a unified diff
of the DECRYPTED bodies is stable) and decrypted transparently by every
reader below (a legacy plaintext row from before v5.20.0 passes through
`decrypt_secret()` unchanged).

`source ∈ {jen, external, restore, baseline, rollback, switch, pending, rendering}` (Q212: `rollback` a revert Jen made, `switch` the baseline a transport switch
records, `pending` a candidate written BEFORE a `config-set` and turned into `jen` once the daemon's own answer proves it; Q219: `rendering` the file Kea wrote after a change over the API -
`raw`, and the one source `latest_rendering` reads):
- `jen`      — a config Jen applied via a form or route.
- `external` — the file changed on the host between Jen writes (detected
               by `read_config_versioned`, v2 helper only).
- `restore`  — a prior revision re-applied from the history page.
- `baseline` — the first config Jen ever saw on a host, or the first one
               it saw with a raw (helper v2) hash after only ever having
               a canonical one (v1/legacy) — v5.20.0, so the very first
               write is guarded and the very first diff has a "before".

`hash_kind ∈ {raw, canonical, legacy, kea}` records what `sha256` actually
hashes (v5.20.0) — `raw` = sha256 of the live config file's own bytes
(helper v2's `read-config`/`apply-config`), `canonical` = sha256 of
`canonical(cfg)` (no raw hash available: v1 helper or the legacy path),
`legacy` = a pre-5.20.0 row whose kind was never recorded, `kea` (Q212) =
the digest Kea's own `config-get`/`config-set`/`config-hash-get` returned for
a configuration that runs in the daemon. The non-legacy kinds are NOT interchangeable — comparing a `raw` sha against
a `canonical` one (or vice versa) always mismatches even when nothing
changed.

The number kept per (server, service) is the global setting
`config_revision_keep` (default 50), pruned oldest-first after each
`record()`.
"""

from __future__ import annotations

import difflib
import json
import logging

from jen.services.crypto import decrypt_secret, encrypt_secret

logger = logging.getLogger(__name__)

DEFAULT_KEEP = 50

# (Q290, PC) how the summary of a waiting change that was ENDED ON PURPOSE starts: its row is `damaged` as an unreadable record's is, and the pages must not say it could not be read
ENDED_BY_SWITCH = "ended by the switch to File over SSH: "
# (Q290, QP) and how the summary of a waiting change starts that a restore was placed over: superseded, not unreadable
SUPERSEDED = "superseded by a later change: "


class RevisionStoreUnreadable(ValueError):
    """The record of revisions could not be READ (the database refused, a row could not be decrypted). A caller that asks "is anything pending?" must never take this for "no" (Q216, AA11): the
    answer to a question that could not be asked is a refusal, the same rule INV-009 holds for the investigation record."""


def _jen_db():
    from jen.models.db import jen_db

    return jen_db()


def canonical(cfg: dict) -> str:
    """The stored form — indent=2, sorted keys — so diffs don't churn on
    key order or Kea's own formatting."""
    return json.dumps(cfg, indent=2, sort_keys=True)


def _keep() -> int:
    from jen.models.user import get_global_setting

    try:
        return max(1, int(get_global_setting("config_revision_keep", str(DEFAULT_KEEP))))
    except (TypeError, ValueError):
        return DEFAULT_KEEP


def _current_username() -> str:
    try:
        from flask_login import current_user

        return (getattr(current_user, "username", "") or "")[:64]
    except Exception:
        return ""


def record(
    server_id: int,
    service: str,
    cfg: dict,
    sha256: str,
    summary: str,
    *,
    hash_kind: str,
    source: str = "jen",
    file_sha256: str | None = None,
) -> int | None:
    """Insert a revision (config canonicalised and encrypted here) and
    prune. Returns the new row id, or None on a DB error (never raises
    — a failed history write must not fail the config apply that
    triggered it). `hash_kind` is required (v5.20.0) — every caller
    knows whether `sha256` is a raw-bytes hash or a canonical-JSON one;
    guessing here would be exactly the ambiguity this column exists to
    remove.

    Q219 (BI2): at most one `pending` row per (server, service) is THE STORE'S rule, not a habit of its callers - recording a second answers None (and logs at warning), so a restore over
    a live pending change can no longer plant a second record that every reader would then take for the newest. The change lock is the mutex (no `FOR UPDATE`): every writer of a pending row
    holds it. `file_sha256` is the sha256 of the file the Plan proved before any `config-set`, carried by a pending row so the settlement writes only over that same file."""
    body = encrypt_secret(canonical(cfg))
    try:
        with _jen_db() as db, db.cursor() as cur:
            if source == "pending":
                cur.execute(
                    "SELECT id FROM kea_config_revisions WHERE server_id=%s AND service=%s AND source='pending' LIMIT 1",
                    (server_id, service),
                )
                if cur.fetchone() is not None:
                    logger.warning(
                        f"config_revisions.record: a pending change is already on record for server {server_id}/{service}; a second is not written"
                    )
                    return None
            cur.execute(
                "INSERT INTO kea_config_revisions "
                "(server_id, service, sha256, hash_kind, config, summary, username, source, file_sha256) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    server_id,
                    service,
                    sha256 or "",
                    hash_kind,
                    body,
                    (summary or "")[:255],
                    _current_username(),
                    source,
                    file_sha256 or None,
                ),
            )
            rev_id = cur.lastrowid
        prune(server_id, service)
        return rev_id
    except Exception as e:
        logger.warning(f"config_revisions.record failed for server {server_id}/{service}: {e}")
        return None


def _decrypted(row: dict | None) -> dict | None:
    """Decrypt `row["config"]` in place. Raises SecretDecryptError (from
    jen.services.crypto) if the row is encrypted but the key can't
    decrypt it — deliberately NOT caught here, so a caller can tell that
    apart from "no such revision" / a DB error and show it as its own
    condition (a bad/missing mfa_key in the config dir), not silently return
    None or garbled text."""
    if row is not None and row.get("config") is not None:
        row["config"] = decrypt_secret(row["config"], what="config revision")
    return row


def latest(server_id: int, service: str, exclude_kind: str | None = None) -> dict | None:
    """The newest SETTLED revision of (server, service), with `age_seconds` measured by the database's own clock (Q224, AJ10: `created_at` is its stamp); `exclude_kind` skips one `hash_kind` (the FILE reader skips the daemon's `kea` rows: its digests are not comparable with a file hash). A `pending` or
    `damaged` row is the record of a change the daemon may be running, never the last known configuration (Q218 D3, CFG-006): the recovery bundle, the support bundle, Explain and the capture read this."""
    try:
        with _jen_db() as db, db.cursor() as cur:
            if exclude_kind is None:
                cur.execute(
                    "SELECT *, TIMESTAMPDIFF(SECOND, created_at, NOW()) AS age_seconds FROM kea_config_revisions WHERE server_id=%s AND service=%s AND source NOT IN ('pending', 'damaged') ORDER BY id DESC LIMIT 1",
                    (server_id, service),
                )
            else:
                cur.execute(
                    "SELECT *, TIMESTAMPDIFF(SECOND, created_at, NOW()) AS age_seconds FROM kea_config_revisions WHERE server_id=%s AND service=%s AND hash_kind<>%s AND source NOT IN ('pending', 'damaged') ORDER BY id DESC LIMIT 1",
                    (server_id, service, exclude_kind),
                )
            row = cur.fetchone()
    except Exception as e:
        logger.warning(f"config_revisions.latest failed: {e}")
        return None
    return _decrypted(row)


# A `pending` or `damaged` row is the record of a change the daemon MAY be running (Q218 BH2, CFG-006): the SQL below says `source NOT IN ('pending', 'damaged')` in each statement as a literal
# (bandit B608: a statement is never built by concatenation) - never pruned, never "the last known state". `pending` is a candidate written before `config-set`; `damaged` is one whose body
# could not be read as a configuration.


def latest_of_kind(server_id: int, service: str, hash_kind: str) -> dict | None:
    """The newest SETTLED revision of one `hash_kind` (Q212): a `kea` digest is compared only with a `kea` digest, a `raw` file hash only with a `raw` one. A `pending` or `damaged` row is the record
    of a change the daemon may be running, never the last state it is known to have had (Q218 BH2 e, CFG-006): a damaged row keeps the BEFORE digest, so a reader that took it for the last known
    state would compare the daemon with a configuration the daemon left."""
    try:
        with _jen_db() as db, db.cursor() as cur:
            cur.execute(
                "SELECT * FROM kea_config_revisions WHERE server_id=%s AND service=%s AND hash_kind=%s AND source NOT IN ('pending', 'damaged') ORDER BY id DESC LIMIT 1",
                (server_id, service, hash_kind),
            )
            row = cur.fetchone()
    except Exception as e:
        logger.warning(f"config_revisions.latest_of_kind failed: {e}")
        return None
    return _decrypted(row)


def latest_rendering(server_id: int, service: str) -> dict | None:
    """The newest `rendering` row of (server, service) (Q219, Decided 8 and 14): the FILE Kea itself wrote after a change over the API - `hash_kind='raw'`, `source='rendering'`, and nothing else.
    `file_proof`'s (R): a file whose sha256 is this row's is Jen's own rendering. Neither `jen`, `rollback` nor `restore` rows count - the file path's `apply_config` records those for a file Jen wrote
    over SSH whose restart may have failed - and neither does a pending, damaged, external or baseline row. None when there is none, and None when the store cannot be asked: the proof then falls
    through to the host's own clock."""
    try:
        with _jen_db() as db, db.cursor() as cur:
            cur.execute(
                "SELECT * FROM kea_config_revisions WHERE server_id=%s AND service=%s AND hash_kind='raw' AND source='rendering' ORDER BY id DESC LIMIT 1",
                (server_id, service),
            )
            row = cur.fetchone()
    except Exception as e:
        logger.warning(f"config_revisions.latest_rendering failed: {e}")
        return None
    try:
        return _decrypted(row)
    except Exception as e:  # a row whose body cannot be decrypted proves nothing
        logger.warning(f"config_revisions.latest_rendering could not decrypt its row: {e}")
        return None


def by_digest(server_id: int, service: str, sha256: str, hash_kind: str = "kea") -> dict | None:
    """The newest SETTLED revision of `hash_kind` whose `sha256` is `sha256` (Q218 BH1 b): the configuration the daemon ran when it had that digest - what a settlement proves a file against. A
    `pending` or `damaged` row is excluded (its `sha256` is the BEFORE digest of a change in flight, and its body is the change). None when there is none, and None when the store cannot be asked:
    the one caller answers both as "the file cannot be proved" and refuses to overwrite it."""
    if not sha256:
        return None
    try:
        with _jen_db() as db, db.cursor() as cur:
            cur.execute(
                "SELECT * FROM kea_config_revisions WHERE server_id=%s AND service=%s AND hash_kind=%s AND sha256=%s AND source NOT IN ('pending', 'damaged') ORDER BY id DESC LIMIT 1",
                (server_id, service, hash_kind, sha256),
            )
            row = cur.fetchone()
    except Exception as e:
        logger.warning(f"config_revisions.by_digest failed: {e}")
        return None
    try:
        return _decrypted(row)
    except Exception as e:  # a row whose body cannot be decrypted proves nothing
        logger.warning(f"config_revisions.by_digest could not decrypt its row: {e}")
        return None


def pending(server_id: int, service: str) -> dict | None:
    """The `source="pending"` revision of this (server, service) - the candidate a change over the API wrote BEFORE it sent `config-set` (Q212, BB1 c) - or None.
    Its `sha256` is the digest the daemon had BEFORE the change, its `file_sha256` the file the Plan proved (Q219; None on a row an earlier release wrote). There is at most one, and the STORE
    keeps it so (`record` answers None for a second): an apply deletes or finishes its own row, and a reader classifies a leftover (a writer settles it).
    Raises `RevisionStoreUnreadable` when the store cannot be read: None means there is no pending row, nothing else."""
    try:
        with _jen_db() as db, db.cursor() as cur:
            cur.execute(
                # (Q223, AH1) `age_seconds` is measured by the clock that STAMPED the row - `created_at` is the database host's `CURRENT_TIMESTAMP` - so a reader never compares it with Jen's own
                "SELECT *, TIMESTAMPDIFF(SECOND, created_at, NOW()) AS age_seconds FROM kea_config_revisions WHERE server_id=%s AND service=%s AND source='pending' ORDER BY id DESC LIMIT 1",
                (server_id, service),
            )
            row = cur.fetchone()
    except Exception as e:
        logger.warning(f"config_revisions.pending failed: {e}")
        raise RevisionStoreUnreadable(f"the revision store could not be read ({type(e).__name__})") from e
    try:
        return _decrypted(row)
    except (
        Exception
    ) as e:  # a pending row whose body cannot be decrypted is a row that is there and cannot be read - never "no row"
        logger.warning(f"config_revisions.pending could not decrypt its row: {e}")
        raise RevisionStoreUnreadable(f"a pending change could not be read ({type(e).__name__})") from e


def finish(rev_id: int, *, source: str, sha256: str, summary: str | None = None, cfg: dict | None = None) -> bool:
    """Turn a pending revision into the record of what the daemon runs (Q212): the SAME row, never a second one. `cfg`, when given, replaces the stored body (the
    candidate Jen wrote before it sent `config-set` becomes what the daemon's own `config-get` returned). True when a row was updated. (Q290, PC, QP) A row put back to `pending` with no new
    summary loses the words of `end_on_purpose` and `supersede`: the change is waiting again."""
    body = encrypt_secret(canonical(cfg)) if cfg is not None else None
    text = (summary or "")[:255] if summary is not None else None
    try:
        with _jen_db() as db, db.cursor() as cur:
            if source == "pending" and summary is None:
                cur.execute("SELECT summary FROM kea_config_revisions WHERE id=%s", (rev_id,))
                row = cur.fetchone()
                old = str((row or {}).get("summary") or "")
                for words in (ENDED_BY_SWITCH, SUPERSEDED):
                    if old.startswith(words):
                        text = old[len(words) :]
            cur.execute(
                "UPDATE kea_config_revisions SET source=%s, sha256=%s, summary=COALESCE(%s, summary), config=COALESCE(%s, config) WHERE id=%s",
                (source, sha256 or "", text, body, rev_id),
            )
            return cur.rowcount > 0
    except Exception as e:
        logger.warning(f"config_revisions.finish failed: {e}")
        return False


def mark_damaged(rev_id: int, summary: str | None = None) -> bool:
    """A pending row whose body cannot be read as a configuration is marked `damaged` (Q217 AB10-AB12): it stays in Config history as the record of what happened, and it no longer blocks. True when
    a row was updated. (Q290, PC) With `summary`, the row's summary is replaced by it."""
    text = summary[:255] if summary is not None else None
    try:
        with _jen_db() as db, db.cursor() as cur:
            cur.execute(
                "UPDATE kea_config_revisions SET source='damaged', summary=COALESCE(%s, summary) WHERE id=%s AND source='pending'",
                (text, rev_id),
            )
            return cur.rowcount > 0
    except Exception as e:
        logger.warning(f"config_revisions.mark_damaged failed: {e}")
        return False


# (Q290, PZ) what is said of a waiting change: the Updates line, Health and the Servers page say it with the same words
WAITS_ON = "A configuration change is waiting to be settled on {where}."
UNREADABLE_WAIT = "The record of configuration changes cannot be read, so Jen cannot tell whether a change is waiting on {name} (kea-{service})."
REMOVED_WAIT = "A configuration change is waiting to be settled on a server that is no longer configured (id {id}); dismiss the notice on the Servers page."
A_SUPERADMIN_SETTLES = "A superadmin settles it on the server's Write mode card."
NO_DHCP6_CARD = "Jen has a kea-dhcp6 card only while IPv6 is switched on and the server has a kea-dhcp6 address."


def waiting_changes() -> list[dict]:
    """(Q290, PZ; Q289, D14) THE answer to "what waits to be settled", for the Updates line, Health and the Servers page: nothing else lists it for a page. Two readings, both Jen's own
    records, no Kea asked: the row a change over the API wrote before it sent `config-set` (`pending`), and the change set's notices that hold "not proved" (`kea_changeset.unsettled_changes`),
    so a notice dismissed on Servers and a Jen stopped in the middle of a change both still show. One entry per server and daemon:

    `{"server_id", "name", "service", "state", "card"}` - `state` is "waiting", "unreadable" (the record could not be read: never read as "none") or "removed" (a notice names a server Jen no
    longer has); `card` is whether that daemon has a Write mode card to link to. kea-dhcp6 is read with IPv6 off too: a change that waits there still waits."""
    from jen import extensions
    from jen.services import kea6, kea_changeset
    from jen.services.kea_api_config import dhcp6_address

    six = kea6.is_ipv6_enabled()
    servers = {str(s.get("id")): s for s in extensions.KEA_SERVERS or [] if s.get("id") is not None}
    found: dict = {}

    def card(server, service):
        return server is not None and (service == "dhcp4" or bool(six and dhcp6_address(server)))

    def put(sid, name, service, state):
        server = servers.get(str(sid))
        found.setdefault(
            (str(sid), service),
            {"server_id": sid, "name": name, "service": service, "state": state, "card": card(server, service)},
        )

    for server in servers.values():
        sid, unread = server["id"], False
        name = server.get("name") or f"Kea Server {sid}"
        for service in ("dhcp4", "dhcp6"):
            try:
                if pending(sid, service) is not None:
                    put(sid, name, service, "waiting")
            except RevisionStoreUnreadable:
                # one sentence per server where nothing can be read and kea-dhcp6 has no card: kea-dhcp4's says it
                if not (service == "dhcp6" and unread and not card(server, service)):
                    put(sid, name, service, "unreadable")
                unread = True
    for incident in kea_changeset.unsettled_changes():
        if not incident.get("not_proved"):
            continue
        service = "dhcp6" if incident.get("service") == "dhcp6" else "dhcp4"
        for sid, name in zip(incident.get("unproved_ids") or [], incident.get("unproved") or [], strict=False):
            server = servers.get(str(sid))
            if server is None:
                put(sid, name, service, "removed")
            else:
                put(sid, name, service, "waiting")
    return list(found.values())


def waiting_where(entries: list[dict]) -> str:
    """`kea-a (kea-dhcp4), kea-b (kea-dhcp6)`."""
    return ", ".join(f"{e['name']} (kea-{e['service']})" for e in entries)


def waiting_sentences(entries: list[dict]) -> list[str]:
    """The sentences for `waiting_changes()`, as Health says them (the Updates line draws the first one itself, to link each name)."""
    out = []
    waiting = [e for e in entries if e["state"] == "waiting"]
    if waiting:
        out.append(WAITS_ON.format(where=waiting_where(waiting)))
    out += [UNREADABLE_WAIT.format(name=e["name"], service=e["service"]) for e in entries if e["state"] == "unreadable"]
    out += dict.fromkeys(REMOVED_WAIT.format(id=e["server_id"]) for e in entries if e["state"] == "removed")
    return out


def end_on_purpose(rev_id: int, old_summary: str) -> bool:
    """(Q290, PC) End a pending row because the operator asked for it (a switch to File over SSH that sends nothing): kept in Config history like a damaged one, and said as what it is."""
    return mark_damaged(rev_id, ENDED_BY_SWITCH + (old_summary or ""))


def supersede(rev_id: int, old_summary: str) -> bool:
    """(Q290, QP) End a pending row that a later change is placed over (a restore): kept in Config history like a damaged one, and said as what it is."""
    return mark_damaged(rev_id, SUPERSEDED + (old_summary or ""))


def discard_pending(server_id: int, service: str) -> int:
    """Delete every `pending` revision of one (server, service) (Q212): a restore - the operator's way out of an unresolved change - and a successful apply supersede them. Returns how many."""
    try:
        with _jen_db() as db, db.cursor() as cur:
            cur.execute(
                "DELETE FROM kea_config_revisions WHERE server_id=%s AND service=%s AND source='pending'",
                (server_id, service),
            )
            return cur.rowcount
    except Exception as e:
        logger.warning(f"config_revisions.discard_pending failed: {e}")
        return 0


def discard(rev_id: int) -> bool:
    """Delete one revision row (Q212: a pending record whose change never reached the daemon). True when a row was removed."""
    try:
        with _jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM kea_config_revisions WHERE id=%s", (rev_id,))
            return cur.rowcount > 0
    except Exception as e:
        logger.warning(f"config_revisions.discard failed: {e}")
        return False


#: (Q228, F4) the word Config history prints beside a row's hash. The column was headed SHA and carried two kinds with nothing to tell them apart: the sha256 of the config
#: file's bytes, in lower case, and - for a change sent over the API - the digest Kea's own `config-hash-get` returns, in upper case. They are not interchangeable (a `kea`
#: digest is compared only with a `kea` digest), so the page says which one it is showing. A `legacy` row's kind was never recorded and gets no word
HASH_KIND_WORDS = {"raw": "file", "kea": "Kea digest", "canonical": "content", "legacy": ""}


def list_revisions(server_id: int, service: str, limit: int = 100) -> list[dict]:
    try:
        with _jen_db() as db, db.cursor() as cur:
            cur.execute(
                "SELECT id, server_id, service, sha256, hash_kind, summary, username, source, created_at "
                "FROM kea_config_revisions WHERE server_id=%s AND service=%s ORDER BY id DESC LIMIT %s",
                (server_id, service, max(1, min(int(limit), 500))),
            )
            return list(cur.fetchall())
    except Exception as e:
        logger.warning(f"config_revisions.list failed: {e}")
        return []


def recent_with_config(server_id: int, service: str, limit: int) -> list[dict]:
    """The newest `limit` revisions of one (server, service), newest first, each with its config DECRYPTED — for a caller
    that diffs adjacent revisions in memory (the Investigation page's Changes tab) and so reads them in ONE query instead of
    one `previous()` round trip per row. Raises SecretDecryptError exactly as `get()` does (the caller shows it as its own
    condition); a database error is logged and returns []."""
    try:
        with _jen_db() as db, db.cursor() as cur:
            cur.execute(
                "SELECT id, server_id, service, sha256, config, summary, username, source, created_at "
                "FROM kea_config_revisions WHERE server_id=%s AND service=%s ORDER BY id DESC LIMIT %s",
                (server_id, service, max(1, min(int(limit), 500))),
            )
            rows = list(cur.fetchall())
    except Exception as e:
        logger.warning(f"config_revisions.recent_with_config failed: {e}")
        return []
    return [_decrypted(row) for row in rows]


def count(server_id: int, service: str | None = None) -> int:
    """How many revisions are stored for a server (optionally one service).
    Used for the "Config history (N)" link on the /servers page."""
    try:
        with _jen_db() as db, db.cursor() as cur:
            if service is None:
                cur.execute("SELECT COUNT(*) AS n FROM kea_config_revisions WHERE server_id=%s", (server_id,))
            else:
                cur.execute(
                    "SELECT COUNT(*) AS n FROM kea_config_revisions WHERE server_id=%s AND service=%s",
                    (server_id, service),
                )
            return int(cur.fetchone()["n"])
    except Exception as e:
        logger.warning(f"config_revisions.count failed: {e}")
        return 0


def get(rev_id: int) -> dict | None:
    try:
        with _jen_db() as db, db.cursor() as cur:
            cur.execute("SELECT * FROM kea_config_revisions WHERE id=%s", (rev_id,))
            row = cur.fetchone()
    except Exception as e:
        logger.warning(f"config_revisions.get failed: {e}")
        return None
    return _decrypted(row)


def previous(rev_id: int, server_id: int, service: str) -> dict | None:
    """The revision immediately before `rev_id` for the same server/service."""
    try:
        with _jen_db() as db, db.cursor() as cur:
            cur.execute(
                "SELECT * FROM kea_config_revisions "
                "WHERE server_id=%s AND service=%s AND id < %s ORDER BY id DESC LIMIT 1",
                (server_id, service, rev_id),
            )
            row = cur.fetchone()
    except Exception as e:
        logger.warning(f"config_revisions.previous failed: {e}")
        return None
    return _decrypted(row)


def diff(a_text: str, b_text: str, a_label: str = "previous", b_label: str = "this") -> list[str]:
    """Unified diff, 3 lines of context. Each element is one line WITHOUT
    a trailing newline — the caller escapes it for HTML."""
    return list(
        difflib.unified_diff(
            (a_text or "").splitlines(),
            (b_text or "").splitlines(),
            fromfile=a_label,
            tofile=b_label,
            lineterm="",
            n=3,
        )
    )


def prune(server_id: int, service: str, keep: int | None = None) -> int:
    """Delete all but the newest `keep` revisions for this (server,
    service). Returns the number removed. A `pending` or `damaged` row is never deleted and is not
    counted among the `keep` (Q218 BH2 d, CFG-006): it is the one record of a change the daemon may be
    running, and fifty newer rows must not take it - nor may it push a settled revision out."""
    keep = _keep() if keep is None else max(1, int(keep))
    try:
        with _jen_db() as db, db.cursor() as cur:
            # id of the oldest SETTLED row we keep; every settled row below it goes.
            cur.execute(
                "SELECT id FROM kea_config_revisions WHERE server_id=%s AND service=%s AND source NOT IN ('pending', 'damaged') ORDER BY id DESC LIMIT 1 OFFSET %s",
                (server_id, service, keep - 1),
            )
            row = cur.fetchone()
            if row is None:
                return 0  # fewer than `keep` rows
            # (Q221) and never the newest `rendering` row: it is what `kea_api_config.file_proof`'s (R) reads, and with a small `keep` a later capture would push it out - every second change
            # over the API would then be refused until Kea was restarted
            cur.execute(
                "SELECT id FROM kea_config_revisions WHERE server_id=%s AND service=%s AND hash_kind='raw' AND source='rendering' ORDER BY id DESC LIMIT 1",
                (server_id, service),
            )
            rendering = cur.fetchone()
            rendering_id = rendering["id"] if rendering else 0
            # (Q218 D6) and never the settled row whose digest is an in-flight row's BEFORE digest: it is what a settlement proves the file against (`by_digest`)
            cur.execute(
                "DELETE FROM kea_config_revisions WHERE server_id=%s AND service=%s AND id < %s AND id <> %s AND source NOT IN ('pending', 'damaged') "
                "AND sha256 NOT IN (SELECT keep_sha FROM (SELECT sha256 AS keep_sha FROM kea_config_revisions WHERE server_id=%s AND service=%s AND source IN ('pending', 'damaged')) AS in_flight)",
                (server_id, service, row["id"], rendering_id, server_id, service),
            )
            return cur.rowcount
    except Exception as e:
        logger.warning(f"config_revisions.prune failed: {e}")
        return 0

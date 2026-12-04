"""
jen/services/reservation_notes.py
─────────────────────────────────
Q267 (7.3.0-beta.3) - the note Jen keeps for a reservation, held by the reservation's KEY.

Until this release a note was a row of `reservation_notes` named by `hosts.host_id`, the row id of Kea's MySQL database. Kea has no such id for a
reservation in its configuration file, and it gives a new one to a reservation Jen edits (an edit is Kea's delete and add), so the note had to be
moved after every edit. The key (`kea_store.reservation_key`: the IPv4 subnet, the identifier's type and the identifier, Kea's own unique index)
is the same on every store and does not change when the reservation is edited.

This is the ONE module that names the table (`tests/test_q267_notes.py` reads the whole tree). Migration 42 adds the column `res_key` and makes
`host_id` optional; `host_id` is still filled on an install that reads reservations from Kea's database, until 8.0.

A note written before the migration (or restored from a backup made before it) has a `host_id` and no key. `follow_hosts` gives it one from Kea's
database, and `ensure` runs that before a note is read or written whenever such a row is waiting: there is no startup step, no flag and no
cache, so a restore is followed by the next read. A note whose reservation is no longer in Kea's database is kept and marked
(`GONE` + its old row id); it is on no page, as it was on none before.

Nothing here raises to a page for the bookkeeping (`ensure`, `follow_hosts`, `rekey_hosts`): a note that could not be moved waits.

(Q268, BQ1) A key found by a note's row id is only as right as the database `[kea_db]` named when it was read: a second Kea's database whose `hosts`
shares row ids gave a note to the wrong reservation for good. `matched_on` (migration 43) is the identity of the database a key was matched in
(`host:port/schema`, read on the connection that read `hosts`). `ensure` matches again, from the row id, every note whose `matched_on` is not the database
named now, so correcting `[kea_db]` repairs the notes. A note a person saved (`save`) has no `matched_on` and is never matched again.
"""

import logging

import jen.models.db as __db
import jen.services.kea_store as __store

logger = logging.getLogger(__name__)

#: What `res_key` holds for a note whose reservation is not in Kea's database: this and the row id it had. Not a key (`parse_reservation_key` refuses it).
GONE = "gone~"

#: How many notes one pass of `follow_hosts` reads from Kea's database in one statement.
BATCH = 500

#: The width of `reservation_notes.matched_on` (migration 43).
IDENTITY_WIDTH = 190

#: How many keys Health looks for a reservation of in one run (`without_a_reservation`).
ORPHAN_CAP = 500


def key_of_row(row) -> str | None:
    """The key of a row of Kea's `hosts` table as the engine's statements give it (`subnet_id`, `id_type` 0 to 4, `mac_hex` the whole identifier
    in hex), or None when the row has no IPv4 subnet or is not a reservation Kea could hold (then it has no note). A row that lacks one of the
    three columns is a statement's fault and raises KeyError: answered with None, a list read by such a statement would lose every note and
    every link without a word."""
    try:
        id_type = int(row["id_type"])
        if not 0 <= id_type < len(__store.IDENTIFIER_TYPES):  # -1 would index from the end: flex-id (Q268, BQ19)
            return None
        return __store.reservation_key(
            int(row["subnet_id"]), __store.IDENTIFIER_TYPES[id_type], str(row["mac_hex"] or "")
        )
    except (IndexError, TypeError, ValueError):
        return None


def dom_id(key: str) -> str:
    """The `id` of a reservation's row on the list. A key's `~` is a combinator in a CSS selector, and htmx finds its target by selector."""
    return "reservation-" + key.replace("~", "-")


def by_keys(jdb, keys) -> dict:
    """`{key: notes}` for the keys that have a note, in one statement."""
    keys = [key for key in keys if key]
    if not keys:
        return {}
    marks = ",".join(["%s"] * len(keys))
    with jdb.cursor() as cur:
        cur.execute(f"SELECT res_key, notes FROM reservation_notes WHERE res_key IN ({marks})", keys)  # nosec B608 - %s placeholders only
        return {row["res_key"]: row["notes"] or "" for row in cur.fetchall()}


def of(jdb, key: str) -> str:
    """The note of one reservation, or ""."""
    return by_keys(jdb, [key]).get(key, "")


def save(jdb, key: str, notes: str, host_id=None) -> None:
    """Writes the note of `key` (the caller commits). `host_id` is the reservation's row id where Kea's database gives one: a row that held
    that id under another key, or under none, was this reservation's note before its identity changed or before it was given a key, and the
    note written now replaces it."""
    with jdb.cursor() as cur:
        if host_id is not None:
            cur.execute(
                "DELETE FROM reservation_notes WHERE host_id=%s AND (res_key IS NULL OR res_key<>%s)", (host_id, key)
            )
        # a note a person saved under a key is that reservation's for good: no `matched_on`, never matched again (Q268, BQ1)
        cur.execute(
            "INSERT INTO reservation_notes (res_key, host_id, notes, matched_on) VALUES (%s,%s,%s,NULL) "
            "ON DUPLICATE KEY UPDATE notes=%s, host_id=%s, matched_on=NULL",
            (key, host_id, notes, notes, host_id),
        )


def forget(jdb, key: str) -> None:
    """Deletes the note of `key` (the caller commits)."""
    with jdb.cursor() as cur:
        cur.execute("DELETE FROM reservation_notes WHERE res_key=%s", (key,))


def counts(jdb) -> tuple:
    """`(waiting, gone)`: notes that have a row id and no key yet, and notes whose reservation was not in Kea's database when it was looked for."""
    with jdb.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS cnt FROM reservation_notes WHERE res_key IS NULL AND host_id IS NOT NULL")
        waiting = int(cur.fetchone()["cnt"])
        cur.execute("SELECT COUNT(*) AS cnt FROM reservation_notes WHERE res_key LIKE %s", (GONE + "%",))
        return waiting, int(cur.fetchone()["cnt"])


class _Keys(dict):
    """`{host_id: key}`, and `identity`: the database those rows were read in (`host:port/schema`), None when it could not be asked."""

    identity = None


def _identity_of(cur):
    """The identity of the database `cur` reads (`database_identity`), or None when the cursor has no such statement or the server does not answer.
    Capped at the column's width. Read on the connection that reads `hosts`, so the identity and the rows are of one database."""
    ask = getattr(cur, "database_identity", None)
    if ask is None:
        return None
    try:
        ask()
        row = cur.fetchone()
    except Exception as error:
        logger.warning(f"reservation notes: Kea's database could not name itself: {type(error).__name__}")
        return None
    ident = str((row or {}).get("ident") or "")
    return ident[:IDENTITY_WIDTH] or None


def _current_identity():
    """The identity of the database `[kea_db]` names now, or None (reservations are not read from a database here, or it did not answer)."""
    if not _reads_hosts_from_the_database():
        return None
    try:
        with __store.statements() as kdb, kdb.cursor() as cur:
            return _identity_of(cur)
    except Exception as error:
        logger.warning(
            f"reservation notes: Kea's database could not be reached for its identity: {type(error).__name__}"
        )
        return None


def _keys_of_hosts(host_ids) -> dict:
    """`{host_id: key}` for the rows of `host_ids` that are in Kea's database now and have a key; `.identity` is that database's."""
    out = _Keys()
    with __store.statements() as kdb, kdb.cursor() as cur:
        out.identity = _identity_of(cur)
        for start in range(0, len(host_ids), BATCH):
            part = host_ids[start : start + BATCH]
            cur.reservation_keys_of_hosts(marks=",".join(["%s"] * len(part)), host_ids=part)
            for row in cur.fetchall():
                key = key_of_row(row)
                if key:
                    out[row["host_id"]] = key
    return out


def _reads_hosts_from_the_database() -> bool:
    return __store.engine().hosts == __store.SQL


def _place(cur, row, key, identity):
    """The ONE rule that puts a note on the key found for its row id (or on `gone~<row id>`): used by `follow_hosts` for a note that has no key and by
    `rematch` for one whose key was read in another database. A key another note holds is not taken: the other one is the reservation's note and this
    one is marked gone. Each UPDATE is guarded by what was read (`<=>` is equal-or-both-NULL), so two passes at once, or a pass that stops half way,
    leave every note either as it was or done. Returns "filled" (a note now has a key it did not have), "gone" (marked), or None (nothing changed in
    the note's place, or another pass did it first)."""
    was, was_on = row["res_key"], row.get("matched_on")
    if key:
        cur.execute("SELECT 1 AS taken FROM reservation_notes WHERE res_key=%s AND id<>%s", (key, row["id"]))
        if cur.fetchone():
            key = None
    if key and key == was:
        # the same reservation in the database named now: only where it was matched changes
        if identity != was_on:
            cur.execute(
                "UPDATE reservation_notes SET matched_on=%s WHERE id=%s AND res_key <=> %s AND matched_on <=> %s",
                (identity, row["id"], was, was_on),
            )
        return None
    if key:
        cur.execute(
            "UPDATE reservation_notes SET res_key=%s, matched_on=%s WHERE id=%s AND res_key <=> %s AND matched_on <=> %s",
            (key, identity, row["id"], was, was_on),
        )
        return "filled" if cur.rowcount else None
    if was is not None and was.startswith(GONE):
        # still not found: it stays marked; where it was looked for is what changes, so it is not looked for again in this database
        if identity != was_on:
            cur.execute(
                "UPDATE reservation_notes SET matched_on=%s WHERE id=%s AND res_key <=> %s AND matched_on <=> %s",
                (identity, row["id"], was, was_on),
            )
        return None
    cur.execute(
        "UPDATE reservation_notes SET res_key=%s, matched_on=%s WHERE id=%s AND res_key <=> %s AND matched_on <=> %s",
        (GONE + str(row["host_id"]), identity, row["id"], was, was_on),
    )
    return "gone" if cur.rowcount else None


def follow_hosts(include_gone: bool = False) -> tuple:
    """Gives a key to every note that has a row id and none (and, with `include_gone`, looks again for the ones marked gone). `(filled, gone,
    waiting)`: how many notes were given their key, how many were marked as belonging to a reservation that is not in Kea's database, and how
    many still wait because Kea's database is not read on this install or did not answer.

    One note at a time (`_place`). A note whose key another note already holds is marked gone: the other one is the reservation's note. The
    identity of the database the key was read in is written beside it (`matched_on`). Never raises."""
    filled = gone = 0
    try:
        with __db.jen_db() as jdb:
            with jdb.cursor() as cur:
                if include_gone:
                    cur.execute(
                        "SELECT id, host_id, res_key, matched_on FROM reservation_notes WHERE host_id IS NOT NULL AND (res_key IS NULL OR res_key LIKE %s)",
                        (GONE + "%",),
                    )
                else:
                    cur.execute(
                        "SELECT id, host_id, res_key, matched_on FROM reservation_notes WHERE res_key IS NULL AND host_id IS NOT NULL"
                    )
                rows = cur.fetchall()
            if not rows:
                return 0, 0, 0
            waiting = sum(1 for row in rows if row["res_key"] is None)
            if not _reads_hosts_from_the_database():
                return 0, 0, waiting
            try:
                keys = _keys_of_hosts([row["host_id"] for row in rows])
            except Exception as error:
                logger.warning(
                    f"reservation notes: Kea's database could not be read for their reservations: {type(error).__name__}"
                )
                return 0, 0, waiting
            identity = getattr(keys, "identity", None)
            for row in rows:
                with jdb.cursor() as cur:
                    placed = _place(cur, row, keys.get(row["host_id"]), identity)
                if placed == "filled":
                    filled += 1
                elif placed == "gone":
                    gone += 1
                jdb.commit()
    except Exception as error:
        logger.error(f"reservation notes: could not be moved to their reservations' keys: {type(error).__name__}")
        return filled, gone, -1
    return filled, gone, 0


def rematch() -> int:
    """(Q268, BQ1) Matches again, from its row id, every note whose key was read in a database other than the one `[kea_db]` names now: found, the
    note takes that reservation's key; not found, it is marked gone (`_place`). How many notes changed key. A person's note (no `matched_on`) is
    never touched. Cheap when nothing is to do: no note with a `matched_on` ends it before Kea is asked anything, and the one statement Kea is asked
    then is its own name; `hosts` is read only when a note is to be matched again. Never raises."""
    moved = 0
    try:
        with __db.jen_db() as jdb, jdb.cursor() as cur:
            cur.execute("SELECT 1 AS any_matched FROM reservation_notes WHERE matched_on IS NOT NULL LIMIT 1")
            if not cur.fetchone():
                return 0
        current = _current_identity()
        if not current:
            return 0
        with __db.jen_db() as jdb:
            with jdb.cursor() as cur:
                cur.execute(
                    "SELECT id, host_id, res_key, matched_on FROM reservation_notes "
                    "WHERE matched_on IS NOT NULL AND matched_on<>%s AND host_id IS NOT NULL ORDER BY id",
                    (current,),
                )
                rows = cur.fetchall()
            if not rows:
                return 0
            keys = _keys_of_hosts([row["host_id"] for row in rows])
            identity = getattr(keys, "identity", None)
            if not identity:
                return 0
            for row in rows:
                with jdb.cursor() as cur:
                    if _place(cur, row, keys.get(row["host_id"]), identity) in ("filled", "gone"):
                        moved += 1
                jdb.commit()
    except Exception as error:
        logger.warning(
            f"reservation notes: could not be matched again in the database named now: {type(error).__name__}"
        )
    return moved


def ensure() -> None:
    """Before a note is read or written: if a note waits for its key (after the upgrade, or after a restore of a backup made before it),
    `follow_hosts` runs; and `rematch` runs for a note matched in another database than the one named now. One indexed statement when none waits,
    and for `rematch` the cheap check its docstring says. Never raises."""
    try:
        with __db.jen_db() as jdb, jdb.cursor() as cur:
            cur.execute(
                "SELECT 1 AS waits FROM reservation_notes WHERE res_key IS NULL AND host_id IS NOT NULL LIMIT 1"
            )
            waits = bool(cur.fetchone())
    except Exception as error:
        logger.error(f"reservation notes: could not be asked whether a note waits for its key: {type(error).__name__}")
        return
    if waits:
        follow_hosts()
    rematch()


def without_a_reservation():
    """(Q268, BQ10) `(count, at_least)`: how many of the notes held by a key have no reservation with that key in Kea now, looked for through the door
    (`reservation_by_key`), at most `ORPHAN_CAP` keys per call (`at_least` is True when there were more notes than that). None when Kea's reservations
    could not be asked: nothing is said then, not "none". Read only."""
    try:
        with __db.jen_db() as jdb, jdb.cursor() as cur:
            cur.execute(
                "SELECT res_key FROM reservation_notes WHERE res_key IS NOT NULL AND res_key NOT LIKE %s ORDER BY id LIMIT %s",
                (GONE + "%", ORPHAN_CAP + 1),
            )
            keys = [row["res_key"] for row in cur.fetchall()]
        at_least = len(keys) > ORPHAN_CAP
        missing = 0
        with __store.statements() as kdb, kdb.cursor() as cur:
            for key in keys[:ORPHAN_CAP]:
                try:
                    subnet_id, id_type, identifier = __store.parse_reservation_key(key)
                except ValueError:
                    continue
                cur.reservation_by_key(subnet_id, __store.IDENTIFIER_TYPES.index(id_type), identifier)
                if cur.fetchone() is None:
                    missing += 1
        return missing, at_least
    except Exception as error:
        logger.warning(
            f"reservation notes: Kea's reservations could not be asked for the notes' keys: {type(error).__name__}"
        )
        return None


def rekey_hosts(host_ids) -> int:
    """After Jen itself changed the identifier of reservations in Kea's database (the identifier repair): the note of each of `host_ids` follows
    its reservation to the new key. How many notes moved. A key that already holds ANOTHER note is the repaired reservation's: its own note (the one
    that was on the row being repaired) takes the key, and the note it displaces is marked gone by `_place`'s rule (Q268, BQ10). A row with no note
    of its own moves nothing. Never raises."""
    host_ids = [int(host_id) for host_id in host_ids]
    if not host_ids:
        return 0
    moved = 0
    try:
        keys = _keys_of_hosts(host_ids)
        identity = getattr(keys, "identity", None)
        with __db.jen_db() as jdb:
            for host_id, key in keys.items():
                with jdb.cursor() as cur:
                    cur.execute("SELECT id FROM reservation_notes WHERE host_id=%s", (host_id,))
                    own = cur.fetchone()
                    if not own:
                        continue
                    cur.execute("SELECT id, host_id FROM reservation_notes WHERE res_key=%s", (key,))
                    holder = cur.fetchone()
                    if holder and holder["id"] == own["id"]:
                        continue
                    if holder:
                        label = str(holder["host_id"]) if holder["host_id"] is not None else "n" + str(holder["id"])
                        cur.execute(
                            "UPDATE reservation_notes SET res_key=%s WHERE id=%s AND res_key=%s",
                            (GONE + label, holder["id"], key),
                        )
                    cur.execute(
                        "UPDATE reservation_notes SET res_key=%s, matched_on=IF(matched_on IS NULL, NULL, COALESCE(%s, matched_on)) WHERE id=%s",
                        (key, identity, own["id"]),
                    )
                    moved += cur.rowcount
            jdb.commit()
    except Exception as error:
        logger.error(
            f"reservation notes: could not follow reservations whose identifier was repaired: {type(error).__name__}"
        )
    return moved

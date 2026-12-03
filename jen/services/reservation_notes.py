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
"""

import logging

import jen.models.db as __db
import jen.services.kea_store as __store

logger = logging.getLogger(__name__)

#: What `res_key` holds for a note whose reservation is not in Kea's database: this and the row id it had. Not a key (`parse_reservation_key` refuses it).
GONE = "gone~"

#: How many notes one pass of `follow_hosts` reads from Kea's database in one statement.
BATCH = 500


def key_of_row(row) -> str | None:
    """The key of a row of Kea's `hosts` table as the engine's statements give it (`subnet_id`, `id_type` 0 to 4, `mac_hex` the whole identifier
    in hex), or None when the row has no IPv4 subnet or is not a reservation Kea could hold (then it has no note). A row that lacks one of the
    three columns is a statement's fault and raises KeyError: answered with None, a list read by such a statement would lose every note and
    every link without a word."""
    try:
        return __store.reservation_key(
            int(row["subnet_id"]), __store.IDENTIFIER_TYPES[int(row["id_type"])], str(row["mac_hex"] or "")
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
        cur.execute(
            "INSERT INTO reservation_notes (res_key, host_id, notes) VALUES (%s,%s,%s) ON DUPLICATE KEY UPDATE notes=%s, host_id=%s",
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


def _keys_of_hosts(host_ids) -> dict:
    """`{host_id: key}` for the rows of `host_ids` that are in Kea's database now and have a key."""
    out = {}
    with __store.statements() as kdb, kdb.cursor() as cur:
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


def follow_hosts(include_gone: bool = False) -> tuple:
    """Gives a key to every note that has a row id and none (and, with `include_gone`, looks again for the ones marked gone). `(filled, gone,
    waiting)`: how many notes were given their key, how many were marked as belonging to a reservation that is not in Kea's database, and how
    many still wait because Kea's database is not read on this install or did not answer.

    One note at a time and each on its own guard (`WHERE id=... AND res_key ...`), so two passes at once, or a pass that stops half way, leave
    every note either as it was or done. A note whose key another note already holds is marked gone: the other one is the reservation's note.
    Never raises."""
    filled = gone = 0
    try:
        with __db.jen_db() as jdb:
            with jdb.cursor() as cur:
                if include_gone:
                    cur.execute(
                        "SELECT id, host_id, res_key FROM reservation_notes WHERE host_id IS NOT NULL AND (res_key IS NULL OR res_key LIKE %s)",
                        (GONE + "%",),
                    )
                else:
                    cur.execute(
                        "SELECT id, host_id, res_key FROM reservation_notes WHERE res_key IS NULL AND host_id IS NOT NULL"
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
            for row in rows:
                key = keys.get(row["host_id"])
                was = row["res_key"]
                with jdb.cursor() as cur:
                    if key:
                        cur.execute("SELECT 1 AS taken FROM reservation_notes WHERE res_key=%s", (key,))
                        if cur.fetchone():
                            key = None
                    if key:
                        # `<=>` is equal-or-both-NULL: the row is moved only while it still holds what was read (a second pass at once)
                        cur.execute(
                            "UPDATE reservation_notes SET res_key=%s WHERE id=%s AND res_key <=> %s",
                            (key, row["id"], was),
                        )
                        filled += cur.rowcount
                    elif was is None:
                        cur.execute(
                            "UPDATE reservation_notes SET res_key=%s WHERE id=%s AND res_key IS NULL",
                            (GONE + str(row["host_id"]), row["id"]),
                        )
                        gone += cur.rowcount
                jdb.commit()
    except Exception as error:
        logger.error(f"reservation notes: could not be moved to their reservations' keys: {type(error).__name__}")
        return filled, gone, -1
    return filled, gone, 0


def ensure() -> None:
    """Before a note is read or written: if a note waits for its key (after the upgrade, or after a restore of a backup made before it),
    `follow_hosts` runs. One indexed statement when none waits. Never raises."""
    try:
        with __db.jen_db() as jdb, jdb.cursor() as cur:
            cur.execute(
                "SELECT 1 AS waits FROM reservation_notes WHERE res_key IS NULL AND host_id IS NOT NULL LIMIT 1"
            )
            if not cur.fetchone():
                return
    except Exception as error:
        logger.error(f"reservation notes: could not be asked whether a note waits for its key: {type(error).__name__}")
        return
    follow_hosts()


def rekey_hosts(host_ids) -> int:
    """After Jen itself changed the identifier of reservations in Kea's database (the identifier repair): the note of each of `host_ids` follows
    its reservation to the new key. How many notes moved. Never raises."""
    host_ids = [int(host_id) for host_id in host_ids]
    if not host_ids:
        return 0
    moved = 0
    try:
        keys = _keys_of_hosts(host_ids)
        with __db.jen_db() as jdb:
            for host_id, key in keys.items():
                with jdb.cursor() as cur:
                    cur.execute("SELECT 1 AS taken FROM reservation_notes WHERE res_key=%s", (key,))
                    if cur.fetchone():
                        continue
                    cur.execute("UPDATE reservation_notes SET res_key=%s WHERE host_id=%s", (key, host_id))
                    moved += cur.rowcount
            jdb.commit()
    except Exception as error:
        logger.error(
            f"reservation notes: could not follow reservations whose identifier was repaired: {type(error).__name__}"
        )
    return moved

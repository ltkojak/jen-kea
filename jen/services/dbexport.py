"""
jen/services/dbexport.py
────────────────────────
Database export, import, backup scheduling, and migration logic.
All operations clearly labeled by which database they touch (Jen or Kea).
"""

import contextlib
import gzip
import json
import logging
import os
import re
import shutil
import tempfile
from datetime import datetime

import pymysql
import pymysql.cursors

from jen import extensions
from jen.services.reltime import plural as _plural

logger = logging.getLogger(__name__)

BACKUP_DIR = extensions.CONTENT_BACKUP_DIR
SCHEMA_VERSION = 1  # bump when export format changes

# v5.67.0-beta.11 (Q123) — export FORMAT 3 (`_meta.format`, separate from SCHEMA_VERSION above, which gates
# "is this file from a newer Jen"). Formats 1 and 2 wrote a binary column's bytes as a bare hex STRING, and
# nothing anywhere decoded it: Kea's hosts.dhcp_identifier, lease4.hwaddr, dhcp4_options.value and the v6
# duid/hwaddr came back from an import, a restore or a migration as the ASCII of their own hex — the
# six-byte MAC 34:13:43:e6:0e:2a restored as the twelve bytes of the text "341343e60e2a", and Kea no longer
# matched the client. Format 3 writes a binary value as {"$bin": "<hex>"}: a typed, self-describing
# object, so a plain string that merely LOOKS like hex stays a string. `_meta.binary_columns` records which
# columns information_schema called binary/varbinary/blob at export time (for a human and for a test — the
# importer decodes by the TARGET's own schema, never by trusting this).
EXPORT_FORMAT = 3
BIN_TAG = "$bin"
_BINARY_DATA_TYPES = ("binary", "varbinary", "tinyblob", "blob", "mediumblob", "longblob")
_HEX_PAIRS = re.compile(r"^(?:[0-9A-Fa-f]{2})*$")

# ── Jen tables available for export ──────────────────────────────────────────
JEN_TABLES = {
    "users": "User accounts (includes password hashes — handle with care)",
    "devices": "Device inventory (MAC, hostname, manufacturer, notes)",
    "reservation_notes": "Notes attached to Kea reservations",
    "settings": "All Jen application settings",
    "alert_channels": (
        "Alert channel configuration (Telegram etc.). Delivery tokens in the "
        "config column are encrypted at rest; the key lives in the config directory, NOT in "
        "this export — channels will not deliver after restore onto a different "
        "install until their tokens are re-entered."
    ),
    "alert_templates": "Custom alert message templates",
    "alert_log": "Historical alert delivery log",
    "saved_searches": "Saved filter presets",
    "dashboard_prefs": "Per-user dashboard widget layout",
    "user_nav": "Per-user navigation (top-row favorites and the phone bar)",
    "mfa_methods": "MFA method records (TOTP secrets encrypted at rest; the key lives in the config directory, NOT in this export — secrets will not restore onto a different install)",
    "mfa_backup_codes": "MFA backup/recovery codes",
    "mfa_trusted_devices": "Trusted device tokens for MFA bypass",
    "api_keys": "API key records (hashed — raw keys not recoverable)",
    "audit_log": "Full audit trail (can be large)",
    "lease_history": "Historical lease count snapshots",
    "subnet_notes": "Notes attached to subnets",
    "backup_schedule": "Backup scheduler configuration",
    # v5.44.0 (Q45) — added while auditing this list against every table a
    # migration creates (PENDING.md's Q45: "check _validate_tables' known
    # list covers everything migrations create"). These were always
    # missing from a "full" export, not just from the new recovery
    # bundle — this fixes the pre-existing regular Backups feature too.
    "webauthn_credentials": "Passkey credentials (public keys only — nothing here lets a passkey be replayed elsewhere)",
    "login_attempts": "Rate-limiting log of recent login attempts, by IP and username",
    "login_lockouts": "Permanent login lockouts (an address or a username locked until an administrator clears it; a restore that forgot them would lift every one)",
    "mfa_attempts": "MFA brute-force throttling log",
    "plugins": "Installed plugin records (id, version, enabled state)",
    "plugin_schema_migrations": "Per-plugin schema migration tracking",
    "plugin_tables": "Which database tables each plugin owns (so an uninstalled plugin's data stays in every backup)",
    "kea_config_revisions": (
        "Kea config history Jen has pushed or noticed — config bodies are encrypted at rest; "
        "the key lives in the config directory, NOT in this export"
    ),
    "lease6_history": "Historical IPv6 lease count snapshots",
    "device_duids": "Which IPv6 client identifier (DUID) belongs to which device, learned from Kea or linked by hand",
    "server_stats": "Packet health snapshots (statistic-get-all counters per server)",
    "events": "The event stream (lease/reservation/config/HA/drift/alert activity)",
    "client_problems": "The Problems inbox: clients that had DHCP trouble, per server and kind (rebuilt by the sweep every five minutes; rows are kept 30 days)",
    # v5.49.0-beta.3 — schema_migrations travels with the data. Left out, a
    # restored database looked brand new to the migration runner and every
    # migration re-ran on the next boot (idempotent, but slow and noisy, and
    # a restore onto a NEWER Jen applied later migrations twice over).
    "schema_migrations": "Which schema migrations this database has applied (tiny)",
}

# ── Kea tables available for export ──────────────────────────────────────────
# v5.67.0-beta.11 (Q123, item b) — the scheduled and manual "Kea" backup used to be TWO tables (hosts and
# dhcp4_options): no IPv6 reservation, no v6 option, no lease — yet the setup page called the box "Kea's
# database". The backup group is now `reservations_all` and is labeled for what it holds, everywhere. Tables
# are listed in FOREIGN-KEY order (hosts before the option and v6 rows that point at it); the importer
# restores in this order whatever order a file lists them in. A table that does not exist on this Kea is
# left out of the export (never an empty stand-in).
KEA_BACKUP_GROUP = "reservations_all"
KEA_BACKUP_LABEL = "Kea reservations (IPv4 and IPv6)"
#: (Q270, BS28) What the Kea part is called where it is a `kea-api` file: asked of Kea, IPv4 only, and there is no database of Jen's to name.
KEA_API_BACKUP_LABEL = "Kea reservations (IPv4, asked of Kea)"
BACKUP_STATUS_MAX = 255  # backup_schedule.last_status is VARCHAR(255)


def kea_backup_label() -> str:
    """(Q270, BS28) The one source of the Kea part's name on the Backups and Schedule tabs, the flash and the schedule's status."""
    from jen.services import kea_store

    try:
        if kea_store.export_kind() == kea_store.EXPORT_API:
            return KEA_API_BACKUP_LABEL
    except (
        Exception
    ) as e:  # a name is never worth a failed backup status: Kea cannot be asked, the page says so elsewhere
        logger.info("the Kea backup's name was not looked up: %s", type(e).__name__)
    return KEA_BACKUP_LABEL


def _cut_status(status: str) -> str:
    """(Q270, BS27) `status` as the schedule's status column can hold it: at most 255 characters, ending in an ellipsis when it was cut."""
    if len(status) <= BACKUP_STATUS_MAX:
        return status
    return status[: BACKUP_STATUS_MAX - 1] + "…"


KEA_EXPORT_GROUPS = {
    "reservations_all": {
        "label": KEA_BACKUP_LABEL,
        "description": "Every permanent host reservation, IPv4 and IPv6, with its host-scoped options (the options set on a reservation — not global, subnet or class options): hosts, dhcp4_options, dhcp6_options, ipv6_reservations. This is what the scheduled and manual backups save, and what you want to migrate. It is not Kea's leases and not Kea's configuration.",
        "tables": ["hosts", "dhcp4_options", "dhcp6_options", "ipv6_reservations"],
    },
    "reservations": {
        "label": "Kea reservations — IPv4 only",
        "description": "The IPv4 half of the group above (hosts + per-host DHCP options), kept for exports that predate it.",
        "tables": ["hosts", "dhcp4_options"],
    },
    "leases": {
        "label": "Active Leases (lease4)",
        "description": "Dynamic leases currently active. These are transient — they expire and renew automatically — so they are never part of a backup. Only export if you need a point-in-time snapshot.",
        "tables": ["lease4"],
    },
}

#: (Q269) the tables of the lease group: read from Kea's database only where leases are (`kea_store.supports("lease_table_export")`)
KEA_LEASE_TABLES = tuple(KEA_EXPORT_GROUPS["leases"]["tables"])
KEA_ALL_TABLES = {t for grp in KEA_EXPORT_GROUPS.values() for t in grp["tables"]}
# the order an import restores in: parents before the rows that reference them
KEA_RESTORE_ORDER = ["hosts", "dhcp4_options", "dhcp6_options", "ipv6_reservations", "lease4"]

# v7.1.0-beta.1 (Q233) — the export page picks TABLES, the way the Jen card always has: an All box and one tick
# box per table, so every Kea table can go in one file (the three radio groups could not put a lease snapshot
# beside the reservations). The groups stay: a backup, a migration and `group=` posted by a script still name
# one. Listed in restore order; `lease4` is the one table that is not ticked when the page opens.
KEA_EXPORT_TABLES = {
    "hosts": "Host reservations, IPv4 and IPv6: one row per reservation",
    "dhcp4_options": "DHCPv4 options set on a reservation (not global, subnet or class options)",
    "dhcp6_options": "DHCPv6 options set on a reservation (not global, subnet or class options)",
    "ipv6_reservations": "The IPv6 addresses and prefixes of a reservation",
    "lease4": "Active IPv4 leases: a point-in-time snapshot, never part of a backup",
}
KEA_EXPORT_DEFAULT_TABLES = tuple(KEA_EXPORT_GROUPS[KEA_BACKUP_GROUP]["tables"])
KEA_CUSTOM_GROUP = "custom"


def kea_export_selection(tables):
    """Pure: the tables a Kea export was asked for, as `(tables in restore order, group)`. `group` is the id
    of the KEA_EXPORT_GROUPS entry that holds exactly these tables, so a file of the four reservation tables
    is still a `reservations_all` file whoever picked them, and KEA_CUSTOM_GROUP for any other set. Raises
    ValueError for an empty selection or a name that is not an exportable Kea table."""
    picked = list(dict.fromkeys(tables or []))
    if not picked:
        raise ValueError("No Kea table was chosen.")
    for name in picked:
        if name not in KEA_EXPORT_TABLES:
            raise ValueError("Not an exportable Kea table.")
    wanted = [t for t in KEA_RESTORE_ORDER if t in picked]
    for group_id, grp in KEA_EXPORT_GROUPS.items():
        if grp["tables"] == wanted:
            return wanted, group_id
    return wanted, KEA_CUSTOM_GROUP


# v5.67.0-beta.13 (Q127, item e) — Kea's dhcp_option_scope numbers a HOST's options 3 (0 global, 1 subnet,
# 2 client-class, 3 host, 4 shared-network, 5 pool, 6 pd-pool). Read from the real table AND from the scope_id
# Kea's own reservation-add writes, on 3.0.3, 3.2.0 and 3.3.1 (tests/kea_compat/test_db_moves.py).
KEA_HOST_OPTION_SCOPE = 3

# One fixed query per exportable table — never `SELECT *` over a table that holds more than the group is about.
# The options tables also hold the global, subnet, class, shared-network and pool options of Kea's config
# backend; a RESERVATION move carries the options set on a reservation only (host_id set AND the host scope),
# because restoring or copying the rest by their auto-increment ids would write them over whatever options the
# target has — and, on a source that really uses the config backend, would hit the real schema's foreign keys into
# dhcp4_subnet / dhcp4_shared_network / dhcp4_pool / dhcp4_client_class, which are empty on a freshly initialized
# target. hosts, ipv6_reservations and lease4 are wholly what their group says they are (absent here = no filter).
#
# v5.67.0-beta.17 (Q131) — KEA_TABLE_WHERE is the ONE place that says so, and KEA_EXPORT_SQL is built from it, so the
# export (`_stream_table_rows`) and the migration (`_copy_table_rows`, and the count/sample verification, which
# apply the same predicate on the SOURCE side) can never disagree about what a reservation move is. The migration
# used to `SELECT *` the options tables: a source with a config backend failed with a foreign-key error after the
# hosts were copied, and one without wrote its global options into the target by the source's option_ids.
# tests/test_kea_export_queries.py refuses an unfiltered options query and a table with no entry in the dict.
KEA_TABLE_WHERE = {
    "dhcp4_options": f"host_id IS NOT NULL AND scope_id = {KEA_HOST_OPTION_SCOPE}",
    "dhcp6_options": f"host_id IS NOT NULL AND scope_id = {KEA_HOST_OPTION_SCOPE}",
}


def _kea_select(table: str) -> str:
    where = KEA_TABLE_WHERE.get(table)
    return f"SELECT * FROM `{table}`" + (f" WHERE {where}" if where else "")  # nosec B608 - a fixed per-table query: the table is one of Jen's literal Kea table names and the predicate is a module constant, never request data


KEA_EXPORT_SQL = {t: _kea_select(t) for t in KEA_ALL_TABLES}


def _validate_tables(requested, known):
    """Filter requested table names down to only those in `known`.

    This is the single choke point protecting every f-string table-name
    interpolation in this module (SELECT * FROM `{table}`,
    DELETE FROM `{tbl}`, DROP TABLE IF EXISTS `{tbl}`, etc.) from SQL
    injection via crafted form data or a maliciously-edited uploaded export
    file. Anything not in the known whitelist is silently dropped rather than
    passed through to a query.
    """
    if requested is None:
        return None
    known_set = set(known)
    # (Q237, AV5) each name once, in the order asked: a name sent twice was a table exported twice under one JSON key
    return [t for t in dict.fromkeys(requested) if t in known_set]


#: what a failed Kea migration says when neither the rollback nor the delete of its own rows was confirmed (Q244, BB30): never "rolled back"
KEA_MIGRATION_NOT_UNDONE = (
    "the target did not confirm the rollback and the rows this run had copied could not be removed, so some of them may be there. "
    "Nothing that was there before was touched. Look at the target before migrating again."
)

# ─────────────────────────────────────────────────────────────────────────────
# Internal helpers
# ─────────────────────────────────────────────────────────────────────────────


def _direct_jen_conn():
    from jen.models.db import SESSION_TIME_ZONE_INIT, _ssl_kwargs

    return pymysql.connect(
        host=extensions.JEN_DB_HOST,
        user=extensions.JEN_DB_USER,
        password=extensions.JEN_DB_PASS,
        database=extensions.JEN_DB_NAME,
        cursorclass=pymysql.cursors.DictCursor,
        connect_timeout=10,
        charset="utf8mb4",
        init_command=SESSION_TIME_ZONE_INIT,
        **_ssl_kwargs(extensions.JEN_DB_SSL_CA),
    )


def _direct_kea_conn():
    from jen.models.db import SESSION_TIME_ZONE_INIT, _ssl_kwargs

    # (Q265, BO2) a blank `[kea_db] host` is "no Kea database", here as everywhere since 7.3.0-beta.1 (`jen.models.db.get_kea_db`): PyMySQL reads a
    # blank host as the local machine, and the export, the backup, the import and the migration dialed it. The same connection failure, the same
    # sentence, and nothing dialed.
    if not (extensions.KEA_DB_HOST or "").strip():
        raise pymysql.err.OperationalError(2003, "no Kea database is configured ([kea_db] host is blank)")
    return pymysql.connect(
        host=extensions.KEA_DB_HOST,
        port=extensions.KEA_DB_PORT,
        user=extensions.KEA_DB_USER,
        password=extensions.KEA_DB_PASS,
        database=extensions.KEA_DB_NAME,
        cursorclass=pymysql.cursors.DictCursor,
        connect_timeout=10,
        charset="utf8mb4",
        init_command=SESSION_TIME_ZONE_INIT,
        **_ssl_kwargs(extensions.KEA_DB_SSL_CA),
    )


def _direct_conn(host, port, user, password, database, ssl_ca=""):
    """`ssl_ca` (v5.67.0-beta.8, Q120, item g) — empty (every migration target, as before) passes no ssl
    kwarg at all; the setup wizard's Connect test passes [kea_db] ssl_ca so it tests the connection the
    pool will actually make."""
    from jen.models.db import SESSION_TIME_ZONE_INIT, _ssl_kwargs

    return pymysql.connect(
        host=host,
        port=int(port),
        user=user,
        password=password,
        database=database,
        cursorclass=pymysql.cursors.DictCursor,
        connect_timeout=10,
        charset="utf8mb4",
        init_command=SESSION_TIME_ZONE_INIT,
        **_ssl_kwargs(ssl_ca),
    )


def _clean_row(row):
    """One row, datetimes ISO-formatted and binary values written as a TAGGED object — the cleanup
    every streamed export (_stream_table_rows) applies to a row (v5.66.0-beta.4, Q106). Until v5.67.0-beta.11 (Q123) a
    binary value became a bare hex string here, which nothing ever decoded (see EXPORT_FORMAT above);
    it is `{"$bin": "<hex>"}` now. Used for EXPORT only: a database-to-database migration copies the
    driver's own values (bytes as bytes) and never goes through this."""
    clean = {}
    for k, v in row.items():
        if isinstance(v, (datetime,)):
            clean[k] = v.isoformat() if v else None
        elif isinstance(v, (bytes, bytearray)):
            clean[k] = {BIN_TAG: bytes(v).hex()}
        else:
            clean[k] = v
    return clean


def _binary_columns(conn, tables) -> dict[str, list[str]]:
    """{table: [column, ...]} — every column of the given tables that information_schema says is
    binary/varbinary/blob in the CURRENT database. Only tables with at least one are returned."""
    tables = list(tables)
    if not tables:
        return {}
    placeholders = ", ".join(["%s"] * len(tables))
    types = ", ".join(f"'{t}'" for t in _BINARY_DATA_TYPES)
    with conn.cursor() as cur:
        cur.execute(
            f"SELECT table_name AS tbl, column_name AS col FROM information_schema.columns "
            f"WHERE table_schema = DATABASE() AND table_name IN ({placeholders}) "
            f"AND data_type IN ({types}) ORDER BY table_name, ordinal_position",
            tables,
        )
        found: dict[str, list[str]] = {}
        for r in cur.fetchall():
            found.setdefault(r["tbl"], []).append(r["col"])
    return found


class BinaryValueError(ValueError):
    """A value bound for a binary column that cannot be decoded safely. Names the table and column so the
    result line tells the operator exactly what to look at; never raised for a value that decodes."""


def _target_binary_columns(conn, table) -> set[str]:
    """The columns of `table` that the TARGET database says are binary — the importer's only source of
    truth for what a bare string in an older export must be decoded as."""
    return set(_binary_columns(conn, [table]).get(table, []))


def _decode_import_rows(table, rows, cols, binary_cols, fmt):
    """The rows' values for `cols`, ready to bind: a `{"$bin": hex}` object becomes bytes (in ANY column — the
    tag is self-describing); a bare string bound for a column the target says is binary is decoded as hex in a
    format-1/2 file (that is what those formats wrote) and REFUSED in a format-3 file (which tags every
    binary value, so a bare string there is a hand-edited file). Anything not valid hex raises
    BinaryValueError naming the column — text is never inserted into a binary column. A string bound for a
    non-binary column is never touched, whatever it looks like."""
    out = []
    for n, row in enumerate(rows, 1):
        vals = []
        for c in cols:
            v = row.get(c)
            if isinstance(v, dict) and set(v) == {BIN_TAG}:
                h = v[BIN_TAG]
                if not isinstance(h, str) or not _HEX_PAIRS.match(h):
                    raise BinaryValueError(f"{table}.{c} (row {n}): the tagged binary value is not valid hex")
                vals.append(bytes.fromhex(h))
            elif c in binary_cols and isinstance(v, str):
                if fmt >= 3:
                    raise BinaryValueError(
                        f"{table}.{c} (row {n}): a format-{fmt} export tags every binary value, "
                        f"but this one is a bare string"
                    )
                if not _HEX_PAIRS.match(v):
                    raise BinaryValueError(f"{table}.{c} (row {n}): {v[:24]!r} is not valid hex for a binary column")
                vals.append(bytes.fromhex(v))
            else:
                vals.append(v)
        out.append(vals)
    return out


def _table_exists(conn, table):
    with conn.cursor() as cur:
        cur.execute("SHOW TABLES LIKE %s", (table,))
        return bool(cur.fetchone())


def _get_table_columns(conn, table):
    """Return the real column names for `table` from the live schema.

    `table` must already be validated against a known-table whitelist by the
    caller (SQL identifiers can't be parameterized with %s). Used to filter
    untrusted column names — e.g. from an uploaded import file — down to
    columns that actually exist, before they're interpolated into an INSERT.
    """
    with conn.cursor() as cur:
        cur.execute(f"SHOW COLUMNS FROM `{table}`")
        return {row["Field"] for row in cur.fetchall()}


def _row_count(conn, table, where=None):
    """Rows in `table`, or — with `where`, a predicate from KEA_TABLE_WHERE (never request data) — the rows that
    predicate selects (v5.67.0-beta.17, Q131: how many rows of a Kea options table a reservation move carries)."""
    if not _table_exists(conn, table):
        return 0
    with conn.cursor() as cur:
        sql = f"SELECT COUNT(*) as cnt FROM `{table}`" + (f" WHERE {where}" if where else "")  # nosec B608 - a fixed per-table query: the table is a name from Jen's own lists and the predicate is a module constant from KEA_TABLE_WHERE, never request data
        cur.execute(sql)
        return cur.fetchone()["cnt"]


def _make_metadata(db_label, tables_included, extra=None):
    meta = {
        "jen_export_version": SCHEMA_VERSION,
        "jen_app_version": extensions.cfg.get("jen", "version", fallback="unknown") if extensions.cfg else "unknown",
        "database": db_label,  # "jen" or "kea"
        "exported_at": datetime.utcnow().isoformat() + "Z",
        "tables": tables_included,
    }
    if extra:
        meta.update(extra)
    return meta


def publish_backup(final_path, write_fn):
    """Write a backup atomically: `write_fn(fileobj)` into a 0600 temp file in the SAME
    directory as `final_path` (so the final `os.replace` is a same-filesystem rename, never
    a copy), fsync'd before the rename, with the directory entry fsync'd afterward (best
    effort — not every filesystem/platform supports it). On any exception the temp file is
    removed and `final_path` is never created or modified at all — a writer that dies
    halfway, or an ENOSPC mid-write, leaves nothing that could ever list as a backup
    (v5.66.0-beta.6, Q108: this and the streamed export finally line up — a partial backup
    used to be exactly as visible as a good one). `write_fn`'s return value, if any, is
    passed straight through, so a caller that needs it (write_jen_export's meta dict) doesn't
    have to smuggle it out through a closure."""
    directory = os.path.dirname(final_path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".part-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            result = write_fn(f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, final_path)
    except Exception:
        with contextlib.suppress(OSError):
            os.remove(tmp_path)
        raise
    with contextlib.suppress(OSError):
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    return result


def _sidecar_path(backup_path: str) -> str:
    if backup_path.endswith(".json.gz"):
        return backup_path[: -len(".json.gz")] + ".meta.json"
    return backup_path + ".meta.json"


def _write_meta_sidecar(backup_path: str, meta: dict) -> None:
    """The `<name>.meta.json` sidecar `list_backups()` reads INSTEAD of opening the
    (possibly huge) backup file itself (v5.66.0-beta.6, Q108) — written right after the
    backup is published, through the same `publish_backup()` as the backup itself, so a
    sidecar can never half-exist either."""
    sidecar = _sidecar_path(backup_path)
    payload = {
        "database": meta.get("database"),
        "tables": meta.get("tables"),
        "plugin_tables": meta.get("plugin_tables") or {},
        "exported_at": meta.get("exported_at"),
        "jen_version": meta.get("jen_app_version") or meta.get("jen_version"),
        "compressed_bytes": os.path.getsize(backup_path) if os.path.isfile(backup_path) else None,
        "uncompressed_bytes": meta.get("jen_db_uncompressed_bytes") or meta.get("uncompressed_bytes"),
        "row_counts": meta.get("row_counts") or {},
    }

    def write_fn(f):
        f.write(json.dumps(payload, default=str).encode("utf-8"))

    publish_backup(sidecar, write_fn)


def _write_backup(payload_dict, filename):
    """Writes `payload_dict` as gzip JSON, atomically (v5.66.0-beta.6, Q108 — through
    `publish_backup()`, so a failure mid-write leaves no final file at all, the same
    guarantee `write_jen_export`-based backups now have) and writes its `.meta.json`
    sidecar right after. Return value is unchanged (the final path) — every existing caller
    keeps working without a change."""
    os.makedirs(BACKUP_DIR, exist_ok=True)
    final_path = os.path.join(BACKUP_DIR, filename)
    uncompressed_len = {}

    def write_fn(f):
        text = json.dumps(payload_dict, default=str)
        uncompressed_len["n"] = len(text.encode("utf-8"))
        with gzip.open(f, "wt", encoding="utf-8") as gz:
            gz.write(text)

    publish_backup(final_path, write_fn)
    meta = dict(payload_dict.get("_meta") or {})
    meta["uncompressed_bytes"] = uncompressed_len.get("n")
    _write_meta_sidecar(final_path, meta)
    return final_path


def _read_backup(path):
    try:
        with gzip.open(path, "rt", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        # Try uncompressed (older exports)
        with open(path, encoding="utf-8") as f:
            return json.load(f)


def read_legacy_backup_details(filename: str) -> dict | None:
    """Parses a pre-Q108 backup (no sidecar yet) exactly once — the ONE time this ever
    costs opening the full file — and writes its sidecar so `list_backups()` never has to
    do this again for this file. Returns the sidecar dict, or None if the file is missing
    or unreadable."""
    path = os.path.join(BACKUP_DIR, os.path.basename(filename))
    if not os.path.isfile(path):
        return None
    try:
        payload = _read_backup(path)
    except Exception:
        return None
    _write_meta_sidecar(path, dict(payload.get("_meta") or {}))
    try:
        with open(_sidecar_path(path), encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────────────────
# Export
# ─────────────────────────────────────────────────────────────────────────────


def _existing_owned_tables(conn) -> dict[str, list[str]]:
    """plugins.all_owned_tables(), filtered to the tables that actually exist right now — a
    plugin whose migrations haven't run yet (or ran partway) never contributes a table nobody
    could actually export rows from (v5.66.0-beta.5, Q107).

    v5.67.0-beta.14 (Q128, item c) — plus every table the `plugin_tables` record says a plugin owns that is not
    already counted and still exists: a plugin whose code has been uninstalled keeps its tables and data (the
    Plugins page promises it), and they now stay in every backup, bundle, snapshot and migration instead of
    leaving at the next one. A recorded name must still be a plain table name and never a core table's."""
    from jen.services import plugins as _plugins

    owned = _plugins.all_owned_tables()
    result = {pid: [t for t in tables if _table_exists(conn, t)] for pid, tables in owned.items()}
    claimed = {t for tables in owned.values() for t in tables}
    if not _table_exists(conn, "plugin_tables"):
        return result
    with conn.cursor() as cur:
        cur.execute("SELECT plugin_id, table_name FROM plugin_tables ORDER BY plugin_id, table_name")
        recorded = list(cur.fetchall())
    for row in recorded:
        pid, tbl = row["plugin_id"], row["table_name"]
        if (
            tbl in claimed
            or tbl in JEN_TABLES
            or not _plugins._TABLE_NAME_RE.match(tbl)
            or not _plugins.valid_plugin_id(pid)
            or not _table_exists(conn, tbl)
        ):
            continue
        claimed.add(tbl)
        result.setdefault(pid, []).append(tbl)
    return result


def export_tables(conn=None) -> list[str]:
    """Core JEN_TABLES plus every table a currently-installed plugin owns that actually exists
    right now (v5.66.0-beta.5, Q107) — the ONE table set write_jen_export() (default,
    tables=None), both backup routes, the scheduled backup, the recovery bundle, the restore
    snapshot and migrate_jen all use, so a plugin's data is never silently left out of any of
    them. Reuses `conn` when given (write_jen_export already has one open); opens and closes
    its own otherwise."""
    own_conn = conn is None
    if own_conn:
        conn = _direct_jen_conn()
    try:
        tables = list(JEN_TABLES.keys())
        for plugin_tables in _existing_owned_tables(conn).values():
            tables.extend(plugin_tables)
        return tables
    finally:
        if own_conn:
            conn.close()


def export_table_groups(conn=None) -> dict[str, list[str]]:
    """{plugin_id: [tables]} for the export page's table picker — one group per currently-
    installed plugin whose owned tables actually exist right now (empty-table plugins are left
    out entirely, same as export_tables())."""
    own_conn = conn is None
    if own_conn:
        conn = _direct_jen_conn()
    try:
        return {pid: tables for pid, tables in _existing_owned_tables(conn).items() if tables}
    finally:
        if own_conn:
            conn.close()


def _stream_table_rows(conn, tbl, f, sql=None) -> int:
    """Write one table's rows to `f` as the inside of a JSON array, one at a time from a server-side
    cursor — never the whole table in memory. Returns the row count. The one loop write_jen_export and
    write_kea_export share (v5.67.0-beta.11, Q123): the Kea export used to build `payload["data"][tbl] =
    _dump_table(...)` and json.dumps the lot, and the callers then json.loads it again — a large lease4 was
    the case that bit."""
    count = 0
    with conn.cursor(pymysql.cursors.SSDictCursor) as cur:
        cur.execute(sql or f"SELECT * FROM `{tbl}`")  # nosec B608 - `sql` is one of KEA_EXPORT_SQL's fixed queries or `tbl` is a name from Jen's own table lists; never request data
        first_row = True
        while True:
            rows = cur.fetchmany(1000)
            if not rows:
                break
            for row in rows:
                if not first_row:
                    f.write(", ")
                first_row = False
                f.write(json.dumps(_clean_row(row), default=str))
                count += 1
    return count


def write_jen_export(path, tables=None):
    """Write the exact same JSON document export_jen() returns — `{"data": {...},
    "_meta": {...}}` (key order is free: data first here, _meta with its row_counts last) —
    straight to `path` as gzip text, one row at a time from a server-side cursor
    (`SSDictCursor` + `fetchmany`). Never holds a whole table's rows in memory, unlike the old
    "build one big dict, then json.dumps it" shape — the growth tables (audit_log especially)
    are exactly why (v5.66.0-beta.4, Q106). The recovery bundle, the manual/scheduled backup,
    and the /database/export/jen download route all write here directly now; export_jen()
    below is a thin wrapper for the few callers that still want bytes back.

    v5.66.0-beta.5 (Q107) — `tables=None` now means export_tables() (core + every existing
    plugin table), not just JEN_TABLES; an explicit `tables` list is validated against that
    same wider universe, so a caller can ask for a specific plugin's tables too. `_meta` gains
    `format: 2` and `plugin_tables: {plugin_id: {"version": <installed>, "tables": [...]}}` —
    only for plugins that actually contributed a selected table — so a restore knows exactly
    which plugins this export covers and at what version, without guessing from `data`'s keys.

    Returns the `_meta` dict actually written, plus two figures the WRITTEN document does not
    carry (they can only be known once writing is done): `jen_db_uncompressed_bytes` (the
    document's own decompressed size — `gzip.GzipFile.tell()` reports exactly this in write
    mode) and `jen_db_rows` (the row_counts total) — both for the recovery manifest's size
    guard, never written into the export file itself.

    Written 0600 when `path` is an actual path — chmod needs a filesystem name, so it's
    skipped when `path` is already an open file object (v5.66.0-beta.6, Q108:
    `publish_backup()`'s callers pass their own already-0600 temp file this way; every table
    here can carry secrets — users, api_keys, mfa_*, kea_config_revisions — so a bare-mode
    fallback here would be a real leak, never used)."""
    conn = _direct_jen_conn()
    row_counts = {}
    try:
        owned = _existing_owned_tables(conn)
        universe = list(JEN_TABLES.keys())
        for plugin_tables in owned.values():
            universe.extend(plugin_tables)
        selected = _validate_tables(tables, universe) if tables else universe
        selected_set = set(selected)
        with gzip.open(path, "wt", encoding="utf-8") as f:
            f.write('{"data": {')
            for i, tbl in enumerate(selected):
                if i:
                    f.write(", ")
                f.write(json.dumps(tbl))
                f.write(": [")
                count = _stream_table_rows(conn, tbl, f) if _table_exists(conn, tbl) else 0
                f.write("]")
                row_counts[tbl] = count
            meta = _make_metadata("jen", selected)
            meta["row_counts"] = row_counts
            meta["format"] = EXPORT_FORMAT
            meta["binary_columns"] = _binary_columns(conn, selected)
            plugin_versions = {}
            with conn.cursor() as cur:
                cur.execute("SELECT id, version FROM plugins")
                for r in cur.fetchall():
                    plugin_versions[r["id"]] = r["version"]
            # a bundled plugin merely enabled (never through the registry install flow that
            # writes a `plugins` row) has no row here at all - fall back to its manifest's own
            # version rather than recording null for every bundled plugin's export metadata.
            from jen.services import plugins as _plugins_for_versions

            for p in _plugins_for_versions.discover_plugins():
                plugin_versions.setdefault(p["id"], p.get("version"))
            plugin_tables_meta = {}
            for pid, tbls in owned.items():
                in_this_export = [t for t in tbls if t in selected_set]
                if in_this_export:
                    plugin_tables_meta[pid] = {"version": plugin_versions.get(pid), "tables": in_this_export}
            meta["plugin_tables"] = plugin_tables_meta
            if plugin_tables_meta:
                # the recovery tab's one-time notice (jen/routes/database.py) reads this: once
                # a real export has actually carried at least one plugin's tables, every earlier
                # bundle/backup taken on this install is provably superseded and the notice
                # never needs to show again.
                from jen.models.user import set_global_setting

                set_global_setting("plugin_backup_notice_seen", "1")
            f.write('}, "_meta": ')
            f.write(json.dumps(meta, default=str))
            f.write("}")
            uncompressed_bytes = f.tell()
    finally:
        conn.close()
    if isinstance(path, (str, os.PathLike)):
        os.chmod(path, 0o600)
    result = dict(meta)
    result["jen_db_uncompressed_bytes"] = uncompressed_bytes
    result["jen_db_rows"] = sum(row_counts.values())
    return result


def export_jen(tables=None):
    """
    Export selected Jen DB tables.
    tables: list of table names, or None for all.
    Returns (json_bytes, filename).

    A thin wrapper around write_jen_export (v5.66.0-beta.4, Q106): writes to a throwaway
    temp file, reads it back, deletes it. Kept for callers that genuinely want the bytes
    (a small export, or a caller with no path to stream to) rather than a memory-safety win.
    """
    import tempfile

    ts = datetime.utcnow().strftime("%Y-%m-%d-%H%M%S")
    filename = f"jen-export-{ts}.json.gz"
    fd, tmp_path = tempfile.mkstemp(suffix=".json.gz")
    os.close(fd)
    try:
        write_jen_export(tmp_path, tables)
        with gzip.open(tmp_path, "rt", encoding="utf-8") as f:
            content = f.read().encode("utf-8")
    finally:
        with contextlib.suppress(OSError):
            os.remove(tmp_path)
    return content, filename


def write_kea_export(path, group=KEA_BACKUP_GROUP, tables=None):
    """The Kea twin of write_jen_export (v5.67.0-beta.11, Q123, item c): the group's tables straight to `path`
    as gzip text, one row at a time from a server-side cursor, `_meta` last — through `publish_backup()` for
    a backup (so a failure leaves no file) or to a temp file for a download. Tables that do not exist on
    this Kea are left out of both `data` and `_meta.tables`. `_meta` carries `format: 3` and
    `binary_columns` (see EXPORT_FORMAT). Returns the `_meta` dict plus `uncompressed_bytes` (known only
    once writing is done; the backup sidecar reads it, the file itself does not carry it). Written 0600
    when `path` is an actual path.

    v7.1.0-beta.1 (Q233): `tables`, when given, is the selection instead of a group's list - any set of
    KEA_EXPORT_TABLES, written in restore order; `_meta.group` is then what `kea_export_selection` names it
    and `group` is not read."""
    if tables is not None:
        wanted, group = kea_export_selection(tables)
    elif group not in KEA_EXPORT_GROUPS:
        raise ValueError(f"Unknown export group: {group}")
    else:
        wanted = KEA_EXPORT_GROUPS[group]["tables"]
    _require_sql_tables(wanted)
    conn = _direct_kea_conn()
    row_counts = {}
    try:
        present = [t for t in wanted if _table_exists(conn, t)]
        with gzip.open(path, "wt", encoding="utf-8") as f:
            f.write('{"data": {')
            for i, tbl in enumerate(present):
                if i:
                    f.write(", ")
                f.write(json.dumps(tbl))
                f.write(": [")
                row_counts[tbl] = _stream_table_rows(conn, tbl, f, KEA_EXPORT_SQL[tbl])
                f.write("]")
            meta = _make_metadata("kea", present, {"group": group})
            meta["row_counts"] = row_counts
            meta["format"] = EXPORT_FORMAT
            meta["binary_columns"] = _binary_columns(conn, present)
            f.write('}, "_meta": ')
            f.write(json.dumps(meta, default=str))
            f.write("}")
            uncompressed_bytes = f.tell()
    finally:
        conn.close()
    if isinstance(path, (str, os.PathLike)):
        os.chmod(path, 0o600)
    result = dict(meta)
    result["uncompressed_bytes"] = uncompressed_bytes
    return result


def export_kea(group=KEA_BACKUP_GROUP):
    """
    Export Kea DB data.
    group: any key of KEA_EXPORT_GROUPS.
    Returns (json_bytes, filename) — a thin wrapper over write_kea_export (v5.67.0-beta.11, Q123), for
    the callers that genuinely want bytes back; the download and both backup paths stream instead.
    """
    if group not in KEA_EXPORT_GROUPS:
        raise ValueError(f"Unknown export group: {group}")
    ts = datetime.utcnow().strftime("%Y-%m-%d-%H%M%S")
    filename = f"kea-{group}-export-{ts}.json.gz"
    fd, tmp_path = tempfile.mkstemp(suffix=".json.gz")
    os.close(fd)
    try:
        write_kea_export(tmp_path, group)
        with gzip.open(tmp_path, "rt", encoding="utf-8") as f:
            content = f.read().encode("utf-8")
    finally:
        with contextlib.suppress(OSError):
            os.remove(tmp_path)
    return content, filename


# ── the export of an install that has no account on Kea's database (Q269, R37) ──────────────────────────────
# `database: "kea-api"`, `kea_api_version: 1`. The envelope is the one of every other export (`_envelope_problem`); `data.reservations` is the
# list of Kea's own reservation objects as `reservation-get-page` returned them, and `_meta.kea` says which Kea answered. The reservations of
# Kea's CONFIGURATION FILE are not in it: they are in Kea's configuration, which Config history and the config backup hold.
KEA_API_KIND = "kea-api"
KEA_API_VERSION = 1
KEA_API_NOT_INCLUDED = [
    "reservations in Kea's configuration file (Config history and the configuration backup hold them)",
    "IPv6 reservations",
    "leases",
]
KEA_API_LABEL = "Kea reservations (hosts database, through Kea)"


class KeaExportNotApplicable(Exception):
    """This install has no Kea reservations an export can hold (Kea keeps them in its configuration file). `public` is the sentence; it is not a failure."""

    def __init__(self, public):
        self.public = public
        super().__init__(public)


def _require_sql_tables(wanted):
    """A raw-table export reads Kea's MySQL tables: refused with the sentence of `kea_store.supports` where Jen has no account on them (the reservation
    tables) or where the lease table is not read from there (`lease4`). Raises `StoreUnavailable`."""
    from jen.services import kea_store

    if any(t not in KEA_LEASE_TABLES for t in wanted):
        kea_store.needs_sql(kea_store.HOSTS)
    if any(t in KEA_LEASE_TABLES for t in wanted):
        ok, sentence = kea_store.supports("lease_table_export")
        if not ok:
            raise kea_store.StoreUnavailable(sentence)


def write_kea_api_export(path):
    """The `kea-api` export (Q269, R37): every reservation of Kea's hosts database, asked of Kea, as gzip JSON at `path`. Kea is asked BEFORE anything is
    written, and a Kea that did not answer in full raises `StoreUnavailable`: through `publish_backup` that leaves no file. Returns the `_meta` dict plus
    `uncompressed_bytes`, as `write_kea_export` does. Written 0600 when `path` is an actual path."""
    from jen.services import kea_store

    got = kea_store.export_reservations()
    reservations = got["reservations"]
    meta = _make_metadata(KEA_API_KIND, ["reservations"], {"group": KEA_API_KIND})
    meta["kea_api_version"] = KEA_API_VERSION
    meta["kea"] = {"version": got["version"], "server": got["server"]}
    meta["not_included"] = list(KEA_API_NOT_INCLUDED)
    meta["row_counts"] = {"reservations": len(reservations)}
    text = json.dumps({"data": {"reservations": reservations}, "_meta": meta}, default=str)
    with gzip.open(path, "wt", encoding="utf-8") as f:
        f.write(text)
    if isinstance(path, (str, os.PathLike)):
        os.chmod(path, 0o600)
    result = dict(meta)
    result["uncompressed_bytes"] = len(text.encode("utf-8"))
    return result


def write_kea_backup(path):
    """The Kea part of a backup, whichever kind this install writes (`kea_store.export_kind`): today's raw-table export where reservations are read from
    Kea's MySQL tables, the `kea-api` export where they are asked of Kea, and `KeaExportNotApplicable` (no file, no error) where Kea keeps them in its
    configuration file only. For `publish_backup`."""
    from jen.services import kea_store

    kind = kea_store.export_kind()
    if kind == kea_store.EXPORT_TABLES:
        return write_kea_export(path, KEA_BACKUP_GROUP)
    if kind == kea_store.EXPORT_API:
        return write_kea_api_export(path)
    raise KeaExportNotApplicable(kea_store.EXPORT_NONE_SENTENCE)


# ─────────────────────────────────────────────────────────────────────────────
# Import / Restore
# ─────────────────────────────────────────────────────────────────────────────


class AdmissionRefused(Exception):
    """Raised by admission_check() — refused before anything is touched. Each caller
    translates this into its own idiom: jen.tools.restore wraps it as RestoreRefused (adding
    the runbook pointer and the free-up-memory suggestions); the ordinary import page catches
    it and flashes the message, same as any other pre-parse refusal."""


def admission_check(
    incoming_bytes: int,
    existing_bytes: int,
    available_bytes: int,
    factor: float,
    free_disk_bytes: int | None = None,
    needed_disk_bytes: int | None = None,
) -> None:
    """The one shared rule behind both the restore's pre-flight check (jen.tools.restore
    .check_memory()) and the ordinary import page's pre-flight check (v5.66.0-beta.6, Q108):
    refuses when `max(incoming_bytes, existing_bytes) × factor` exceeds `available_bytes` —
    weighing the LARGER of the two sides, never the incoming one alone, since a small bundle
    restored onto a box with a large existing database still has to hold that existing
    database's export in memory during the pre-restore snapshot and any later rollback. The
    disk check is entirely optional (skipped unless both `free_disk_bytes` and
    `needed_disk_bytes` are given — the import page's own upload cap already bounds its disk
    use a different way) — when given, refuses if `free_disk_bytes < needed_disk_bytes` too.
    Raises AdmissionRefused naming whichever figure was the problem; never touches anything
    itself."""
    incoming_bytes = incoming_bytes or 0
    existing_bytes = existing_bytes or 0
    larger = max(incoming_bytes, existing_bytes)
    needed_mem = int(larger * factor)
    if needed_mem > available_bytes:
        side = (
            "the database being imported/restored"
            if incoming_bytes >= existing_bytes
            else "the database already on this machine"
        )
        raise AdmissionRefused(
            f"{side} is {larger / (1024 * 1024):.0f} MB uncompressed; this needs roughly "
            f"{needed_mem / (1024 * 1024):.0f} MB of free memory (a measured factor of {factor}x), "
            f"but this machine currently reports only {available_bytes / (1024 * 1024):.0f} MB "
            f"available (/proc/meminfo MemAvailable)."
        )
    if free_disk_bytes is not None and needed_disk_bytes is not None and needed_disk_bytes > free_disk_bytes:
        raise AdmissionRefused(
            f"only {free_disk_bytes / (1024 * 1024):.0f} MB free disk space here, but this needs "
            f"roughly {needed_disk_bytes / (1024 * 1024):.0f} MB free."
        )


GZIP_MAGIC = b"\x1f\x8b"


def _is_whole_number(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _envelope_problem(payload) -> str | None:
    """Why `payload` (the parsed JSON of an upload) is not a Jen export's envelope, or None when its SHAPE is
    sound (v5.67.0-beta.14, Q128, item d). Every consumer downstream — the confirmation page, import_jen,
    import_kea — indexes into these structures without looking, so a `[]` root, a `_meta` that is a string, a table
    that is not a list or a row that is not an object used to be an uncaught exception and a 500. This checks
    structure and the few numeric fields the importers compare; it does not look at a single value. Absent
    optional fields are fine (an export from before format 2 has no `format`); wrong-typed ones are not."""
    if not isinstance(payload, dict):
        return "the top level is not an object"
    meta, data = payload.get("_meta"), payload.get("data")
    if not isinstance(meta, dict) or not meta:
        return "it has no _meta object"
    if not isinstance(data, dict):
        return "it has no data object"
    if not isinstance(meta.get("database"), str):
        return "_meta names no database"
    for key in ("jen_export_version", "format"):
        if key in meta and (not _is_whole_number(meta[key]) or meta[key] < 0):
            return f"_meta.{key} is not a whole number"
    for key in ("exported_at", "jen_app_version", "group"):
        if key in meta and meta[key] is not None and not isinstance(meta[key], str):
            return f"_meta.{key} is not text"
    if "tables" in meta and not (isinstance(meta["tables"], list) and all(isinstance(t, str) for t in meta["tables"])):
        return "_meta.tables is not a list of table names"
    counts = meta.get("row_counts")
    if counts is not None and not (
        isinstance(counts, dict) and all(isinstance(k, str) and _is_whole_number(v) for k, v in counts.items())
    ):
        return "_meta.row_counts is not a table-to-number map"
    binary = meta.get("binary_columns")
    if binary is not None and not (
        isinstance(binary, dict)
        and all(isinstance(v, list) and all(isinstance(c, str) for c in v) for v in binary.values())
    ):
        return "_meta.binary_columns is not a table-to-columns map"
    kea = meta.get("kea")
    if kea is not None and not (isinstance(kea, dict) and all(v is None or isinstance(v, str) for v in kea.values())):
        return "_meta.kea is not a version-and-server map"
    plugins = meta.get("plugin_tables")
    if plugins is not None and not (
        isinstance(plugins, dict)
        and all(
            isinstance(v, dict)
            and isinstance(v.get("tables", []), list)
            and all(isinstance(t, str) for t in v.get("tables", []))
            for v in plugins.values()
        )
    ):
        return "_meta.plugin_tables is not a plugin-to-tables map"
    if plugins:
        # a plugin id becomes a directory name (the importer reads that plugin's manifest from disk), so it must
        # be a real plugin id, never a path
        from jen.services.plugins import valid_plugin_id

        if not all(valid_plugin_id(pid) for pid in plugins):
            return "_meta.plugin_tables names an invalid plugin id"
    for table, rows in data.items():
        if not isinstance(rows, list):
            return f"data.{table} is not a list of rows"
        for n, row in enumerate(rows, 1):
            if not isinstance(row, dict):
                return f"data.{table} row {n} is not an object"
    return None


def parse_import_file(file_bytes):
    """
    Parse an uploaded export file. Returns (meta, data, error).
    error is None on success.

    v5.67.0-beta.14 (Q128, item d) — gzip is recognized by its magic bytes, not by trying it and falling back
    (a plain-JSON export has always been accepted, and a corrupt gzip is now an error about the gzip, not a
    silent attempt to read its bytes as text); the parsed structure is validated before anything uses it
    (`_envelope_problem`); and `format` is bounded by what this Jen's importers understand — a format 9 file
    used to be treated as "at least 3". Every message is the parser's own and carries no part of the file.
    """
    try:
        raw = gzip.decompress(file_bytes) if file_bytes[:2] == GZIP_MAGIC else file_bytes
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        return None, None, "not a Jen export: the file is not valid gzip-compressed or plain JSON."
    problem = _envelope_problem(payload)
    if problem:
        return None, None, f"not a Jen export: {problem}."
    meta, data = payload["_meta"], payload["data"]
    if meta.get("jen_export_version", 0) > SCHEMA_VERSION:
        return (
            meta,
            data,
            f"Export schema version {meta['jen_export_version']} is newer than this Jen supports ({SCHEMA_VERSION}). Upgrade Jen first.",
        )
    if meta.get("format", 1) > EXPORT_FORMAT:
        return (
            meta,
            data,
            f"This export is format {meta['format']}; this Jen reads up to format {EXPORT_FORMAT}. Upgrade Jen first.",
        )
    return meta, data, None


def _plugin_invariant_violations(conn) -> list[tuple[str, str]]:
    """(plugin_id, table) for every plugin with recorded migrations whose code is on this
    machine but one of its owned tables does not actually exist — the exact broken state a
    pre-5.66.0-beta.5 restore used to leave (v5.66.0-beta.5, Q107). Checked, never raised, at
    the end of every restore/import: jen.services.plugins.load_plugins()'s own self-heal fixes
    this at the next Jen startup regardless, so a violation here is a warning, not a failure."""
    from jen.services import plugins as _plugins

    with conn.cursor() as cur:
        cur.execute("SELECT DISTINCT plugin_id FROM plugin_schema_migrations")
        migrated_ids = [r["plugin_id"] for r in cur.fetchall()]
    violations = []
    for pid in migrated_ids:
        manifest = _plugins._manifest_for_owned_tables(pid)
        if manifest is None:
            continue
        for t in _plugins.owned_tables(pid, manifest):
            if not _table_exists(conn, t):
                violations.append((pid, t))
    return violations


# v5.67.0-beta.14 (Q128, item e) — a restore runs with FOREIGN_KEY_CHECKS=0, so deleting a parent table's rows
# never cascades: replacing `users` alone leaves the mfa, passkey, saved-search, dashboard and api-key rows
# pointing at accounts that no longer exist. A SCOPED replace restore of a parent therefore needs its dependents
# in the selection too. Keyed by parent; every dependent below has a foreign key to it (migration 23).
# tests/test_restore_exact.py compares this map with the live schema's own foreign keys, so a new dependent
# cannot be added without this list moving with it.
JEN_DEPENDENTS = {
    "users": (
        "mfa_methods",
        "mfa_backup_codes",
        "mfa_trusted_devices",
        "mfa_attempts",
        "webauthn_credentials",
        "saved_searches",
        "dashboard_prefs",
        "user_nav",
        "api_keys",
    ),
}


class ScopeRefused(ValueError):
    """A scoped restore that would leave rows pointing at a parent that was just replaced. Raised before anything
    is touched; `public` is the operator-facing sentence (it names tables, never a value)."""

    def __init__(self, public):
        self.public = public
        super().__init__(public)


def _missing_dependents(selected, in_file) -> dict[str, list[str]]:
    """{parent: [dependent tables the FILE carries that are not in the selection]} for every selected parent. A
    dependent the file does not carry cannot be selected, so it is not demanded."""
    out = {}
    for parent, deps in JEN_DEPENDENTS.items():
        if parent not in selected:
            continue
        absent = [d for d in deps if d in in_file and d not in selected]
        if absent:
            out[parent] = absent
    return out


# (Q245, BE1 and BE2) what makes a parent row the SAME record after a restore: its key and the name it is known by. A row of a dependent table stays with a
# parent row only when both are what they were before the restore.
JEN_PARENT_IDENTITY = {"users": ("id", "username")}


def _holders(conn, parent) -> dict:
    """{key: name} of every row of a parent table of `JEN_PARENT_IDENTITY`, as the open transaction sees it."""
    key, name = JEN_PARENT_IDENTITY[parent]
    with conn.cursor() as cur:
        cur.execute(f"SELECT `{key}` AS k, `{name}` AS n FROM `{parent}`")  # nosec B608 - names from JEN_PARENT_IDENTITY, never a request value
        return {r["k"]: r["n"] for r in cur.fetchall()}


def _foreign_keys(conn, table, parent) -> list:
    """[(column, delete rule)] of each foreign key `table` has to `parent`, as the live schema states it (`CASCADE`, `SET NULL`, ...)."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT k.COLUMN_NAME AS col, r.DELETE_RULE AS rule FROM information_schema.KEY_COLUMN_USAGE k "
            "JOIN information_schema.REFERENTIAL_CONSTRAINTS r ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA "
            "AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME AND r.TABLE_NAME = k.TABLE_NAME "
            "WHERE k.TABLE_SCHEMA = DATABASE() AND k.TABLE_NAME = %s AND k.REFERENCED_TABLE_NAME = %s "
            "ORDER BY k.COLUMN_NAME",
            (table, parent),
        )
        return [(r["col"], r["rule"]) for r in cur.fetchall()]


def _settle_dependents_the_file_lacks(conn, before, replaced, in_file, results) -> None:
    """(Q245, BE1 and BE2; Q244, BD1) A parent table was replaced from a file that does not carry one of its dependents. Foreign key checks are off during an
    import, so the database does nothing for that dependent; this does what the dependent's own foreign key says, and only for the rows whose parent is no
    longer the same record. A parent row is the same record when its key holds the name it held before the restore (`JEN_PARENT_IDENTITY`; `before` is
    `{parent: _holders(...)}` read inside this transaction before the first table was touched). The rows of those parents are kept as they are. A row whose
    parent is gone, or whose key now holds a different name, gets the foreign key's own delete rule: `CASCADE` removes it, `SET NULL` clears the column and
    keeps the row (an API key outlives its creator, migration 23). A line says what was done; nothing is said when nothing was.

    v7.2.0-beta.2 emptied every such dependent whole: a restore of `users` alone, from an export of `users` alone, deleted every API key, MFA method and
    passkey of accounts that were the same before and after. Only in replace mode, only for a parent that was in fact replaced (`replaced` holds the
    tables `_import_rows` deleted and filled, never the ones it was asked for and left unchanged), only a table that exists here."""
    for parent, deps in JEN_DEPENDENTS.items():
        if parent not in replaced or parent not in before:
            continue
        after = _holders(conn, parent)
        same = sorted(k for k, name in after.items() if before[parent].get(k) == name)
        marks = ", ".join(["%s"] * len(same))
        for dep in deps:
            if dep in in_file or not _table_exists(conn, dep):
                continue
            keys = _foreign_keys(conn, dep, parent)
            if not keys:
                results.append(
                    f"⚠️ {dep}: this file carries no rows for it and no foreign key to {parent} was found — left unchanged"
                )
                continue
            for col, rule in keys:
                where = f"`{col}` IS NOT NULL" + (f" AND `{col}` NOT IN ({marks})" if same else "")
                if rule == "CASCADE":
                    sql = f"DELETE FROM `{dep}` WHERE {where}"  # nosec B608 - a table of JEN_DEPENDENTS and a column of the live schema; the keys are bound
                elif rule == "SET NULL":
                    sql = f"UPDATE `{dep}` SET `{col}` = NULL WHERE {where}"  # nosec B608 - a table of JEN_DEPENDENTS and a column of the live schema; the keys are bound
                else:
                    results.append(
                        f"⚠️ {dep}: this file carries no rows for it and its foreign key to {parent} says {rule} — left unchanged"
                    )
                    continue
                with conn.cursor() as cur:
                    n = cur.execute(sql, same)
                if not n:
                    continue
                single = n == 1
                if rule == "CASCADE":
                    # v7.2.0-beta.4 (BF4) - the sentence about what was kept is said only when the file brought an account
                    # back under the same name: a file whose accounts are all gone or renamed kept nothing, and the line said
                    # it had. The singular no longer reads "it belonged to users that are gone".
                    gone = (
                        f"the {parent} row it belonged to is gone or now has a different name"
                        if single
                        else f"the {parent} rows they belonged to are gone or now have a different name"
                    )
                    kept = (
                        f". Rows that belong to {parent} the file brought back under the same name were kept"
                        if same
                        else ""
                    )
                    results.append(
                        f"⚠️ {dep}: this file carries no rows for it and {parent} was replaced. {n} row{'' if single else 's'} here "
                        f"{'was' if single else 'were'} removed: {gone}{kept}"
                    )
                else:
                    results.append(
                        f"⚠️ {dep}: this file carries no rows for it and {parent} was replaced. {n} row{'' if single else 's'} here "
                        f"{'was' if single else 'were'} kept and no longer {'names' if single else 'name'} the {parent} "
                        f"{'row it' if single else 'rows they'} pointed at, which {'is' if single else 'are'} gone or now "
                        f"{'has' if single else 'have'} a different name"
                    )


class PluginRestoreError(RuntimeError):
    """A plugin whose CODE IS PRESENT on this machine lost data in a restore (v5.67.0-beta.11, Q123, item d).
    Raised by import_jen(strict_plugins=True) after every plugin has been tried, so the message names ALL of
    them; `.failures` is [(plugin_id, [tables], reason), ...]. A plugin whose code is absent is never an
    error — its data is still in the file, for a later install to pick up (Q107)."""

    def __init__(self, failures):
        self.failures = failures
        named = "; ".join(
            f"{pid} (table{'s' if len(tbls) != 1 else ''} {', '.join(tbls) or '?'}): {why}"
            for pid, tbls, why in failures
        )
        super().__init__(f"plugin data was NOT fully restored — {named}")


def import_jen(file_bytes, tables_to_restore=None, truncate=True, strict=False, strict_plugins=None):
    """
    Restore Jen DB tables from export bytes.
    tables_to_restore: list of table names to restore, or None for all in file.
    truncate: if True, clears existing rows before inserting (replace mode).
    strict: (v5.67.0-beta.14, Q128, item a) a core table the restore cannot restore EXACTLY is fatal: the table
        is missing here, no column of the file's rows is one this schema has, the file carries no rows for a
        table it was asked to restore, the server reports a different number of inserted rows than the file
        has, or (merge mode) a row was skipped. Fatal means the core transaction rolls back and this raises.
        Without it the same cases are "⚠️" lines. Replace mode is exact either way: it uses a PLAIN INSERT (an
        error is an error, never a coerced value counted as restored) and a count that is not the file's raises.
    strict_plugins: (v5.67.0-beta.11, Q123, item d) for a plugin whose code is present here, a failed
        migration replay, a failed row import or a failed invariant check RAISES PluginRestoreError (after
        every plugin was tried) instead of being a line in the result list. Defaults to `strict`.
        jen.tools.restore runs strict by default and turns the error into a rollback — a recovery that lost
        plugin data used to print "restored", start Jen and exit 0 (`--lenient-plugins` passes
        strict_plugins=False with strict=True). The Databases import page's replace mode is strict and
        restores a snapshot on any failure; the same failures are "❌" lines it shows as ERRORS, never a
        "⚠️" among successes.
    Returns list of result strings.

    v5.66.0-beta.5 (Q107) — plugin-owned tables restore in a fixed order, never blindly
    trusting the export's own plugin_schema_migrations rows (a restored "already applied" row
    with no table behind it is exactly the bug this Q closes): (1) core tables import first,
    EXCEPT plugin_schema_migrations — its old rows are never restored as-is; (2) for each
    plugin named in the export (`_meta.plugin_tables`, format 2) whose code is on THIS machine:
    its migration rows are cleared and its migrations re-run through the normal runner — tables
    created at the CODE's own level, never from DDL in the file, rows recorded by the runner
    itself; (3) that plugin's row data is imported the same column-intersection way core tables
    always have been, so a column added since the export just takes its default; (4) a plugin
    named in the export whose code is NOT here is skipped with a named warning — its data stays
    in the file/bundle untouched, for a later install to pick up. A format-1 export (no
    `plugin_tables` — everything before this Q) has no per-plugin scope to go by, so every
    CURRENTLY INSTALLED, code-present plugin gets the same clear-and-rerun treatment for the
    same reason, even though a format-1 export never actually carried plugin row data to
    restore. The invariant this exists for — a recorded migration always implies its tables
    exist — is checked once at the end and reported as a warning line if it's ever still
    violated (jen.services.plugins.load_plugins()'s self-heal is the actual fix, run on Jen's
    next start regardless of what this function does)."""
    from jen.services import plugins as _plugins

    if strict_plugins is None:
        strict_plugins = strict
    meta, data, err = parse_import_file(file_bytes)
    if err:
        raise ValueError(err)
    if meta.get("database") != "jen":
        raise ValueError(f"This export is for '{meta.get('database')}' — expected 'jen'. Wrong file?")

    fmt = meta.get("format", 1)
    plugin_tables_meta = meta.get("plugin_tables") if fmt >= 2 else None
    owned = _plugins.all_owned_tables()  # {plugin_id: [tables]} - installed + code present, NOW

    if plugin_tables_meta:
        export_plugin_ids = list(plugin_tables_meta.keys())
    else:
        # format 1, or a format-2 export that named no plugins: no per-plugin scope to go by -
        # every currently installed, code-present plugin gets migrations cleared and re-run.
        export_plugin_ids = list(owned.keys())

    known = list(JEN_TABLES.keys())
    for pid in export_plugin_ids:
        if plugin_tables_meta:
            known.extend(plugin_tables_meta.get(pid, {}).get("tables", []))
        else:
            known.extend(owned.get(pid, []))

    if not tables_to_restore:
        tables_to_restore = None  # nothing ticked means the whole file, here and in the plugin-repair choice below
    selected_raw = tables_to_restore if tables_to_restore else list(data.keys())
    selected = _validate_tables(selected_raw, known)
    selected_set = set(selected)
    if tables_to_restore is not None and truncate:
        missing = _missing_dependents(selected_set, set(data))
        if missing:
            parent, absent = next(iter(missing.items()))
            raise ScopeRefused(
                f"Replacing {parent} on its own would leave {', '.join(absent)} pointing at records that no longer "
                f"exist (the database's cascade does not run during a restore). Tick {', '.join(absent)} as well, "
                f"or restore the whole file."
            )
    results = []
    failures = []  # (plugin_id, [tables], reason) — a plugin whose code is HERE and whose data did not come back

    # Which plugins get their migrations cleared and re-run is a SEPARATE question from which
    # tables have row data to import — a format-1 export (or a format-2 one for a table that
    # simply had zero rows) never has a key for a plugin's table in `data` at all, and schema
    # repair must still happen for it. On a full restore (tables_to_restore=None) every plugin
    # in export_plugin_ids is repaired; an explicitly SCOPED restore only repairs a plugin the
    # caller actually asked for (checked against the wider `known` universe, never `data`).
    if tables_to_restore is None:
        plugin_repair_ids = list(export_plugin_ids)
    else:
        requested = set(_validate_tables(tables_to_restore, known))
        plugin_repair_ids = [
            pid
            for pid in export_plugin_ids
            if requested
            & set(plugin_tables_meta.get(pid, {}).get("tables", []) if plugin_tables_meta else owned.get(pid, []))
        ]

    def _unrestorable(message):
        # a table that cannot be restored exactly: fatal when strict (the caller rolls back), else a "⚠️" line
        if strict:
            raise RuntimeError(message)
        results.append(f"⚠️ {message}")

    def _import_rows(conn, tbl):
        # v5.67.0-beta.14 (Q128, item a) — replace mode is a PLAIN INSERT after the DELETE: INSERT IGNORE turned a
        # NOT NULL, foreign-key or conversion error into a warning with a coerced value and the row was still
        # counted as restored. The count reported is what the server says it inserted, and it must be the
        # file's. Merge mode keeps IGNORE (existing rows win) and reports what it really did.
        # (Q245, BE3) returns True when the table was REPLACED (deleted and filled from the file), else None: the caller settles the dependents of the
        # tables that were in fact replaced, never of the ones it asked for and this left unchanged
        if tbl not in data:
            _unrestorable(f"{tbl}: this file carries no rows for it — left unchanged")
            return None
        rows = data[tbl]
        if not _table_exists(conn, tbl):
            _unrestorable(f"{tbl}: table does not exist in current schema — skipped")
            return None
        cols = []
        if rows:
            real_cols = _get_table_columns(conn, tbl)
            cols = [c for c in rows[0] if c in real_cols]
            if not cols:
                # checked BEFORE the DELETE: a table must never be emptied by a restore that then inserts nothing
                _unrestorable(f"{tbl}: no recognized columns in import data — skipped, left unchanged")
                return None
        inserted = 0
        with conn.cursor() as cur:
            if truncate:
                cur.execute(f"DELETE FROM `{tbl}`")
            if rows:
                col_str = ", ".join(f"`{c}`" for c in cols)
                ph_str = ", ".join(["%s"] * len(cols))
                verb = "INSERT" if truncate else "INSERT IGNORE"
                sql = f"{verb} INTO `{tbl}` ({col_str}) VALUES ({ph_str})"  # nosec B608 - the table is a name from Jen's own lists (validated above) and the columns are filtered to the live schema's; the values are bound parameters
                # v5.67.0-beta.11 (Q123) — decoded by the target's own schema (Jen's own tables have no
                # binary column today; a plugin's might). A value that cannot be decoded raises, which the
                # callers already turn into a rolled-back import.
                params = _decode_import_rows(tbl, rows, cols, _target_binary_columns(conn, tbl), fmt)
                inserted = cur.executemany(sql, params) or 0
        if truncate:
            if inserted != len(rows):
                raise RuntimeError(f"{tbl}: the file has {len(rows)} rows but the server reports {inserted} inserted")
            results.append(f"✅ {tbl}: {inserted} rows restored")
            return True
        skipped = len(rows) - inserted
        if skipped:
            _unrestorable(
                f"{tbl}: {inserted} added, {skipped} skipped (the same key was already there, or the database refused the row)"
            )
        else:
            results.append(f"✅ {tbl}: {inserted} rows added")
        return None

    # ── (1) core tables, EXCEPT plugin_schema_migrations ───────────────────────────────
    core_selected = [t for t in selected if t in JEN_TABLES and t != "plugin_schema_migrations"]
    conn = _direct_jen_conn()
    try:
        conn.begin()
        conn.cursor().execute("SET FOREIGN_KEY_CHECKS=0")
        before = {
            p: _holders(conn, p) for p in JEN_DEPENDENTS if truncate and p in core_selected and _table_exists(conn, p)
        }
        replaced = {tbl for tbl in core_selected if _import_rows(conn, tbl)}
        if truncate:
            _settle_dependents_the_file_lacks(conn, before, replaced, set(data), results)
        conn.cursor().execute("SET FOREIGN_KEY_CHECKS=1")
    except Exception as e:
        conn.rollback()
        conn.close()
        raise ImportRolledBack(f"Import failed and was rolled back: {e}") from e
    # (Q242) the commit is outside that `try`: a commit that raised was answered with a rollback and "was rolled back", and a rollback after a commit the
    # server applied and could not confirm undoes nothing
    try:
        conn.commit()
    except Exception as e:
        conn.close()
        raise ImportOutcomeUnknown("Import", e) from e

    # ── (2) + (3) + (4): plugin tables, one plugin at a time ────────────────────────────
    try:
        for pid in sorted(plugin_repair_ids):
            plugin_tables_all = (
                plugin_tables_meta.get(pid, {}).get("tables", []) if plugin_tables_meta else owned.get(pid, [])
            )
            if not plugin_tables_all:
                continue
            manifest = _plugins._manifest_for_owned_tables(pid)
            if manifest is None:
                results.append(
                    f"⚠️ {pid}: plugin code is not installed here — its data ({_plural(len(plugin_tables_all), 'table')}) "
                    f"was not restored; it is still inside this export/bundle. Install the plugin and restore "
                    f"again to bring it back."
                )
                continue

            from jen.models.db import jen_db

            with jen_db() as db, db.cursor() as cur:
                cur.execute("DELETE FROM plugin_schema_migrations WHERE plugin_id=%s", (pid,))
                db.commit()
            ok, msg, _count = _plugins.run_plugin_migrations(manifest)
            if not ok:
                failures.append((pid, list(plugin_tables_all), f"migration replay failed ({msg})"))
                results.append(f"{ERR_MARK} {pid}: migration replay failed ({msg}) — its tables/data may be incomplete")
                continue

            # Only the tables the export's own `data` actually carries get rows imported — a
            # format-1 export (or a table with zero rows) has nothing here, and that's fine:
            # the schema repair above already put the table back, just empty.
            plugin_tables_to_import = [t for t in plugin_tables_all if t in selected_set]
            if not plugin_tables_to_import:
                continue
            current_tbl = None
            try:
                conn.begin()
                for tbl in plugin_tables_to_import:
                    current_tbl = tbl
                    _import_rows(conn, tbl)
            except Exception as e:
                conn.rollback()
                failures.append(
                    (
                        pid,
                        [current_tbl] if current_tbl else list(plugin_tables_to_import),
                        f"row import failed and was rolled back ({e})",
                    )
                )
                results.append(f"{ERR_MARK} {pid}.{current_tbl}: row import failed and was rolled back ({e})")
                continue
            try:
                conn.commit()  # (Q242) outside the `try` above, for the reason given at the core tables
            except Exception as e:
                logger.error(f"Import of plugin {pid}: the commit was not confirmed: {type(e).__name__}")
                failures.append((pid, list(plugin_tables_to_import), COMMIT_NOT_CONFIRMED))
                results.append(f"{ERR_MARK} {pid}: {COMMIT_NOT_CONFIRMED}")
                # (Q244, BB3) the connection a commit was lost on is closed: the next plugin's `begin()` and its handler's `rollback()` raised on it, a
                # raw driver error left this function, the line above never reached the page and no later plugin was restored. The plugins still to come
                # get a connection of their own. When the database cannot be reached again either, that error leaves this function as it did before
                with contextlib.suppress(Exception):
                    conn.close()
                conn = _direct_jen_conn()
    finally:
        with contextlib.suppress(Exception):
            conn.close()

    conn2 = _direct_jen_conn()
    try:
        violations = _plugin_invariant_violations(conn2)
    finally:
        conn2.close()
    if violations:
        named = ", ".join(f"{pid}.{t}" for pid, t in violations)
        results.append(
            f"⚠️ invariant check: {_plural(len(violations), 'recorded migration')} with a missing table ({named}) — "
            f"Jen will repair this automatically the next time it starts"
        )
        for pid, tbl in violations:
            failures.append((pid, [tbl], "a recorded migration has no table behind it"))

    if strict_plugins and failures:
        raise PluginRestoreError(failures)

    return results


# ── the import page's replace mode: a snapshot first, put back on any failure (v5.67.0-beta.14, Q128, item b) ──
#
# import_jen commits the core tables in one transaction and then each plugin's migration rows, DDL (which
# auto-commits) and rows on their own, so a failure in plugin N left the core tables and plugins 1..N-1 restored
# and the page said "if anything fails it rolls back completely". jen.tools.restore always compensated with a
# snapshot; the page did not. import_jen_guarded gives it the same property: the whole Jen database is exported to
# a private directory first, and ANY failure puts every table, the plugin migration rows and the plugin tables the
# failed import created back as they were. The same code path is the restore tool's own `write_jen_export` /
# `import_jen`; what is new is only the plugin_schema_migrations rows (an import never restores those as-is) and
# the tables a failed import created.


class GuardedImportError(RuntimeError):
    """The replace-mode import did not complete. `public` is the sentence for the operator; `state` is one of
    "unchanged" (nothing was written), "rolled_back" (the database was put back exactly) or "rollback_failed"
    (it could NOT be put back; `snapshot` is the directory holding the pre-import export, kept for a by-hand
    restore)."""

    def __init__(self, public, state, snapshot=None):
        self.public = public
        self.state = state
        self.snapshot = snapshot
        super().__init__(public)


def _all_table_names(conn) -> set[str]:
    with conn.cursor() as cur:
        cur.execute("SHOW TABLES")
        return {next(iter(r.values())) for r in cur.fetchall()}


def take_pre_import_snapshot() -> dict:
    """`<backups>/pre-import-<UTC ts>/jen_db.json.gz` (0600 in a 0700 directory — it holds every secret the
    database holds) plus what an export does not carry: the plugin migration rows and the set of tables that exist
    now. Raises on any failure; the caller refuses the import rather than run without a way back."""
    ts = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    base = os.path.join(BACKUP_DIR, f"pre-import-{ts}")
    folder, n = base, 1
    os.makedirs(BACKUP_DIR, exist_ok=True)
    while True:  # two imports in the same second must not collide
        try:
            os.mkdir(folder, 0o700)
            break
        except FileExistsError:
            n += 1
            folder = f"{base}-{n}"
    os.chmod(folder, 0o700)
    path = os.path.join(folder, "jen_db.json.gz")
    try:
        meta = write_jen_export(path)
        conn = _direct_jen_conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT plugin_id, version, description, applied_at FROM plugin_schema_migrations "
                    "ORDER BY plugin_id, version"
                )
                migrations = list(cur.fetchall())
            tables = _all_table_names(conn)
        finally:
            conn.close()
    except Exception:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    return {"dir": folder, "path": path, "migrations": migrations, "tables": tables, "row_counts": meta["row_counts"]}


def _roll_back_to(snap: dict) -> None:
    """Put the database back as `snap` found it: every table in the snapshot replaced from it (strictly — the
    rollback must be exact too), the plugin migration rows exactly as they were, and any plugin table the failed
    import created removed again."""
    from jen.services import plugins as _plugins

    with open(snap["path"], "rb") as f:
        blob = f.read()
    lines = import_jen(blob, strict=True, strict_plugins=False)

    conn = _direct_jen_conn()
    try:
        conn.begin()
        with conn.cursor() as cur:
            cur.execute("DELETE FROM plugin_schema_migrations")
            if snap["migrations"]:
                cur.executemany(
                    "INSERT INTO plugin_schema_migrations (plugin_id, version, description, applied_at) "
                    "VALUES (%s, %s, %s, %s)",
                    [(m["plugin_id"], m["version"], m["description"], m["applied_at"]) for m in snap["migrations"]],
                )
        conn.commit()
        # only a table a plugin's own migrations claim, and only one that did not exist before the import
        owned = {t for tables in _plugins.all_owned_tables().values() for t in tables}
        created = (_all_table_names(conn) - snap["tables"]) & owned
        with conn.cursor() as cur:
            for t in sorted(created):
                cur.execute(f"DROP TABLE IF EXISTS `{t}`")
    finally:
        conn.close()
    # (Q252) the put-back is an import too, and its result lines were dropped: a plugin whose migrations could not be replayed, or whose rows were
    # rolled back, left "the database was put back exactly as it was" said over a database that was not. The rest of the put-back above ran first
    if import_status(lines) != "ok":
        failed = "; ".join(str(r)[len(ERR_MARK) :].strip()[:200] for r in lines if str(r).startswith(ERR_MARK))
        raise RuntimeError(f"the snapshot was put back only in part: {failed}")


def import_jen_guarded(file_bytes, tables_to_restore=None):
    """The Databases import page's REPLACE mode: take a snapshot, import strictly (core tables and plugins), and on
    ANY failure put the snapshot back, so "if anything fails the database is as it was" is true. Raises
    GuardedImportError (state "unchanged", "rolled_back" or "rollback_failed"); ScopeRefused and a refused file
    (ValueError) pass through untouched — they are raised before the first write, and nothing needs undoing."""
    try:
        snap = take_pre_import_snapshot()
    except Exception as e:
        logger.error(f"Could not take the pre-import snapshot: {e}")
        raise GuardedImportError(
            "Could not take the safety snapshot that a replace import needs, so nothing was imported. "
            "Check that the backups directory is writable and has room, and see the server log.",
            "unchanged",
        ) from e
    try:
        results = import_jen(file_bytes, tables_to_restore, truncate=True, strict=True)
    except Exception as e:
        if type(e) in (ScopeRefused, ValueError):
            shutil.rmtree(snap["dir"], ignore_errors=True)
            raise
        logger.error(f"Replace import failed, rolling back: {e}")
        try:
            _roll_back_to(snap)
        except Exception as e2:
            logger.error(f"Rollback after a failed import also failed: {e2}")
            raise GuardedImportError(
                f"The import failed, and putting the database back did not complete. A full export taken just before "
                f"the import is kept in {snap['dir']} (jen_db.json.gz) — import it with Replace mode to restore "
                f"it. See the server log.",
                "rollback_failed",
                snap["dir"],
            ) from e2
        shutil.rmtree(snap["dir"], ignore_errors=True)
        raise GuardedImportError(
            "The import failed and was rolled back: the database was put back exactly as it was before. "
            "See the server log for the cause.",
            "rolled_back",
        ) from e
    shutil.rmtree(snap["dir"], ignore_errors=True)
    return results


#: what is said when a commit raised (Q242): no "rolled back", no "nothing was changed"
COMMIT_NOT_CONFIRMED = (
    "the database did not confirm the commit, so the outcome is not known: the rows may all be there or none of them. "
    "Look at the data before importing again"
)


class ImportRolledBack(RuntimeError):
    """An import failed BEFORE its commit was sent and the rollback returned (Q242): nothing was changed. A RuntimeError with the sentence it always had."""


class ImportOutcomeUnknown(RuntimeError):
    """The commit of an import raised (Q242, the independent review of 7.1.0-beta.10). The server may have applied it and lost the reply, or refused it: the
    client cannot tell, and a rollback sent afterward returns without an error either way. So no rollback is claimed and none is sent. `public` is safe to
    show an operator; the cause is named by its type only."""

    def __init__(self, what, cause, again="importing again"):
        # (Q252) a migration's lost commit is this too, and its last words say what the operator was doing: "before migrating again"
        said = COMMIT_NOT_CONFIRMED
        if again != "importing again":
            said = f"{said.rsplit(' ', 2)[0]} {again}"
        self.public = f"{what}: {said}."
        super().__init__(f"{what}: {said} ({type(cause).__name__})")


#: the glyph a line of an import's result starts with when that part FAILED (Q252): the one definition, read by `import_status` and by the Databases page
ERR_MARK = "❌"


def import_status(results) -> str:
    """What an import's result lines say of the whole import (Q252, the independent review of 7.2.0-beta.9): "unknown" when a commit was not confirmed, else
    "partial" when a part failed (a line that starts with `ERR_MARK`), else "ok". A warning line is not a failure. Pure. Whoever records an import as one that
    worked asks this first: the audit row said DB_IMPORT over a page that showed a plugin's failed migration replay."""
    lines = [str(r) for r in results or []]
    if any(COMMIT_NOT_CONFIRMED in r for r in lines):
        return "unknown"
    if any(r.startswith(ERR_MARK) for r in lines):
        return "partial"
    return "ok"


class ImportAborted(RuntimeError):
    """A Kea import hit something other than an allowed duplicate: the whole import was rolled back.
    `public` is safe to show an operator (table, row and the kind of failure — never a value)."""

    def __init__(self, public, detail=""):
        self.public = public
        super().__init__(f"Kea import failed and was rolled back — {public}" + (f" ({detail})" if detail else ""))


_KEA_HOST_IDENTITY = ("dhcp_identifier", "dhcp_identifier_type", "dhcp4_subnet_id", "dhcp6_subnet_id")
# a child row's own auto-increment id is never carried: it would collide with, or overwrite, the target's rows
_KEA_CHILD_ID = {"dhcp4_options": "option_id", "dhcp6_options": "option_id", "ipv6_reservations": "reservation_id"}
_NUMERIC_TYPES = {
    "tinyint",
    "smallint",
    "mediumint",
    "int",
    "integer",
    "bigint",
    "decimal",
    "numeric",
    "float",
    "double",
}
_BINARY_TYPES = set(_BINARY_DATA_TYPES)


def _is_duplicate_key(e) -> bool:
    return isinstance(e, pymysql.err.IntegrityError) and bool(e.args) and e.args[0] == 1062


def _required_defaults(conn, table, present):
    """The columns the TARGET requires — NOT NULL, no default, not auto-increment — that the file does not carry,
    with the implicit default of their type (0, empty string, empty bytes). A backup made on an older Kea schema
    lacks columns a newer one added: 3.x's `client_classes longtext NOT NULL` on both options tables is exactly
    this. `INSERT IGNORE` used to paper over it with a warning; an import that treats errors as errors cannot."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT column_name AS col, data_type AS dt FROM information_schema.columns "
            "WHERE table_schema = DATABASE() AND table_name = %s AND is_nullable = 'NO' "
            "AND column_default IS NULL AND extra NOT LIKE %s",
            (table, "%auto_increment%"),
        )
        found = cur.fetchall()
    out = {}
    for r in found:
        if r["col"] in present:
            continue
        dt = (r["dt"] or "").lower()
        out[r["col"]] = 0 if dt in _NUMERIC_TYPES else b"" if dt in _BINARY_TYPES else ""
    return out


def _insert_row(cur, table, cols, vals):
    col_str = ", ".join(f"`{c}`" for c in cols)
    cur.execute(f"INSERT INTO `{table}` ({col_str}) VALUES ({', '.join(['%s'] * len(cols))})", vals)
    return cur.rowcount


def _rolled_back(conn) -> bool:
    """Roll `conn` back; False when the rollback itself raised (Q238, AW9: the raise used to replace the import's own error, and "rolled back, nothing was
    changed" was then said - or nothing recorded - about a transaction whose outcome nobody knew)."""
    try:
        conn.rollback()
    except Exception as e:
        logger.error(f"Kea import: the rollback failed: {type(e).__name__}")
        return False
    return True


def import_kea(file_bytes, duplicate_mode="skip"):
    """
    Restore Kea reservations from export bytes.
    duplicate_mode: 'skip' or 'overwrite'.
    Returns list of result strings.

    v5.67.0-beta.13 (Q127) — a host_id in a file is never an identity. The old import inserted `hosts` with the
    file's host_id and then every child row by that same id, so a file host whose id collided with a DIFFERENT
    target host was ignored while its options and IPv6 reservations attached to the target's host; overwrite was
    a delete-and-reinsert (MySQL's replace-into), which deletes the host (Kea's options and IPv6 foreign keys either
    cascade that delete or block it — on a real Kea the blocked delete was swallowed as 'skipped'); and any per-row exception was a
    'skipped' row in a transaction that then committed. Now:

      * each file host is matched to a target host by (identifier, type, dhcp4 subnet, dhcp6 subnet) — what Kea's
        own unique keys mean by "the same reservation" — and inserted WITHOUT host_id when absent (the new id is
        read back); the file's id -> the target's id is a map, and every child row's host_id goes through it;
        option_id / reservation_id are never carried (auto-increment);
      * skip: a host that already exists is left as it is and its children with it; overwrite: the matched host
        is UPDATED IN PLACE (its host_id is stable), and for each child table THE FILE CONTAINS that host's rows
        are replaced by the file's — a child table the file does not contain is never touched (an IPv4-only file
        keeps the host's IPv6 reservations and options);
      * options in the file that belong to no reservation in it (older files carried global, subnet and class
        options) are not attached anywhere — counted and reported, never written by option_id;
      * the ONLY thing counted as 'skipped' is MySQL error 1062 (duplicate key) in skip mode; anything else —
        a foreign-key failure, a wrong type, a value too long — aborts the import, rolls the whole transaction
        back and raises ImportAborted naming the table and row. Counts come from the server's row counts.
    """
    meta, data, err = parse_import_file(file_bytes)
    if err:
        raise ValueError(err)
    if meta.get("database") != "kea":
        raise ValueError(f"This export is for '{meta.get('database')}' — expected 'kea'. Wrong file?")
    if duplicate_mode not in ("skip", "overwrite"):
        raise ValueError(f"Unknown duplicate mode: {duplicate_mode!r}")
    refusal = raw_restore_refusal()
    if refusal:
        raise StoreMismatch(refusal)
    overwrite = duplicate_mode == "overwrite"

    fmt = meta.get("format", 1)
    results = []
    conn = _direct_kea_conn()
    try:
        conn.begin()
        order = {t: i for i, t in enumerate(KEA_RESTORE_ORDER)}
        decoded = {}  # table -> (cols, [row dict])
        for tbl in sorted(data, key=lambda t: (order.get(t, len(order)), t)):
            if tbl not in KEA_ALL_TABLES:
                results.append(f"⚠️ {tbl}: not a recognized Kea table — skipped")
                continue
            rows = data.get(tbl) or []
            if not _table_exists(conn, tbl):
                results.append(f"⚠️ {tbl}: table not found in Kea DB — skipped")
                continue
            if not rows:
                if tbl in _KEA_CHILD_ID:
                    decoded[tbl] = ([], [])  # an empty child table IS content: overwrite replaces with nothing
                results.append(f"ℹ️ {tbl}: no rows in export — skipped")
                continue
            real_cols = _get_table_columns(conn, tbl)
            cols = [c for c in rows[0] if c in real_cols]
            if not cols:
                results.append(f"⚠️ {tbl}: no recognized columns in import data — skipped")
                continue
            # every row of the table is decoded BEFORE the first INSERT, by the target's own column types: a table
            # with one undecodable binary value is refused whole (and named), never half-restored
            try:
                vals = _decode_import_rows(tbl, rows, cols, _target_binary_columns(conn, tbl), fmt)
            except BinaryValueError as e:
                # (Q237, the independent review's #2) a table of the file that cannot be read stops the import: the line used to be added to the results and the
                # tables after it were written and committed, so a file of reservations and leases restored the leases and reported an import
                raise ImportAborted(f"{tbl}: {e}") from e
            decoded[tbl] = (cols, [dict(zip(cols, v, strict=True)) for v in vals])

        host_map: dict = {}  # file host_id -> target host_id, or None when that host was skipped
        updated_hosts: set = set()

        # ── hosts ───────────────────────────────────────────────────────────────────────────────────────
        if "hosts" in decoded:
            cols, hrows = decoded["hosts"]
            if "dhcp_identifier" not in cols or "dhcp_identifier_type" not in cols:
                raise ImportAborted("hosts: the file's hosts carry no identifier")
            else:
                insert_cols = [c for c in cols if c != "host_id"]
                extra = _required_defaults(conn, "hosts", set(insert_cols))
                update_cols = [c for c in insert_cols if c not in _KEA_HOST_IDENTITY]
                inserted = updated = skipped = 0
                with conn.cursor() as cur:
                    for n, h in enumerate(hrows, 1):
                        where = " AND ".join(f"`{c}` <=> %s" for c in _KEA_HOST_IDENTITY if c in cols)
                        cur.execute(
                            f"SELECT host_id FROM `hosts` WHERE {where}",
                            [h.get(c) for c in _KEA_HOST_IDENTITY if c in cols],
                        )
                        found = cur.fetchone()
                        file_id = h.get("host_id")
                        if found:
                            if not overwrite:
                                skipped += 1
                                host_map[file_id] = None
                                continue
                            if update_cols:
                                sets = ", ".join(f"`{c}` = %s" for c in update_cols)
                                try:
                                    cur.execute(
                                        f"UPDATE `hosts` SET {sets} WHERE host_id = %s",
                                        [h.get(c) for c in update_cols] + [found["host_id"]],
                                    )
                                except Exception as e:
                                    raise ImportAborted(
                                        f"hosts row {n}: the database refused the update", type(e).__name__
                                    ) from e
                            updated += 1
                            host_map[file_id] = found["host_id"]
                            updated_hosts.add(found["host_id"])
                            continue
                        try:
                            _insert_row(
                                cur,
                                "hosts",
                                insert_cols + list(extra),
                                [h.get(c) for c in insert_cols] + list(extra.values()),
                            )
                        except Exception as e:
                            if _is_duplicate_key(e) and not overwrite:
                                skipped += 1  # another unique key of Kea's (the v4 address, say) already has it
                                host_map[file_id] = None
                                continue
                            raise ImportAborted(
                                f"hosts row {n}: the database refused the insert", type(e).__name__
                            ) from e
                        inserted += 1
                        host_map[file_id] = cur.lastrowid
                line = f"✅ hosts: {inserted} inserted"
                if overwrite:
                    line += f", {updated} existing updated in place"
                results.append(line + f", {skipped} duplicates skipped")

        # ── children, attached through the map ──────────────────────────────────────────────────────
        for tbl in ("dhcp4_options", "dhcp6_options", "ipv6_reservations"):
            if tbl not in decoded:
                continue
            cols, crows = decoded[tbl]
            if "hosts" not in decoded:
                if crows:
                    results.append(
                        f"⚠️ {tbl}: {len(crows)} rows skipped — the file's hosts were not imported, so there is nothing to attach them to"
                    )
                continue
            if overwrite and updated_hosts:
                with (
                    conn.cursor() as cur
                ):  # the file has this table: matched hosts get the file's rows, no more, no fewer
                    marks = ", ".join(["%s"] * len(updated_hosts))
                    cur.execute(f"DELETE FROM `{tbl}` WHERE host_id IN ({marks})", list(updated_hosts))
            if not crows:
                continue
            auto = _KEA_CHILD_ID[tbl]
            insert_cols = [c for c in cols if c not in (auto, "host_id")] + ["host_id"]
            extra = _required_defaults(conn, tbl, set(insert_cols))
            if "scope_id" in extra:  # a row attached to a host is a HOST's option, whatever an older file did not say
                extra["scope_id"] = KEA_HOST_OPTION_SCOPE
            inserted = dup = orphans = with_host = 0
            with conn.cursor() as cur:
                for n, r in enumerate(crows, 1):
                    fid = r.get("host_id")
                    if fid is None or fid not in host_map:
                        orphans += 1
                        continue
                    target = host_map[fid]
                    if target is None:
                        with_host += 1
                        continue
                    row = dict(r, host_id=target)
                    try:
                        _insert_row(
                            cur,
                            tbl,
                            insert_cols + list(extra),
                            [row.get(c) for c in insert_cols] + list(extra.values()),
                        )
                    except Exception as e:
                        if _is_duplicate_key(e) and not overwrite:
                            dup += 1
                            continue
                        raise ImportAborted(f"{tbl} row {n}: the database refused the insert", type(e).__name__) from e
                    inserted += 1
            line = f"✅ {tbl}: {inserted} inserted, {dup} duplicates skipped"
            if with_host:
                line += f", {with_host} skipped with their host"
            if orphans:
                line += f", {orphans} not attached to a reservation in this file (global, subnet or class options are not part of a reservation restore)"
            results.append(line)

        # ── leases (the leases group): the table's own primary key is the identity ──────────────────────
        if "lease4" in decoded:
            cols, lrows = decoded["lease4"]
            pk = [c for c in _pk_columns(conn, "lease4") if c in cols]
            extra = _required_defaults(conn, "lease4", set(cols))
            insert_cols = cols + list(extra)
            inserted = updated = dup = 0
            with conn.cursor() as cur:
                for n, r in enumerate(lrows, 1):
                    vals = [r.get(c) for c in cols] + list(extra.values())
                    try:
                        if overwrite:
                            sets = (
                                ", ".join(f"`{c}` = VALUES(`{c}`)" for c in cols if c not in pk)
                                or f"`{pk[0]}` = `{pk[0]}`"
                            )
                            col_str = ", ".join(f"`{c}`" for c in insert_cols)
                            cur.execute(
                                f"INSERT INTO `lease4` ({col_str}) VALUES ({', '.join(['%s'] * len(insert_cols))}) "
                                f"ON DUPLICATE KEY UPDATE {sets}",
                                vals,
                            )
                            if cur.rowcount == 1:
                                inserted += 1
                            else:
                                updated += 1
                        else:
                            _insert_row(cur, "lease4", insert_cols, vals)
                            inserted += 1
                    except Exception as e:
                        if _is_duplicate_key(e) and not overwrite:
                            dup += 1
                            continue
                        raise ImportAborted(f"lease4 row {n}: the database refused the row", type(e).__name__) from e
            line = f"✅ lease4: {inserted} inserted"
            if overwrite:
                line += f", {updated} updated in place"
            results.append(line + f", {dup} duplicates skipped")
    except ImportAborted:
        if not _rolled_back(conn):
            raise RuntimeError("Kea import failed and the rollback failed too: the outcome is not known") from None
        raise
    except Exception as e:
        if not _rolled_back(conn):
            raise RuntimeError(f"Kea import failed and the rollback failed too: the outcome is not known: {e}") from e
        raise ImportRolledBack(f"Kea import failed and was rolled back: {e}") from e
    else:
        # (Q242) a commit that raised was answered with a rollback, which returns without an error after a commit the server applied and could not
        # confirm, and the import was then reported as rolled back. (Q252) The commit is sent after the `try` whose handlers roll back (its `else`),
        # in a `try` of its own, the shape `import_jen` has: it was inside that `try` behind a flag the handler asked, which a reader had to trust
        try:
            conn.commit()
        except Exception as e:
            raise ImportOutcomeUnknown("Kea import", e) from e
    finally:
        conn.close()
    return results


class StoreMismatch(Exception):
    """A file of one kind of Kea export offered to an install that keeps Kea's reservations the other way (Q269, R38). Raised before anything is touched;
    `public` is the sentence."""

    def __init__(self, public):
        self.public = public
        super().__init__(public)


RAW_FILE_ON_API = (
    "This file holds Kea's MySQL tables. This install has no account on Kea's database: restore it with Kea's own tools, "
    "or give Jen the database under Settings."
)
API_FILE_ON_SQL = (
    "This file holds the reservations of a Kea hosts database as Kea's own commands gave them. This install reads Kea's MySQL tables: "
    "restore a file made by this install's own export."
)
API_FILE_NO_DATABASE = (
    "Kea names no hosts database here (its reservations are in its configuration file), so there is nowhere to restore this file to. "
    "Jen's Config history holds the configuration."
)


def raw_restore_refusal() -> str:
    """The sentence that refuses a raw-table export on this install, or "" when it can be restored (`kea_store.supports("raw_export_restore")`)."""
    from jen.services import kea_store

    ok, _sentence = kea_store.supports("raw_export_restore")
    return "" if ok else RAW_FILE_ON_API


def api_restore_refusal() -> str:
    """The sentence that refuses a `kea-api` export on this install, or "" when it can be restored: reservations are asked of Kea and Kea names a hosts
    database. Asks Kea (its configuration, fresh); raises `StoreUnavailable` when it cannot be asked."""
    from jen.services import kea_store
    from jen.services.kea_store import host_set

    if kea_store.engine().hosts == kea_store.SQL:
        return API_FILE_ON_SQL
    return "" if host_set.config_part(fresh=True).has_database else API_FILE_NO_DATABASE


#: What of a reservation `reservation-get-page` returns is not a field `reservation-add` takes
_KEA_API_NOT_ADDABLE = ("host-id",)
KEA_API_FAILURES_SHOWN = 10


KEA_API_UNKNOWN = "Kea did not answer, so Jen cannot tell whether this reservation was written. Restore the file again: a reservation that is already there is skipped."


class RestoreLines(list):
    """The result lines of `import_kea_api`, which also carry the restore's own counts (`counts`: added, skipped, failed, unknown) so a caller
    never reads them back out of a sentence (Q270, BS26)."""

    counts: dict

    def __init__(self, lines, counts):
        super().__init__(lines)
        self.counts = dict(counts)


def _restore_kea_api_rows(reservations, duplicate_mode):
    """Add each reservation through Kea's own host commands (`host_writes`, every one of them in the hosts DATABASE: FACTS.md K1, K2), one at a time,
    NOT atomically. Returns one dict per reservation: `{"n": position, "status": "added" | "skipped" | "failed" | "unknown", "text": ...}`. A client the
    DATABASE already has (asked with `reservation-get`, database target) is skipped, never failed; a copy of it in Kea's configuration file is not that
    client's database row and is never read, deleted or put back. With "overwrite" the database's reservation is deleted and the file's added, and if that
    add fails the original is put back as it was read. An answer that never came (a transport failure at the get, the delete, the add or the put-back)
    is "unknown": the command may have been applied."""
    from jen.services.kea_store import host_writes
    from jen.services.kea_store.model import IDENTIFIER_TYPES

    def answered(reply):
        return not reply.get("transport")

    def unknown(n):
        return {"n": n, "status": "unknown", "text": KEA_API_UNKNOWN}

    rows = []
    for n, raw in enumerate(reservations, 1):
        id_name = next((t for t in IDENTIFIER_TYPES if isinstance(raw, dict) and t in raw), None)
        subnet = raw.get("subnet-id") if isinstance(raw, dict) else None
        if (
            id_name is None
            or isinstance(subnet, bool)
            or not isinstance(subnet, int)
            or not isinstance(raw[id_name], str)
        ):
            rows.append(
                {
                    "n": n,
                    "status": "failed",
                    "text": "not a reservation Kea can add: it has no subnet-id or no identifier",
                }
            )
            continue
        add = {k: v for k, v in raw.items() if k not in _KEA_API_NOT_ADDABLE}
        found = host_writes.kea_get(subnet, id_name, raw[id_name])
        if not answered(found):
            rows.append(unknown(n))
            continue
        if found.get("result") not in (0, 3):
            rows.append({"n": n, "status": "failed", "text": str(found.get("text") or "Kea gave no reason")[:200]})
            continue
        exists = found.get("result") == 0 and bool(found.get("arguments"))
        original = {k: v for k, v in found["arguments"].items() if k not in _KEA_API_NOT_ADDABLE} if exists else None
        if exists and duplicate_mode != "overwrite":
            rows.append({"n": n, "status": "skipped", "text": ""})
            continue
        if exists:
            gone = host_writes.kea_delete(subnet, id_name, raw[id_name])
            if not answered(gone):
                rows.append(unknown(n))
                continue
            if gone.get("result") not in (
                0,
                3,
            ):  # 3: the row went away between the get and the delete, which is what was wanted
                rows.append({"n": n, "status": "failed", "text": str(gone.get("text") or "Kea gave no reason")[:200]})
                continue
        reply = host_writes.kea_add(add)
        if not answered(reply):
            rows.append(unknown(n))
            continue
        if reply.get("result") == 0:
            rows.append({"n": n, "status": "added", "text": ""})
            continue
        text = str(reply.get("text") or "Kea gave no reason")[:200]
        if original:
            back = host_writes.kea_add(dict(original, **{"subnet-id": subnet}))
            if not answered(back):
                rows.append(unknown(n))
                continue
            text += (
                " The reservation Kea had was put back."
                if back.get("result") == 0
                else " The reservation Kea had could not be put back."
            )
        rows.append({"n": n, "status": "failed", "text": text})
    return rows


def import_kea_api(file_bytes, duplicate_mode="skip"):
    """(Q269, R38) Restore a `kea-api` export: one host command per reservation, not atomic. Returns result lines in the shape of `import_kea`'s: one
    summary line (`ERR_MARK` when any row failed or is not known) and the sentences of the failures and the unknowns; the list also carries `.counts`
    (Q270, BS26). Raises `ValueError` for a file that is not this kind, `StoreMismatch` before anything is touched when this install cannot restore it,
    `kea_store.StoreUnavailable` when Kea cannot be asked."""
    meta, data, err = parse_import_file(file_bytes)
    if err:
        raise ValueError(err)
    if meta.get("database") != KEA_API_KIND:
        raise ValueError(f"This export is for '{meta.get('database')}' — expected '{KEA_API_KIND}'. Wrong file?")
    if duplicate_mode not in ("skip", "overwrite"):
        raise ValueError(f"Unknown duplicate mode: {duplicate_mode!r}")
    if meta.get("kea_api_version") != KEA_API_VERSION:
        raise StoreMismatch(
            f"This file is version {meta.get('kea_api_version')!r} of the Kea API export; this Jen restores version {KEA_API_VERSION}."
        )
    refusal = api_restore_refusal()
    if refusal:
        raise StoreMismatch(refusal)
    rows = _restore_kea_api_rows(data.get("reservations") or [], duplicate_mode)
    added = sum(1 for r in rows if r["status"] == "added")
    skipped = sum(1 for r in rows if r["status"] == "skipped")
    failed = [r for r in rows if r["status"] == "failed"]
    unknown = [r for r in rows if r["status"] == "unknown"]
    counts = {"added": added, "skipped": skipped, "failed": len(failed), "unknown": len(unknown)}
    line = (
        f"Kea reservations: {added} added, {skipped} skipped, {len(failed)} failed, {len(unknown)} not known "
        "(each reservation is its own command: this restore is not saved whole or not at all)"
    )
    lines = [(ERR_MARK if failed or unknown else "\u2705") + " " + line]
    bad = failed + unknown
    bad.sort(key=lambda r: r["n"])
    lines += [f"{ERR_MARK} reservation {r['n']}: {r['text']}" for r in bad[:KEA_API_FAILURES_SHOWN]]
    if len(bad) > KEA_API_FAILURES_SHOWN:
        lines.append(f"{ERR_MARK} {len(bad) - KEA_API_FAILURES_SHOWN} more reservations failed or are not known")
    return RestoreLines(lines, counts)


# ─────────────────────────────────────────────────────────────────────────────
# Migration
# ─────────────────────────────────────────────────────────────────────────────


def test_connection(host, port, user, password, database, ssl_ca=""):
    """Test a DB connection. Returns (True, info_dict) or (False, error_str)."""
    try:
        conn = _direct_conn(host, port, user, password, database, ssl_ca)
        with conn.cursor() as cur:
            cur.execute("SELECT VERSION() as v")
            ver = cur.fetchone()["v"]
            cur.execute("SELECT COUNT(*) as cnt FROM information_schema.tables WHERE table_schema=%s", (database,))
            table_count = cur.fetchone()["cnt"]
        conn.close()
        return True, {"version": ver, "table_count": table_count, "database": database, "host": host}
    except Exception as e:
        return False, str(e)


class MigrationRefused(RuntimeError):
    """A migration refused BEFORE it wrote anything: its target is not what the migration needs it to be, or
    nothing was asked for. Nothing was created, copied or removed (v5.67.0-beta.13, Q127)."""


def _pk_columns(conn, table) -> list[str]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT column_name AS col FROM information_schema.columns "
            "WHERE table_schema = DATABASE() AND table_name = %s AND column_key = 'PRI' ORDER BY ordinal_position",
            (table,),
        )
        return [r["col"] for r in cur.fetchall()]


def _norm_key(v):
    return bytes(v).hex() if isinstance(v, (bytes, bytearray)) else v


def _pk_sample(conn, table, pk_cols, n=100, where=None) -> list[tuple]:
    """The first and last `n` primary keys of `table` (the whole table when it is smaller than 2n), of the rows
    `where` selects when it is given (a KEA_TABLE_WHERE predicate — v5.67.0-beta.17, Q131)."""
    cols = ", ".join(f"`{c}`" for c in pk_cols)
    out = []
    with conn.cursor() as cur:
        for direction in ("ASC", "DESC"):
            order = ", ".join(f"`{c}` {direction}" for c in pk_cols)
            where_sql = f" WHERE {where}" if where else ""
            sql = f"SELECT {cols} FROM `{table}`{where_sql} ORDER BY {order} LIMIT {int(n)}"  # nosec B608 - the table is a name from Jen's own lists and the predicate is a module constant from KEA_TABLE_WHERE, never request data
            cur.execute(sql)
            out.extend(tuple(r[c] for c in pk_cols) for r in cur.fetchall())
    return sorted(set(out), key=lambda k: tuple(str(x) for x in k))


def _pks_missing(conn, table, pk_cols, keys) -> list[tuple]:
    """Which of `keys` (primary-key tuples) are NOT in `table`."""
    missing = []
    cols = ", ".join(f"`{c}`" for c in pk_cols)
    with conn.cursor() as cur:
        for i in range(0, len(keys), 200):
            chunk = keys[i : i + 200]
            if len(pk_cols) == 1:
                cur.execute(
                    f"SELECT {cols} FROM `{table}` WHERE `{pk_cols[0]}` IN ({', '.join(['%s'] * len(chunk))})",
                    [k[0] for k in chunk],
                )
            else:
                tup = "(" + ", ".join(["%s"] * len(pk_cols)) + ")"
                cur.execute(
                    f"SELECT {cols} FROM `{table}` WHERE ({cols}) IN ({', '.join([tup] * len(chunk))})",
                    [v for k in chunk for v in k],
                )
            found = {tuple(_norm_key(r[c]) for c in pk_cols) for r in cur.fetchall()}
            missing.extend(k for k in chunk if tuple(_norm_key(v) for v in k) not in found)
    return missing


def _kea_schema_version(conn):
    """(version, minor) from Kea's own `schema_version` row, or None when this is not an initialized Kea
    database (`kea-admin db-init` creates the table and its row)."""
    if not _table_exists(conn, "schema_version"):
        return None
    with conn.cursor() as cur:
        cur.execute("SELECT version, minor FROM schema_version ORDER BY version DESC LIMIT 1")
        r = cur.fetchone()
    return (int(r["version"]), int(r["minor"] or 0)) if r else None


def _copy_table_rows(src, dst, tbl, batch=1000, track=None, pk_cols=None, sql=None) -> int:
    """Copy the rows of `tbl` from `src` to `dst` — every row, or (v5.67.0-beta.17, Q131) exactly the rows `sql` selects,
    one of KEA_EXPORT_SQL's fixed queries, the same argument `_stream_table_rows` takes. The driver's own values straight across, bytes as
    bytes (v5.67.0-beta.11, Q123: a migration is a copy between two live databases, so there is no JSON in the
    middle to clean for) — with a PLAIN INSERT (v5.67.0-beta.13, Q127): a collision is an error, never a row
    silently left out, and the count is what the server says it inserted (`executemany`'s row count), checked
    against the batch. `track`, when given (a list), receives the primary key of every row inserted, so a
    failed run can delete exactly those rows and no others. Streams the source with a server-side cursor in
    `batch`-row slices, so a large lease4 is never held whole. Returns the number of rows inserted."""
    count = 0
    insert_sql = None
    cols = None
    with src.cursor(pymysql.cursors.SSDictCursor) as scur:
        scur.execute(sql or f"SELECT * FROM `{tbl}`")  # nosec B608 - `sql` is one of KEA_EXPORT_SQL's fixed queries, or `tbl` is a name from Jen's own table lists; never request data
        while True:
            rows = scur.fetchmany(batch)
            if not rows:
                break
            if cols is None:
                cols = list(rows[0].keys())
                col_str = ", ".join(f"`{c}`" for c in cols)
                ph_str = ", ".join(["%s"] * len(cols))
                insert_sql = f"INSERT INTO `{tbl}` ({col_str}) VALUES ({ph_str})"  # nosec B608 - table/column names come from the source database's own schema and Jen's fixed table lists, never request data; the values are bound parameters
            with dst.cursor() as dcur:
                affected = dcur.executemany(insert_sql, [[r.get(c) for c in cols] for r in rows])
            if affected != len(rows):
                raise RuntimeError(f"{tbl}: {len(rows)} rows were sent but the server reports {affected} inserted")
            if track is not None and pk_cols:
                track.extend(tuple(r[c] for c in pk_cols) for r in rows)
            count += len(rows)
    return count


def _verify_copy(src, dst, tbl, dst_before, pk_cols, where=None):
    """Per table: the target holds exactly `dst_before` + what the source has, AND a sample of the source's
    primary keys (the first and last hundred) is present in the target. `where` (v5.67.0-beta.17, Q131) is the
    predicate the copy used: it applies to the SOURCE side only — the target gained exactly the rows it selects,
    and the target's own count stays the whole table minus `dst_before` — otherwise the sample would include rows
    that were deliberately left behind and fail a correct copy."""
    sc, dc = _row_count(src, tbl, where), _row_count(dst, tbl)
    if dc - dst_before != sc:
        raise RuntimeError(f"Row count mismatch on {tbl}: source {sc}, target gained {dc - dst_before}")
    if pk_cols:
        missing = _pks_missing(dst, tbl, pk_cols, _pk_sample(src, tbl, pk_cols, where=where))
        if missing:
            raise RuntimeError(
                f"{tbl}: {_plural(len(missing), 'sampled primary key')} {'is' if len(missing) == 1 else 'are'} missing from the target, e.g. {missing[0]}"
            )


def _delete_tracked(conn, order, pk_by_table, inserted):
    """Delete exactly the rows a failed run inserted — by primary key, children before parents (`order` is the
    copy order, reversed here). Used only when a rollback could not be confirmed; a rollback is the normal undo."""
    with conn.cursor() as cur:
        for tbl in reversed(order):
            keys, pk = inserted.get(tbl) or [], pk_by_table.get(tbl)
            if not keys or not pk:
                continue
            for i in range(0, len(keys), 200):
                chunk = keys[i : i + 200]
                if len(pk) == 1:
                    cur.execute(
                        f"DELETE FROM `{tbl}` WHERE `{pk[0]}` IN ({', '.join(['%s'] * len(chunk))})",
                        [k[0] for k in chunk],
                    )
                else:
                    cols = ", ".join(f"`{c}`" for c in pk)
                    tup = "(" + ", ".join(["%s"] * len(pk)) + ")"
                    cur.execute(
                        f"DELETE FROM `{tbl}` WHERE ({cols}) IN ({', '.join([tup] * len(chunk))})",
                        [v for k in chunk for v in k],
                    )
    conn.commit()


def _drop_created_tables(conn, created_tables) -> None:
    """Drop the tables a migration of Jen's database created on its target, the last one first. Raises when one could not be dropped (Q252): the caller says
    "removed" only after this returned."""
    with conn.cursor() as cur:
        cur.execute("SET FOREIGN_KEY_CHECKS=0")
        for tbl in reversed(created_tables):
            cur.execute(f"DROP TABLE IF EXISTS `{tbl}`")
        cur.execute("SET FOREIGN_KEY_CHECKS=1")
    conn.commit()


def migrate_jen(
    target_host,
    target_port,
    target_user,
    target_password,
    target_db,
    tables=None,
    progress_cb=None,
    target_ssl_ca="",
):
    """
    Migrate Jen DB to a new server.

    The target contract (v5.67.0-beta.13, Q127) is checked BEFORE anything is written: every table being
    migrated must be ABSENT on the target — this creates tables, it never replaces or merges into one — and
    something must have been selected: `tables=None` means everything, but an empty list, or names that are
    none of Jen's, is refused rather than quietly widened to everything. A failure drops only the tables THIS run
    created (existence is checked before each CREATE), never one that was there; the data is copied in one
    transaction with plain INSERTs, counted from what the server reports and verified per table against the
    source (counts and a sample of primary keys). "Removed" is said only of a drop that ran (Q252); a commit that raises is
    answered by dropping the tables this run created on a connection of its own, and by `ImportOutcomeUnknown` when that fails.
    progress_cb(message): called with progress updates.
    target_ssl_ca: (v5.67.0-beta.15, Q129) a CA bundle path on this host; the target connection is TLS, verified
    against it, when given (empty keeps the plain connection every earlier release made).
    Returns list of result strings.
    """

    def _cb(msg):
        if progress_cb:
            progress_cb(msg)
        logger.info(f"migrate_jen: {msg}")

    results = []

    _cb(f"Connecting to source Jen DB ({extensions.JEN_DB_HOST}/{extensions.JEN_DB_NAME})...")
    src = _direct_jen_conn()
    # v5.66.0-beta.5 (Q107) — the same universe write_jen_export() uses: core JEN_TABLES plus
    # every currently-installed plugin's tables that actually exist on the SOURCE, so a plugin
    # table is never silently left off a migrated-to-a-new-server Jen either.
    universe = export_tables(src)
    if tables is None:
        selected = universe
    else:
        selected = _validate_tables(tables, universe)
        if not selected:
            src.close()
            raise MigrationRefused(
                "No table was selected, or none of the names given is one Jen can migrate — nothing was copied."
            )
    selected = [t for t in selected if _table_exists(src, t)]
    if not selected:
        src.close()
        raise MigrationRefused("None of the selected tables exists on the source — nothing was copied.")
    _cb(f"Connecting to target ({target_host}/{target_db})...")
    try:
        dst = _direct_conn(target_host, target_port, target_user, target_password, target_db, target_ssl_ca)
    except Exception as e:
        src.close()
        raise RuntimeError(f"Cannot connect to target DB: {e}") from e

    present = [t for t in selected if _table_exists(dst, t)]
    if present:
        src.close()
        dst.close()
        raise MigrationRefused(
            f"The target database already has {', '.join(present)}. A migration creates tables and never replaces "
            f"or merges into one that exists — point it at an empty database (or drop those tables yourself first). "
            f"Nothing was changed."
        )

    created_tables: list[str] = []
    try:
        dst.cursor().execute("SET FOREIGN_KEY_CHECKS=0")
        _cb("Reading source schema...")
        for tbl in selected:
            if _table_exists(dst, tbl):  # checked again, at the moment of the CREATE
                raise MigrationRefused(f"{tbl} appeared on the target while the migration was starting — stopped.")
            with src.cursor() as cur:
                cur.execute(f"SHOW CREATE TABLE `{tbl}`")
                row = cur.fetchone()
                ddl = row[[k for k in row if "Create" in k][0]]
                ddl = re.sub(r" AUTO_INCREMENT=\d+", "", ddl)
            with dst.cursor() as cur:
                cur.execute(ddl)
            created_tables.append(tbl)  # only now is it ours to drop
            _cb(f"  ✅ Created table: {tbl}")

        _cb("Copying data...")
        dst.begin()
        pk_by_table = {t: _pk_columns(src, t) for t in created_tables}
        for tbl in created_tables:
            count = _copy_table_rows(src, dst, tbl, pk_cols=pk_by_table[tbl])
            if count == 0:
                _cb(f"  ℹ️ {tbl}: empty — skipped")
                results.append(f"ℹ️ {tbl}: 0 rows")
                continue
            _cb(f"  ✅ {tbl}: {count} rows copied")
            results.append(f"✅ {tbl}: {count} rows")

        _cb("Verifying...")
        for tbl in created_tables:
            _verify_copy(src, dst, tbl, 0, pk_by_table[tbl])

    except Exception as e:
        # the rows are one transaction: undone by the rollback; the tables are DDL (auto-committed), so they are
        # dropped — only the ones this run created
        with contextlib.suppress(Exception):
            dst.rollback()
        # (Q252) the drop ran under `contextlib.suppress`, and "the tables it created on the target were removed" was said whether or not it had run
        removed = True
        try:
            _drop_created_tables(dst, created_tables)
        except Exception as gone:
            removed = False
            logger.error(f"Migration: the tables this run created could not be removed: {type(gone).__name__}")
        with contextlib.suppress(Exception):
            src.close()
        with contextlib.suppress(Exception):
            dst.close()
        if not removed:
            raise RuntimeError(
                f"Migration failed and the tables it created on the target could not be removed: "
                f"{', '.join(created_tables)}. Drop them before migrating again. Error: {e}"
            ) from e
        if isinstance(e, MigrationRefused):
            raise
        raise RuntimeError(
            f"Migration failed — the tables it created on the target were removed and nothing that was there was "
            f"touched. Error: {e}"
        ) from e

    # (Q252, the independent review of 7.2.0-beta.9) the commit is outside that `try`: a commit that raised was answered with a rollback, which returns
    # without an error after a commit the server applied and could not confirm. Nothing more is sent on this connection
    lost = None
    try:
        dst.commit()
    except Exception as e:
        lost = e
    if lost is not None:
        with contextlib.suppress(Exception):
            dst.close()
        with contextlib.suppress(Exception):
            src.close()
        # whether the rows are there is not known. The tables are: this run created every one of them in a database that had none of them, so removing them
        # makes the state known again. On a connection of its own, and a removal that fails is never called one
        try:
            fresh = _direct_conn(target_host, target_port, target_user, target_password, target_db, target_ssl_ca)
            try:
                _drop_created_tables(fresh, created_tables)
            finally:
                fresh.close()
        except Exception as gone:
            logger.error(f"Migration: the tables this run created could not be removed: {type(gone).__name__}")
            raise ImportOutcomeUnknown("Migration", lost, again="migrating again") from lost
        raise RuntimeError(
            "Migration failed: the database did not confirm the commit. The tables it created on the target were removed "
            "and nothing that was there was touched."
        ) from lost
    with contextlib.suppress(Exception):
        # the session ends with the connection: a failure here is not a failed migration
        dst.cursor().execute("SET FOREIGN_KEY_CHECKS=1")
    _cb("✅ Migration complete — every table's row count and a sample of its primary keys verified.")

    src.close()
    dst.close()
    return results


def migrate_kea(
    target_host,
    target_port,
    target_user,
    target_password,
    target_db,
    group=KEA_BACKUP_GROUP,
    progress_cb=None,
    target_ssl_ca="",
):
    """
    Migrate Kea reservations (or leases) into another Kea database.

    DATA ONLY (v5.67.0-beta.13, Q127): Jen never creates or alters Kea's schema (CLAUDE.md "Databases"). The
    target must already be an INITIALIZED Kea database — `kea-admin db-init` — with a `schema_version` row whose
    major version equals the source's and every table of the group that exists on the source; anything else is
    refused before a row is written, naming what is wrong. Rows are copied in one transaction with plain INSERTs
    (a primary-key or unique-key collision is an error, not a skipped row), counted from what the server
    reports, and verified per table. On any failure BEFORE the commit the transaction is rolled back; if the rollback cannot be
    confirmed, exactly the rows this run inserted (tracked by primary key) are deleted, children first — never
    a table, never a row that was there. A commit that raises (Q252) is `ImportOutcomeUnknown`: the rows may all be there
    or none of them, no rollback and no delete is sent, and nothing claims an undo.
    """

    def _cb(msg):
        if progress_cb:
            progress_cb(msg)
        logger.info(f"migrate_kea: {msg}")

    if group not in KEA_EXPORT_GROUPS:
        raise ValueError(f"Unknown migration group: {group}")
    from jen.services import kea_store

    leased = any(t in KEA_LEASE_TABLES for t in KEA_EXPORT_GROUPS[group]["tables"])
    wanted_feature = "lease_table_export" if leased else "migrate"
    ok, why = kea_store.supports(wanted_feature)
    if not ok:
        raise MigrationRefused(why + " Nothing was changed.")
    results = []

    _cb(f"Connecting to source Kea DB ({extensions.KEA_DB_HOST}/{extensions.KEA_DB_NAME})...")
    src = _direct_kea_conn()
    _cb(f"Connecting to target ({target_host}/{target_db})...")
    try:
        dst = _direct_conn(target_host, target_port, target_user, target_password, target_db, target_ssl_ca)
    except Exception as e:
        src.close()
        raise RuntimeError(f"Cannot connect to target DB: {e}") from e

    def _refuse(message):
        src.close()
        dst.close()
        raise MigrationRefused(message + " Nothing was changed.")

    sv_src, sv_dst = _kea_schema_version(src), _kea_schema_version(dst)
    if sv_src is None:
        _refuse("The source is not an initialized Kea database (it has no schema_version row).")
    if sv_dst is None:
        _refuse(
            f"The target ({target_db}) is not an initialized Kea database — it has no schema_version row. "
            f"Run `kea-admin db-init mysql` on it first: Jen copies data only and never creates Kea's tables."
        )
    if sv_dst[0] != sv_src[0]:
        _refuse(
            f"The target's Kea schema is version {sv_dst[0]}.{sv_dst[1]} and the source's is "
            f"{sv_src[0]}.{sv_src[1]}: the major versions must match (upgrade the target with kea-admin, "
            f"or migrate between the same Kea major)."
        )
    tables = [t for t in KEA_EXPORT_GROUPS[group]["tables"] if _table_exists(src, t)]
    missing = [t for t in tables if not _table_exists(dst, t)]
    if missing:
        _refuse(f"The target is missing {', '.join(missing)}, which the source has.")
    if not tables:
        _refuse("None of this group's tables exists on the source.")

    pk_by_table = {t: _pk_columns(dst, t) for t in tables}
    before = {t: _row_count(dst, t) for t in tables}
    inserted: dict[str, list] = {t: [] for t in tables}
    try:
        dst.begin()
        for tbl in tables:
            # the SAME fixed query the export uses (Q131): a reservation's own options, never the config backend's
            count = _copy_table_rows(
                src, dst, tbl, track=inserted[tbl], pk_cols=pk_by_table[tbl], sql=KEA_EXPORT_SQL[tbl]
            )
            scoped = tbl in KEA_TABLE_WHERE
            if scoped:
                what = f"{count} host-scoped option rows" if count else "0 host-scoped option rows"
                note = " (a reservation's own options; global, subnet, pool and class options are not part of a reservation move)"
                _cb(f"  {'✅' if count else 'ℹ️'} {tbl}: {what} copied")
                results.append(f"{'✅' if count else 'ℹ️'} {tbl}: {what}{note}")
                left_behind = _row_count(src, tbl) - _row_count(src, tbl, KEA_TABLE_WHERE[tbl])
                if left_behind > 0:
                    line = (
                        f"ℹ️ {tbl}: {_plural(left_behind, 'option row')} of Kea's config backend (global, subnet, shared-network, "
                        f"pool or class options) {'was' if left_behind == 1 else 'were'} left behind — the target's own are untouched"
                    )
                    _cb("  " + line)
                    results.append(line)
                continue
            if count == 0:
                _cb(f"  ℹ️ {tbl}: empty")
                results.append(f"ℹ️ {tbl}: 0 rows")
                continue
            _cb(f"  ✅ {tbl}: {count} rows copied")
            results.append(f"✅ {tbl}: {count} rows")
        _cb("Verifying...")
        for tbl in tables:
            _verify_copy(src, dst, tbl, before[tbl], pk_by_table[tbl], where=KEA_TABLE_WHERE.get(tbl))
    except Exception as e:
        rolled_back = True
        try:
            dst.rollback()
        except Exception:
            rolled_back = False
        undone = rolled_back
        if not rolled_back:
            # the rollback could not be confirmed (the connection is gone): delete exactly what this run
            # inserted, by primary key, on a fresh connection
            try:
                fresh = _direct_conn(target_host, target_port, target_user, target_password, target_db, target_ssl_ca)
                try:
                    _delete_tracked(fresh, tables, pk_by_table, inserted)
                finally:
                    fresh.close()
                undone = True
            except Exception as gone:
                # (Q244, BB30) this delete ran under `contextlib.suppress`, and "the target was rolled back" was said after a delete that had failed
                logger.error(f"Kea migration: the rows this run copied could not be removed: {type(gone).__name__}")
        with contextlib.suppress(Exception):
            dst.close()
        src.close()
        if not undone:
            raise RuntimeError(f"Kea migration failed — {KEA_MIGRATION_NOT_UNDONE} Error: {e}") from e
        raise RuntimeError(
            f"Kea migration failed — the target was rolled back and nothing that was there was touched. Error: {e}"
        ) from e

    # (Q252, the independent review of 7.2.0-beta.9) the commit is outside that `try`. A commit that raised went to the handler above: the rollback it sent
    # returns without an error after a commit the server applied and could not confirm, and "the target was rolled back" was said of rows that were there.
    # A commit that raises has one answer: the outcome is not known. No rollback and no delete is sent, and nothing more goes over this connection
    try:
        dst.commit()
    except Exception as e:
        with contextlib.suppress(Exception):
            dst.close()
        with contextlib.suppress(Exception):
            src.close()
        raise ImportOutcomeUnknown("Kea migration", e, again="migrating again") from e
    _cb("✅ Kea migration complete.")

    dst.close()
    src.close()
    return results


# ─────────────────────────────────────────────────────────────────────────────
# Scheduled Backups
# ─────────────────────────────────────────────────────────────────────────────


def get_schedule():
    """Return current backup schedule config from DB."""
    from jen.models.db import jen_db

    try:
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SELECT * FROM backup_schedule WHERE id=1")
            row = cur.fetchone()
        return row or {}
    except Exception:
        return {}


# v5.67.0-beta.5 (Q117, item j) — scheduler.py's own _run_backup_job only
# ever checks `freq == "weekly"`; every other value runs daily-shaped.
# "daily"/"weekly" is the whole set it actually understands — read from
# there, not guessed, and it's also the only two <option>s
# templates/database.html's own <select> ever offers.
VALID_SCHEDULE_FREQUENCIES = ("daily", "weekly")
_SCHEDULE_HOUR_RANGE = range(24)
_SCHEDULE_KEEP_RANGE = range(1, 31)


def validate_schedule(form) -> tuple[dict, list[str]]:
    """Validate and parse a backup-schedule POST (a Flask `request.form`
    or any `.get(key, default)`-shaped mapping) — shared by
    routes/database.py::save_schedule and routes/setup.py's own
    Recovery-step "schedule" action, which both used to do a bare
    `int(form.get("hour"))` with no try/except: a malformed value
    (empty, non-numeric, out of range) was an unhandled 500 rather than
    a validation error.

    Returns (values, errors). `values` is only complete and safe to pass
    to save_schedule() when `errors` is empty — a field that failed
    validation is left out of `values` entirely rather than guessed at,
    so a caller can't accidentally use a half-valid result."""
    errors = []
    values = {
        "enabled": 1 if form.get("enabled") else 0,
        "include_jen": 1 if form.get("include_jen") else 0,
        "include_kea": 1 if form.get("include_kea") else 0,
    }

    frequency = (form.get("frequency", "daily") or "daily").strip()
    if frequency in VALID_SCHEDULE_FREQUENCIES:
        values["frequency"] = frequency
    else:
        errors.append(f"Frequency must be one of: {', '.join(VALID_SCHEDULE_FREQUENCIES)}.")

    try:
        hour = int(form.get("hour", "2") or "2")
        if hour not in _SCHEDULE_HOUR_RANGE:
            raise ValueError
        values["hour"] = hour
    except (TypeError, ValueError):
        errors.append("Hour must be a whole number from 0 to 23.")

    try:
        keep_count = int(form.get("keep_count", "7") or "7")
        if keep_count not in _SCHEDULE_KEEP_RANGE:
            raise ValueError
        values["keep_count"] = keep_count
    except (TypeError, ValueError):
        errors.append("Keep must be a whole number from 1 to 30.")

    # v5.67.0-beta.15 (Q129, item e) — an enabled schedule must back SOMETHING up. With neither half ticked it was
    # saved, "ran" every night (writing last_run) and backed up nothing, and the onboarding checklist counted it as
    # protection.
    if values["enabled"] and not (values["include_jen"] or values["include_kea"]):
        errors.append(
            "An enabled schedule must back up at least one thing — tick the Jen database, the Kea reservations, "
            "or both (or untick Enable)."
        )

    return values, errors


def save_schedule(enabled, frequency, hour, keep_count, include_jen, include_kea):
    from jen.models.db import jen_db

    with jen_db() as db:
        with db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO backup_schedule (id, enabled, frequency, hour, keep_count, include_jen, include_kea)
                VALUES (1, %s, %s, %s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE
                    enabled=%s, frequency=%s, hour=%s,
                    keep_count=%s, include_jen=%s, include_kea=%s
            """,
                (
                    enabled,
                    frequency,
                    hour,
                    keep_count,
                    include_jen,
                    include_kea,
                    enabled,
                    frequency,
                    hour,
                    keep_count,
                    include_jen,
                    include_kea,
                ),
            )
        db.commit()


_STALE_PART_AGE_S = 24 * 60 * 60


def _sweep_stale_part_files():
    """Removes any `.part-*.tmp` left behind by a `publish_backup()` that never got to
    finish (a killed process, a crash) and is now older than a day — nothing else ever
    counts or lists these, so a truly ancient one would otherwise just sit there forever
    (v5.66.0-beta.6, Q108). A young one is left alone: it may belong to a publish that is
    genuinely still in progress right now."""
    if not os.path.isdir(BACKUP_DIR):
        return
    cutoff = datetime.utcnow().timestamp() - _STALE_PART_AGE_S
    for f in os.listdir(BACKUP_DIR):
        if not (f.startswith(".part-") and f.endswith(".tmp")):
            continue
        path = os.path.join(BACKUP_DIR, f)
        with contextlib.suppress(OSError):
            if os.path.getmtime(path) < cutoff:
                os.remove(path)


def run_scheduled_backup():
    """Run a scheduled backup — called by APScheduler or manually."""
    sched = get_schedule()
    if not sched:
        return
    _sweep_stale_part_files()
    os.makedirs(BACKUP_DIR, exist_ok=True)
    ts = datetime.utcnow().strftime("%Y-%m-%d-%H%M%S")
    keep = int(sched.get("keep_count", 7))
    results = []
    if not (sched.get("include_jen") or sched.get("include_kea")):
        # a row saved before Jen refused this: say so in the status instead of recording an empty "run"
        results.append("Nothing was backed up — no target is selected (tick the Jen database and/or Kea reservations)")
    if sched.get("include_jen"):
        try:
            # v5.66.0-beta.6 (Q108) — publish_backup(): a failure mid-write leaves no final
            # file at all, so pruning (a kind's own backups only, and only because THIS run
            # actually published a new one) can never run against a half-written directory.
            path = os.path.join(BACKUP_DIR, f"jen-scheduled-{ts}.json.gz")
            meta = publish_backup(path, lambda f: write_jen_export(f))
            _write_meta_sidecar(path, meta)
            results.append(f"Jen: {path}")
            _prune_backups(keep, "jen")
        except Exception as e:
            results.append(f"Jen: FAILED — {e}")
    if sched.get("include_kea"):
        try:
            # v5.67.0-beta.11 (Q123) — the reservations_all group (IPv4 AND IPv6), streamed row by row
            # through publish_backup like the Jen half: no whole-table dict, no dumps/loads round trip.
            path = os.path.join(BACKUP_DIR, f"kea-scheduled-{ts}.json.gz")
            meta = publish_backup(path, write_kea_backup)
            _write_meta_sidecar(path, meta)
            results.append(f"{kea_backup_label()}: {path}")
            _prune_backups(keep, "kea")
        except KeaExportNotApplicable as e:
            # (Q269, R37) not an error and not a failed backup: ONE line in the log and in the result
            logger.info("scheduled backup: the Kea part was skipped: %s", e.public)
            results.append(f"{kea_backup_label()}: skipped - {e.public}")
        except Exception as e:
            results.append(f"{kea_backup_label()}: FAILED — {e}")

    # Update last_run
    from jen.models.db import jen_db

    status = "; ".join(results)
    with jen_db() as db:
        with db.cursor() as cur:
            cur.execute("UPDATE backup_schedule SET last_run=NOW(), last_status=%s WHERE id=1", (_cut_status(status),))
        db.commit()


def _prune_backups(keep_count, kind):
    """Delete the oldest `<kind>-scheduled-*.json.gz` backups (and their `.meta.json`
    sidecars) beyond `keep_count`, oldest first (v5.66.0-beta.6, Q108). `kind` is 'jen' or
    'kea' — retention is per kind now, never blind to which half of a run actually
    succeeded, and a MANUAL backup (`<kind>-manual-*`, never `-scheduled-`) is not a
    candidate here at all: the schedule only ever prunes what the schedule itself wrote."""
    if not os.path.isdir(BACKUP_DIR):
        return
    prefix = f"{kind}-scheduled-"
    files = sorted(
        (
            os.path.join(BACKUP_DIR, f)
            for f in os.listdir(BACKUP_DIR)
            if f.startswith(prefix) and f.endswith(".json.gz")
        ),
        key=os.path.getmtime,
    )
    for old in files[:-keep_count] if len(files) > keep_count else []:
        with contextlib.suppress(Exception):
            os.remove(old)
        with contextlib.suppress(Exception):
            os.remove(_sidecar_path(old))


def backup_count() -> int | None:
    """Number of backup files — a directory listing, nothing more. None when the folder is there and cannot be listed (Q230, AP10): `/getting-started` raised on it, and a
    count that was not read is not zero - both readers say "could not be counted"."""
    if not os.path.isdir(BACKUP_DIR):
        return 0
    try:
        return sum(1 for f in os.listdir(BACKUP_DIR) if f.endswith(".json.gz"))
    except OSError as e:
        logger.warning("the backups folder could not be listed: %s", type(e).__name__)
        return None


def list_backups():
    """Return list of backup file dicts for the UI. Reads ONLY each backup's own
    `<name>.meta.json` sidecar (v5.66.0-beta.6, Q108) — never opens, decompresses, or
    JSON-parses the backup file itself, however large it's grown; a directory of daily
    backups now costs one small file read per row, not one full-file parse. A backup from
    before this Q (no sidecar yet) lists with just its size and mtime and `has_sidecar:
    False`, so the page can offer a one-time "Read details" action for it — the cost of
    actually parsing a legacy file is paid at most once, ever, per file."""
    if not os.path.isdir(BACKUP_DIR):
        return []
    results = []
    for fname in sorted(os.listdir(BACKUP_DIR), reverse=True):
        if not fname.endswith(".json.gz"):
            continue
        path = os.path.join(BACKUP_DIR, fname)
        size = os.path.getsize(path)
        mtime = datetime.utcfromtimestamp(os.path.getmtime(path)).strftime("%Y-%m-%d %H:%M UTC")
        db_label = "?"
        tables = []
        exported_at = ""
        has_sidecar = False
        sidecar = _sidecar_path(path)
        if os.path.isfile(sidecar):
            try:
                with open(sidecar, encoding="utf-8") as f:
                    meta = json.load(f)
                db_label = (meta.get("database") or "?").upper()
                tables = meta.get("tables") or []
                exported_at = (meta.get("exported_at") or "")[:19].replace("T", " ")
                has_sidecar = True
            except Exception:
                pass
        results.append(
            {
                "filename": fname,
                "path": path,
                "size_kb": round(size / 1024, 1),
                "modified": mtime,
                "db": db_label,
                "tables": tables,
                "exported_at": exported_at,
                "has_sidecar": has_sidecar,
            }
        )
    return results

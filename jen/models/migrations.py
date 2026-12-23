"""
jen/models/migrations.py
────────────────────────
Versioned schema migrations for the Jen database (v4.2.0).

Design
──────
- A `schema_migrations` table records every applied migration
  (version, description, applied_at).
- MIGRATIONS is an ordered registry of (version, description, fn).
  Each fn receives an open pooled connection and applies one migration.
- run_migrations() applies every unapplied migration in order and
  records it in the same transaction as the migration's data changes.
  On failure the exception propagates, the version is NOT recorded,
  and app startup aborts loudly — a half-migrated schema must never
  serve requests silently.

Rules for writing migrations (MySQL/MariaDB)
────────────────────────────────────────────
1. DDL auto-commits and cannot be rolled back. Every migration MUST
   therefore also be idempotent (CREATE TABLE IF NOT EXISTS, guarded
   ALTERs via SHOW COLUMNS) so that a crash between a DDL statement
   and the version INSERT recovers cleanly on the next startup.
   THE GUARD IS THE FINAL SCHEMA, NOT A STEP'S SIDE EFFECT (Q150). A
   migration of several DDL statements can stop between any two of them,
   and every statement before the break has already committed - so
   "the column I add is there" proves nothing about the statements after
   it. The guard reads the whole end state back (the column with its type,
   nullability and default AND every index with exactly its columns, from
   information_schema) and runs whatever is missing, each step on its own
   evidence. Migration 33 stopped halfway between ADD COLUMN and the
   unique-key swap and, on the next start, saw the column and recorded
   itself done with the old key still in place. A test must interrupt
   the migration between its statements and re-run it.
   EVERY DDL STATEMENT HAS ITS OWN GUARD (Q151). One `if` around several
   statements is the same mistake as the one above: it proves the first
   statement ran and says nothing of the rest. Migrations 3 and 4 tested
   only their first column and then added all of them, so a crash after
   the first ALTER left the others missing for good; migration 4's width
   fix was an `elif` of that test. Each statement now reads its own end
   state. tests/test_invariant_sweeps.py (S3) refuses a migration whose
   DDL statements share a guard or have none.
   A DATA FIX WHOSE DECISION IS READ FROM STATE ITS OWN DDL CHANGES
   RECORDS THE DECISION FIRST (Q151, migration 6). Migration 6 promotes
   legacy admins only when the role ENUM lacks 'superadmin' - and the
   ALTER that adds it auto-commits, so a crash before the UPDATE left a
   schema that read "not a legacy install" and the legacy admins were
   never promoted (while promoting unconditionally would escalate every
   mid-tier admin on every start). The decision is written to `settings`
   (`legacy_admin_promotion_pending`) BEFORE the ALTER, the UPDATE runs
   whenever that marker exists, and the marker is deleted after it.
2. Versions are integers, strictly increasing, never reused, never
   edited after release. New schema changes append a new version. The one
   permitted edit to a released migration is TIGHTENING ITS GUARDS (rule 1)
   so a crash recovers; what it produces, and its recorded version, never
   change.
3. One-time data fixes belong here too (see migration 6) — that is
   the entire point: "runs exactly once" is now enforced by the
   version table instead of hoped-for by conditional guards.

Upgrade path
────────────
- Existing installs: their tables already exist, so the baseline and
  historical migrations no-op via their guards and are simply recorded.
- Fresh installs: the baseline creates the final current schema and
  the historical migrations no-op.
- Self-update flow: the service restart after an update runs pending
  migrations automatically at startup.
"""

import logging

logger = logging.getLogger(__name__)


def _column_missing(cur, table: str, column: str) -> bool:
    cur.execute(f"SHOW COLUMNS FROM {table} LIKE %s", (column,))
    return cur.fetchone() is None


def _column_type(cur, table: str, column: str) -> str:
    cur.execute(f"SHOW COLUMNS FROM {table} LIKE %s", (column,))
    row = cur.fetchone()
    return str(row.get("Type", "")).lower() if row else ""


def _index_exists(cur, table: str, index_name: str) -> bool:
    cur.execute(
        "SELECT COUNT(*) AS cnt FROM information_schema.STATISTICS "
        "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s AND INDEX_NAME = %s",
        (table, index_name),
    )
    return cur.fetchone()["cnt"] > 0


def _column_nullable(cur, table: str, column: str) -> bool:
    cur.execute(f"SHOW COLUMNS FROM {table} LIKE %s", (column,))
    row = cur.fetchone()
    return bool(row) and str(row.get("Null", "")).upper() == "YES"


def _foreign_key_exists(cur, table: str, constraint_name: str) -> bool:
    cur.execute(
        "SELECT COUNT(*) AS cnt FROM information_schema.TABLE_CONSTRAINTS "
        "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s AND CONSTRAINT_NAME = %s "
        "AND CONSTRAINT_TYPE = 'FOREIGN KEY'",
        (table, constraint_name),
    )
    return cur.fetchone()["cnt"] > 0


# ── Migration 1: baseline schema (final current definitions) ─────────────────

_BASELINE_TABLES = [
    """CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        username VARCHAR(100) UNIQUE NOT NULL,
        password VARCHAR(512) NOT NULL,
        role ENUM('superadmin','admin','viewer') NOT NULL DEFAULT 'viewer',
        subnet_access JSON DEFAULT NULL COMMENT 'NULL = all subnets; JSON array of subnet_ids = restricted',
        session_timeout INT DEFAULT NULL,
        avatar_url MEDIUMTEXT DEFAULT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""",
    """CREATE TABLE IF NOT EXISTS audit_log (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT,
        username VARCHAR(100),
        action VARCHAR(50),
        entity VARCHAR(100),
        details TEXT,
        ip_address VARCHAR(45),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_created (created_at)
    )""",
    """CREATE TABLE IF NOT EXISTS reservation_notes (
        id INT AUTO_INCREMENT PRIMARY KEY,
        host_id INT UNIQUE NOT NULL,
        notes TEXT,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    )""",
    """CREATE TABLE IF NOT EXISTS settings (
        setting_key VARCHAR(100) PRIMARY KEY,
        setting_value TEXT,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    )""",
    """CREATE TABLE IF NOT EXISTS devices (
        id INT AUTO_INCREMENT PRIMARY KEY,
        mac VARCHAR(17) UNIQUE NOT NULL,
        device_name VARCHAR(200) DEFAULT NULL,
        owner VARCHAR(200) DEFAULT NULL,
        notes TEXT DEFAULT NULL,
        first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        last_ip VARCHAR(45) DEFAULT NULL,
        last_hostname VARCHAR(253) DEFAULT NULL,
        last_subnet_id INT DEFAULT NULL,
        manufacturer VARCHAR(100) DEFAULT NULL,
        device_type VARCHAR(30) DEFAULT NULL,
        device_icon VARCHAR(10) DEFAULT NULL,
        manufacturer_override VARCHAR(100) DEFAULT NULL,
        device_type_override VARCHAR(30) DEFAULT NULL,
        device_icon_override VARCHAR(50) DEFAULT NULL,
        INDEX idx_mac (mac),
        INDEX idx_last_seen (last_seen)
    )""",
    """CREATE TABLE IF NOT EXISTS subnet_notes (
        subnet_id INT PRIMARY KEY,
        notes TEXT,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    )""",
    """CREATE TABLE IF NOT EXISTS mfa_methods (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        method_type VARCHAR(20) NOT NULL,
        secret TEXT,
        name VARCHAR(100) DEFAULT 'Authenticator',
        enabled TINYINT(1) DEFAULT 1,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_used TIMESTAMP NULL,
        INDEX idx_user (user_id),
        UNIQUE KEY unique_user_method (user_id, method_type, name)
    )""",
    """CREATE TABLE IF NOT EXISTS mfa_backup_codes (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        code_hash VARCHAR(64) NOT NULL,
        used TINYINT(1) DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        used_at TIMESTAMP NULL,
        INDEX idx_user (user_id)
    )""",
    """CREATE TABLE IF NOT EXISTS mfa_trusted_devices (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        token_hash VARCHAR(64) NOT NULL,
        device_name VARCHAR(200),
        expires_at TIMESTAMP NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_used TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_user (user_id),
        INDEX idx_token (token_hash)
    )""",
    """CREATE TABLE IF NOT EXISTS saved_searches (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        name VARCHAR(100) NOT NULL,
        page VARCHAR(50) NOT NULL,
        params TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""",
    # dashboard_prefs.widgets is VARCHAR, not TEXT, on purpose: MySQL 8
    # forbids a literal DEFAULT on a TEXT/BLOB/JSON column (MariaDB allows
    # it). The value is a short JSON array of widget ids. See migration 19.
    """CREATE TABLE IF NOT EXISTS dashboard_prefs (
        user_id INT PRIMARY KEY,
        widgets VARCHAR(512) NOT NULL DEFAULT '["subnet_stats","recent_leases"]',
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    )""",
    """CREATE TABLE IF NOT EXISTS webauthn_credentials (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        credential_id TEXT NOT NULL,
        public_key TEXT NOT NULL,
        sign_count INT DEFAULT 0,
        name VARCHAR(100) DEFAULT 'Passkey',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_used TIMESTAMP NULL,
        INDEX idx_user (user_id)
    )""",
    """CREATE TABLE IF NOT EXISTS lease_history (
        id INT AUTO_INCREMENT PRIMARY KEY,
        subnet_id INT NOT NULL,
        snapshot_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        active_leases INT DEFAULT 0,
        dynamic_leases INT DEFAULT 0,
        reserved_leases INT DEFAULT 0,
        pool_size INT DEFAULT 0,
        INDEX idx_subnet_time (subnet_id, snapshot_time),
        INDEX idx_time (snapshot_time)
    )""",
    """CREATE TABLE IF NOT EXISTS alert_channels (
        id INT AUTO_INCREMENT PRIMARY KEY,
        channel_type VARCHAR(20) NOT NULL,
        channel_name VARCHAR(100) NOT NULL,
        enabled TINYINT(1) DEFAULT 0,
        config JSON,
        alert_types JSON,
        subnet_scope JSON DEFAULT NULL COMMENT 'NULL = all subnets; JSON array of subnet_ids = only alert on those',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        UNIQUE KEY unique_channel (channel_type, channel_name)
    )""",
    """CREATE TABLE IF NOT EXISTS alert_templates (
        alert_type VARCHAR(50) PRIMARY KEY,
        template_text TEXT,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    )""",
    """CREATE TABLE IF NOT EXISTS alert_log (
        id INT AUTO_INCREMENT PRIMARY KEY,
        channel_type VARCHAR(20),
        alert_type VARCHAR(50),
        message TEXT,
        status VARCHAR(20),
        error TEXT,
        sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_sent (sent_at)
    )""",
    """CREATE TABLE IF NOT EXISTS login_attempts (
        id INT AUTO_INCREMENT PRIMARY KEY,
        ip_address VARCHAR(45),
        username VARCHAR(100),
        attempted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_ip (ip_address),
        INDEX idx_username (username),
        INDEX idx_attempted (attempted_at)
    )""",
    """CREATE TABLE IF NOT EXISTS api_keys (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(100) NOT NULL,
        key_hash VARCHAR(64) NOT NULL UNIQUE,
        key_prefix VARCHAR(8) NOT NULL,
        created_by INT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_used TIMESTAMP NULL,
        active TINYINT(1) DEFAULT 1,
        subnet_access JSON DEFAULT NULL COMMENT 'NULL = all subnets; JSON array of subnet_ids = restricted to those',
        INDEX idx_hash (key_hash)
    )""",
    """CREATE TABLE IF NOT EXISTS plugins (
        id           VARCHAR(100) PRIMARY KEY,
        name         VARCHAR(200) NOT NULL,
        version      VARCHAR(50)  NOT NULL,
        description  TEXT,
        author       VARCHAR(200),
        requires_jen VARCHAR(50),
        installed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        enabled      TINYINT(1) DEFAULT 1
    )""",
    """CREATE TABLE IF NOT EXISTS backup_schedule (
        id INT PRIMARY KEY DEFAULT 1,
        enabled TINYINT(1) DEFAULT 0,
        frequency ENUM('daily','weekly') DEFAULT 'daily',
        hour INT DEFAULT 2,
        keep_count INT DEFAULT 7,
        include_jen TINYINT(1) DEFAULT 1,
        include_kea TINYINT(1) DEFAULT 1,
        last_run DATETIME DEFAULT NULL,
        last_status VARCHAR(255) DEFAULT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS mfa_attempts (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        attempted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_user (user_id),
        INDEX idx_attempted (attempted_at)
    )""",
    # v5.16.0 — every Kea config Jen writes is recorded here with a diff
    # against the previous one, viewable and restorable. MEDIUMTEXT (not
    # JSON) sidesteps MariaDB's implicit json_valid CHECK and MySQL 8's
    # no-literal-DEFAULT-on-TEXT rule; `config` is stored as
    # crypto.encrypt_secret(json.dumps(cfg, indent=2, sort_keys=True))
    # (v5.20.0 — a "v1:"-prefixed Fernet token, so diffs of the
    # decrypted body stay stable). `service` is VARCHAR(8) — Q19 reuses
    # this table with service='d2'. `hash_kind` (v5.20.0) records what
    # `sha256` actually hashes: 'raw' (helper v2, the file's own bytes),
    # 'canonical' (v1/legacy, sha256 of the canonical JSON — a DIFFERENT
    # quantity), or 'legacy' (a pre-5.20.0 row whose kind was never
    # recorded).
    """CREATE TABLE IF NOT EXISTS kea_config_revisions (
        id INT AUTO_INCREMENT PRIMARY KEY,
        server_id INT NOT NULL,
        service VARCHAR(8) NOT NULL,
        sha256 CHAR(64) NOT NULL,
        hash_kind VARCHAR(12) NOT NULL DEFAULT 'legacy',
        config MEDIUMTEXT NOT NULL,
        summary VARCHAR(255) NOT NULL DEFAULT '',
        username VARCHAR(64) NOT NULL DEFAULT '',
        source VARCHAR(16) NOT NULL DEFAULT 'jen',
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        KEY idx_server_service (server_id, service, id)
    )""",
]


def _m001_baseline(db):
    """All tables with their final current definitions (no-op if present)."""
    with db.cursor() as cur:
        for ddl in _BASELINE_TABLES:
            cur.execute(ddl)


def _m002_users_avatar(db):
    """users.avatar_url for installs created before avatars existed."""
    with db.cursor() as cur:
        if _column_missing(cur, "users", "avatar_url"):
            cur.execute("ALTER TABLE users ADD COLUMN avatar_url MEDIUMTEXT DEFAULT NULL")


def _m003_devices_manufacturer(db):
    """devices manufacturer/type/icon columns (fingerprinting feature).

    v5.68.0-beta.16 (Q151): EACH of the three ADD COLUMNs has its own guard (the rule at the top of this file). It used to test only the first
    column and then add all three, so a crash after the first ALTER left `manufacturer` present and the next start skipped the other two for good."""
    with db.cursor() as cur:
        if _column_missing(cur, "devices", "manufacturer"):
            cur.execute("ALTER TABLE devices ADD COLUMN manufacturer VARCHAR(100) DEFAULT NULL")
        if _column_missing(cur, "devices", "device_type"):
            cur.execute("ALTER TABLE devices ADD COLUMN device_type VARCHAR(30) DEFAULT NULL")
        if _column_missing(cur, "devices", "device_icon"):
            cur.execute("ALTER TABLE devices ADD COLUMN device_icon VARCHAR(10) DEFAULT NULL")


def _m004_devices_overrides(db):
    """devices override columns; widen device_icon_override to VARCHAR(50).

    v5.68.0-beta.16 (Q151): each ADD COLUMN has its own guard, and the width of `device_icon_override` is checked on its own (never an `elif` of the
    first column's guard): a crash between the ALTERs left the later columns missing, or the icon column at VARCHAR(10), for good."""
    with db.cursor() as cur:
        if _column_missing(cur, "devices", "manufacturer_override"):
            cur.execute("ALTER TABLE devices ADD COLUMN manufacturer_override VARCHAR(100) DEFAULT NULL")
        if _column_missing(cur, "devices", "device_type_override"):
            cur.execute("ALTER TABLE devices ADD COLUMN device_type_override VARCHAR(30) DEFAULT NULL")
        if _column_missing(cur, "devices", "device_icon_override"):
            cur.execute("ALTER TABLE devices ADD COLUMN device_icon_override VARCHAR(50) DEFAULT NULL")
        elif "varchar(10)" in _column_type(cur, "devices", "device_icon_override"):
            cur.execute("ALTER TABLE devices MODIFY COLUMN device_icon_override VARCHAR(50) DEFAULT NULL")


def _m005_widen_password(db):
    """Widen users.password for werkzeug 3.x scrypt hashes."""
    import re

    with db.cursor() as cur:
        col_type = _column_type(cur, "users", "password")
        m = re.search(r"varchar\((\d+)\)", col_type)
        if (m and int(m.group(1)) < 512) or ("char" in col_type and "varchar" not in col_type):
            cur.execute("ALTER TABLE users MODIFY COLUMN password VARCHAR(512) NOT NULL")


def _m006_superadmin_role(db):
    """
    3.5.0 RBAC migration, now correctly one-time AND correctly scoped:
    expand role ENUM, promote legacy 'admin' rows to superadmin, add
    subnet_access — but ONLY on a genuine pre-3.5 schema (detected by
    the role ENUM lacking 'superadmin').

    IMPORTANT: prior to v4.2.0 the legacy promotion ran on EVERY startup,
    which silently escalated deliberately-created 'admin' users (a valid
    role in the current 3-tier RBAC) to superadmin on each restart.
    Version-gating plus the pre-3.5 schema check fixes both problems:
    legacy installs get promoted exactly once; modern installs adopting
    this migration system never have their admins touched.
    """
    with db.cursor() as cur:
        # Discriminator: a pre-3.5 schema lacks 'superadmin' in the role ENUM.
        # Only then are existing 'admin' rows legacy full-access accounts that
        # must be promoted. On any ≥3.5 schema (including adoption of this
        # migration system by an existing install), 'admin' rows are deliberate
        # mid-tier RBAC accounts and MUST NOT be touched.
        #
        # v5.68.0-beta.16 (Q151): the discriminator is the ENUM itself, and the ENUM ALTER auto-commits. A crash between the ALTER and the UPDATE
        # left an ENUM that already had 'superadmin', so the next start decided "not a pre-3.5 schema" and the legacy admins were never promoted -
        # while "always promote" would escalate every modern mid-tier admin. So the DECISION is recorded in `settings` BEFORE the ALTER, and the
        # UPDATE runs whenever that marker is set, whatever the ENUM says; the marker is cleared only after the UPDATE.
        is_pre_35_schema = "superadmin" not in _column_type(cur, "users", "role")
        if is_pre_35_schema:
            cur.execute(
                "INSERT INTO settings (setting_key, setting_value) VALUES ('legacy_admin_promotion_pending', '1') "
                "ON DUPLICATE KEY UPDATE setting_value='1'"
            )
            cur.execute("""
                ALTER TABLE users
                MODIFY COLUMN role ENUM('superadmin','admin','viewer')
                NOT NULL DEFAULT 'viewer'
            """)
        cur.execute("SELECT setting_value FROM settings WHERE setting_key='legacy_admin_promotion_pending'")
        if cur.fetchone():
            cur.execute("UPDATE users SET role='superadmin' WHERE role='admin'")
            if cur.rowcount:
                logger.info(f"Migration 6: promoted {cur.rowcount} legacy admin(s) to superadmin")
            cur.execute("DELETE FROM settings WHERE setting_key='legacy_admin_promotion_pending'")
        if _column_missing(cur, "users", "subnet_access"):
            cur.execute("""
                ALTER TABLE users
                ADD COLUMN subnet_access JSON DEFAULT NULL
                COMMENT 'NULL = all subnets; JSON array of subnet_ids = restricted'
            """)


def _m007_telegram_legacy(db):
    """Migrate legacy Telegram settings-table config to alert_channels."""
    import json

    with db.cursor() as cur:
        cur.execute("SELECT COUNT(*) as cnt FROM alert_channels WHERE channel_type='telegram'")
        if cur.fetchone()["cnt"]:
            return
        cur.execute("""
            SELECT setting_key, setting_value FROM settings
            WHERE setting_key IN
            ('telegram_token','telegram_chat_id','telegram_enabled',
             'alert_kea_down','alert_new_lease','alert_utilization')
        """)
        old = {r["setting_key"]: r["setting_value"] for r in cur.fetchall()}
        token, chat_id = old.get("telegram_token", ""), old.get("telegram_chat_id", "")
        if not (token and chat_id):
            return
        enabled = 1 if old.get("telegram_enabled") == "true" else 0
        alert_types = []
        if old.get("alert_kea_down", "true") == "true":
            alert_types += ["kea_down", "kea_up"]
        if old.get("alert_new_lease", "false") == "true":
            alert_types.append("new_lease")
        if old.get("alert_utilization", "true") == "true":
            alert_types.append("utilization_high")
        cur.execute(
            """
            INSERT INTO alert_channels
                (channel_type, channel_name, enabled, config, alert_types)
            VALUES ('telegram', 'Telegram', %s, %s, %s)
        """,
            (enabled, json.dumps({"token": token, "chat_id": chat_id}), json.dumps(alert_types)),
        )
        logger.info("Migration 7: migrated legacy Telegram settings to alert_channels")


def _m008_trusted_device_metadata(db):
    """mfa_trusted_devices: store client IP and raw user agent so trusted
    devices can be identified (friendly name + tooltip) and self-healed."""
    with db.cursor() as cur:
        if _column_missing(cur, "mfa_trusted_devices", "ip_address"):
            cur.execute("ALTER TABLE mfa_trusted_devices ADD COLUMN ip_address VARCHAR(45) DEFAULT NULL")
        if _column_missing(cur, "mfa_trusted_devices", "user_agent"):
            cur.execute("ALTER TABLE mfa_trusted_devices ADD COLUMN user_agent TEXT DEFAULT NULL")


def _m009_mfa_attempts(db):
    """mfa_attempts: brute-force throttling for the post-password TOTP/backup
    code step, which previously had no rate limiting at all (v4.4.2)."""
    with db.cursor() as cur:
        cur.execute("""CREATE TABLE IF NOT EXISTS mfa_attempts (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            attempted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_user (user_id),
            INDEX idx_attempted (attempted_at)
        )""")


def _m010_plugin_schema_migrations(db):
    """plugin_schema_migrations: v4.4.18 — tracking table so plugin DB
    migrations (jen/services/plugins.py) can finally use the same
    versioned-and-recorded discipline core Jen has used since migration 1,
    instead of re-executing every migration from every plugin's manifest
    on every single install/update with no tracking of what already ran.
    Composite (plugin_id, version) key since multiple plugins share this
    one table — mirrors schema_migrations above, just plugin-scoped."""
    with db.cursor() as cur:
        cur.execute("""CREATE TABLE IF NOT EXISTS plugin_schema_migrations (
            plugin_id VARCHAR(100) NOT NULL,
            version INT NOT NULL,
            description VARCHAR(255) NOT NULL,
            applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (plugin_id, version)
        )""")


def _m011_lease6_history(db):
    """lease6_history: v5.0 Phase 1 — IPv6 rollout, first schema piece.

    A deliberately SEPARATE table from lease_history, not columns bolted
    onto it: v4's single active_leases/dynamic_leases/pool_size model
    doesn't map onto v6, where IA_NA (address), IA_TA (rare, real), and
    IA_PD (delegated prefix) are three different, non-comparable
    quantities. Flattening them into one number or a discriminator column
    would lose exactly the distinction this table exists to preserve.

    Deliberately NO pool_size-equivalent column: a /64 has no meaningful
    finite "pool size" the way a v4 /24 does. A real utilization-style view
    for v6, if ever wanted, is a Phase 2/4 UI decision to make on purpose —
    not something to bake into the snapshot schema now just because v4 had
    an analogous column.

    Jen doesn't own lease6/hosts/ipv6_reservations at all (same as lease4
    today) — no migration needed for those, only for this table, which is
    Jen's own periodic snapshot data.

    ipv6_enabled defaults to false (settings table, not this migration), so
    this table stays empty and unreferenced on a v4-only install: nothing
    ever writes to or reads from it until the toggle is flipped.
    """
    with db.cursor() as cur:
        cur.execute("""CREATE TABLE IF NOT EXISTS lease6_history (
            id INT AUTO_INCREMENT PRIMARY KEY,
            subnet_id INT NOT NULL,
            snapshot_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            active_na INT DEFAULT 0,
            active_ta INT DEFAULT 0,
            active_pd INT DEFAULT 0,
            reserved_na INT DEFAULT 0,
            reserved_pd INT DEFAULT 0,
            INDEX idx_subnet_time (subnet_id, snapshot_time),
            INDEX idx_time (snapshot_time)
        )""")


def _m012_users_token_version(db):
    """users.token_version: v5.1.11 — load_user()'s session-cache fast path
    previously trusted session['_user_cache'] (role/subnet_access/
    session_timeout) indefinitely once set at login, with no way for the
    server to invalidate a single already-open session. An admin demoting
    a user, restricting their subnets, shortening their timeout, or even
    deleting their account outright had no effect on that user's current
    session until it happened to expire on its own (using the OLD,
    possibly-longer cached timeout). Bumping this counter on any such
    change lets load_user() cheaply detect a stale cache (one indexed
    single-column SELECT) and force a real refresh, without giving up the
    original point of the cache — avoiding a full row fetch on every
    request for the common case where nothing has changed."""
    with db.cursor() as cur:
        if _column_missing(cur, "users", "token_version"):
            cur.execute("ALTER TABLE users ADD COLUMN token_version INT NOT NULL DEFAULT 0")


def _m013_api_keys_subnet_access(db):
    """api_keys.subnet_access: v5.1.11 — API keys previously had no scope
    of their own at all; any valid key returned every subnet's leases/
    devices/reservations regardless of who created it. That meant a
    subnet-restricted admin (subnet_access IS allowed to restrict admins,
    not just viewers — see users.subnet_access) could create a key and use
    it to read subnets they have no UI access to themselves — the key
    silently had MORE access than its creator. Rather than have keys
    inherit the creating user's own subnet_access (which would break if
    that user's access changes later, or if they're later deleted), each
    key gets its own independent scope, chosen explicitly at creation
    time — same NULL-means-unrestricted convention as users.subnet_access,
    for the same reason: a key covering a plugin's needs today shouldn't
    silently change scope because someone edited an unrelated admin
    account."""
    with db.cursor() as cur:
        if _column_missing(cur, "api_keys", "subnet_access"):
            cur.execute(
                "ALTER TABLE api_keys ADD COLUMN subnet_access JSON DEFAULT NULL "
                "COMMENT 'NULL = all subnets; JSON array of subnet_ids = restricted to those'"
            )


def _m014_alert_subnet_scope(db):
    """alert_channels.subnet_scope: v5.1.16 — every alert channel got
    every subnet's new_lease/new_device/new_reserved_lease/utilization/
    stale_reservation alerts, with no way to scope a channel to only
    the subnets someone actually wants pinged about (e.g. IoT and
    Production, but not a test VLAN). Same NULL-means-unrestricted
    convention as api_keys.subnet_access and users.subnet_access — for
    the same operational reason as those: a channel's notification
    scope shouldn't have to be re-derived from anything else, and
    everyone's existing channels keep alerting on everything by default
    (NULL) unless someone deliberately narrows one down.

    This is a notification preference, not an access-control boundary —
    unlike the api_keys/users versions of this pattern, a malformed or
    unparseable subnet_scope value is treated as "no restriction" (send
    anyway) rather than "deny all", since silently going quiet on every
    alert due to a JSON typo is a worse failure mode here than
    occasionally over-notifying."""
    with db.cursor() as cur:
        if _column_missing(cur, "alert_channels", "subnet_scope"):
            cur.execute(
                "ALTER TABLE alert_channels ADD COLUMN subnet_scope JSON DEFAULT NULL "
                "COMMENT 'NULL = all subnets; JSON array of subnet_ids = only alert on those'"
            )


def _m015_users_must_change_password(db):
    """users.must_change_password: v5.2.7 security fix. A fresh install
    seeds an 'admin'/'admin' superadmin with nothing enforcing that the
    obvious default ever actually gets changed — the README says to
    change it immediately, but that's advisory, not enforced anywhere
    in the application. Given Jen manages real DHCP infrastructure, a
    forgotten default credential has a much larger blast radius than
    the same oversight on a low-stakes app.

    This column, combined with a before_request hook (see jen/__init__.py)
    that redirects every authenticated request to a forced password-
    change screen while it's set, makes the rest of the application
    genuinely unavailable until the password is changed — not just
    documented as something you should do. Also set on newly-created
    user accounts (add_user() in jen/routes/users.py), since a
    superadmin setting another user's initial password is the same
    category of concern as the default seed itself.
    """
    with db.cursor() as cur:
        if _column_missing(cur, "users", "must_change_password"):
            cur.execute("ALTER TABLE users ADD COLUMN must_change_password TINYINT(1) NOT NULL DEFAULT 0")


def _m016_backfill_must_change_password_for_existing_admin_admin(db):
    """
    v5.3.3 fix — a real gap in migration 15 found by a third-party
    review: that migration only ADDED the must_change_password column
    with DEFAULT 0, which is correct for brand-new rows going forward,
    but means every row that ALREADY existed at the moment migration
    15 ran got the "already fine, no need to change" default — even
    one whose password was, and still is, the literal string "admin".
    Only a genuinely FRESH install was actually protected (db.py's
    seed logic explicitly sets the flag at INSERT time); an
    already-running instance that upgraded through migration 15
    without anyone ever having changed the default admin/admin
    credential got a new column that quietly did nothing for them.

    This can't be fixed by editing migration 15's own function body —
    the migration runner tracks applied versions in schema_migrations
    and never re-invokes an already-applied migration, which by now
    describes most of the currently-deployed installations (anything
    that reached v5.2.7 or later already has migration 15 recorded as
    applied). A new, separate migration is the only way to reach
    those installations: it runs exactly once, the first time each
    database applies it, regardless of how long ago migration 15 ran
    there.

    Checks every user row whose flag isn't already set, and verifies
    (not compares hashes directly — hashes are salted, so identical
    passwords never produce identical hashes) whether the stored
    password still matches the literal string "admin". Deliberately
    checks every user, not just the superadmin/admin username: an
    admin-created account is just as much a "someone else knows this
    password" concern as the default seed itself (matching the same
    reasoning migration 15's own docstring already gives for why
    add_user() sets this flag too).
    """
    from jen.models.user import verify_password

    with db.cursor() as cur:
        cur.execute("SELECT id, password FROM users WHERE must_change_password = 0")
        rows = cur.fetchall()
        flagged_ids = [row["id"] for row in rows if row["password"] and verify_password(row["password"], "admin")]
        for user_id in flagged_ids:
            cur.execute("UPDATE users SET must_change_password = 1 WHERE id = %s", (user_id,))


def _m017_encrypt_mfa_secrets(db):
    """
    v5.4.0 — `mfa_methods.secret` (the TOTP shared secret) was stored as
    plaintext base32. Anyone able to read that one column — a downloaded
    or misplaced DB export, a read replica, a compromised DB account, SQL
    injection anywhere in the app, a shared DB host — could generate valid
    second-factor codes for every enrolled user, defeating MFA entirely.

    A TOTP secret has to be stored reversibly (Jen recomputes the current
    code from it every 30s), so the fix is encryption with a key kept
    outside the database — see jen/services/crypto.py. This migration
    wraps every existing plaintext value with encrypt_secret(), producing
    a "v1:"-prefixed Fernet token. New enrollments encrypt at INSERT time
    (jen/routes/mfa_routes.py); verification decrypts on read
    (jen/services/mfa.py::verify_totp), with a legacy-plaintext passthrough
    so a row this migration somehow hasn't reached still works.

    Idempotent: rows already in "v1:" form are skipped by the WHERE
    clause, so a re-run (or a crash partway through, since the UPDATEs and
    the schema_migrations INSERT share one transaction) is safe. If the
    encryption key can't be created or persisted, encrypt_secret() raises
    and this migration aborts app startup rather than recording itself as
    applied — the same fail-loud contract every migration here follows.
    """
    from jen.services.crypto import PREFIX, encrypt_secret

    with db.cursor() as cur:
        cur.execute(
            "SELECT id, secret FROM mfa_methods WHERE secret IS NOT NULL AND secret <> '' AND secret NOT LIKE %s",
            (PREFIX + "%",),
        )
        rows = cur.fetchall()
        for row in rows:
            cur.execute(
                "UPDATE mfa_methods SET secret = %s WHERE id = %s",
                (encrypt_secret(row["secret"]), row["id"]),
            )
        if rows:
            logger.warning("Migration 17: encrypted %d existing MFA secret(s) at rest", len(rows))


def _m018_encrypt_alert_channel_config(db):
    """
    v5.7.0 — `alert_channels.config` is a JSON blob holding every
    notification channel's delivery credentials: Telegram bot tokens,
    SMTP passwords, Pushover keys, ntfy tokens, Slack/Discord/webhook
    URLs (which themselves embed a secret). Stored as plaintext it had
    the same exposure as the pre-v5.4.0 TOTP secrets — any read of that
    one column (a stray DB export, a read replica, SQL injection, a
    shared DB host) hands over working credentials for every channel.

    Same fix as migration 17: wrap the value with crypto.encrypt_secret()
    so it becomes a `v1:`-prefixed Fernet token, key kept in the config dir
    outside the database. The whole blob is encrypted (not per-field) so
    a new channel type with new secret fields is covered automatically.
    New saves encrypt at write time (jen/routes/settings/alerts.py via
    alerts.encode_channel_config); every read goes through
    alerts.get_channel_config(), which decrypts, with a legacy-plaintext
    passthrough for any row this migration hasn't reached.

    The `config` column is MySQL `JSON` (MariaDB enforces `json_valid()`
    on it), so the encrypted value is stored as a JSON string *literal*
    — `json.dumps("v1:…")`, i.e. the token in double quotes — which stays
    valid JSON. encode_channel_config() does that wrapping; the WHERE
    clause below matches its `"v1:…` shape.

    Idempotent: rows already wrapped are skipped, so a re-run or a crash
    partway through is safe. If the encryption key can't be
    created/persisted, encode_channel_config() raises and startup aborts
    rather than recording this as applied.
    """
    from jen.services.alerts import encode_channel_config, get_channel_config

    with db.cursor() as cur:
        cur.execute(
            "SELECT id, config FROM alert_channels WHERE config IS NOT NULL AND config <> '' AND config NOT LIKE %s",
            ('"v1:%',),
        )
        rows = cur.fetchall()
        for row in rows:
            parsed = get_channel_config(row)  # legacy plaintext JSON object → dict
            cur.execute(
                "UPDATE alert_channels SET config = %s WHERE id = %s",
                (encode_channel_config(parsed), row["id"]),
            )
        if rows:
            logger.warning("Migration 18: encrypted %d alert channel config blob(s) at rest", len(rows))


def _m019_dashboard_widgets_varchar(db):
    """
    v5.8.0 — `dashboard_prefs.widgets` was `TEXT NOT NULL DEFAULT '[…]'`.
    MariaDB allows a literal default on a TEXT column; MySQL 8 rejects it
    (error 1101), so the baseline schema wouldn't even build on MySQL —
    which the CI MySQL leg caught, and which contradicts the documented
    "MySQL or MariaDB" support. The value is a short JSON array of widget
    ids, so VARCHAR(512) holds it with room to spare and takes the
    default on both engines.

    Idempotent: skipped when the column is already VARCHAR.
    """
    with db.cursor() as cur:
        if "varchar" not in _column_type(cur, "dashboard_prefs", "widgets"):
            cur.execute(
                "ALTER TABLE dashboard_prefs MODIFY widgets "
                'VARCHAR(512) NOT NULL DEFAULT \'["subnet_stats","recent_leases"]\''
            )
            logger.info("Migration 19: dashboard_prefs.widgets TEXT → VARCHAR(512)")


def _m028_dashboard_prefs_widgets_widen(db):
    """
    v5.54.0 (Q61) — dashboard_prefs.widgets held a short JSON array of widget
    ids (migration 19's VARCHAR(512)). Q61's v2 shape adds panel widths and a
    subnet order/pinned/hidden list, which for an account with many subnets
    (or the full 15-widget catalog) can run past 512 characters. Widening to
    VARCHAR(4000) (~16000 bytes at utf8mb4, well under InnoDB's per-row
    limit for this two-other-column table) keeps the same VARCHAR-not-TEXT
    reasoning migration 19 documented (MySQL 8 forbids a literal DEFAULT on
    TEXT) while giving genuine headroom. Idempotent: skipped once widened.
    """
    with db.cursor() as cur:
        if "varchar(4000)" not in _column_type(cur, "dashboard_prefs", "widgets"):
            cur.execute(
                "ALTER TABLE dashboard_prefs MODIFY widgets "
                'VARCHAR(4000) NOT NULL DEFAULT \'["subnet_stats","recent_leases"]\''
            )
            logger.info("Migration 28: dashboard_prefs.widgets VARCHAR(512) -> VARCHAR(4000)")


def _m020_kea_config_revisions(db):
    """
    v5.16.0 — `kea_config_revisions` records every Kea config Jen writes
    (and every external change it notices), with a stable-diffable JSON
    body, so history is viewable and revisions restorable. In the
    baseline for a fresh DB; this creates it on an existing one.
    Idempotent (CREATE TABLE IF NOT EXISTS).
    """
    with db.cursor() as cur:
        cur.execute(
            """CREATE TABLE IF NOT EXISTS kea_config_revisions (
                id INT AUTO_INCREMENT PRIMARY KEY,
                server_id INT NOT NULL,
                service VARCHAR(8) NOT NULL,
                sha256 CHAR(64) NOT NULL,
                config MEDIUMTEXT NOT NULL,
                summary VARCHAR(255) NOT NULL DEFAULT '',
                username VARCHAR(64) NOT NULL DEFAULT '',
                source VARCHAR(16) NOT NULL DEFAULT 'jen',
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                KEY idx_server_service (server_id, service, id)
            )"""
        )
    logger.info("Migration 20: kea_config_revisions table")


def _m021_config_revision_hash_kind_and_encrypt(db):
    """
    v5.20.0 — two related fixes to `kea_config_revisions` (migration 20,
    v5.16.0), both from the 2026-09-11 audit:

    (a) `hash_kind` records what `sha256` actually hashes. Helper v2
    hashes the raw config-file bytes ("raw"); a v1/legacy host has no
    raw hash, so Jen falls back to `sha256(canonical(cfg))`
    ("canonical") — a DIFFERENT quantity stored in the same CHAR(64)
    column with nothing to distinguish them. A host upgraded v1→v2
    would compare its first raw-bytes read against a stale canonical
    sha and record a spurious "external" revision; restoring on such a
    host would pass the canonical sha as `expect_sha256` to a v2 helper
    that only understands raw bytes, and always conflict. Existing rows
    predate this distinction entirely, so they get "legacy" — an
    explicit "unknown", not a guess.

    (b) `config` bodies were stored as plaintext MEDIUMTEXT. A Kea
    config can carry lease-database/hosts-database passwords,
    control-socket basic-auth credentials, and HA peer basic-auth
    passwords — the same exposure migrations 17/18 already fixed for
    MFA secrets and alert-channel config. Same fix: wrap with
    `crypto.encrypt_secret()` (a "v1:"-prefixed Fernet token; the
    column is MEDIUMTEXT, not JSON, so no `json_valid()` concern).
    Reads decrypt with a legacy-plaintext passthrough
    (`jen/services/config_revisions.py`).

    Idempotent: the ADD COLUMN is skipped if already present; the
    re-encrypt WHERE clause skips rows already wrapped, so a re-run (or
    a crash partway through — both run in the same transaction as the
    `schema_migrations` INSERT) is safe. A missing/unreadable
    encryption key makes `encrypt_secret()` raise, aborting startup
    rather than recording this as applied — the same fail-loud contract
    as 17/18.
    """
    from jen.services.crypto import PREFIX, encrypt_secret

    with db.cursor() as cur:
        if _column_missing(cur, "kea_config_revisions", "hash_kind"):
            cur.execute("ALTER TABLE kea_config_revisions ADD COLUMN hash_kind VARCHAR(12) NOT NULL DEFAULT 'legacy'")
            logger.info("Migration 21: kea_config_revisions.hash_kind column added")

        cur.execute(
            "SELECT id, config FROM kea_config_revisions "
            "WHERE config IS NOT NULL AND config <> '' AND config NOT LIKE %s",
            (PREFIX + "%",),
        )
        rows = cur.fetchall()
        for row in rows:
            cur.execute(
                "UPDATE kea_config_revisions SET config = %s WHERE id = %s",
                (encrypt_secret(row["config"]), row["id"]),
            )
        if rows:
            logger.warning("Migration 21: encrypted %d existing config revision(s) at rest", len(rows))


def _m022_users_oidc_columns(db):
    """
    v5.25.0 (Q21) — single sign-on via OpenID Connect. `auth_provider`
    distinguishes a local-password account ('local', the default — every
    existing user stays exactly as they are) from an IdP-managed one
    ('oidc'); `external_id` is the IdP's own stable subject (the `sub`
    claim). A repeat OIDC login is matched ONLY on
    (auth_provider, external_id) — never on username or email, since
    those can be reassigned or reused at the IdP in ways `sub` never is
    (see jen/services/oidc.py::find_or_create_user). The unique key is
    what makes that lookup actually enforce one row per (provider,
    external_id) pair; MySQL/MariaDB treat every NULL in a unique index
    as distinct from every other NULL, so local users (external_id
    always NULL) never collide with each other on it.

    Idempotent: each ADD COLUMN / ADD UNIQUE KEY is skipped if already
    present, so a re-run (or a crash partway through) is safe.
    """
    with db.cursor() as cur:
        if _column_missing(cur, "users", "auth_provider"):
            cur.execute("ALTER TABLE users ADD COLUMN auth_provider VARCHAR(16) NOT NULL DEFAULT 'local'")
            logger.info("Migration 22: users.auth_provider column added")
        if _column_missing(cur, "users", "external_id"):
            cur.execute("ALTER TABLE users ADD COLUMN external_id VARCHAR(255) NULL")
            logger.info("Migration 22: users.external_id column added")
        if not _index_exists(cur, "users", "uq_users_provider_ext"):
            cur.execute("ALTER TABLE users ADD UNIQUE KEY uq_users_provider_ext (auth_provider, external_id)")
            logger.info("Migration 22: uq_users_provider_ext unique key added")


# Every table that names a user by id, and the FK each one gets in
# migration 23. CASCADE for "this row is meaningless without its user";
# api_keys.created_by is handled separately below (SET NULL, and the
# column has to become nullable first).
_M023_CASCADE_TABLES = (
    "mfa_methods",
    "mfa_backup_codes",
    "mfa_trusted_devices",
    "mfa_attempts",
    "webauthn_credentials",
    "saved_searches",
    "dashboard_prefs",
)


def _m023_user_foreign_keys(db):
    """
    v5.25.0 (Q21, folded in from Q8C) — every table that names a user by
    id gets a real foreign key, so deleting a user can no longer leave
    orphaned MFA/search/dashboard rows behind (`users.py::delete_user`
    doesn't run any manual per-table cleanup today — checked the actual
    code, not assumed — so this migration is the first thing that
    actually enforces this, not a belt-and-braces addition to an
    existing manual delete). CASCADE for the tables above; `api_keys`
    is different — a key a since-deleted user created should keep
    working, just with no attributable creator, so `created_by` becomes
    nullable and gets SET NULL instead of CASCADE.

    Before each ALTER: delete rows that already point at a user that no
    longer exists — a real orphan predates this migration (nothing
    enforced referential integrity before it), and the ALTER fails
    outright (error 1452) if even one survives. Each DELETE is spelled
    out per table rather than built from a loop variable — bandit's
    B608 can't tell an identifier drawn from `_M023_CASCADE_TABLES` (a
    fixed internal tuple, never external input) apart from a genuinely
    unsafe interpolation, so writing it out is simpler than arguing
    with the scanner. Idempotent via information_schema.TABLE_CONSTRAINTS;
    every column here is a plain INT, matching users.id exactly (a type
    mismatch is error 1215 — verified against the baseline schema for
    all eight tables before writing this).
    """
    _DELETE_ORPHANS_SQL = {
        "mfa_methods": "DELETE FROM mfa_methods WHERE user_id NOT IN (SELECT id FROM users)",
        "mfa_backup_codes": "DELETE FROM mfa_backup_codes WHERE user_id NOT IN (SELECT id FROM users)",
        "mfa_trusted_devices": "DELETE FROM mfa_trusted_devices WHERE user_id NOT IN (SELECT id FROM users)",
        "mfa_attempts": "DELETE FROM mfa_attempts WHERE user_id NOT IN (SELECT id FROM users)",
        "webauthn_credentials": "DELETE FROM webauthn_credentials WHERE user_id NOT IN (SELECT id FROM users)",
        "saved_searches": "DELETE FROM saved_searches WHERE user_id NOT IN (SELECT id FROM users)",
        "dashboard_prefs": "DELETE FROM dashboard_prefs WHERE user_id NOT IN (SELECT id FROM users)",
    }
    with db.cursor() as cur:
        for table in _M023_CASCADE_TABLES:
            cur.execute(_DELETE_ORPHANS_SQL[table])
            if cur.rowcount:
                logger.warning(f"Migration 23: deleted {cur.rowcount} orphaned {table} row(s)")
            constraint = f"fk_{table}_user_id"
            if not _foreign_key_exists(cur, table, constraint):
                cur.execute(
                    f"ALTER TABLE {table} ADD CONSTRAINT {constraint} "
                    f"FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE"
                )
                logger.info(f"Migration 23: {constraint} added")

        if _column_nullable(cur, "api_keys", "created_by") is False:
            cur.execute("ALTER TABLE api_keys MODIFY COLUMN created_by INT NULL")
            logger.info("Migration 23: api_keys.created_by made nullable")
        cur.execute(
            "UPDATE api_keys SET created_by = NULL "
            "WHERE created_by IS NOT NULL AND created_by NOT IN (SELECT id FROM users)"
        )
        if cur.rowcount:
            logger.warning(f"Migration 23: nulled {cur.rowcount} orphaned api_keys.created_by reference(s)")
        if not _foreign_key_exists(cur, "api_keys", "fk_api_keys_created_by"):
            cur.execute(
                "ALTER TABLE api_keys ADD CONSTRAINT fk_api_keys_created_by "
                "FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL"
            )
            logger.info("Migration 23: fk_api_keys_created_by added")


# ── Registry ──────────────────────────────────────────────────────────────────


def _m024_webauthn_transports_aaguid(db):
    """
    v5.31.0 (Q31) — passkeys go live as a second factor. The
    `webauthn_credentials` table has existed since the v4.2.0 baseline
    (credential_id, public_key, sign_count, name); two optional columns
    join it: `transports` (JSON list the browser reported at enrollment —
    handed back in `allowCredentials` so the browser picks the right
    authenticator without prompting for every kind) and `aaguid` (the
    authenticator model id, informational). Both nullable, so every
    existing row is untouched and the row shape stays valid for a
    downgrade. Idempotent via SHOW COLUMNS guards.
    """
    with db.cursor() as cur:
        if _column_missing(cur, "webauthn_credentials", "transports"):
            cur.execute("ALTER TABLE webauthn_credentials ADD COLUMN transports VARCHAR(100) NULL")
            logger.info("Migration 24: webauthn_credentials.transports column added")
        if _column_missing(cur, "webauthn_credentials", "aaguid"):
            cur.execute("ALTER TABLE webauthn_credentials ADD COLUMN aaguid VARCHAR(36) NULL")
            logger.info("Migration 24: webauthn_credentials.aaguid column added")


def _m025_api_keys_can_write(db):
    """
    v5.34.0 (Q33) — API keys gain a `can_write` flag, off by default. The
    read endpoints never needed it; the new write endpoints (reservation
    create/delete, device overrides, subnet notes) refuse a key without it
    with 403. Every existing key stays read-only, which is exactly what it
    was. Idempotent via the SHOW COLUMNS guard.
    """
    with db.cursor() as cur:
        if _column_missing(cur, "api_keys", "can_write"):
            cur.execute("ALTER TABLE api_keys ADD COLUMN can_write TINYINT(1) NOT NULL DEFAULT 0")
            logger.info("Migration 25: api_keys.can_write column added")


def _m026_server_stats(db):
    """
    v5.41.0 (Q42) — `server_stats` records the `pkt4-*` / `v4-allocation-
    fail*` / `v4-lease-reuses` counters from `statistic-get-all` for every
    Kea server, one row per server per snapshot, taken in the same pass as
    `lease_history`. `stats` is a JSON object of {counter name: value}, so
    a future Kea version's new counters are captured without a schema
    change. Idempotent (CREATE TABLE IF NOT EXISTS).
    """
    with db.cursor() as cur:
        cur.execute(
            """CREATE TABLE IF NOT EXISTS server_stats (
                id INT AUTO_INCREMENT PRIMARY KEY,
                server_id INT NOT NULL,
                snapshot_time TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                stats JSON NOT NULL,
                KEY idx_server_time (server_id, snapshot_time)
            )"""
        )
    logger.info("Migration 26: server_stats table")


def _m027_events(db):
    """
    v5.42.0 (Q43) — `events` is Jen's best-effort, in-process event
    stream: one row per `jen.services.events.emit()` call, the record
    the `/timeline` page and `GET /api/v1/events` read. Idempotent
    (CREATE TABLE IF NOT EXISTS).
    """
    with db.cursor() as cur:
        cur.execute(
            """CREATE TABLE IF NOT EXISTS events (
                id INT AUTO_INCREMENT PRIMARY KEY,
                ts TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                kind VARCHAR(40) NOT NULL,
                mac VARCHAR(17) NULL,
                ip VARCHAR(45) NULL,
                subnet_id INT NULL,
                hostname VARCHAR(253) NULL,
                server VARCHAR(100) NULL,
                actor VARCHAR(100) NULL,
                detail TEXT NOT NULL,
                KEY idx_mac_ts (mac, ts),
                KEY idx_ip_ts (ip, ts),
                KEY idx_ts (ts)
            )"""
        )
    logger.info("Migration 27: events table")


def _m029_plugin_tables(db):
    """
    v5.67.0-beta.14 (Q128) — which database tables each plugin owns, kept in the database. Ownership used to be
    answered only by parsing the migration DDL of plugin CODE that is on disk right now
    (`plugins.all_owned_tables()`), so uninstalling a plugin — which removes the code and, as the Plugins page
    promises, keeps its tables and data — also removed its tables from every later backup, bundle, snapshot and
    migration: the data stayed in the live database until the box was lost. The plugin migration runner now
    records what a plugin owns here each time it runs; an uninstall flips `code_installed` to 0 and `retained` to
    1; the export set includes every recorded table that still exists. Idempotent (CREATE TABLE IF NOT EXISTS);
    nothing is backfilled here — a plugin's rows are written the next time its migrations run (every start).
    """
    with db.cursor() as cur:
        cur.execute(
            """CREATE TABLE IF NOT EXISTS plugin_tables (
                plugin_id VARCHAR(100) NOT NULL,
                table_name VARCHAR(64) NOT NULL,
                first_seen_version VARCHAR(50) NULL,
                code_installed TINYINT(1) NOT NULL DEFAULT 1,
                retained TINYINT(1) NOT NULL DEFAULT 0,
                recorded_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (plugin_id, table_name),
                KEY idx_table (table_name)
            )"""
        )
    logger.info("Migration 29: plugin_tables table")


def _m030_client_problems(db):
    """
    v5.68.0-beta.5 (Q140) - the Problems inbox: one row per (server, kind, client, address) that had trouble, written by the
    five-minute sweep (jen/services/client_problems.py). `server_id` is 0 for the two kinds read from the lease database
    rather than a server's log. `mac` and `ip` are NOT NULL with an empty-string default so the unique key really is unique
    (MySQL treats NULLs as distinct) - a NAK whose line named no address and a declined lease whose hardware address Kea cleared
    each get a stable key. `subnet_id` is NULL when no subnet can be attributed; such a row is for unrestricted callers only.
    `resolved_at` is set when a kind has not recurred for 24 hours (and at once for the two database kinds when the state is gone);
    `alerted_at` is the once-per-day rule for the client_problems alert. Idempotent (CREATE TABLE IF NOT EXISTS).
    """
    with db.cursor() as cur:
        cur.execute(
            """CREATE TABLE IF NOT EXISTS client_problems (
                id INT AUTO_INCREMENT PRIMARY KEY,
                server_id INT NOT NULL DEFAULT 0,
                kind VARCHAR(32) NOT NULL,
                mac VARCHAR(17) NOT NULL DEFAULT '',
                ip VARCHAR(15) NOT NULL DEFAULT '',
                subnet_id INT NULL,
                first_seen DATETIME NOT NULL,
                last_seen DATETIME NOT NULL,
                `count` INT NOT NULL DEFAULT 1,
                detail VARCHAR(255) NOT NULL DEFAULT '',
                alerted_at DATETIME NULL,
                resolved_at DATETIME NULL,
                UNIQUE KEY uq_client_problem (server_id, kind, mac, ip),
                KEY idx_problem_open (resolved_at, last_seen),
                KEY idx_problem_mac (mac)
            )"""
        )
    logger.info("Migration 30: client_problems table")


def _m031_client_problems_alert_attempted(db):
    """
    v5.68.0-beta.9 (Q144) - `alert_attempted_at` on client_problems: when the sweep last TRIED to send this row's alert, kept apart
    from `alerted_at` (when one was DELIVERED). The once-a-day rule reads `alerted_at`, so a failed delivery no longer silences the
    client for 24 hours; the retry (once per 30 minutes while it keeps failing) reads `alert_attempted_at`. Additive and idempotent
    (the column is added only when it is absent).
    """
    with db.cursor() as cur:
        cur.execute(
            "SELECT COUNT(*) AS n FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() "
            "AND TABLE_NAME = 'client_problems' AND COLUMN_NAME = 'alert_attempted_at'"
        )
        if not cur.fetchone()["n"]:
            cur.execute("ALTER TABLE client_problems ADD COLUMN alert_attempted_at DATETIME NULL AFTER alerted_at")
    logger.info("Migration 31: client_problems.alert_attempted_at")


def _m032_client_problems_qualified(db):
    """
    v5.68.0-beta.13 (Q148) - `qualified_at` / `qualified_count` on client_problems: when a (kind, client, subnet) first crossed the alert
    threshold and how many events it had then. The retry of an alert that failed to deliver reads THESE, not the log tail: a busy
    server rotates the qualifying lines out of the 1000-line tail inside the 30-minute retry bound, and an alert the sweep had
    decided to send was then never sent. Cleared when the alert is delivered, the row is resolved, or 24 hours after `qualified_at`.
    Additive and idempotent (each column is added only when it is absent).
    """
    with db.cursor() as cur:
        for column, ddl in (
            (
                "qualified_at",
                "ALTER TABLE client_problems ADD COLUMN qualified_at DATETIME NULL AFTER alert_attempted_at",
            ),
            ("qualified_count", "ALTER TABLE client_problems ADD COLUMN qualified_count INT NULL AFTER qualified_at"),
        ):
            cur.execute(
                "SELECT COUNT(*) AS n FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() "
                "AND TABLE_NAME = 'client_problems' AND COLUMN_NAME = %s",
                (column,),
            )
            if not cur.fetchone()["n"]:
                cur.execute(ddl)
    logger.info("Migration 32: client_problems.qualified_at / qualified_count")


_CLIENT_PROBLEMS_KEY = ["server_id", "kind", "mac", "ip", "scope_key"]


def _client_problems_scope_state(cur) -> tuple[bool, bool]:
    """(column_ok, key_ok) for migration 33, both read from information_schema: `scope_key` is an INT NOT NULL with default -1, and
    `uq_client_problem` is a UNIQUE key on exactly (server_id, kind, mac, ip, scope_key) in that order."""
    cur.execute(
        "SELECT DATA_TYPE, IS_NULLABLE, COLUMN_DEFAULT FROM information_schema.COLUMNS "
        "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'client_problems' AND COLUMN_NAME = 'scope_key'"
    )
    col = cur.fetchone()
    column_ok = bool(
        col
        and str(col["DATA_TYPE"]).lower() == "int"
        and str(col["IS_NULLABLE"]).upper() == "NO"
        and str(col["COLUMN_DEFAULT"]).strip("'") == "-1"
    )
    cur.execute(
        "SELECT COLUMN_NAME, NON_UNIQUE FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() "
        "AND TABLE_NAME = 'client_problems' AND INDEX_NAME = 'uq_client_problem' ORDER BY SEQ_IN_INDEX"
    )
    rows = cur.fetchall()
    key_ok = [r["COLUMN_NAME"] for r in rows] == _CLIENT_PROBLEMS_KEY and all(not r["NON_UNIQUE"] for r in rows)
    if not key_ok:
        # Migration 36 replaces this key with one that carries the generation; a database at (or past) 36 is in the FINAL state of 33 - re-running 33 over it
        # (run_migrations at head) must not delete the rows and put the old key back
        gen_cols, gen_unique = _unique_key_columns(cur, "client_problems", "uq_client_problem_gen")
        # (Q283) and migration 47 replaces THAT key with one that carries the DUID: a database at (or past) 47 is in the final state of 33 as well
        key_ok = (gen_cols == _CLIENT_PROBLEMS_GEN_KEY and gen_unique) or _client_problems_duid_key_ok(cur)
    return column_ok, key_ok


def _m034_lease_history_pool_used(db):
    """
    v5.68.0-beta.19 (Q154) - `lease_history.pool_used`: the active leases INSIDE the subnet's pools at the moment of the snapshot
    (`pools.consumption`), the number every derived capacity figure divides by `pool_size`. The table stored the subnet's WHOLE active
    count (`active_leases`), so thirty reservations outside a 100-address pool made Health and Prometheus say 110 % while the live page said 80 %,
    and the forecast predicted exhaustion from addresses that cannot exhaust the pool. `active_leases` stays as "active clients in the
    subnet"; `dynamic_leases` (a hwaddr-only join: a client-id reservation counted as dynamic) is no longer a capacity series.

    OLD ROWS ARE LEFT NULL AND NEVER BACK-FILLED: what was inside the pools at the time cannot be reconstructed (the lease table has moved
    on and pools may have been edited). The forecast ignores a NULL row, so it says "insufficient history" until enough new snapshots
    exist. The guard is the final schema (the column, nullable): a re-run after an interruption adds nothing twice.
    """
    with db.cursor() as cur:
        if _column_missing(cur, "lease_history", "pool_used"):
            cur.execute("ALTER TABLE lease_history ADD COLUMN pool_used INT NULL DEFAULT NULL AFTER reserved_leases")


_CLIENT_PROBLEMS_GEN_KEY = ["server_id", "generation", "kind", "mac", "ip", "scope_key"]

#: (Q283) the unique key migration 47 leaves: one row per (server, generation, kind, client, address, subnet), the client a MAC (DHCPv4) or a DUID (DHCPv6)
_CLIENT_PROBLEMS_DUID_KEY = ["server_id", "generation", "kind", "mac", "duid_key", "ip", "scope_key"]


def _unique_key_columns(cur, table: str, index: str) -> tuple[list[str], bool]:
    """(columns in order, every one of them UNIQUE) of one named index, read from information_schema; ([], False) when the index is not there."""
    cur.execute(
        "SELECT COLUMN_NAME, NON_UNIQUE FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() "
        "AND TABLE_NAME = %s AND INDEX_NAME = %s ORDER BY SEQ_IN_INDEX",
        (table, index),
    )
    rows = cur.fetchall()
    return [r["COLUMN_NAME"] for r in rows], bool(rows) and all(not r["NON_UNIQUE"] for r in rows)


def _client_problems_duid_key_ok(cur) -> bool:
    """`uq_client_problem_duid` is a UNIQUE key on exactly the seven columns of migration 47, in order."""
    columns, unique = _unique_key_columns(cur, "client_problems", "uq_client_problem_duid")
    return columns == _CLIENT_PROBLEMS_DUID_KEY and unique


def _m036_client_problems_generation(db):
    """
    v5.69.0-beta.9 (Q178, PROBLEMS-IDENTITY-002) - a replaced Kea host is a new Problems GENERATION. The rows were keyed by server id alone, so after the host behind an id
    changed, the old host's `alerted_at` suppressed the new host's first alert on the same client, its failed `alert_attempted_at` / `qualified_at` were retried as the new
    host's, and its open row absorbed the new host's counts through the unique key. `generation` (INT NOT NULL DEFAULT 0) is part of that key now: (server_id, generation,
    kind, mac, ip, scope_key). Existing rows are generation 0, which is what every server's current generation is until its endpoint changes (`client_problems_gen:<id>`).

    EVERY STATEMENT HAS ITS OWN GUARD, in the order that never leaves the table without a unique key: the column (added only when absent, or re-declared when its type or default
    is not the final one), then the NEW unique key (added when absent, or replaced when the name is there with other columns), and only then the OLD key `uq_client_problem` is
    dropped when it is still there. A crash after any statement is finished by the next start; nothing is deleted, so no row is lost either way.
    """
    with db.cursor() as cur:
        cur.execute(
            "SELECT DATA_TYPE, IS_NULLABLE, COLUMN_DEFAULT FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'client_problems' AND COLUMN_NAME = 'generation'"
        )
        col = cur.fetchone()
        if not col:
            cur.execute("ALTER TABLE client_problems ADD COLUMN generation INT NOT NULL DEFAULT 0 AFTER server_id")
        elif not (
            str(col["DATA_TYPE"]).lower() == "int"
            and str(col["IS_NULLABLE"]).upper() == "NO"
            and str(col["COLUMN_DEFAULT"]).strip("'") == "0"
        ):
            cur.execute("ALTER TABLE client_problems MODIFY COLUMN generation INT NOT NULL DEFAULT 0")
        columns, unique = _unique_key_columns(cur, "client_problems", "uq_client_problem_gen")
        # (Q283) migration 47 replaces this key with one that carries the DUID. A database at (or past) 47 is in the FINAL state of 36: a rerun over it
        # (run_migrations at head) must not put the six-column key back, under which two DHCPv6 clients with no address could not both have a row
        if not (columns == _CLIENT_PROBLEMS_GEN_KEY and unique) and not _client_problems_duid_key_ok(cur):
            if columns:
                cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem_gen")
            cur.execute(
                "ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem_gen (server_id, generation, kind, mac, ip, scope_key)"
            )
        if _index_exists(cur, "client_problems", "uq_client_problem"):
            cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem")
    logger.info("Migration 36: client_problems.generation and its unique key")


def _m037_subnet_notes_badge_color(db):
    """
    v5.70.0-beta.1 (Q205, AU1) - a subnet's badge tone is chosen per subnet, from seven, and stored beside the subnet's note (`subnet_notes` is Jen's per-subnet operator data). `badge_color`
    is a nullable VARCHAR(12); NULL renders blue, so nothing changes on screen until a tone is picked and no name is baked in. ONE DDL statement, with its own guard: added only when absent,
    re-declared when it is there with another type, so a crash before the version was recorded is finished by the next start and a rerun over the final state changes nothing.
    """
    with db.cursor() as cur:
        cur.execute(
            "SELECT DATA_TYPE, CHARACTER_MAXIMUM_LENGTH, IS_NULLABLE FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'subnet_notes' AND COLUMN_NAME = 'badge_color'"
        )
        col = cur.fetchone()
        if not col:
            cur.execute("ALTER TABLE subnet_notes ADD COLUMN badge_color VARCHAR(12) NULL")
        elif not (
            str(col["DATA_TYPE"]).lower() == "varchar"
            and int(col["CHARACTER_MAXIMUM_LENGTH"] or 0) == 12
            and str(col["IS_NULLABLE"]).upper() == "YES"
        ):
            cur.execute("ALTER TABLE subnet_notes MODIFY COLUMN badge_color VARCHAR(12) NULL")
    logger.info("Migration 37: subnet_notes.badge_color")


def _m038_revisions_file_sha256(db):
    """
    v7.0.0-beta.5 (Q219, BI2 a) - the pending row of a change over the API carries the sha256 of the FILE the Plan proved before any `config-set` (`kea_config_revisions.file_sha256`, CHAR(64)
    NULL): the settlement of a crashed change writes over a file only when it is still byte for byte the one the Plan proved. NULL is every row that was written before it (and every row that is not
    a pending one); a pending row with none is refused by the settlement. ONE DDL statement, with its own guard: added only when absent, re-declared when it is there with another type, so a crash
    before the version was recorded is finished by the next start and a rerun over the final state changes nothing. No row is touched.
    """
    with db.cursor() as cur:
        if _column_missing(cur, "kea_config_revisions", "file_sha256"):
            cur.execute("ALTER TABLE kea_config_revisions ADD COLUMN file_sha256 CHAR(64) NULL")
        elif _column_type(cur, "kea_config_revisions", "file_sha256") != "char(64)":
            cur.execute("ALTER TABLE kea_config_revisions MODIFY COLUMN file_sha256 CHAR(64) NULL")
    logger.info("Migration 38: kea_config_revisions.file_sha256")


def _m039_login_lockouts(db):
    """
    v7.0.0-beta.12 (Q226, the beta.11 review's P2 #3) - `login_lockouts`: a lockout the Security page calls permanent (`lockout_minutes = 0`, "until cleared") was the rolling window
    alone, and the `login_attempts` rows it was counted from are pruned, so every "permanent" lockout ended within a day and nobody cleared it. A permanent lockout is a ROW now:
    `auth.is_locked_out` writes one (`kind` is `ip` or `username`, `subject` the address or the account) the moment a bucket crosses the threshold under a lockout of 0, reads the
    table before it counts, and the Security page's clear-lockouts button is the one statement that deletes it. ONE DDL statement, idempotent (CREATE TABLE IF NOT EXISTS): a crash
    before the version was recorded is finished by the next start, and a rerun over the final state changes nothing. No row is touched.
    """
    with db.cursor() as cur:
        cur.execute(
            """CREATE TABLE IF NOT EXISTS login_lockouts (
                id INT AUTO_INCREMENT PRIMARY KEY,
                kind VARCHAR(16) NOT NULL,
                subject VARCHAR(255) NOT NULL,
                locked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE KEY uq_lockout (kind, subject)
            )"""
        )
    logger.info("Migration 39: login_lockouts table")


def _m040_user_nav(db):
    """
    v7.2.0-beta.1 (Q243) - `user_nav`: a person's own navigation, one row per person. `top_row` is the favorites shown after the fixed top items and `tabbar` the slots of the
    phone's bottom bar, each a short JSON array of destination ids (`jen/services/nav_prefs.py`). Both are VARCHAR with a literal default, the `dashboard_prefs` shape: MySQL 8
    refuses a literal DEFAULT on a TEXT or JSON column. The row goes with its person (ON DELETE CASCADE, as migration 23 gave the per-person tables before it). ONE DDL
    statement, idempotent (CREATE TABLE IF NOT EXISTS): a crash before the version was recorded is finished by the next start, and a rerun over the final state changes
    nothing. No row is touched.
    """
    with db.cursor() as cur:
        cur.execute(
            """CREATE TABLE IF NOT EXISTS user_nav (
                user_id INT PRIMARY KEY,
                top_row VARCHAR(1000) NOT NULL DEFAULT '[]',
                tabbar VARCHAR(1000) NOT NULL DEFAULT '[]',
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                CONSTRAINT fk_user_nav_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )"""
        )
    logger.info("Migration 40: user_nav table")


def _m041_users_last_login_at(db):
    """
    (Q258) - `users.last_login_at` (DATETIME NULL): the moment the account last completed a sign-in, on the clock every connection runs on (UTC). It is written in
    one place, `jen.models.user.note_sign_in`, by each of the three ways a sign-in completes (the password alone, the second factor, single sign-on), and the Users
    list shows it. NULL is an account that has not signed in since the column was added: the audit log keeps `LOGIN` rows only as long as its retention, so nothing
    is filled in from it. ONE DDL statement, with its own guard: added only when absent, re-declared when it is there with another type, so a crash before the
    version was recorded is finished by the next start and a rerun over the final state changes nothing. No row is touched.
    """
    with db.cursor() as cur:
        if _column_missing(cur, "users", "last_login_at"):
            cur.execute("ALTER TABLE users ADD COLUMN last_login_at DATETIME NULL")
        elif _column_type(cur, "users", "last_login_at") != "datetime":
            cur.execute("ALTER TABLE users MODIFY COLUMN last_login_at DATETIME NULL")
    logger.info("Migration 41: users.last_login_at")


RES_KEY_COLUMN = "VARCHAR(278) CHARACTER SET ascii COLLATE ascii_bin NULL"


def _m042_reservation_notes_res_key(db):
    """
    (Q267) - a reservation's note is held by the reservation's KEY (`kea_store.reservation_key`: the IPv4 subnet, the identifier's type and
    the identifier), not by `hosts.host_id`: Kea has no row id for a reservation in its configuration file, and gives a new one to a
    reservation Jen edits. THREE DDL statements, each with its own guard, so a crash between any two is finished by the next start and a
    rerun over the final state changes nothing:

      1. `res_key` is added (re-declared when it is there with another type). 278 characters is the longest key there is (a subnet id of ten
         digits, the longest type name, 128 bytes of identifier in hex); ascii and binary, as a key is, so its index is 278 bytes.
      2. its unique index `uq_reservation_notes_res_key` (many rows may have no key yet: a unique index allows any number of NULLs).
      3. `host_id` may be NULL: a note of a reservation that has no row id. Its own unique index stays.

    No row is touched. A note that has a `host_id` and no key gets its key from Kea's database when it is next read
    (`jen.services.reservation_notes.ensure`): a migration cannot depend on Kea's database being up.
    """
    with db.cursor() as cur:
        if _column_missing(cur, "reservation_notes", "res_key"):
            cur.execute(f"ALTER TABLE reservation_notes ADD COLUMN res_key {RES_KEY_COLUMN}")
        elif _column_type(cur, "reservation_notes", "res_key") not in ("varchar(278)", "varchar(532)", "varchar(534)"):
            cur.execute(f"ALTER TABLE reservation_notes MODIFY COLUMN res_key {RES_KEY_COLUMN}")
        if not _index_exists(cur, "reservation_notes", "uq_reservation_notes_res_key"):
            cur.execute("ALTER TABLE reservation_notes ADD UNIQUE INDEX uq_reservation_notes_res_key (res_key)")
        if not _column_nullable(cur, "reservation_notes", "host_id"):
            cur.execute("ALTER TABLE reservation_notes MODIFY COLUMN host_id INT NULL")
    logger.info("Migration 42: reservation_notes.res_key")


RES_KEY_COLUMN_WIDE = "VARCHAR(532) CHARACTER SET ascii COLLATE ascii_bin NULL"
MATCHED_ON_COLUMN = "VARCHAR(190) NULL"


def _column_charset(cur, table: str, column: str) -> tuple:
    """`(character set, collation)` of a column, lowercase; `("", "")` when it is not there."""
    cur.execute(
        "SELECT CHARACTER_SET_NAME AS cs, COLLATION_NAME AS co FROM information_schema.COLUMNS "
        "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s AND COLUMN_NAME = %s",
        (table, column),
    )
    row = cur.fetchone()
    return (str(row["cs"] or "").lower(), str(row["co"] or "").lower()) if row else ("", "")


def _m043_reservation_notes_matched_on(db):
    """
    (Q268, BQ1 and BQ3) - TWO DDL statements, each with its own guard, so a crash between them is finished by the next start and a rerun over
    the final state changes nothing:

      1. `matched_on` (VARCHAR(190) NULL) is added: the identity of the Kea database (`host:port/schema`) a note's key was read in. A note a
         person saved keeps NULL. A note whose `matched_on` is not the database `[kea_db]` names now is matched again from its row id.
      2. `res_key` is widened to VARCHAR(532) ascii_bin: Kea stores client identifiers of up to 255 bytes, so the longest key is
         10+1+10+1+510 = 532 characters. Re-declared when it is narrower or has another character set or collation. Its unique index stays.

    No row is touched.
    """
    with db.cursor() as cur:
        if _column_missing(cur, "reservation_notes", "matched_on"):
            cur.execute(f"ALTER TABLE reservation_notes ADD COLUMN matched_on {MATCHED_ON_COLUMN}")
        elif _column_type(cur, "reservation_notes", "matched_on") != "varchar(190)":
            cur.execute(f"ALTER TABLE reservation_notes MODIFY COLUMN matched_on {MATCHED_ON_COLUMN}")
        # (Q277) `varchar(534)` is migration 44's width: a rerun of this one after it never narrows the column
        if _column_type(cur, "reservation_notes", "res_key") not in ("varchar(532)", "varchar(534)") or _column_charset(
            cur, "reservation_notes", "res_key"
        ) != ("ascii", "ascii_bin"):
            cur.execute(f"ALTER TABLE reservation_notes MODIFY COLUMN res_key {RES_KEY_COLUMN_WIDE}")
    logger.info("Migration 43: reservation_notes.matched_on, res_key widened")


RES_KEY_COLUMN_IPV6 = "VARCHAR(534) CHARACTER SET ascii COLLATE ascii_bin NULL"


def _m044_reservation_notes_res_key_ipv6(db):
    """
    (Q277) - `reservation_notes.res_key` is widened to VARCHAR(534): the key of an IPv6 reservation is the key of an IPv4 one with the
    family in front (`kea_store.reservation_key6`, `"6~<subnet>~<type>~<hex>"`), two characters longer, so the longest key is 534
    characters. IPv6 subnet ids are a numbering of their own: without the family a note of a reservation by DUID in IPv4 subnet 5 would
    be shown on the reservation of that DUID in IPv6 subnet 5. ONE DDL statement, with its own guard: re-declared when the column is
    any other width or has another character set or collation, so a crash before the version was recorded is finished by the next start
    and a rerun over the final state changes nothing. Its unique index stays. No row is touched.
    """
    with db.cursor() as cur:
        if _column_type(cur, "reservation_notes", "res_key") != "varchar(534)" or _column_charset(
            cur, "reservation_notes", "res_key"
        ) != ("ascii", "ascii_bin"):
            cur.execute(f"ALTER TABLE reservation_notes MODIFY COLUMN res_key {RES_KEY_COLUMN_IPV6}")
    logger.info("Migration 44: reservation_notes.res_key widened to 534 for the key of an IPv6 reservation")


#: (Q278) the four columns migration 45 adds to `lease6_history`, in order, each with its declaration
LEASE6_POOL_COLUMNS = (
    ("pool_na", "BIGINT UNSIGNED NULL"),
    ("pool_pd", "BIGINT UNSIGNED NULL"),
    ("used_na", "INT UNSIGNED NULL"),
    ("used_pd", "INT UNSIGNED NULL"),
)

DEVICE_DUIDS_TABLE = """CREATE TABLE IF NOT EXISTS device_duids (
            duid VARCHAR(260) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
            mac VARCHAR(17) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
            source VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'captured',
            first_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_device_duids_mac (mac)
        )"""


def _m045_ipv6_pools_and_device_duids(db):
    """
    (Q278) - two additions for IPv6 monitoring. Neither touches a row.

    `lease6_history` gains four nullable columns: `pool_na` and `pool_pd` (the addresses in the subnet's address pools and the
    prefixes in its prefix-delegation pools at the snapshot, where that number is finite: `pools6.FINITE_MAX`) and `used_na` and
    `used_pd` (the current leases inside those pools). Migration 11 left a pool size out on purpose (a /64 has none worth dividing
    by); a range of a few hundred addresses and a delegation pool of 256 prefixes do, and Reports and the alerts read the same
    numbers. NULL is "no finite pool, or not read": every row written before this migration has NULL in all four.

    `device_duids` is which DUID belongs to which device (`devices.mac`): learned when kea-dhcp6 captured a hardware address on a
    lease of that DUID (`source` `captured`), or linked by an administrator (`manual`). A DUID is at most 130 octets (RFC 8415), 260
    hexadecimal characters, stored lowercase with no separator. There is no foreign key to `devices`: a device row can be deleted and
    seen again, and the link then holds for the new row, as the plugin tables keyed by MAC do.

    FIVE DDL statements, each with its own guard (a column is added only when missing, the table is created only when missing): a
    crash after any of them is finished by the next start, and a rerun over the final state changes nothing.
    """
    with db.cursor() as cur:
        for name, declaration in LEASE6_POOL_COLUMNS:
            if _column_missing(cur, "lease6_history", name):
                cur.execute(f"ALTER TABLE lease6_history ADD COLUMN {name} {declaration}")
        cur.execute(DEVICE_DUIDS_TABLE)
    logger.info("Migration 45: lease6_history pool columns and the device_duids table")


_LEGACY_TELEGRAM_KEYS = ("telegram_token", "telegram_chat_id", "telegram_enabled")


def _m035_remove_legacy_telegram_settings(db):
    """
    v5.69.0-beta.3 (Q172, item 11) - the dead `/settings/save-telegram` route (removed in v5.69.0-beta.2, Q171 item 14) wrote a PLAINTEXT bot token into `settings`
    under `telegram_token` (with `telegram_chat_id` and `telegram_enabled`) that nothing reads: migration 7 copied those keys into `alert_channels` once, where the token is
    encrypted, and no sender has looked at the old keys since. They go now - a database export carried the token in the clear for as long as they stayed.

    One DELETE per key, each safe to repeat: a crash between them is finished by the next start, and a database that never had them changes nothing. Adds nothing else.
    """
    with db.cursor() as cur:
        for key in _LEGACY_TELEGRAM_KEYS:
            cur.execute("DELETE FROM settings WHERE setting_key=%s", (key,))


def _m033_client_problems_scope_key(db):
    """
    v5.68.0-beta.14 (Q149; guard rewritten in Q150) - the subnet is part of a Problems row's IDENTITY. Migration 30's unique key was (server_id, kind, mac, ip), and
    two NAKs that name no address (an empty `ip`) in subnet B plus one in subnet A are ONE row for that key: the row's subnet was
    reassigned to the newest event's while its count, `first_seen`, `alerted_at`, `alert_attempted_at` and the qualification stayed - so
    a qualification earned in B was carried onto an A row and retried there. `scope_key` is `COALESCE(subnet_id, -1)` (a NULL cannot be
    part of a unique key in MySQL: NULLs are all distinct) and the unique key becomes (server_id, kind, mac, ip, scope_key); the sweep
    writes it with the row and no upsert ever reassigns the subnet.

    EVERY EXISTING ROW MAY BE CROSS-CONTAMINATED and the inbox is nine days old, so the migration DELETES the rows and resets each
    server's log watermark: the inbox starts again and the next sweep refills it from the log tail (the first read of a server records
    without alerting, as always). Per-server clock offsets are kept.

    THE GUARD IS THE FINAL SCHEMA (Q150): the column with its type and default AND the five-column unique key, both read from
    information_schema. The first version returned as soon as the COLUMN existed, so a failure between `ADD COLUMN` (auto-committed) and
    the key swap left the column and the old four-column key, and the next start saw the column, returned, and recorded 33 as done - the
    cross-subnet contamination this migration exists to remove survived an interrupted upgrade. Now anything short of the full end
    state runs the missing steps: the rows and watermarks are cleared again (the inbox is reconstructable from the logs, so doing it
    twice costs nothing), the column is added only when missing, the key is replaced only when it is not exactly the one wanted.
    """
    with db.cursor() as cur:
        column_ok, key_ok = _client_problems_scope_state(cur)
        if column_ok and key_ok:
            return
        cur.execute("DELETE FROM client_problems")
        cur.execute("DELETE FROM settings WHERE setting_key LIKE 'client_problems_wm:%'")
        cur.execute(
            "SELECT COUNT(*) AS n FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() "
            "AND TABLE_NAME = 'client_problems' AND COLUMN_NAME = 'scope_key'"
        )
        if not cur.fetchone()["n"]:
            cur.execute("ALTER TABLE client_problems ADD COLUMN scope_key INT NOT NULL DEFAULT -1 AFTER subnet_id")
        elif not column_ok:
            cur.execute("ALTER TABLE client_problems MODIFY COLUMN scope_key INT NOT NULL DEFAULT -1")
        if not key_ok:
            if _index_exists(cur, "client_problems", "uq_client_problem"):
                cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem")
            cur.execute(
                "ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem (server_id, kind, mac, ip, scope_key)"
            )
    logger.info("Migration 33: client_problems.scope_key (rows and watermarks cleared)")


def _m046_subnet6_access(db):
    """
    (Q280) - `users.subnet6_access` and `api_keys.subnet6_access` (JSON NULL): the IPv6 subnets an account or an API key is given by their OWN
    id, beside the ones it reaches through an IPv4 subnet an IPv6 subnet is paired with. A JSON list of IPv6 subnet ids, read by
    `jen.models.user.read_subnet_scope`. NULL is NONE (not every IPv6 subnet: every subnet is `subnet_access` NULL, as it was), so every row
    there before this migration means what it meant and nobody sees a subnet they did not see. No row is touched.

    TWO DDL statements, each with its own guard (a column is added only when missing): a crash between them is finished by the next start, and
    a rerun over the final state changes nothing.
    """
    with db.cursor() as cur:
        if _column_missing(cur, "users", "subnet6_access"):
            cur.execute("ALTER TABLE users ADD COLUMN subnet6_access JSON NULL")
        if _column_missing(cur, "api_keys", "subnet6_access"):
            cur.execute("ALTER TABLE api_keys ADD COLUMN subnet6_access JSON NULL")
    logger.info("Migration 46: users.subnet6_access, api_keys.subnet6_access")


#: (Q283) a DUID is at most 130 octets (RFC 8415): 260 hexadecimal characters, lowercase, no separator, as `device_duids.duid` holds it
CLIENT_PROBLEMS_DUID = "VARCHAR(260) CHARACTER SET ascii COLLATE ascii_bin"


def _m047_client_problems_ipv6(db):
    """
    (Q283, D18) - the Problems inbox holds DHCPv6 clients. Three changes to `client_problems`, none of which touches a row:

    `ip` is VARCHAR(45) (it was 15): an IPv6 address, or a delegated prefix with its length, fits.

    `duid` (nullable) says which family a row is about and, for a DHCPv6 client, who: NULL is a DHCPv4 row (every row there before this
    migration), a DUID as lowercase hex is a DHCPv6 client, and the empty string is a DHCPv6 row about an ADDRESS alone (a declined IPv6
    lease: Kea clears the client). `mac` stays the DHCPv4 client and is empty on a DHCPv6 row: a DHCPv6 client is keyed by its DUID (D21).

    `duid_key` (NOT NULL, default '') is COALESCE(duid, '') and is in the unique key, as `scope_key` is for the subnet: a NULL cannot be
    (MySQL and MariaDB treat NULLs as distinct). The unique key becomes `uq_client_problem_duid` (server_id, generation, kind, mac,
    duid_key, ip, scope_key): one row per (server, kind, client, address) for a client of either family.

    THE KEY'S LENGTH, measured (pass/q283/p/keylen.py, MariaDB 10.11.14): both DUID columns are ASCII, so the DUID is 260 bytes in the key
    and the whole key is 656 bytes (4 + 4 + 130 + 70 + 262 + 182 + 4). In the table's own utf8mb4 the DUID alone would be 1040 bytes,
    which a table in ROW_FORMAT=COMPACT or REDUNDANT (one created by an old server and upgraded) refuses with error 1709, "The maximum
    column size is 767 bytes"; the ASCII column was accepted in DYNAMIC, COMPACT and REDUNDANT. 656 bytes is under MySQL 8's 3072 too, and under 767.

    SIX DDL statements, each with its own guard, in the order that never leaves the table without a unique key: the wider `ip`, the two
    columns, the NEW key (dropped when its name is there with other columns, then added when absent), and only then the old key
    `uq_client_problem_gen` is dropped. A crash after any statement is finished by the next start; a rerun over the final state changes
    nothing. Migrations 33 and 36 read this final state as their own (their guards), so a rerun of either never puts an older key back.
    """
    with db.cursor() as cur:
        cur.execute(
            "SELECT CHARACTER_MAXIMUM_LENGTH AS width, IS_NULLABLE FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'client_problems' AND COLUMN_NAME = 'ip'"
        )
        ip = cur.fetchone()
        if not ip or int(ip["width"] or 0) < 45 or str(ip["IS_NULLABLE"]).upper() != "NO":
            cur.execute("ALTER TABLE client_problems MODIFY COLUMN ip VARCHAR(45) NOT NULL DEFAULT ''")
        if _column_missing(cur, "client_problems", "duid"):
            cur.execute(f"ALTER TABLE client_problems ADD COLUMN duid {CLIENT_PROBLEMS_DUID} NULL AFTER mac")
        if _column_missing(cur, "client_problems", "duid_key"):
            cur.execute(
                f"ALTER TABLE client_problems ADD COLUMN duid_key {CLIENT_PROBLEMS_DUID} NOT NULL DEFAULT '' AFTER duid"
            )
        columns, _unique = _unique_key_columns(cur, "client_problems", "uq_client_problem_duid")
        if columns and not _client_problems_duid_key_ok(cur):
            cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem_duid")
        if not _client_problems_duid_key_ok(cur):
            cur.execute(
                "ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem_duid "
                "(server_id, generation, kind, mac, duid_key, ip, scope_key)"
            )
        if _index_exists(cur, "client_problems", "uq_client_problem_gen"):
            cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem_gen")
    logger.info("Migration 47: client_problems holds DHCPv6 clients (ip 45, duid, the unique key)")


MIGRATIONS = [
    (1, "Baseline schema (all tables, current definitions)", _m001_baseline),
    (2, "users.avatar_url column", _m002_users_avatar),
    (3, "devices manufacturer/type/icon columns", _m003_devices_manufacturer),
    (4, "devices override columns + widen icon override", _m004_devices_overrides),
    (5, "Widen users.password to VARCHAR(512)", _m005_widen_password),
    (6, "Superadmin role, one-time legacy admin promotion, subnet_access", _m006_superadmin_role),
    (7, "Migrate legacy Telegram settings to alert_channels", _m007_telegram_legacy),
    (8, "mfa_trusted_devices ip_address + user_agent columns", _m008_trusted_device_metadata),
    (9, "mfa_attempts table for MFA brute-force throttling", _m009_mfa_attempts),
    (10, "plugin_schema_migrations tracking table", _m010_plugin_schema_migrations),
    (11, "lease6_history table (v5.0 IPv6 Phase 1)", _m011_lease6_history),
    (12, "users.token_version column for session-cache invalidation", _m012_users_token_version),
    (13, "api_keys.subnet_access column for per-key scope", _m013_api_keys_subnet_access),
    (14, "alert_channels.subnet_scope + users global setting for reserved-lease recurrence", _m014_alert_subnet_scope),
    (15, "users.must_change_password column for forced password-change enforcement", _m015_users_must_change_password),
    (
        16,
        "backfill must_change_password for existing users still on the literal default password",
        _m016_backfill_must_change_password_for_existing_admin_admin,
    ),
    (17, "Encrypt existing plaintext mfa_methods.secret values at rest (v5.4.0)", _m017_encrypt_mfa_secrets),
    (18, "Encrypt existing plaintext alert_channels.config blobs at rest (v5.7.0)", _m018_encrypt_alert_channel_config),
    (
        19,
        "dashboard_prefs.widgets TEXT → VARCHAR(512) for MySQL 8 portability (v5.8.0)",
        _m019_dashboard_widgets_varchar,
    ),
    (20, "kea_config_revisions table — Kea config history + restore (v5.16.0)", _m020_kea_config_revisions),
    (
        21,
        "kea_config_revisions.hash_kind column + encrypt existing config bodies at rest (v5.20.0)",
        _m021_config_revision_hash_kind_and_encrypt,
    ),
    (22, "users.auth_provider/external_id columns for OIDC single sign-on (v5.25.0)", _m022_users_oidc_columns),
    (
        23,
        "Foreign keys from mfa_*/webauthn_credentials/saved_searches/dashboard_prefs/api_keys to users (v5.25.0)",
        _m023_user_foreign_keys,
    ),
    (24, "webauthn_credentials.transports + aaguid columns for passkeys (v5.31.0)", _m024_webauthn_transports_aaguid),
    (25, "api_keys.can_write flag for the API write endpoints (v5.34.0)", _m025_api_keys_can_write),
    (26, "server_stats table for packet health tracking (v5.41.0, Q42)", _m026_server_stats),
    (27, "events table for the event stream / timeline (v5.42.0, Q43)", _m027_events),
    (
        28,
        "dashboard_prefs.widgets VARCHAR(512) -> VARCHAR(4000) for prefs v2 (v5.54.0, Q61)",
        _m028_dashboard_prefs_widgets_widen,
    ),
    (29, "plugin_tables: persisted plugin table ownership (v5.67.0-beta.14, Q128)", _m029_plugin_tables),
    (30, "client_problems: the Problems inbox (v5.68.0-beta.5, Q140)", _m030_client_problems),
    (
        31,
        "client_problems.alert_attempted_at: delivered vs attempted (v5.68.0-beta.9, Q144)",
        _m031_client_problems_alert_attempted,
    ),
    (
        32,
        "client_problems.qualified_at / qualified_count: a persisted alert qualification (v5.68.0-beta.13, Q148)",
        _m032_client_problems_qualified,
    ),
    (
        33,
        "client_problems.scope_key: the subnet is part of a row's identity; rows and watermarks cleared (v5.68.0-beta.14, Q149)",
        _m033_client_problems_scope_key,
    ),
    (
        34,
        "lease_history.pool_used: the leases inside the pools, what the forecast and every capacity figure read (v5.68.0-beta.19, Q154)",
        _m034_lease_history_pool_used,
    ),
    (
        35,
        "settings: the legacy plaintext telegram_token / telegram_chat_id / telegram_enabled keys removed (v5.69.0-beta.3, Q172)",
        _m035_remove_legacy_telegram_settings,
    ),
    (
        36,
        "client_problems.generation: a replaced Kea host is a new generation, part of the unique key (v5.69.0-beta.9, Q178)",
        _m036_client_problems_generation,
    ),
    (
        37,
        "subnet_notes.badge_color: a subnet's badge tone, one of seven, NULL is blue (v5.70.0-beta.1, Q205)",
        _m037_subnet_notes_badge_color,
    ),
    (
        38,
        "kea_config_revisions.file_sha256: the file the Plan proved, carried by the pending row (v7.0.0-beta.5, Q219)",
        _m038_revisions_file_sha256,
    ),
    (
        39,
        "login_lockouts: a permanent login lockout is a row, ended only by clear-lockouts (v7.0.0-beta.12, Q226)",
        _m039_login_lockouts,
    ),
    (
        40,
        "user_nav: a person's own navigation, top-row favorites and the phone bar (v7.2.0-beta.1, Q243)",
        _m040_user_nav,
    ),
    (
        41,
        "users.last_login_at: the moment of an account's last completed sign-in, shown on the Users list (Q258)",
        _m041_users_last_login_at,
    ),
    (
        42,
        "reservation_notes.res_key: a reservation's note is held by the reservation's key, not by Kea's row id (Q267)",
        _m042_reservation_notes_res_key,
    ),
    (
        43,
        "reservation_notes.matched_on: the Kea database a note's key was read in; res_key widened to 532 for 255-byte identifiers (Q268)",
        _m043_reservation_notes_matched_on,
    ),
    (
        44,
        "reservation_notes.res_key widened to 534: the key of an IPv6 reservation carries its family (Q277)",
        _m044_reservation_notes_res_key_ipv6,
    ),
    (
        45,
        "lease6_history pool columns and device_duids: IPv6 pool use and a DUID's device (Q278)",
        _m045_ipv6_pools_and_device_duids,
    ),
    (
        46,
        "users.subnet6_access and api_keys.subnet6_access: an IPv6 subnet given by its own id (Q280)",
        _m046_subnet6_access,
    ),
    (
        47,
        "client_problems for IPv6: ip widened to 45, duid and duid_key, the unique key carries the DUID (Q283)",
        _m047_client_problems_ipv6,
    ),
]

# Registry sanity: strictly increasing versions, never reordered
# strict=False here is deliberate, not an oversight — MIGRATIONS and
# MIGRATIONS[1:] are intentionally different lengths (by exactly one
# element, by construction, to compare each adjacent pair); strict=True
# would make this assertion always raise.
assert all(a[0] < b[0] for a, b in zip(MIGRATIONS, MIGRATIONS[1:], strict=False)), (
    "MIGRATIONS versions must be strictly increasing"
)


# ── Runner ────────────────────────────────────────────────────────────────────


def latest_version() -> int:
    return MIGRATIONS[-1][0]


def applied_versions() -> set:
    """Return the set of applied migration versions (empty if table absent)."""
    from jen.models.db import jen_db

    with jen_db() as db, db.cursor() as cur:
        cur.execute("SHOW TABLES LIKE 'schema_migrations'")
        if not cur.fetchone():
            return set()
        cur.execute("SELECT version FROM schema_migrations")
        return {r["version"] for r in cur.fetchall()}


MIGRATION_LOCK_NAME = "jen.migrations"
#: how long a second Jen waits for the first to finish its migrations before it gives up (seconds)
MIGRATION_LOCK_WAIT_S = 60


def run_migrations() -> int:
    """
    Apply all pending migrations in order. Returns the number applied.
    Raises on failure so app startup aborts rather than serving a
    half-migrated schema.

    v5.69.0-beta.5 (Q174): ONE process at a time, by a MariaDB/MySQL advisory lock (`GET_LOCK`) held on its own connection for the whole run. Two Jens started
    together (a restart overlapping a systemd start, a second container on the same database) each read "applied", each ran migration N, and the loser failed
    loudly half way; the second now waits up to `MIGRATION_LOCK_WAIT_S` for the first and then finds nothing left to do - or, if the first never finishes, raises.
    """
    from jen.models.db import jen_db

    with jen_db() as lock_db:
        with lock_db.cursor() as cur:
            cur.execute("SELECT GET_LOCK(%s, %s) AS got", (MIGRATION_LOCK_NAME, MIGRATION_LOCK_WAIT_S))
            row = cur.fetchone()
        got = row.get("got") if row else None
        if got is None:  # GET_LOCK answers NULL on an error: that is not "someone else has it"
            raise RuntimeError("the migration lock could not be taken (the database reported an error)")
        if got != 1:
            raise RuntimeError("another Jen is running the migrations")
        try:
            return _run_migrations_locked()
        finally:
            try:
                with lock_db.cursor() as cur:
                    cur.execute("SELECT RELEASE_LOCK(%s)", (MIGRATION_LOCK_NAME,))
            except Exception as e:  # the connection going away releases the lock too
                logger.warning(f"could not release the migration lock: {type(e).__name__}")


def _run_migrations_locked() -> int:
    from jen.models.db import jen_db

    with jen_db() as db, db.cursor() as cur:
        cur.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INT PRIMARY KEY,
                    description VARCHAR(255) NOT NULL,
                    applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

    applied = applied_versions()
    count = 0
    for version, description, fn in MIGRATIONS:
        if version in applied:
            continue
        logger.warning(f"Applying schema migration {version}: {description}")
        with jen_db() as db:
            fn(db)
            with db.cursor() as cur:
                cur.execute(
                    "INSERT INTO schema_migrations (version, description) VALUES (%s, %s)", (version, description)
                )
        count += 1
    if count:
        logger.warning(f"Applied {count} schema migration(s); now at version {latest_version()}")
    return count

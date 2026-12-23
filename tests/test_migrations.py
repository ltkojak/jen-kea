"""
tests/test_migrations.py
────────────────────────
Versioned schema migration guarantees (v4.2.0).

Runs against jen_test (schema already migrated by conftest's
init_jen_db call), so these verify recorded state, idempotency,
registry integrity, and the admin-role regression fix.
"""

import re

import pytest

from jen.models.db import jen_db
from jen.models.migrations import (
    MIGRATIONS,
    applied_versions,
    latest_version,
    run_migrations,
)


class TestRegistry:
    def test_versions_strictly_increasing(self):
        versions = [v for v, _, _ in MIGRATIONS]
        assert versions == sorted(set(versions))

    def test_descriptions_present(self):
        assert all(d.strip() for _, d, _ in MIGRATIONS)

    def test_latest_version_matches_registry(self):
        assert latest_version() == MIGRATIONS[-1][0]


class TestAppliedState:
    def test_schema_migrations_table_exists(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW TABLES LIKE 'schema_migrations'")
            assert cur.fetchone() is not None

    def test_all_versions_recorded(self):
        assert applied_versions() == {v for v, _, _ in MIGRATIONS}

    def test_rerun_is_noop(self):
        assert run_migrations() == 0
        assert applied_versions() == {v for v, _, _ in MIGRATIONS}

    def test_recorded_descriptions_match_registry(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SELECT version, description FROM schema_migrations")
            recorded = {r["version"]: r["description"] for r in cur.fetchall()}
        for version, description, _ in MIGRATIONS:
            assert recorded[version] == description


class TestDashboardWidgetsPortability:
    """v5.8.0 / migration 19 — dashboard_prefs.widgets must be VARCHAR,
    not TEXT: MySQL 8 rejects a literal DEFAULT on a TEXT column (the CI
    MySQL leg caught the baseline failing to build)."""

    def test_widgets_column_is_varchar_with_a_default(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM dashboard_prefs LIKE 'widgets'")
            col = cur.fetchone()
        assert "varchar" in col["Type"].lower(), col["Type"]
        assert col["Default"] and "subnet_stats" in col["Default"]

    def test_migration_19_recorded(self):
        assert 19 in applied_versions()


class TestKeaConfigRevisionsTable:
    """v5.16.0 / migration 20 — the Kea config history table."""

    def test_migration_20_recorded(self):
        assert 20 in applied_versions()

    def test_table_shape(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM kea_config_revisions")
            cols = {c["Field"]: c for c in cur.fetchall()}
        assert set(cols) == {
            "id",
            "server_id",
            "service",
            "sha256",
            "hash_kind",
            "config",
            "summary",
            "username",
            "source",
            "created_at",
            "file_sha256",  # Q219, migration 38: the file the Plan proved, carried by a pending row
        }
        assert "mediumtext" in cols["config"]["Type"].lower()
        assert cols["service"]["Type"].lower() == "varchar(8)"
        assert cols["source"]["Default"] == "jen"


class TestConfigRevisionHashKindAndEncryption:
    """v5.20.0 / migration 21 — hash_kind distinguishes a raw-bytes sha
    (helper v2) from a canonical-JSON one (v1/legacy), and config bodies
    are encrypted at rest with the same Fernet key as MFA secrets and
    alert-channel config (migrations 17/18)."""

    def test_migration_21_recorded(self):
        assert 21 in applied_versions()

    def test_hash_kind_column_defaults_to_legacy(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM kea_config_revisions LIKE 'hash_kind'")
            col = cur.fetchone()
        assert "varchar" in col["Type"].lower()
        assert col["Default"] == "legacy"

    def test_encrypts_plaintext_body_preserves_content_and_is_idempotent(self):
        import json

        from jen.models.migrations import _m021_config_revision_hash_kind_and_encrypt
        from jen.services.crypto import PREFIX

        sid = 90211  # a server id no other test seeds
        body = json.dumps({"Dhcp4": {"subnet4": [{"id": 1}]}}, indent=2, sort_keys=True)
        with jen_db() as db:
            with db.cursor() as cur:
                cur.execute("DELETE FROM kea_config_revisions WHERE server_id=%s", (sid,))
                cur.execute(
                    "INSERT INTO kea_config_revisions (server_id, service, sha256, hash_kind, config, source) "
                    "VALUES (%s, 'dhcp4', 'plainsha', 'legacy', %s, 'jen')",
                    (sid, body),
                )
            db.commit()
        try:
            with jen_db() as db:
                _m021_config_revision_hash_kind_and_encrypt(db)
                db.commit()
            with jen_db() as db, db.cursor() as cur:
                cur.execute("SELECT config FROM kea_config_revisions WHERE server_id=%s", (sid,))
                after_first = cur.fetchone()["config"]
            assert after_first.startswith(PREFIX)
            assert "subnet4" not in after_first  # ciphertext hides the plaintext

            # Re-run: already-encrypted row left byte-for-byte alone
            with jen_db() as db:
                _m021_config_revision_hash_kind_and_encrypt(db)
                db.commit()
            with jen_db() as db, db.cursor() as cur:
                cur.execute("SELECT config FROM kea_config_revisions WHERE server_id=%s", (sid,))
                assert cur.fetchone()["config"] == after_first
        finally:
            with jen_db() as db:
                with db.cursor() as cur:
                    cur.execute("DELETE FROM kea_config_revisions WHERE server_id=%s", (sid,))
                db.commit()


class TestAdminRoleRegression:
    """
    Prior to v4.2.0, init_jen_db promoted every 'admin' user to superadmin
    on each startup — silently escalating deliberate mid-tier RBAC accounts.
    Migration 6 is version-gated and pre-3.5-schema-scoped, so an 'admin'
    user must survive any number of migration runs (i.e. app restarts).
    """

    def test_admin_user_survives_migration_rerun(self):
        with jen_db() as db:
            with db.cursor() as cur:
                cur.execute("DELETE FROM users WHERE username='_mig_admin_probe'")
                cur.execute("INSERT INTO users (username, password, role) VALUES ('_mig_admin_probe', 'x', 'admin')")
            db.commit()
        try:
            run_migrations()  # simulates a restart
            with jen_db() as db, db.cursor() as cur:
                cur.execute("SELECT role FROM users WHERE username='_mig_admin_probe'")
                assert cur.fetchone()["role"] == "admin"
        finally:
            with jen_db() as db:
                with db.cursor() as cur:
                    cur.execute("DELETE FROM users WHERE username='_mig_admin_probe'")
                db.commit()


class TestBackfillMustChangePasswordMigration:
    """
    v5.3.3 — migration 15 only added the must_change_password column
    with DEFAULT 0, which left every row that already existed at the
    time it ran flagged as "already fine" — including a user whose
    password genuinely still was, and still is, the literal string
    "admin". This couldn't be fixed by editing migration 15's own
    function body, since the migration runner never re-invokes an
    already-applied migration; a new migration (16) is the only way to
    reach installations that already applied 15 (which by now is most
    of the deployed base — anything on v5.2.7 or later).
    """

    def test_pure_logic_only_flags_users_still_on_literal_admin(self):
        """Direct test of the migration function's own logic against a
        fake cursor, independent of the live jen_test database — lets
        this specifically verify the SELECT/UPDATE decision logic
        (using REAL password hashing/verification, not mocked) without
        needing to seed and clean up real rows for every case."""
        from jen.models.migrations import _m016_backfill_must_change_password_for_existing_admin_admin
        from jen.models.user import hash_password

        class FakeCursor:
            def __init__(self, rows):
                self.rows = rows
                self.executed = []

            def execute(self, sql, params=None):
                self.executed.append((sql, params))

            def fetchall(self):
                return self.rows

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class FakeDB:
            def __init__(self, cursor):
                self._cursor = cursor

            def cursor(self):
                return self._cursor

        admin_hash = hash_password("admin")
        real_hash = hash_password("SomeRealPassword123!")
        rows = [
            {"id": 1, "password": admin_hash},
            {"id": 2, "password": real_hash},
            {"id": 3, "password": None},
        ]
        cur = FakeCursor(rows)
        _m016_backfill_must_change_password_for_existing_admin_admin(FakeDB(cur))

        update_calls = [e for e in cur.executed if e[0].startswith("UPDATE")]
        assert len(update_calls) == 1, f"expected exactly 1 UPDATE, got {update_calls}"
        assert update_calls[0][1] == (1,), "only the user still on literal 'admin' should be flagged"

        select_calls = [e for e in cur.executed if e[0].startswith("SELECT")]
        assert len(select_calls) == 1
        assert "must_change_password = 0" in select_calls[0][0], (
            "must scope to unflagged rows — no need to re-check users already flagged"
        )

    def test_end_to_end_against_real_database(self):
        """Real-DB integration test: an existing user (simulating an
        upgraded, not fresh, install) whose password is still the
        literal default gets flagged when the migration function runs
        directly against jen_test, and one with a real, changed
        password is left alone."""
        from jen.models.migrations import _m016_backfill_must_change_password_for_existing_admin_admin
        from jen.models.user import hash_password

        with jen_db() as db:
            with db.cursor() as cur:
                cur.execute("DELETE FROM users WHERE username IN ('_mig16_stale_default', '_mig16_real_pw')")
                cur.execute(
                    "INSERT INTO users (username, password, role, must_change_password) "
                    "VALUES ('_mig16_stale_default', %s, 'admin', 0)",
                    (hash_password("admin"),),
                )
                cur.execute(
                    "INSERT INTO users (username, password, role, must_change_password) "
                    "VALUES ('_mig16_real_pw', %s, 'admin', 0)",
                    (hash_password("ActuallyChangedThis456!"),),
                )
            db.commit()
        try:
            with jen_db() as db:
                _m016_backfill_must_change_password_for_existing_admin_admin(db)
                db.commit()

            with jen_db() as db, db.cursor() as cur:
                cur.execute(
                    "SELECT username, must_change_password FROM users "
                    "WHERE username IN ('_mig16_stale_default', '_mig16_real_pw')"
                )
                results = {r["username"]: r["must_change_password"] for r in cur.fetchall()}
            assert results["_mig16_stale_default"] == 1, "user still on literal 'admin' must be flagged"
            assert results["_mig16_real_pw"] == 0, "user with a real, changed password must not be flagged"
        finally:
            with jen_db() as db:
                with db.cursor() as cur:
                    cur.execute("DELETE FROM users WHERE username IN ('_mig16_stale_default', '_mig16_real_pw')")
                db.commit()


class TestForeignKeys:
    """v5.25.0 / migration 23 (Q21, folded in from Q8C) — every table
    that names a user by id gets a real foreign key. Run on both
    MariaDB and MySQL 8 CI legs."""

    _CASCADE_TABLES = (
        "mfa_methods",
        "mfa_backup_codes",
        "mfa_trusted_devices",
        "mfa_attempts",
        "webauthn_credentials",
        "saved_searches",
        "dashboard_prefs",
    )

    def _fk_exists(self, cur, table, constraint):
        cur.execute(
            "SELECT COUNT(*) AS cnt FROM information_schema.TABLE_CONSTRAINTS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s AND CONSTRAINT_NAME = %s "
            "AND CONSTRAINT_TYPE = 'FOREIGN KEY'",
            (table, constraint),
        )
        return cur.fetchone()["cnt"] > 0

    def test_migration_recorded(self):
        assert 23 in applied_versions()

    def test_foreign_keys_present_on_every_cascade_table(self):
        with jen_db() as db, db.cursor() as cur:
            for table in self._CASCADE_TABLES:
                assert self._fk_exists(cur, table, f"fk_{table}_user_id"), table

    def test_api_keys_created_by_is_nullable_with_set_null_fk(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM api_keys LIKE 'created_by'")
            assert cur.fetchone()["Null"] == "YES"
            assert self._fk_exists(cur, "api_keys", "fk_api_keys_created_by")

    def test_deleting_a_user_cascades_to_mfa_methods(self):
        from jen.models.user import hash_password

        with jen_db() as db:
            with db.cursor() as cur:
                cur.execute(
                    "INSERT INTO users (username, password, role) VALUES ('_fk_cascade_test1', %s, 'viewer')",
                    (hash_password("testpass123"),),
                )
                user_id = cur.lastrowid
                cur.execute("INSERT INTO mfa_methods (user_id, method_type, name) VALUES (%s, 'totp', 'x')", (user_id,))
            db.commit()
        with jen_db() as db:
            with db.cursor() as cur:
                cur.execute("DELETE FROM users WHERE id=%s", (user_id,))
            db.commit()
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS cnt FROM mfa_methods WHERE user_id=%s", (user_id,))
            assert cur.fetchone()["cnt"] == 0

    def test_deleting_a_user_sets_api_keys_created_by_null(self):
        from jen.models.user import hash_password

        with jen_db() as db:
            with db.cursor() as cur:
                cur.execute(
                    "INSERT INTO users (username, password, role) VALUES ('_fk_setnull_test1', %s, 'viewer')",
                    (hash_password("testpass123"),),
                )
                user_id = cur.lastrowid
                cur.execute(
                    "INSERT INTO api_keys (name, key_hash, key_prefix, created_by) VALUES (%s, %s, %s, %s)",
                    ("fk test key", f"_fk_test_hash_{user_id}", "fktest01", user_id),
                )
                key_id = cur.lastrowid
            db.commit()
        try:
            with jen_db() as db:
                with db.cursor() as cur:
                    cur.execute("DELETE FROM users WHERE id=%s", (user_id,))
                db.commit()
            with jen_db() as db, db.cursor() as cur:
                cur.execute("SELECT created_by FROM api_keys WHERE id=%s", (key_id,))
                assert cur.fetchone()["created_by"] is None
        finally:
            with jen_db() as db:
                with db.cursor() as cur:
                    cur.execute("DELETE FROM api_keys WHERE id=%s", (key_id,))
                db.commit()

    def test_rerun_seeds_and_cleans_an_orphan(self):
        """The real pre-migration-23 scenario, reproduced: drop the FK,
        insert a row pointing at a user_id that doesn't exist (the ADD
        CONSTRAINT would refuse this once the FK is live), then re-run
        the migration function directly and confirm it deletes the
        orphan AND re-adds the constraint — not just an idempotent
        skip when the FK is already present."""
        from jen.models.migrations import _m023_user_foreign_keys

        with jen_db() as db:
            with db.cursor() as cur:
                cur.execute("ALTER TABLE mfa_attempts DROP FOREIGN KEY fk_mfa_attempts_user_id")
                cur.execute("INSERT INTO mfa_attempts (user_id) VALUES (999999)")
            db.commit()

        with jen_db() as db:
            _m023_user_foreign_keys(db)
            db.commit()

        with jen_db() as db, db.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS cnt FROM mfa_attempts WHERE user_id=999999")
            assert cur.fetchone()["cnt"] == 0
            assert self._fk_exists(cur, "mfa_attempts", "fk_mfa_attempts_user_id")

    def test_rerun_is_idempotent(self):
        from jen.models.migrations import _m023_user_foreign_keys

        with jen_db() as db:
            _m023_user_foreign_keys(db)  # must not raise when every FK already exists


class TestMigration24WebauthnColumns:
    """v5.31.0 (Q31) — passkeys as a second factor. The table itself is
    from the v4.2.0 baseline; migration 24 adds the two optional columns
    the enrollment flow records. Both must be nullable so the rows that
    predate them (none in practice — the feature was never live) and a
    downgrade stay valid."""

    def test_migration_recorded(self):
        assert 24 in applied_versions()

    def test_columns_present_and_nullable(self):
        with jen_db() as db, db.cursor() as cur:
            for col, typ in (("transports", "varchar(100)"), ("aaguid", "varchar(36)")):
                cur.execute("SHOW COLUMNS FROM webauthn_credentials LIKE %s", (col,))
                row = cur.fetchone()
                assert row is not None, f"webauthn_credentials.{col} missing"
                assert row["Null"] == "YES", col
                assert str(row["Type"]).lower() == typ, (col, row["Type"])

    def test_rerun_is_idempotent(self):
        from jen.models.migrations import _m024_webauthn_transports_aaguid

        with jen_db() as db:
            _m024_webauthn_transports_aaguid(db)  # must not raise when both columns already exist
            db.commit()


class TestMigration25ApiKeysCanWrite:
    """v5.34.0 (Q33) — API keys gain `can_write`, off by default: every
    key that existed before the write endpoints stays read-only."""

    def test_migration_recorded(self):
        assert 25 in applied_versions()

    def test_column_present_not_null_default_zero(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM api_keys LIKE 'can_write'")
            row = cur.fetchone()
            assert row is not None
            assert row["Null"] == "NO" and str(row["Default"]) == "0"

    def test_rerun_is_idempotent(self):
        from jen.models.migrations import _m025_api_keys_can_write

        with jen_db() as db:
            _m025_api_keys_can_write(db)
            db.commit()


class TestMigration26ServerStats:
    """v5.41.0 (Q42) — packet health snapshots, one row per Kea server per
    snapshot pass, alongside lease_history."""

    def test_migration_recorded(self):
        assert 26 in applied_versions()

    def test_table_shape(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM server_stats")
            cols = {c["Field"]: c for c in cur.fetchall()}
        assert set(cols) == {"id", "server_id", "snapshot_time", "stats"}
        # MySQL 8 reports a real "json" type; MariaDB implements JSON as
        # LONGTEXT + an implicit json_valid() CHECK (see CLAUDE.md's
        # MariaDB JSON gotcha) and SHOW COLUMNS reports it as "longtext".
        assert cols["stats"]["Type"].lower() in ("json", "longtext")
        assert cols["server_id"]["Null"] == "NO"

    def test_rerun_is_idempotent(self):
        from jen.models.migrations import _m026_server_stats

        with jen_db() as db:
            _m026_server_stats(db)  # must not raise when the table already exists
            db.commit()


class TestMigration27Events:
    """v5.42.0 (Q43) — the event stream `jen.services.events.emit()` writes to."""

    def test_migration_recorded(self):
        assert 27 in applied_versions()

    def test_table_shape(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM events")
            cols = {c["Field"]: c for c in cur.fetchall()}
        assert set(cols) == {"id", "ts", "kind", "mac", "ip", "subnet_id", "hostname", "server", "actor", "detail"}
        assert cols["kind"]["Type"].lower() == "varchar(40)"
        assert cols["kind"]["Null"] == "NO"
        for nullable in ("mac", "ip", "subnet_id", "hostname", "server", "actor"):
            assert cols[nullable]["Null"] == "YES", nullable
        assert cols["detail"]["Null"] == "NO"

    def test_rerun_is_idempotent(self):
        from jen.models.migrations import _m027_events

        with jen_db() as db:
            _m027_events(db)  # must not raise when the table already exists
            db.commit()


class TestMigration29PluginTables:
    """v5.67.0-beta.14 (Q128) — persisted plugin table ownership, so an uninstalled plugin's tables stay in every
    backup."""

    def test_migration_recorded(self):
        assert 29 in applied_versions()

    def test_table_shape(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM plugin_tables")
            cols = {c["Field"]: c for c in cur.fetchall()}
        assert set(cols) == {
            "plugin_id",
            "table_name",
            "first_seen_version",
            "code_installed",
            "retained",
            "recorded_at",
        }
        assert cols["plugin_id"]["Key"] == "PRI" and cols["table_name"]["Key"] == "PRI"
        assert cols["first_seen_version"]["Null"] == "YES"
        assert cols["code_installed"]["Default"] == "1" and cols["retained"]["Default"] == "0"
        assert "varchar(64)" in cols["table_name"]["Type"].lower()

    def test_rerun_is_idempotent(self):
        from jen.models.migrations import _m029_plugin_tables

        with jen_db() as db:
            _m029_plugin_tables(db)  # must not raise when the table already exists
            db.commit()

    def test_it_is_a_new_numbered_migration_not_an_edit_of_an_old_one(self):
        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[29] == "_m029_plugin_tables"


class TestMigration30ClientProblems:
    """v5.68.0-beta.5 (Q140) - the Problems inbox table, with the unique key the sweep's upsert depends on."""

    def test_migration_recorded_and_it_is_the_newest(self):
        assert 30 in applied_versions()
        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[30] == "_m030_client_problems" and MIGRATIONS[-1][0] >= 30

    def test_table_shape(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM client_problems")
            cols = {c["Field"]: c for c in cur.fetchall()}
        assert (
            set(cols)
            == {
                "id",
                "server_id",
                "kind",
                "mac",
                "ip",
                "subnet_id",
                "first_seen",
                "last_seen",
                "count",
                "detail",
                "alerted_at",
                "alert_attempted_at",
                "qualified_at",
                "qualified_count",
                "scope_key",
                "generation",
                "duid",
                "duid_key",
                "resolved_at",
            }
        )  # fmt: skip  (alert_attempted_at: migration 31, v5.68.0-beta.9; qualified_*: migration 32, v5.68.0-beta.13; scope_key: 33; generation: 36, v5.69.0-beta.9; duid, duid_key: 47, Q283)
        # mac and ip are NOT NULL with an empty default: a NULL would make the unique key useless (MySQL treats NULLs as distinct)
        assert cols["mac"]["Null"] == "NO" and cols["ip"]["Null"] == "NO"
        assert cols["subnet_id"]["Null"] == "YES" and cols["resolved_at"]["Null"] == "YES"
        assert cols["server_id"]["Default"] == "0"

    def test_the_unique_key_is_server_generation_kind_mac_duid_ip_and_the_scope_key(self):
        # migration 33 (v5.68.0-beta.14, Q149) added `scope_key`: the subnet is part of a row's identity; migration 36 (v5.69.0-beta.9, Q178) put the generation into
        # the key and replaced `uq_client_problem` with `uq_client_problem_gen` (Q178 adjustment: this pinned the five-column key under its old name); migration 47
        # (Q283) put the DUID's key twin into it and replaced `uq_client_problem_gen` with `uq_client_problem_duid` (Q283 adjustment: this pinned the six-column key)
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW INDEX FROM client_problems WHERE Key_name='uq_client_problem_duid'")
            parts = sorted((r["Seq_in_index"], r["Column_name"]) for r in cur.fetchall())
            cur.execute("SHOW INDEX FROM client_problems WHERE Key_name='uq_client_problem_duid' AND Non_unique=0")
            unique = cur.fetchall()
            cur.execute(
                "SHOW INDEX FROM client_problems WHERE Key_name IN ('uq_client_problem', 'uq_client_problem_gen')"
            )
            old = cur.fetchall()
        assert [c for _s, c in parts] == ["server_id", "generation", "kind", "mac", "duid_key", "ip", "scope_key"]
        assert unique
        assert not old, (
            "the old keys are gone: one with no generation would make a replaced host's rows collide with the old host's, one with no DUID would make "
            "two DHCPv6 clients one row"
        )

    def test_rerun_is_idempotent(self):
        from jen.models.migrations import _m030_client_problems

        with jen_db() as db:
            _m030_client_problems(db)  # must not raise when the table already exists
            db.commit()


class TestMigration31ClientProblemsAlertAttempted:
    """v5.68.0-beta.9 (Q144) - `alert_attempted_at`: when the sweep last TRIED to send a Problems alert, apart from `alerted_at` (when one
    was DELIVERED). Additive: a new numbered migration, never an edit of migration 30."""

    def test_migration_recorded_and_it_is_a_new_numbered_one(self):
        assert 31 in applied_versions()
        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[31] == "_m031_client_problems_alert_attempted" and by_version[30] == "_m030_client_problems"
        assert MIGRATIONS[-1][0] >= 31

    def test_the_column_is_a_nullable_datetime_next_to_alerted_at(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM client_problems LIKE 'alert_attempted_at'")
            col = cur.fetchone()
        assert col is not None and col["Type"].lower().startswith("datetime") and col["Null"] == "YES"

    def test_rerun_is_idempotent(self):
        from jen.models.migrations import _m031_client_problems_alert_attempted

        with jen_db() as db:
            _m031_client_problems_alert_attempted(db)  # must not raise when the column already exists
            db.commit()

    def test_it_adds_the_column_to_a_table_that_lacks_it_and_keeps_the_rows(self):
        from jen.models.migrations import _m031_client_problems_alert_attempted

        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM client_problems WHERE server_id=99")
            cur.execute(
                "INSERT INTO client_problems (server_id, kind, mac, ip, first_seen, last_seen) "
                "VALUES (99, 'nak', 'aa:bb:cc:dd:ee:31', '', NOW(), NOW())"
            )
            cur.execute("ALTER TABLE client_problems DROP COLUMN alert_attempted_at")
            db.commit()
            _m031_client_problems_alert_attempted(db)
            db.commit()
            cur.execute("SELECT alert_attempted_at FROM client_problems WHERE server_id=99")
            assert cur.fetchone() == {"alert_attempted_at": None}
            cur.execute("DELETE FROM client_problems WHERE server_id=99")
            db.commit()


class TestMigration32ClientProblemsQualified:
    """v5.68.0-beta.13 (Q148) - `qualified_at` / `qualified_count`: when a (kind, client, subnet) first crossed the alert threshold and how
    many events it had then, read by the retry of an undelivered alert instead of the log tail. Additive: a new numbered migration, never
    an edit of migration 30 or 31."""

    def test_migration_recorded_and_it_is_a_new_numbered_one(self):
        assert 32 in applied_versions()
        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert (
            by_version[32] == "_m032_client_problems_qualified"
            and by_version[31] == "_m031_client_problems_alert_attempted"
        )
        assert MIGRATIONS[-1][0] >= 32

    def test_the_columns_are_nullable_and_after_alert_attempted_at(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM client_problems")
            fields = [c["Field"] for c in cur.fetchall()]
            cur.execute("SHOW COLUMNS FROM client_problems WHERE Field IN ('qualified_at', 'qualified_count')")
            cols = {c["Field"]: c for c in cur.fetchall()}
        assert cols["qualified_at"]["Type"].lower().startswith("datetime") and cols["qualified_at"]["Null"] == "YES"
        assert cols["qualified_count"]["Type"].lower().startswith("int") and cols["qualified_count"]["Null"] == "YES"
        assert fields.index("qualified_at") == fields.index("alert_attempted_at") + 1

    def test_rerun_is_idempotent(self):
        from jen.models.migrations import _m032_client_problems_qualified

        with jen_db() as db:
            _m032_client_problems_qualified(db)  # must not raise when the columns already exist
            db.commit()

    def test_it_adds_the_columns_to_a_table_that_lacks_them_and_keeps_the_rows(self):
        from jen.models.migrations import _m032_client_problems_qualified

        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM client_problems WHERE server_id=99")
            cur.execute(
                "INSERT INTO client_problems (server_id, kind, mac, ip, first_seen, last_seen) "
                "VALUES (99, 'nak', 'aa:bb:cc:dd:ee:32', '', NOW(), NOW())"
            )
            cur.execute("ALTER TABLE client_problems DROP COLUMN qualified_count, DROP COLUMN qualified_at")
            db.commit()
            _m032_client_problems_qualified(db)
            db.commit()
            cur.execute("SELECT qualified_at, qualified_count FROM client_problems WHERE server_id=99")
            assert cur.fetchone() == {"qualified_at": None, "qualified_count": None}
            cur.execute("DELETE FROM client_problems WHERE server_id=99")
            db.commit()


class TestMigration33ClientProblemsScopeKey:
    """v5.68.0-beta.14 (Q149) - the subnet is part of a Problems row's identity. `scope_key` = COALESCE(subnet_id, -1) is in the unique key
    (a NULL cannot be: MySQL treats NULLs as distinct); the migration DELETES the existing rows (they may be cross-contaminated) and resets
    the per-server watermarks, and runs only when the column is absent.

    Q178 adjustment: these tests are about migration 33's own world - the five-column key under the name `uq_client_problem` - and the database they run on is at the
    head, where migration 36 has replaced it. Each test therefore starts in migration 33's end state and puts the head back afterward (36 is idempotent).
    Q283 adjustment: the head's key is migration 47's `uq_client_problem_duid`, so that one is taken away too, and 47 runs after 36 to put the head back."""

    @pytest.fixture(autouse=True)
    def _in_migration_33s_world(self):
        from jen.models.migrations import _index_exists, _m036_client_problems_generation, _m047_client_problems_ipv6

        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM client_problems")
            for later in ("uq_client_problem_duid", "uq_client_problem_gen"):
                if _index_exists(cur, "client_problems", later):
                    # (a key that carries scope_key also blocks a test that drops the column - MariaDB 1072 - and a database that has it is, to migration 33, already finished)
                    cur.execute(f"ALTER TABLE client_problems DROP INDEX {later}")
            if not _index_exists(cur, "client_problems", "uq_client_problem"):
                cur.execute(
                    "ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem (server_id, kind, mac, ip, scope_key)"
                )
            db.commit()
        yield
        with jen_db() as db:
            _m036_client_problems_generation(db)
            _m047_client_problems_ipv6(db)
            db.commit()

    def _insert(self, cur, subnet, scope, server=98, ip=""):
        cur.execute(
            "INSERT INTO client_problems (server_id, kind, mac, ip, subnet_id, scope_key, first_seen, last_seen) "
            "VALUES (%s, 'nak', 'aa:bb:cc:dd:ee:33', %s, %s, %s, NOW(), NOW())",
            (server, ip, subnet, scope),
        )

    def test_migration_recorded_and_it_is_a_new_numbered_one(self):
        assert 33 in applied_versions()
        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert (
            by_version[33] == "_m033_client_problems_scope_key" and by_version[32] == "_m032_client_problems_qualified"
        )
        assert MIGRATIONS[-1][0] >= 33

    def test_scope_key_is_a_not_null_int_in_the_unique_key(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM client_problems LIKE 'scope_key'")
            col = cur.fetchone()
        assert col["Type"].lower().startswith("int") and col["Null"] == "NO"

    def test_the_same_client_kind_and_empty_address_may_exist_once_per_subnet_including_none(self):
        import pymysql
        import pytest

        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM client_problems WHERE server_id=98")
            self._insert(cur, 2, 2)
            self._insert(cur, 1, 1)
            self._insert(cur, None, -1)
            db.commit()
            cur.execute("SELECT COUNT(*) AS n FROM client_problems WHERE server_id=98")
            assert cur.fetchone()["n"] == 3
            for subnet, scope in ((2, 2), (None, -1)):
                with pytest.raises(pymysql.err.IntegrityError):
                    self._insert(cur, subnet, scope)  # the same key twice is still refused, NULL subnet included
                db.rollback()
            cur.execute("DELETE FROM client_problems WHERE server_id=98")
            db.commit()

    @staticmethod
    def _key_columns(cur):
        cur.execute(
            "SELECT COLUMN_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() "
            "AND TABLE_NAME = 'client_problems' AND INDEX_NAME = 'uq_client_problem' ORDER BY SEQ_IN_INDEX"
        )
        return [r["COLUMN_NAME"] for r in cur.fetchall()]

    FIVE = ["server_id", "kind", "mac", "ip", "scope_key"]

    def test_the_final_schema_is_the_five_column_key_and_the_column(self):
        from jen.models.migrations import _client_problems_scope_state

        with jen_db() as db, db.cursor() as cur:
            assert self._key_columns(cur) == self.FIVE
            assert _client_problems_scope_state(cur) == (True, True)

    def test_rerun_changes_nothing(self):
        from jen.models.migrations import _m033_client_problems_scope_key

        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM client_problems WHERE server_id=98")
            self._insert(cur, 2, 2)
            cur.execute("REPLACE INTO settings (setting_key, setting_value) VALUES ('client_problems_wm:98', 'x')")
            db.commit()
            _m033_client_problems_scope_key(db)  # the whole end state is there: nothing is cleared
            db.commit()
            assert self._key_columns(cur) == self.FIVE, (
                "the guard is the final schema, and the key is still the five-column one"
            )
            cur.execute("SELECT COUNT(*) AS n FROM client_problems WHERE server_id=98")
            assert cur.fetchone()["n"] == 1
            cur.execute("SELECT setting_value FROM settings WHERE setting_key='client_problems_wm:98'")
            assert cur.fetchone() is not None
            cur.execute("DELETE FROM client_problems WHERE server_id=98")
            cur.execute("DELETE FROM settings WHERE setting_key='client_problems_wm:98'")
            db.commit()

    def test_an_interrupted_migration_finishes_the_key_it_never_reached(self):
        """Q150: the first version returned as soon as the COLUMN existed. A failure between ADD COLUMN (auto-committed) and the key swap
        left the column and the old four-column key; the next start saw the column, returned, and recorded 33. Interrupted here exactly
        there: the column present, the four-column key, the migration unrecorded."""
        from jen.models.migrations import _m033_client_problems_scope_key

        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM client_problems")
            cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem")
            cur.execute("ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem (server_id, kind, mac, ip)")
            db.commit()
            assert self._key_columns(cur) == ["server_id", "kind", "mac", "ip"]
            self._insert(cur, 2, 2, server=95)  # data from the contaminated state
            cur.execute("REPLACE INTO settings (setting_key, setting_value) VALUES ('client_problems_wm:95', 'x')")
            db.commit()
            _m033_client_problems_scope_key(db)
            db.commit()
            assert self._key_columns(cur) == self.FIVE, "the re-run installs the five-column key"
            cur.execute("SELECT COUNT(*) AS n FROM client_problems")
            assert cur.fetchone()["n"] == 0, "and clears the rows again: they may still be mixed"
            cur.execute("SELECT COUNT(*) AS n FROM settings WHERE setting_key='client_problems_wm:95'")
            assert cur.fetchone()["n"] == 0

    def test_an_interrupted_migration_finishes_a_missing_key(self):
        """The other break: the old key already dropped, the new one not yet added (a crash between the two halves of a key swap)."""
        from jen.models.migrations import _m033_client_problems_scope_key

        with jen_db() as db, db.cursor() as cur:
            cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem")
            db.commit()
            assert self._key_columns(cur) == []
            _m033_client_problems_scope_key(db)
            db.commit()
            assert self._key_columns(cur) == self.FIVE

    def test_a_non_unique_or_reordered_key_of_the_right_name_is_not_the_final_schema(self):
        from jen.models.migrations import _client_problems_scope_state, _m033_client_problems_scope_key

        with jen_db() as db, db.cursor() as cur:
            cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem")
            cur.execute(
                "ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem (scope_key, server_id, kind, mac, ip)"
            )
            db.commit()
            assert _client_problems_scope_state(cur) == (True, False), (
                "the same five columns in another order are a different key"
            )
            _m033_client_problems_scope_key(db)
            db.commit()
            assert self._key_columns(cur) == self.FIVE
            cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem")
            cur.execute("ALTER TABLE client_problems ADD INDEX uq_client_problem (server_id, kind, mac, ip, scope_key)")
            db.commit()
            assert _client_problems_scope_state(cur) == (True, False), "a non-unique index is not the unique key"
            _m033_client_problems_scope_key(db)
            db.commit()
            assert _client_problems_scope_state(cur) == (True, True)

    def test_a_column_of_the_wrong_shape_is_repaired_without_losing_the_key(self):
        from jen.models.migrations import _client_problems_scope_state, _m033_client_problems_scope_key

        with jen_db() as db, db.cursor() as cur:
            cur.execute("ALTER TABLE client_problems MODIFY COLUMN scope_key BIGINT NULL DEFAULT NULL")
            db.commit()
            assert _client_problems_scope_state(cur)[0] is False
            _m033_client_problems_scope_key(db)
            db.commit()
            assert _client_problems_scope_state(cur) == (True, True)

    def test_it_clears_rows_and_watermarks_but_keeps_clock_offsets_when_it_adds_the_column(self):
        from jen.models.migrations import _m033_client_problems_scope_key

        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM client_problems")
            self._insert(cur, 2, 2, server=97)
            self._insert(cur, 1, 1, server=96)
            cur.execute("REPLACE INTO settings (setting_key, setting_value) VALUES ('client_problems_wm:97', 'x')")
            cur.execute(
                "REPLACE INTO settings (setting_key, setting_value) VALUES ('client_problems_clock:97', '-18000')"
            )
            db.commit()
            cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem")
            cur.execute("ALTER TABLE client_problems DROP COLUMN scope_key")
            cur.execute("ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem (server_id, kind, mac, ip)")
            db.commit()
            _m033_client_problems_scope_key(db)
            db.commit()
            cur.execute("SELECT COUNT(*) AS n FROM client_problems")
            assert cur.fetchone()["n"] == 0, "every existing row may be cross-contaminated: the inbox starts again"
            cur.execute("SELECT setting_key FROM settings WHERE setting_key LIKE 'client_problems_%'")
            keys = {r["setting_key"] for r in cur.fetchall()}
            assert "client_problems_wm:97" not in keys and "client_problems_clock:97" in keys
            cur.execute("DELETE FROM settings WHERE setting_key LIKE 'client_problems_clock:97'")
            db.commit()
            cur.execute("SHOW INDEX FROM client_problems WHERE Key_name='uq_client_problem'")
            assert [r["Column_name"] for r in sorted(cur.fetchall(), key=lambda r: r["Seq_in_index"])] == [
                "server_id",
                "kind",
                "mac",
                "ip",
                "scope_key",
            ]


class TestMigration28DashboardPrefsWiden:
    """v5.54.0 (Q61) — dashboard_prefs.widgets widened for the v2 prefs
    shape (panel widths + subnet order/pinned/hidden), same VARCHAR-not-TEXT
    reasoning as migration 19 (MySQL 8 forbids a literal DEFAULT on TEXT)."""

    def test_migration_recorded(self):
        assert 28 in applied_versions()

    def test_column_widened(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM dashboard_prefs LIKE 'widgets'")
            col = cur.fetchone()
        assert "varchar(4000)" in col["Type"].lower()
        assert col["Null"] == "NO"

    def test_rerun_is_idempotent(self):
        from jen.models.migrations import _m028_dashboard_prefs_widgets_widen

        with jen_db() as db:
            _m028_dashboard_prefs_widgets_widen(db)  # must not raise once already widened
            db.commit()

    def test_a_v2_sized_value_fits(self):
        import json

        # dashboard_prefs.user_id has a foreign key onto users(id) (migration 23) —
        # use the seeded admin (id 1, always present) rather than a made-up id.
        big = {
            "v": 2,
            "panels": [{"id": k, "w": "third"} for k in ("totals", "server_status", "alert_summary")],
            "subnets": {"order": list(range(1, 80)), "pinned": [1, 2], "hidden": [3]},
            "compact": False,
        }
        payload = json.dumps(big)
        assert len(payload) < 4000
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SELECT widgets FROM dashboard_prefs WHERE user_id=1")
            original = cur.fetchone()
            try:
                cur.execute(
                    "INSERT INTO dashboard_prefs (user_id, widgets) VALUES (1, %s) ON DUPLICATE KEY UPDATE widgets=%s",
                    (payload, payload),
                )
                db.commit()
                cur.execute("SELECT widgets FROM dashboard_prefs WHERE user_id=1")
                row = cur.fetchone()
            finally:
                if original is None:
                    cur.execute("DELETE FROM dashboard_prefs WHERE user_id=1")
                else:
                    cur.execute("UPDATE dashboard_prefs SET widgets=%s WHERE user_id=1", (original["widgets"],))
                db.commit()
        assert json.loads(row["widgets"]) == big


class TestInterruptedMigrationsFinishOnTheNextStart:
    """v5.68.0-beta.16 (Q151, item 8) - every DDL statement of a migration is guarded by the FINAL schema it produces, so a crash between two
    statements (each ALTER auto-commits) is finished by the next start. The state a crash leaves is made by dropping a LATER member of each
    migration, re-running the migration, and asserting the whole set is back. Migration 6's own interrupt matrix (it needs a pre-3.5 `users.role`)
    is in tests/test_migration_6_interrupted.py against a stand-in."""

    @staticmethod
    def _present(table, column):
        with jen_db() as db, db.cursor() as cur:
            cur.execute(f"SHOW COLUMNS FROM {table} LIKE %s", (column,))
            return cur.fetchone() is not None

    @staticmethod
    def _drop(table, column):
        with jen_db() as db, db.cursor() as cur:
            cur.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
            db.commit()

    def test_migration_3_adds_the_columns_a_crash_after_the_first_left_missing(self):
        from jen.models.migrations import _m003_devices_manufacturer

        self._drop("devices", "device_icon")
        self._drop("devices", "device_type")
        assert self._present("devices", "manufacturer")  # the exact state a crash after the first ALTER leaves
        with jen_db() as db:
            _m003_devices_manufacturer(db)
            db.commit()
        assert all(self._present("devices", c) for c in ("manufacturer", "device_type", "device_icon"))

    def test_migration_4_adds_the_override_columns_and_widens_the_icon_after_a_partial_run(self):
        from jen.models.migrations import _m004_devices_overrides

        self._drop("devices", "device_icon_override")
        self._drop("devices", "device_type_override")
        with jen_db() as db:
            _m004_devices_overrides(db)
            db.commit()
        assert all(
            self._present("devices", c)
            for c in ("manufacturer_override", "device_type_override", "device_icon_override")
        )
        with jen_db() as db, db.cursor() as cur:
            cur.execute(
                "ALTER TABLE devices MODIFY COLUMN device_icon_override VARCHAR(10) DEFAULT NULL"
            )  # the narrow state
            db.commit()
            _m004_devices_overrides(db)  # the first column is present: the width must still be fixed
            db.commit()
            cur.execute("SHOW COLUMNS FROM devices LIKE 'device_icon_override'")
            assert str(cur.fetchone()["Type"]).lower() == "varchar(50)"

    def test_migration_8_finishes_after_a_crash_between_its_two_columns(self):
        from jen.models.migrations import _m008_trusted_device_metadata

        self._drop("mfa_trusted_devices", "user_agent")
        with jen_db() as db:
            _m008_trusted_device_metadata(db)
            db.commit()
        assert self._present("mfa_trusted_devices", "ip_address") and self._present("mfa_trusted_devices", "user_agent")

    def test_migration_22_restores_the_unique_key_a_crash_before_it_left_missing(self):
        from jen.models.migrations import _index_exists, _m022_users_oidc_columns

        with jen_db() as db, db.cursor() as cur:
            cur.execute("ALTER TABLE users DROP INDEX uq_users_provider_ext")
            db.commit()
            assert not _index_exists(cur, "users", "uq_users_provider_ext")
            _m022_users_oidc_columns(db)
            db.commit()
            assert _index_exists(cur, "users", "uq_users_provider_ext")

    def test_migration_24_finishes_after_a_crash_between_its_two_columns(self):
        from jen.models.migrations import _m024_webauthn_transports_aaguid

        self._drop("webauthn_credentials", "aaguid")
        with jen_db() as db:
            _m024_webauthn_transports_aaguid(db)
            db.commit()
        assert self._present("webauthn_credentials", "transports") and self._present("webauthn_credentials", "aaguid")


class TestMigration34LeaseHistoryPoolUsed:
    """v5.68.0-beta.19 (Q154) - lease_history.pool_used, nullable; old rows stay NULL and are never back-filled."""

    def test_migration_recorded(self):
        assert 34 in applied_versions()
        assert MIGRATIONS[-1][0] >= 34

    def test_the_column_is_a_nullable_int_with_no_default_value(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM lease_history LIKE 'pool_used'")
            row = cur.fetchone()
        assert row is not None and row["Null"] == "YES" and str(row["Type"]).lower().startswith("int")
        assert row["Default"] is None

    def test_a_row_written_without_it_reads_back_null_not_zero(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM lease_history WHERE subnet_id=994")
            cur.execute("INSERT INTO lease_history (subnet_id, active_leases, pool_size) VALUES (994, 5, 100)")
            db.commit()
            cur.execute("SELECT pool_used FROM lease_history WHERE subnet_id=994")
            assert cur.fetchone()["pool_used"] is None
            cur.execute("DELETE FROM lease_history WHERE subnet_id=994")
            db.commit()

    def test_it_finishes_after_an_interruption_and_changes_nothing_when_complete(self):
        from jen.models.migrations import _m034_lease_history_pool_used

        with jen_db() as db, db.cursor() as cur:
            cur.execute("ALTER TABLE lease_history DROP COLUMN pool_used")
            db.commit()
            _m034_lease_history_pool_used(db)  # the state a crash before the ALTER leaves: the column is missing
            db.commit()
            _m034_lease_history_pool_used(db)  # and a second run is a no-op
            db.commit()
            cur.execute("SHOW COLUMNS FROM lease_history LIKE 'pool_used'")
            assert cur.fetchone() is not None


class TestMigration35RemovesTheLegacyTelegramKeys:
    """v5.69.0-beta.3 (Q172, item 11) - the plaintext bot token the dead save-telegram route wrote goes; nothing else does."""

    KEYS = ("telegram_token", "telegram_chat_id", "telegram_enabled")

    @staticmethod
    def _put(cur, key, value):
        cur.execute(
            "INSERT INTO settings (setting_key, setting_value) VALUES (%s, %s) ON DUPLICATE KEY UPDATE setting_value=%s",
            (key, value, value),
        )

    @staticmethod
    def _present(cur):
        cur.execute(
            "SELECT setting_key FROM settings WHERE setting_key IN ('telegram_token', 'telegram_chat_id', 'telegram_enabled', 'q172_keep')"
        )
        return sorted(r["setting_key"] for r in cur.fetchall())

    def test_migration_recorded_and_it_is_a_new_numbered_one(self):
        assert 35 in applied_versions()
        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[35] == "_m035_remove_legacy_telegram_settings" and MIGRATIONS[-1][0] >= 35

    def test_it_removes_the_three_keys_and_nothing_else(self):
        from jen.models.migrations import _m035_remove_legacy_telegram_settings

        with jen_db() as db, db.cursor() as cur:
            for key in self.KEYS:
                self._put(cur, key, "x")
            self._put(cur, "q172_keep", "kept")
            db.commit()
            _m035_remove_legacy_telegram_settings(db)
            db.commit()
            assert self._present(cur) == ["q172_keep"]
            cur.execute("DELETE FROM settings WHERE setting_key='q172_keep'")
            db.commit()

    def test_an_interruption_between_its_statements_is_finished_by_the_next_run(self):
        from jen.models.migrations import _m035_remove_legacy_telegram_settings

        with jen_db() as db, db.cursor() as cur:
            for key in self.KEYS:
                self._put(cur, key, "x")
            cur.execute(
                "DELETE FROM settings WHERE setting_key='telegram_token'"
            )  # the state a crash after the first DELETE leaves
            db.commit()
            assert self._present(cur) == ["telegram_chat_id", "telegram_enabled"]
            _m035_remove_legacy_telegram_settings(db)
            db.commit()
            assert self._present(cur) == []
            _m035_remove_legacy_telegram_settings(db)  # and a run on a database that has none of them changes nothing
            db.commit()
            assert self._present(cur) == []


class TestRunMigrationsTakesTheAdvisoryLock:
    """v5.69.0-beta.5 (Q174): one Jen at a time runs the migrations."""

    def test_run_migrations_waits_for_the_lock(self, db, monkeypatch):
        import pymysql
        import pymysql.cursors
        import pytest

        from jen.models import migrations
        from tests.conftest import TEST_DB

        other = pymysql.connect(**TEST_DB, cursorclass=pymysql.cursors.DictCursor)
        try:
            with other.cursor() as cur:
                cur.execute("SELECT GET_LOCK('jen.migrations', 0) AS got")
                assert cur.fetchone()["got"] == 1
            monkeypatch.setattr(migrations, "MIGRATION_LOCK_WAIT_S", 1)
            with pytest.raises(RuntimeError, match="another Jen is running the migrations"):
                migrations.run_migrations()
            with other.cursor() as cur:
                cur.execute("SELECT RELEASE_LOCK('jen.migrations')")
            assert migrations.run_migrations() >= 0
        finally:
            other.close()


class TestMigration36ProblemsGeneration:
    """v5.69.0-beta.9 (Q178, PROBLEMS-IDENTITY-002) - `client_problems.generation` (INT NOT NULL DEFAULT 0) joins the unique key: (server_id, generation, kind, mac, ip, scope_key).
    Every statement has its own guard; the new key is added BEFORE the old one is dropped, so a crash between never leaves the table without a unique key.

    Q283 adjustment: these tests are about migration 36's own world - the six-column key `uq_client_problem_gen` - and the database they run on is at the head, where
    migration 47 has replaced it with `uq_client_problem_duid` (a state 36 reads as finished). Each test therefore starts in migration 36's end state, with 47's key
    taken away, and 47 puts the head back afterward."""

    GEN_KEY = ["server_id", "generation", "kind", "mac", "ip", "scope_key"]

    @pytest.fixture(autouse=True)
    def _in_migration_36s_world(self):
        from jen.models.migrations import _index_exists, _m036_client_problems_generation, _m047_client_problems_ipv6

        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM client_problems")
            if _index_exists(cur, "client_problems", "uq_client_problem_duid"):
                cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem_duid")
            db.commit()
            _m036_client_problems_generation(db)
            db.commit()
        yield
        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM client_problems WHERE server_id=97")
            db.commit()
        with jen_db() as db:
            _m036_client_problems_generation(db)
            _m047_client_problems_ipv6(db)
            db.commit()

    @staticmethod
    def _key(cur, name):
        cur.execute(
            "SELECT COLUMN_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() "
            "AND TABLE_NAME = 'client_problems' AND INDEX_NAME = %s ORDER BY SEQ_IN_INDEX",
            (name,),
        )
        return [r["COLUMN_NAME"] for r in cur.fetchall()]

    @staticmethod
    def _insert(cur, generation, server=97, mac="aa:bb:cc:dd:ee:36"):
        cur.execute(
            "INSERT INTO client_problems (server_id, generation, kind, mac, ip, subnet_id, scope_key, first_seen, last_seen) "
            "VALUES (%s, %s, 'nak', %s, '', 1, 1, NOW(), NOW())",
            (server, generation, mac),
        )

    def test_it_is_recorded_and_a_new_numbered_migration(self):
        assert 36 in applied_versions()
        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert (
            by_version[36] == "_m036_client_problems_generation"
            and by_version[35] == "_m035_remove_legacy_telegram_settings"
        )
        assert MIGRATIONS[-1][0] >= 36

    def test_the_column_is_a_not_null_int_with_default_zero(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM client_problems LIKE 'generation'")
            col = cur.fetchone()
        assert col["Type"].lower().startswith("int") and col["Null"] == "NO" and str(col["Default"]) == "0"

    def test_the_old_key_is_gone_and_the_new_one_is_the_six_columns(self):
        with jen_db() as db, db.cursor() as cur:
            assert self._key(cur, "uq_client_problem") == []
            assert self._key(cur, "uq_client_problem_gen") == self.GEN_KEY

    def test_the_same_client_may_be_a_row_in_each_generation_and_only_once_in_one(self):
        import pymysql

        with jen_db() as db, db.cursor() as cur:
            self._insert(cur, 0)
            self._insert(cur, 1)
            db.commit()
            cur.execute("SELECT COUNT(*) AS n FROM client_problems WHERE server_id=97")
            assert cur.fetchone()["n"] == 2
            with pytest.raises(pymysql.err.IntegrityError):
                self._insert(cur, 1)
            db.rollback()

    def test_a_rerun_changes_nothing(self):
        from jen.models.migrations import _m036_client_problems_generation

        with jen_db() as db, db.cursor() as cur:
            self._insert(cur, 0)
            self._insert(cur, 2)
            db.commit()
            _m036_client_problems_generation(db)
            db.commit()
            cur.execute("SELECT COUNT(*) AS n FROM client_problems WHERE server_id=97")
            assert cur.fetchone()["n"] == 2
            assert self._key(cur, "uq_client_problem_gen") == self.GEN_KEY and self._key(cur, "uq_client_problem") == []

    def test_existing_rows_become_generation_zero(self):
        from jen.models.migrations import _m036_client_problems_generation

        with jen_db() as db, db.cursor() as cur:
            cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem_gen")
            cur.execute("ALTER TABLE client_problems DROP COLUMN generation")
            cur.execute(
                "ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem (server_id, kind, mac, ip, scope_key)"
            )
            cur.execute(
                "INSERT INTO client_problems (server_id, kind, mac, ip, subnet_id, scope_key, first_seen, last_seen) "
                "VALUES (97, 'nak', 'aa:bb:cc:dd:ee:36', '', 1, 1, NOW(), NOW())"
            )
            db.commit()
            _m036_client_problems_generation(db)
            db.commit()
            cur.execute("SELECT generation FROM client_problems WHERE server_id=97")
            assert [r["generation"] for r in cur.fetchall()] == [0]

    @pytest.mark.parametrize(
        "state",
        [
            "before-anything",  # the pre-36 schema: no column, the old key
            "column-only",  # crashed after ADD COLUMN: the column, the old key, no new key
            "both-keys",  # crashed after ADD UNIQUE KEY: the new key beside the old one
            "wrong-new-key",  # the new key's name with other columns
            "nullable-column",  # a column that is not the final definition
        ],
    )
    def test_an_interruption_between_its_statements_is_finished_by_the_next_run(self, state):
        from jen.models.migrations import _m036_client_problems_generation

        with jen_db() as db, db.cursor() as cur:
            cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem_gen")
            old_key = (
                "ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem (server_id, kind, mac, ip, scope_key)"
            )
            if state == "before-anything":
                cur.execute("ALTER TABLE client_problems DROP COLUMN generation")
                cur.execute(old_key)
            elif state == "column-only":
                cur.execute(old_key)
            elif state == "both-keys":
                cur.execute(old_key)
                cur.execute(
                    "ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem_gen (server_id, generation, kind, mac, ip, scope_key)"
                )
            elif state == "wrong-new-key":
                cur.execute(old_key)
                cur.execute(
                    "ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem_gen (server_id, kind, mac, ip, scope_key)"
                )
            elif state == "nullable-column":
                cur.execute("ALTER TABLE client_problems MODIFY COLUMN generation INT NULL DEFAULT 5")
                cur.execute(old_key)
            db.commit()
            _m036_client_problems_generation(db)
            db.commit()
            assert self._key(cur, "uq_client_problem_gen") == self.GEN_KEY
            assert self._key(cur, "uq_client_problem") == []
            cur.execute("SHOW COLUMNS FROM client_problems LIKE 'generation'")
            col = cur.fetchone()
            assert col["Null"] == "NO" and str(col["Default"]) == "0"

    def test_the_new_key_is_added_before_the_old_one_is_dropped(self):
        import inspect

        from jen.models import migrations

        src = inspect.getsource(migrations._m036_client_problems_generation)
        assert src.index("ADD UNIQUE KEY uq_client_problem_gen") < src.index('DROP INDEX uq_client_problem"')


class TestMigration37SubnetNotesBadgeColor:
    """Q205 (v5.70.0-beta.1, AU1 c): `subnet_notes.badge_color VARCHAR(12) NULL`. One DDL statement with its own guard: added when absent, re-declared when it is there with another type, a
    rerun over the final state changes nothing, and no row is lost whichever way it is interrupted."""

    @staticmethod
    def _column(cur):
        cur.execute(
            "SELECT DATA_TYPE, CHARACTER_MAXIMUM_LENGTH, IS_NULLABLE FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'subnet_notes' AND COLUMN_NAME = 'badge_color'"
        )
        return cur.fetchone()

    def test_registered_and_applied(self):
        from jen.models.migrations import MIGRATIONS

        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[37] == "_m037_subnet_notes_badge_color" and MIGRATIONS[-1][0] >= 37
        assert 37 in applied_versions()

    def test_the_column_is_a_nullable_varchar_12(self):
        with jen_db() as db, db.cursor() as cur:
            col = self._column(cur)
        assert (
            col
            and col["DATA_TYPE"] == "varchar"
            and int(col["CHARACTER_MAXIMUM_LENGTH"]) == 12
            and col["IS_NULLABLE"] == "YES"
        )

    def test_an_interrupted_migration_is_finished_by_a_rerun_and_keeps_the_rows(self):
        from jen.models.migrations import _m037_subnet_notes_badge_color

        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM subnet_notes WHERE subnet_id=4237")
            cur.execute("INSERT INTO subnet_notes (subnet_id, notes) VALUES (4237, 'kept across the migration')")
            db.commit()
            cur.execute(
                "ALTER TABLE subnet_notes DROP COLUMN badge_color"
            )  # the state before 37 (or a crash before the column existed)
            db.commit()
            assert self._column(cur) is None
            _m037_subnet_notes_badge_color(db)
            db.commit()
            assert self._column(cur) is not None
            _m037_subnet_notes_badge_color(db)  # a rerun over the final state
            db.commit()
            cur.execute("SELECT notes, badge_color FROM subnet_notes WHERE subnet_id=4237")
            assert cur.fetchone() == {"notes": "kept across the migration", "badge_color": None}
            cur.execute("DELETE FROM subnet_notes WHERE subnet_id=4237")
            db.commit()

    def test_a_column_of_another_type_is_redeclared_and_its_values_survive(self):
        from jen.models.migrations import _m037_subnet_notes_badge_color

        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM subnet_notes WHERE subnet_id=4238")
            cur.execute("INSERT INTO subnet_notes (subnet_id, badge_color) VALUES (4238, 'green')")
            cur.execute("ALTER TABLE subnet_notes MODIFY COLUMN badge_color VARCHAR(40) NULL")
            db.commit()
            _m037_subnet_notes_badge_color(db)
            db.commit()
            col = self._column(cur)
            assert int(col["CHARACTER_MAXIMUM_LENGTH"]) == 12
            cur.execute("SELECT badge_color FROM subnet_notes WHERE subnet_id=4238")
            assert cur.fetchone()["badge_color"] == "green"
            cur.execute("DELETE FROM subnet_notes WHERE subnet_id=4238")
            db.commit()

    def test_a_row_with_no_tone_renders_blue(self):
        from jen.services import subnet_tones

        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM subnet_notes WHERE subnet_id=4239")
            cur.execute("INSERT INTO subnet_notes (subnet_id, notes) VALUES (4239, 'note only')")
            db.commit()
            assert subnet_tones.tone_for(4239) == "blue"
            cur.execute("DELETE FROM subnet_notes WHERE subnet_id=4239")
            db.commit()


class TestMigration38RevisionsFileSha256:
    """Q219 (v7.0.0-beta.5, BI2 a): `kea_config_revisions.file_sha256 CHAR(64) NULL` - the file the Plan proved, carried by a pending row. One DDL statement with its own guard: added when absent,
    re-declared when it is there with another type, a rerun over the final state changes nothing, and no row is lost whichever way it is interrupted (the state before 38 is the table without the
    column, which is also the state a crash before the version was recorded leaves)."""

    @staticmethod
    def _column(cur):
        cur.execute(
            "SELECT DATA_TYPE, CHARACTER_MAXIMUM_LENGTH, IS_NULLABLE FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'kea_config_revisions' AND COLUMN_NAME = 'file_sha256'"
        )
        return cur.fetchone()

    @staticmethod
    def _row(cur, server_id):
        cur.execute("DELETE FROM kea_config_revisions WHERE server_id=%s", (server_id,))
        cur.execute(
            "INSERT INTO kea_config_revisions (server_id, service, sha256, hash_kind, config, summary, source) "
            "VALUES (%s, 'dhcp4', %s, 'kea', '{}', 'kept across the migration', 'pending')",
            (server_id, "a" * 64),
        )

    def test_registered_and_applied(self):
        from jen.models.migrations import MIGRATIONS

        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[38] == "_m038_revisions_file_sha256" and MIGRATIONS[-1][0] >= 38
        assert 38 in applied_versions()

    def test_the_column_is_a_nullable_char_64(self):
        with jen_db() as db, db.cursor() as cur:
            col = self._column(cur)
        assert (
            col
            and col["DATA_TYPE"] == "char"
            and int(col["CHARACTER_MAXIMUM_LENGTH"]) == 64
            and col["IS_NULLABLE"] == "YES"
        )

    def test_an_interrupted_migration_is_finished_by_a_rerun_and_keeps_the_rows(self):
        from jen.models.migrations import _m038_revisions_file_sha256

        with jen_db() as db, db.cursor() as cur:
            self._row(cur, 4238)
            db.commit()
            cur.execute("ALTER TABLE kea_config_revisions DROP COLUMN file_sha256")  # the state before 38
            db.commit()
            assert self._column(cur) is None
            _m038_revisions_file_sha256(db)
            db.commit()
            assert self._column(cur) is not None
            _m038_revisions_file_sha256(db)  # a rerun over the final state
            db.commit()
            cur.execute("SELECT summary, source, file_sha256 FROM kea_config_revisions WHERE server_id=4238")
            assert cur.fetchone() == {"summary": "kept across the migration", "source": "pending", "file_sha256": None}
            cur.execute("DELETE FROM kea_config_revisions WHERE server_id=4238")
            db.commit()

    def test_a_column_of_another_type_is_redeclared_and_its_values_survive(self):
        from jen.models.migrations import _m038_revisions_file_sha256

        with jen_db() as db, db.cursor() as cur:
            self._row(cur, 4237)
            cur.execute("ALTER TABLE kea_config_revisions MODIFY COLUMN file_sha256 VARCHAR(128) NULL")
            cur.execute("UPDATE kea_config_revisions SET file_sha256=%s WHERE server_id=4237", ("b" * 64,))
            db.commit()
            _m038_revisions_file_sha256(db)
            db.commit()
            col = self._column(cur)
            assert col["DATA_TYPE"] == "char" and int(col["CHARACTER_MAXIMUM_LENGTH"]) == 64
            cur.execute("SELECT file_sha256 FROM kea_config_revisions WHERE server_id=4237")
            assert cur.fetchone()["file_sha256"] == "b" * 64
            cur.execute("DELETE FROM kea_config_revisions WHERE server_id=4237")
            db.commit()

    def test_a_pending_row_carries_the_proved_file_through_the_store(self):
        from jen.services import config_revisions as rev

        rid = rev.record(
            4236, "dhcp4", {"Dhcp4": {}}, "c" * 64, "a change", hash_kind="kea", source="pending", file_sha256="d" * 64
        )
        try:
            assert rid is not None and rev.pending(4236, "dhcp4")["file_sha256"] == "d" * 64
        finally:
            rev.discard_pending(4236, "dhcp4")


class TestMigration39LoginLockouts:
    """Q226 (v7.0.0-beta.12, the beta.11 review's P2 #3): `login_lockouts` - a permanent login lockout is a ROW, ended only by the Security page's clear-lockouts. One DDL statement
    (CREATE TABLE IF NOT EXISTS), so a rerun changes nothing and a run over a database that lost the table rebuilds it; rows of every other table are untouched."""

    @staticmethod
    def _table(cur):
        cur.execute(
            "SELECT COLUMN_NAME, DATA_TYPE, IS_NULLABLE FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'login_lockouts' ORDER BY ORDINAL_POSITION"
        )
        return {r["COLUMN_NAME"]: (r["DATA_TYPE"], r["IS_NULLABLE"]) for r in cur.fetchall()}

    def test_registered_and_applied(self):
        from jen.models.migrations import MIGRATIONS

        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[39] == "_m039_login_lockouts" and MIGRATIONS[-1][0] >= 39
        assert 39 in applied_versions()

    def test_the_table_shape(self):
        with jen_db() as db, db.cursor() as cur:
            cols = self._table(cur)
            cur.execute(
                "SELECT COUNT(*) AS n FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() "
                "AND TABLE_NAME = 'login_lockouts' AND INDEX_NAME = 'uq_lockout' AND NON_UNIQUE = 0"
            )
            unique = cur.fetchone()["n"]
        assert (
            cols["kind"] == ("varchar", "NO")
            and cols["subject"] == ("varchar", "NO")
            and cols["locked_at"] == ("datetime", "NO")
        )
        assert unique == 2, "UNIQUE KEY uq_lockout (kind, subject)"

    def test_a_rerun_changes_nothing_and_a_lost_table_is_rebuilt(self):
        from jen.models.migrations import _m039_login_lockouts

        with jen_db() as db, db.cursor() as cur:
            cur.execute("INSERT IGNORE INTO login_lockouts (kind, subject) VALUES ('ip', '203.0.113.9')")
            db.commit()
            _m039_login_lockouts(db)  # a rerun over the final state
            db.commit()
            cur.execute("SELECT COUNT(*) AS n FROM login_lockouts WHERE subject='203.0.113.9'")
            assert cur.fetchone()["n"] == 1, "the rerun kept the row"
            cur.execute("DELETE FROM login_lockouts WHERE subject='203.0.113.9'")
            cur.execute("DROP TABLE login_lockouts")  # the state before 39
            db.commit()
            assert self._table(cur) == {}
            _m039_login_lockouts(db)
            db.commit()
            assert set(self._table(cur)) == {"id", "kind", "subject", "locked_at"}

    def test_the_same_subject_is_one_row(self):
        with jen_db() as db, db.cursor() as cur:
            cur.execute("INSERT IGNORE INTO login_lockouts (kind, subject) VALUES ('username', '_m39_twice')")
            cur.execute("INSERT IGNORE INTO login_lockouts (kind, subject) VALUES ('username', '_m39_twice')")
            db.commit()
            cur.execute("SELECT COUNT(*) AS n FROM login_lockouts WHERE subject='_m39_twice'")
            n = cur.fetchone()["n"]
            cur.execute("DELETE FROM login_lockouts WHERE subject='_m39_twice'")
            db.commit()
        assert n == 1


class TestMigration40UserNav:
    """Q243 (v7.2.0-beta.1): `user_nav` - a person's own navigation, one row per person, gone with the person. One DDL statement (CREATE TABLE IF NOT EXISTS), so there is no
    point between statements to interrupt it at: a rerun changes nothing and a run over a database that lost the table rebuilds it, foreign key included."""

    @staticmethod
    def _table(cur):
        cur.execute(
            "SELECT COLUMN_NAME, DATA_TYPE, IS_NULLABLE, COLUMN_DEFAULT FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'user_nav' ORDER BY ORDINAL_POSITION"
        )
        return {r["COLUMN_NAME"]: (r["DATA_TYPE"], r["IS_NULLABLE"], r["COLUMN_DEFAULT"]) for r in cur.fetchall()}

    @staticmethod
    def _cascades(cur):
        cur.execute(
            "SELECT DELETE_RULE FROM information_schema.REFERENTIAL_CONSTRAINTS "
            "WHERE CONSTRAINT_SCHEMA = DATABASE() AND TABLE_NAME = 'user_nav' AND CONSTRAINT_NAME = 'fk_user_nav_user' "
            "AND REFERENCED_TABLE_NAME = 'users'"
        )
        row = cur.fetchone()
        return bool(row) and row["DELETE_RULE"] == "CASCADE"

    def test_registered_and_applied(self):
        from jen.models.migrations import MIGRATIONS

        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[40] == "_m040_user_nav" and MIGRATIONS[-1][0] >= 40
        assert 40 in applied_versions()

    def test_the_table_shape(self):
        with jen_db() as db, db.cursor() as cur:
            table = self._table(cur)
            assert set(table) == {"user_id", "top_row", "tabbar", "updated_at"}
            for column in ("top_row", "tabbar"):
                kind, nullable, default = table[column]
                # a VARCHAR with a literal default: MySQL 8 refuses one on TEXT/JSON. MariaDB reports the default quoted, MySQL bare.
                assert kind == "varchar" and nullable == "NO" and default.strip("'") == "[]"
            assert self._cascades(cur), "the row goes with its person"

    def test_a_rerun_changes_nothing_and_a_lost_table_is_rebuilt(self):
        from jen.models.migrations import _m040_user_nav

        with jen_db() as db, db.cursor() as cur:
            cur.execute(
                "INSERT INTO user_nav (user_id, top_row) VALUES (1, '[\"/reports\"]') ON DUPLICATE KEY UPDATE top_row=VALUES(top_row)"
            )
            db.commit()
            _m040_user_nav(db)  # a rerun over the final state
            db.commit()
            cur.execute("SELECT top_row, tabbar FROM user_nav WHERE user_id=1")
            assert cur.fetchone() == {"top_row": '["/reports"]', "tabbar": "[]"}, (
                "the rerun kept the row, and the unnamed list took its default"
            )
            cur.execute("DROP TABLE user_nav")  # the state before 40
            db.commit()
            assert self._table(cur) == {}
            _m040_user_nav(db)
            db.commit()
            assert set(self._table(cur)) == {"user_id", "top_row", "tabbar", "updated_at"}
            assert self._cascades(cur)


class TestMigration41UsersLastLoginAt:
    """Q258: `users.last_login_at DATETIME NULL` - the moment of an account's last completed sign-in. One DDL statement with its own guard: added when absent,
    re-declared when it is there with another type, a rerun over the final state changes nothing, and no account is lost whichever way it is interrupted (the
    state before 41 is the table without the column, which is also the state a crash before the version was recorded leaves)."""

    @staticmethod
    def _column(cur):
        cur.execute(
            "SELECT DATA_TYPE, IS_NULLABLE, COLUMN_DEFAULT FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'users' AND COLUMN_NAME = 'last_login_at'"
        )
        return cur.fetchone()

    @staticmethod
    def _account(cur, name):
        cur.execute("DELETE FROM users WHERE username=%s", (name,))
        cur.execute("INSERT INTO users (username, password, role) VALUES (%s, 'x', 'viewer')", (name,))

    def test_registered_and_applied(self):
        from jen.models.migrations import MIGRATIONS

        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[41] == "_m041_users_last_login_at" and MIGRATIONS[-1][0] >= 41
        assert 41 in applied_versions()

    def test_the_column_is_a_nullable_datetime_with_no_default(self):
        with jen_db() as db, db.cursor() as cur:
            col = self._column(cur)
        assert col and col["DATA_TYPE"] == "datetime" and col["IS_NULLABLE"] == "YES"
        assert col["COLUMN_DEFAULT"] in (None, "NULL"), (
            "MariaDB reports the absent default as the word, MySQL as nothing"
        )

    def test_an_interrupted_migration_is_finished_by_a_rerun_and_keeps_the_accounts(self):
        from jen.models.migrations import _m041_users_last_login_at

        with jen_db() as db, db.cursor() as cur:
            self._account(cur, "_m041_kept")
            db.commit()
            try:
                cur.execute("ALTER TABLE users DROP COLUMN last_login_at")  # the state before 41
                db.commit()
                assert self._column(cur) is None
                _m041_users_last_login_at(db)
                db.commit()
                assert self._column(cur) is not None
                _m041_users_last_login_at(db)  # a rerun over the final state
                db.commit()
                cur.execute("SELECT role, last_login_at FROM users WHERE username='_m041_kept'")
                assert cur.fetchone() == {"role": "viewer", "last_login_at": None}
            finally:
                _m041_users_last_login_at(db)
                cur.execute("DELETE FROM users WHERE username='_m041_kept'")
                db.commit()

    def test_a_column_of_another_type_is_redeclared_and_its_values_survive(self):
        import datetime

        from jen.models.migrations import _m041_users_last_login_at

        with jen_db() as db, db.cursor() as cur:
            self._account(cur, "_m041_typed")
            db.commit()
            try:
                cur.execute("ALTER TABLE users MODIFY COLUMN last_login_at VARCHAR(40) NULL")
                cur.execute("UPDATE users SET last_login_at='2026-11-01 08:09:10' WHERE username='_m041_typed'")
                db.commit()
                _m041_users_last_login_at(db)
                db.commit()
                assert self._column(cur)["DATA_TYPE"] == "datetime"
                cur.execute("SELECT last_login_at FROM users WHERE username='_m041_typed'")
                assert cur.fetchone()["last_login_at"] == datetime.datetime(2026, 11, 1, 8, 9, 10)
            finally:
                _m041_users_last_login_at(db)
                cur.execute("DELETE FROM users WHERE username='_m041_typed'")
                db.commit()

    def test_the_one_writer_fills_it(self):
        from jen.models.user import note_sign_in

        with jen_db() as db, db.cursor() as cur:
            self._account(cur, "_m041_signs_in")
            db.commit()
            cur.execute("SELECT id FROM users WHERE username='_m041_signs_in'")
            uid = cur.fetchone()["id"]
        try:
            note_sign_in(uid)
            with jen_db() as db, db.cursor() as cur:
                cur.execute("SELECT TIMESTAMPDIFF(SECOND, last_login_at, NOW()) AS age FROM users WHERE id=%s", (uid,))
                assert 0 <= cur.fetchone()["age"] <= 120
        finally:
            with jen_db() as db, db.cursor() as cur:
                cur.execute("DELETE FROM users WHERE id=%s", (uid,))
                db.commit()


def _released_res_key(db):
    """(Q277) Migration 44 run over what a test of migration 42 or 43 leaves: the test database is left as the released schema has it."""
    from jen.models.migrations import _m044_reservation_notes_res_key_ipv6

    _m044_reservation_notes_res_key_ipv6(db)


class TestMigration42ReservationNotesResKey:
    """Q267: a reservation's note is held by the reservation's key. Three DDL statements, each with its own guard: `res_key` (the longest key
    there is, ascii and binary), its unique index, and `host_id` made optional. Interrupted between any two, the next start finishes it; a
    rerun over the final state changes nothing; and no note is lost or changed whichever way it goes."""

    @staticmethod
    def _state(cur):
        cur.execute(
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, CHARACTER_SET_NAME, COLLATION_NAME FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'reservation_notes' AND COLUMN_NAME IN ('res_key', 'host_id')"
        )
        columns = {r["COLUMN_NAME"]: r for r in cur.fetchall()}
        cur.execute(
            "SELECT INDEX_NAME, NON_UNIQUE FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() "
            "AND TABLE_NAME = 'reservation_notes' AND COLUMN_NAME = 'res_key'"
        )
        return columns, [(r["INDEX_NAME"], int(r["NON_UNIQUE"])) for r in cur.fetchall()]

    @staticmethod
    def _before(cur):
        """The table as migration 1 made it and every release before 7.3.0-beta.3 had it."""
        cur.execute("DELETE FROM reservation_notes")
        cur.execute("ALTER TABLE reservation_notes DROP INDEX uq_reservation_notes_res_key")
        cur.execute("ALTER TABLE reservation_notes DROP COLUMN res_key")
        cur.execute("ALTER TABLE reservation_notes MODIFY COLUMN host_id INT NOT NULL")
        cur.execute("INSERT INTO reservation_notes (host_id, notes) VALUES (4201, 'kept one'), (4202, 'kept two')")

    @staticmethod
    def _notes(cur):
        cur.execute("SELECT host_id, notes FROM reservation_notes ORDER BY host_id")
        return [(r["host_id"], r["notes"]) for r in cur.fetchall()]

    def test_registered_and_applied(self):
        from jen.models.migrations import MIGRATIONS

        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[42] == "_m042_reservation_notes_res_key" and MIGRATIONS[-1][0] >= 42
        assert 42 in applied_versions()

    def test_the_final_state(self):
        with jen_db() as db, db.cursor() as cur:
            columns, indexes = self._state(cur)
        key = columns["res_key"]
        # migration 43 (Q268) widened it from 278 to 532: Kea stores client identifiers of up to 255 bytes
        # and migration 44 (Q277) to 534: the key of an IPv6 reservation carries its family
        assert (key["COLUMN_TYPE"].lower(), key["IS_NULLABLE"]) == ("varchar(534)", "YES")
        assert (key["CHARACTER_SET_NAME"], key["COLLATION_NAME"]) == ("ascii", "ascii_bin")
        assert columns["host_id"]["IS_NULLABLE"] == "YES"
        assert indexes == [("uq_reservation_notes_res_key", 0)]

    def test_532_is_the_longest_key_there_is(self):
        from jen.services import kea_store

        longest_type = max(kea_store.IDENTIFIER_TYPES, key=len)
        longest = kea_store.reservation_key(4294967295, longest_type, "ab" * 255)
        assert len(longest) == 532
        with jen_db() as db, db.cursor() as cur:
            try:
                cur.execute("INSERT INTO reservation_notes (res_key, notes) VALUES (%s, 'the longest')", (longest,))
                cur.execute("SELECT notes FROM reservation_notes WHERE res_key=%s", (longest,))
                assert cur.fetchone() == {"notes": "the longest"}
                # binary: a key is one spelling, and its capitals are another text
                cur.execute("SELECT COUNT(*) AS cnt FROM reservation_notes WHERE res_key=%s", (longest.upper(),))
                assert cur.fetchone()["cnt"] == 0
            finally:
                cur.execute("DELETE FROM reservation_notes WHERE res_key=%s", (longest,))
                db.commit()

    @pytest.mark.parametrize("statements_done", [0, 1, 2, 3])
    def test_interrupted_after_each_statement_a_rerun_finishes_it_and_keeps_every_note(self, statements_done):
        from jen.models.migrations import (
            RES_KEY_COLUMN,
            _m042_reservation_notes_res_key,
            _m043_reservation_notes_matched_on,
        )

        steps = [
            f"ALTER TABLE reservation_notes ADD COLUMN res_key {RES_KEY_COLUMN}",
            "ALTER TABLE reservation_notes ADD UNIQUE INDEX uq_reservation_notes_res_key (res_key)",
            "ALTER TABLE reservation_notes MODIFY COLUMN host_id INT NULL",
        ]
        with jen_db() as db, db.cursor() as cur:
            try:
                self._before(cur)
                db.commit()
                for statement in steps[:statements_done]:  # the migration, stopped after this many of its statements
                    cur.execute(statement)
                db.commit()
                _m042_reservation_notes_res_key(db)
                db.commit()
                final = self._state(cur)
                assert final[1] == [("uq_reservation_notes_res_key", 0)] and final[0]["host_id"]["IS_NULLABLE"] == "YES"
                assert final[0]["res_key"]["COLUMN_TYPE"].lower() == "varchar(278)"
                _m042_reservation_notes_res_key(db)  # a rerun over the final state
                db.commit()
                assert self._state(cur) == final
                assert self._notes(cur) == [(4201, "kept one"), (4202, "kept two")]
            finally:
                _m042_reservation_notes_res_key(db)
                _m043_reservation_notes_matched_on(db)  # the test database is left as the released schema has it
                _released_res_key(db)  # (Q277) and migration 44 after it
                cur.execute("DELETE FROM reservation_notes")
                db.commit()

    def test_a_column_of_another_type_is_redeclared_and_its_keys_survive(self):
        from jen.models.migrations import _m042_reservation_notes_res_key, _m043_reservation_notes_matched_on

        with jen_db() as db, db.cursor() as cur:
            try:
                cur.execute("DELETE FROM reservation_notes")
                cur.execute(
                    "ALTER TABLE reservation_notes MODIFY COLUMN res_key VARCHAR(160) NULL"
                )  # the width the plan first gave it
                cur.execute(
                    "INSERT INTO reservation_notes (res_key, host_id, notes) VALUES ('1~hw-address~aabbccddeeff', 7, 'n')"
                )
                db.commit()
                _m042_reservation_notes_res_key(db)
                db.commit()
                columns, indexes = self._state(cur)
                assert (
                    columns["res_key"]["COLUMN_TYPE"].lower() == "varchar(278)"
                    and columns["res_key"]["COLLATION_NAME"] == "ascii_bin"
                )
                assert indexes == [("uq_reservation_notes_res_key", 0)]
                cur.execute("SELECT res_key, host_id, notes FROM reservation_notes")
                assert cur.fetchall() == [{"res_key": "1~hw-address~aabbccddeeff", "host_id": 7, "notes": "n"}]
            finally:
                _m042_reservation_notes_res_key(db)
                _m043_reservation_notes_matched_on(db)
                _released_res_key(db)  # (Q277) and migration 44 after it
                cur.execute("DELETE FROM reservation_notes")
                db.commit()


class TestMigration43ReservationNotesMatchedOn:
    """Q268: `matched_on` (the Kea database a note's key was read in, BQ1) and `res_key` widened to 532 for identifiers of up to 255 bytes (BQ3). Two DDL
    statements, each with its own guard: interrupted between them, the next start finishes it; a rerun over the final state changes nothing; no note
    is lost or changed whichever way it goes."""

    STEPS = [
        "ALTER TABLE reservation_notes ADD COLUMN matched_on VARCHAR(190) NULL",
        "ALTER TABLE reservation_notes MODIFY COLUMN res_key VARCHAR(532) CHARACTER SET ascii COLLATE ascii_bin NULL",
    ]

    @staticmethod
    def _state(cur):
        cur.execute(
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, CHARACTER_SET_NAME, COLLATION_NAME FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'reservation_notes' AND COLUMN_NAME IN ('res_key', 'matched_on')"
        )
        columns = {r["COLUMN_NAME"]: r for r in cur.fetchall()}
        cur.execute(
            "SELECT INDEX_NAME, NON_UNIQUE FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() "
            "AND TABLE_NAME = 'reservation_notes' AND COLUMN_NAME = 'res_key'"
        )
        return columns, [(r["INDEX_NAME"], int(r["NON_UNIQUE"])) for r in cur.fetchall()]

    @staticmethod
    def _before(cur):
        """The table as migration 42 left it and 7.3.0-beta.3 had it: no `matched_on`, `res_key` of 278."""
        from jen.models.migrations import RES_KEY_COLUMN

        cur.execute("DELETE FROM reservation_notes")
        cur.execute("ALTER TABLE reservation_notes DROP COLUMN matched_on")
        cur.execute(f"ALTER TABLE reservation_notes MODIFY COLUMN res_key {RES_KEY_COLUMN}")
        cur.execute(
            "INSERT INTO reservation_notes (host_id, res_key, notes) VALUES "
            "(4301, '1~hw-address~aabbcc430001', 'kept one'), (4302, NULL, 'kept two')"
        )

    @staticmethod
    def _notes(cur):
        cur.execute("SELECT host_id, res_key, notes FROM reservation_notes ORDER BY host_id")
        return [(r["host_id"], r["res_key"], r["notes"]) for r in cur.fetchall()]

    def test_registered_and_applied(self):
        from jen.models.migrations import MIGRATIONS

        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[43] == "_m043_reservation_notes_matched_on" and MIGRATIONS[-1][0] >= 43
        assert 43 in applied_versions()

    def test_the_final_state_and_the_longest_key_fits_the_unique_index(self):
        from jen.services import kea_store

        with jen_db() as db, db.cursor() as cur:
            columns, indexes = self._state(cur)
            assert (columns["matched_on"]["COLUMN_TYPE"].lower(), columns["matched_on"]["IS_NULLABLE"]) == (
                "varchar(190)",
                "YES",
            )
            key = columns["res_key"]
            assert (key["COLUMN_TYPE"].lower(), key["CHARACTER_SET_NAME"], key["COLLATION_NAME"]) == (
                "varchar(534)",
                "ascii",
                "ascii_bin",
            )
            assert indexes == [("uq_reservation_notes_res_key", 0)]
            longest = kea_store.reservation_key(4294967295, "circuit-id", "ab" * 255)
            assert len(longest) == 10 + 1 + 10 + 1 + 510
            try:
                cur.execute("INSERT INTO reservation_notes (res_key, notes) VALUES (%s, 'the longest')", (longest,))
                with pytest.raises(Exception, match="Duplicate"):
                    cur.execute("INSERT INTO reservation_notes (res_key, notes) VALUES (%s, 'again')", (longest,))
            finally:
                db.rollback()
                cur.execute("DELETE FROM reservation_notes WHERE res_key=%s", (longest,))
                db.commit()

    @pytest.mark.parametrize("statements_done", [0, 1, 2])
    def test_interrupted_after_each_statement_a_rerun_finishes_it_and_keeps_every_note(self, statements_done):
        from jen.models.migrations import _m043_reservation_notes_matched_on

        with jen_db() as db, db.cursor() as cur:
            try:
                self._before(cur)
                db.commit()
                for statement in self.STEPS[
                    :statements_done
                ]:  # the migration, stopped after this many of its statements
                    cur.execute(statement)
                db.commit()
                _m043_reservation_notes_matched_on(db)
                db.commit()
                final = self._state(cur)
                assert final[0]["matched_on"]["COLUMN_TYPE"].lower() == "varchar(190)"
                assert final[0]["res_key"]["COLUMN_TYPE"].lower() == "varchar(532)"
                assert (final[0]["res_key"]["CHARACTER_SET_NAME"], final[0]["res_key"]["COLLATION_NAME"]) == (
                    "ascii",
                    "ascii_bin",
                )
                assert final[1] == [("uq_reservation_notes_res_key", 0)]
                _m043_reservation_notes_matched_on(db)  # a rerun over the final state
                db.commit()
                assert self._state(cur) == final
                assert self._notes(cur) == [(4301, "1~hw-address~aabbcc430001", "kept one"), (4302, None, "kept two")]
                cur.execute("SELECT COUNT(*) AS cnt FROM reservation_notes WHERE matched_on IS NOT NULL")
                assert cur.fetchone()["cnt"] == 0, (
                    "no row is touched: a note written before the column has no `matched_on`"
                )
            finally:
                _m043_reservation_notes_matched_on(db)
                _released_res_key(db)  # (Q277) and migration 44 after it
                cur.execute("DELETE FROM reservation_notes")
                db.commit()

    def test_a_key_column_of_another_character_set_is_redeclared_and_its_keys_survive(self):
        from jen.models.migrations import _m043_reservation_notes_matched_on

        with jen_db() as db, db.cursor() as cur:
            try:
                cur.execute("DELETE FROM reservation_notes")
                cur.execute(
                    "ALTER TABLE reservation_notes MODIFY COLUMN res_key VARCHAR(532) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci NULL"
                )  # the width is right and the spelling is not binary: BQ19's first half
                cur.execute(
                    "INSERT INTO reservation_notes (host_id, res_key, notes) VALUES (7, '1~hw-address~aabbccddeeff', 'n')"
                )
                db.commit()
                _m043_reservation_notes_matched_on(db)
                db.commit()
                columns, indexes = self._state(cur)
                assert (columns["res_key"]["CHARACTER_SET_NAME"], columns["res_key"]["COLLATION_NAME"]) == (
                    "ascii",
                    "ascii_bin",
                )
                assert indexes == [("uq_reservation_notes_res_key", 0)]
                assert self._notes(cur) == [(7, "1~hw-address~aabbccddeeff", "n")]
            finally:
                _m043_reservation_notes_matched_on(db)
                _released_res_key(db)  # (Q277) and migration 44 after it
                cur.execute("DELETE FROM reservation_notes")
                db.commit()


class TestMigration44ReservationNotesResKeyIpv6:
    """Q277: `res_key` widened to 534 for the key of an IPv6 reservation (`kea_store.reservation_key6`). ONE DDL statement with its own guard:
    interrupted before it or after it, the next start finishes it; a rerun over the final state changes nothing; a rerun of migration 42 or 43
    AFTER it never narrows the column; no note is lost or changed."""

    STEP = "ALTER TABLE reservation_notes MODIFY COLUMN res_key VARCHAR(534) CHARACTER SET ascii COLLATE ascii_bin NULL"

    @staticmethod
    def _state(cur):
        cur.execute(
            "SELECT COLUMN_TYPE, IS_NULLABLE, CHARACTER_SET_NAME, COLLATION_NAME FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'reservation_notes' AND COLUMN_NAME = 'res_key'"
        )
        column = cur.fetchone()
        cur.execute(
            "SELECT INDEX_NAME, NON_UNIQUE FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() "
            "AND TABLE_NAME = 'reservation_notes' AND COLUMN_NAME = 'res_key'"
        )
        return (
            column["COLUMN_TYPE"].lower(),
            column["IS_NULLABLE"],
            column["CHARACTER_SET_NAME"],
            column["COLLATION_NAME"],
            [(r["INDEX_NAME"], int(r["NON_UNIQUE"])) for r in cur.fetchall()],
        )

    FINAL = ("varchar(534)", "YES", "ascii", "ascii_bin", [("uq_reservation_notes_res_key", 0)])

    @staticmethod
    def _before(cur):
        """The table as migration 43 left it and 7.3.2 has it: `res_key` of 532, with a note under the longest IPv4 key."""
        from jen.models.migrations import RES_KEY_COLUMN_WIDE
        from jen.services import kea_store

        cur.execute("DELETE FROM reservation_notes")
        cur.execute(f"ALTER TABLE reservation_notes MODIFY COLUMN res_key {RES_KEY_COLUMN_WIDE}")
        longest = kea_store.reservation_key(4294967295, "circuit-id", "ab" * 255)
        cur.execute(
            "INSERT INTO reservation_notes (host_id, res_key, notes) VALUES (4401, %s, 'kept one'), (4402, NULL, 'kept two'), "
            "(NULL, '1~duid~0003', 'kept three')",
            (longest,),
        )
        return longest

    @staticmethod
    def _notes(cur):
        cur.execute("SELECT host_id, res_key, notes FROM reservation_notes ORDER BY notes")
        return [(r["host_id"], r["res_key"], r["notes"]) for r in cur.fetchall()]

    def test_registered_and_applied(self):
        from jen.models.migrations import MIGRATIONS

        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[44] == "_m044_reservation_notes_res_key_ipv6" and MIGRATIONS[-1][0] >= 44
        assert 44 in applied_versions()

    def test_the_final_state_and_the_longest_ipv6_key_fits_the_unique_index(self):
        from jen.services import kea_store

        longest = kea_store.reservation_key6(4294967295, "circuit-id", "ab" * 255)
        assert len(longest) == 2 + 10 + 1 + 10 + 1 + 510 == 534
        with jen_db() as db, db.cursor() as cur:
            assert self._state(cur) == self.FINAL
            try:
                cur.execute("INSERT INTO reservation_notes (res_key, notes) VALUES (%s, 'the longest')", (longest,))
                cur.execute("SELECT notes FROM reservation_notes WHERE res_key=%s", (longest,))
                assert cur.fetchone() == {"notes": "the longest"}
                with pytest.raises(Exception, match="Duplicate"):
                    cur.execute("INSERT INTO reservation_notes (res_key, notes) VALUES (%s, 'again')", (longest,))
            finally:
                db.rollback()
                cur.execute("DELETE FROM reservation_notes WHERE res_key=%s", (longest,))
                db.commit()

    @pytest.mark.parametrize("statements_done", [0, 1])
    def test_interrupted_before_or_after_its_statement_a_rerun_finishes_it_and_keeps_every_note(self, statements_done):
        from jen.models.migrations import _m044_reservation_notes_res_key_ipv6

        with jen_db() as db, db.cursor() as cur:
            try:
                longest = self._before(cur)
                db.commit()
                if (
                    statements_done
                ):  # the migration, stopped after its one statement and before its version was recorded
                    cur.execute(self.STEP)
                db.commit()
                _m044_reservation_notes_res_key_ipv6(db)
                db.commit()
                assert self._state(cur) == self.FINAL
                _m044_reservation_notes_res_key_ipv6(db)  # a rerun over the final state
                db.commit()
                assert self._state(cur) == self.FINAL
                assert self._notes(cur) == [
                    (4401, longest, "kept one"),
                    (None, "1~duid~0003", "kept three"),
                    (4402, None, "kept two"),
                ]
            finally:
                _m044_reservation_notes_res_key_ipv6(db)
                cur.execute("DELETE FROM reservation_notes")
                db.commit()

    def test_a_rerun_of_42_or_43_after_it_never_narrows_the_column(self):
        from jen.models.migrations import _m042_reservation_notes_res_key, _m043_reservation_notes_matched_on
        from jen.services import kea_store

        longest = kea_store.reservation_key6(4294967295, "circuit-id", "ab" * 255)
        with jen_db() as db, db.cursor() as cur:
            try:
                cur.execute("DELETE FROM reservation_notes")
                cur.execute("INSERT INTO reservation_notes (res_key, notes) VALUES (%s, 'an IPv6 note')", (longest,))
                db.commit()
                _m042_reservation_notes_res_key(db)
                _m043_reservation_notes_matched_on(db)
                db.commit()
                assert self._state(cur) == self.FINAL
                assert self._notes(cur) == [(None, longest, "an IPv6 note")]
            finally:
                cur.execute("DELETE FROM reservation_notes")
                db.commit()

    def test_a_column_of_another_character_set_is_redeclared_and_its_keys_survive(self):
        from jen.models.migrations import _m044_reservation_notes_res_key_ipv6

        with jen_db() as db, db.cursor() as cur:
            try:
                cur.execute("DELETE FROM reservation_notes")
                cur.execute(
                    "ALTER TABLE reservation_notes MODIFY COLUMN res_key VARCHAR(534) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci NULL"
                )
                cur.execute("INSERT INTO reservation_notes (res_key, notes) VALUES ('6~1~duid~0003', 'n')")
                db.commit()
                _m044_reservation_notes_res_key_ipv6(db)
                db.commit()
                assert self._state(cur) == self.FINAL
                assert self._notes(cur) == [(None, "6~1~duid~0003", "n")]
            finally:
                _m044_reservation_notes_res_key_ipv6(db)
                cur.execute("DELETE FROM reservation_notes")
                db.commit()


class TestMigration45Ipv6PoolsAndDeviceDuids:
    """Q278: four nullable pool columns on `lease6_history` and the `device_duids` table. FIVE DDL statements, each with its own guard:
    stopped after any of them, the next start finishes it; a rerun over the final state changes nothing; no history row is touched."""

    @staticmethod
    def _steps():
        from jen.models.migrations import DEVICE_DUIDS_TABLE, LEASE6_POOL_COLUMNS

        return [f"ALTER TABLE lease6_history ADD COLUMN {name} {decl}" for name, decl in LEASE6_POOL_COLUMNS] + [
            DEVICE_DUIDS_TABLE
        ]

    @staticmethod
    def _state(cur):
        cur.execute(
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() "
            "AND TABLE_NAME = 'lease6_history' AND COLUMN_NAME IN ('pool_na', 'pool_pd', 'used_na', 'used_pd')"
        )
        # MySQL 8 prints `bigint unsigned`, MariaDB `bigint(20) unsigned`: the display width is not part of the type
        history = {
            r["COLUMN_NAME"]: (re.sub(r"\(\d+\)", "", r["COLUMN_TYPE"].lower()), r["IS_NULLABLE"])
            for r in cur.fetchall()
        }
        cur.execute(
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_KEY, CHARACTER_SET_NAME FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'device_duids' ORDER BY ORDINAL_POSITION"
        )
        table = [
            (r["COLUMN_NAME"], r["COLUMN_TYPE"].lower(), r["IS_NULLABLE"], r["COLUMN_KEY"], r["CHARACTER_SET_NAME"])
            for r in cur.fetchall()
        ]
        return history, table

    FINAL = (
        {
            "pool_na": ("bigint unsigned", "YES"),
            "pool_pd": ("bigint unsigned", "YES"),
            "used_na": ("int unsigned", "YES"),
            "used_pd": ("int unsigned", "YES"),
        },
        [
            ("duid", "varchar(260)", "NO", "PRI", "ascii"),
            ("mac", "varchar(17)", "NO", "MUL", "ascii"),
            ("source", "varchar(16)", "NO", "", "ascii"),
            ("first_seen", "timestamp", "NO", "", None),
            ("last_seen", "timestamp", "NO", "", None),
        ],
    )

    @staticmethod
    def _before(cur):
        """The schema as 7.4.0-beta.1 has it: no pool column, no table; and two history rows that must come through."""
        cur.execute("DROP TABLE IF EXISTS device_duids")
        for name in ("pool_na", "pool_pd", "used_na", "used_pd"):
            cur.execute(
                "SELECT COUNT(*) AS n FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() "
                "AND TABLE_NAME = 'lease6_history' AND COLUMN_NAME = %s",
                (name,),
            )
            if cur.fetchone()["n"]:
                cur.execute(f"ALTER TABLE lease6_history DROP COLUMN {name}")
        cur.execute("DELETE FROM lease6_history WHERE subnet_id IN (4501, 4502)")
        cur.execute(
            "INSERT INTO lease6_history (subnet_id, active_na, active_ta, active_pd, reserved_na, reserved_pd) "
            "VALUES (4501, 7, 0, 2, 3, NULL), (4502, 0, 0, 0, NULL, NULL)"
        )

    @staticmethod
    def _rows(cur):
        cur.execute(
            "SELECT subnet_id, active_na, active_pd, reserved_na, reserved_pd, pool_na, pool_pd, used_na, used_pd "
            "FROM lease6_history WHERE subnet_id IN (4501, 4502) ORDER BY subnet_id"
        )
        return [tuple(r.values()) for r in cur.fetchall()]

    def test_registered_and_applied(self):
        from jen.models.migrations import MIGRATIONS

        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[45] == "_m045_ipv6_pools_and_device_duids" and MIGRATIONS[-1][0] >= 45
        assert 45 in applied_versions()

    def test_the_final_state_holds_the_longest_duid_and_a_pool_of_two_to_the_twentieth(self):
        with jen_db() as db, db.cursor() as cur:
            assert self._state(cur) == self.FINAL
            longest = "ab" * 130
            try:
                cur.execute("INSERT INTO device_duids (duid, mac) VALUES (%s, 'aa:bb:cc:00:00:01')", (longest,))
                cur.execute("SELECT mac, source FROM device_duids WHERE duid=%s", (longest,))
                assert cur.fetchone() == {"mac": "aa:bb:cc:00:00:01", "source": "captured"}
                with pytest.raises(Exception, match="Duplicate"):
                    cur.execute("INSERT INTO device_duids (duid, mac) VALUES (%s, 'aa:bb:cc:00:00:02')", (longest,))
                cur.execute(
                    "INSERT INTO lease6_history (subnet_id, pool_na, pool_pd, used_na, used_pd) VALUES (4503, 1048576, 256, 5, 1)"
                )
                cur.execute("SELECT pool_na, pool_pd, used_na, used_pd FROM lease6_history WHERE subnet_id=4503")
                assert tuple(cur.fetchone().values()) == (1048576, 256, 5, 1)
            finally:
                db.rollback()
                cur.execute("DELETE FROM device_duids WHERE duid=%s", (longest,))
                cur.execute("DELETE FROM lease6_history WHERE subnet_id=4503")
                db.commit()

    @pytest.mark.parametrize("statements_done", [0, 1, 2, 3, 4, 5])
    def test_stopped_after_any_statement_a_rerun_finishes_it_and_keeps_every_row(self, statements_done):
        from jen.models.migrations import _m045_ipv6_pools_and_device_duids

        with jen_db() as db, db.cursor() as cur:
            try:
                self._before(cur)
                db.commit()
                for step in self._steps()[:statements_done]:  # the migration, stopped before its version was recorded
                    cur.execute(step)
                db.commit()
                _m045_ipv6_pools_and_device_duids(db)
                db.commit()
                assert self._state(cur) == self.FINAL
                _m045_ipv6_pools_and_device_duids(db)  # a rerun over the final state
                db.commit()
                assert self._state(cur) == self.FINAL
                assert self._rows(cur) == [
                    (4501, 7, 2, 3, None, None, None, None, None),
                    (4502, 0, 0, None, None, None, None, None, None),
                ]
            finally:
                _m045_ipv6_pools_and_device_duids(db)
                cur.execute("DELETE FROM lease6_history WHERE subnet_id IN (4501, 4502)")
                db.commit()

    def test_a_link_that_exists_is_kept_by_a_rerun(self):
        from jen.models.migrations import _m045_ipv6_pools_and_device_duids

        with jen_db() as db, db.cursor() as cur:
            try:
                cur.execute(
                    "INSERT INTO device_duids (duid, mac, source) VALUES ('00030001aabbcc000045', 'aa:bb:cc:00:00:45', 'manual')"
                )
                db.commit()
                _m045_ipv6_pools_and_device_duids(db)
                db.commit()
                cur.execute("SELECT mac, source FROM device_duids WHERE duid='00030001aabbcc000045'")
                assert cur.fetchone() == {"mac": "aa:bb:cc:00:00:45", "source": "manual"}
            finally:
                cur.execute("DELETE FROM device_duids WHERE duid='00030001aabbcc000045'")
                db.commit()


class TestMigration46Subnet6Access:
    """(Q280) `users.subnet6_access` and `api_keys.subnet6_access`, JSON NULL: the IPv6 subnets an account or a key is given by their own id. TWO DDL statements,
    each with its own guard: a run that stops between them is finished by the next one, a rerun over the final state changes nothing, and no row is touched
    (NULL is none, so every account and key reads as it did)."""

    TABLES = ("users", "api_keys")

    @staticmethod
    def _column(cur, table):
        cur.execute(
            "SELECT DATA_TYPE, IS_NULLABLE, COLUMN_DEFAULT FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s AND COLUMN_NAME = 'subnet6_access'",
            (table,),
        )
        return cur.fetchone()

    def test_registered_and_applied(self):
        from jen.models.migrations import MIGRATIONS

        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[46] == "_m046_subnet6_access" and MIGRATIONS[-1][0] >= 46
        assert 46 in applied_versions()

    @pytest.mark.parametrize("table", TABLES)
    def test_the_column_is_a_nullable_json_with_no_default(self, table):
        with jen_db() as db, db.cursor() as cur:
            col = self._column(cur, table)
        assert col and col["DATA_TYPE"] in ("json", "longtext") and col["IS_NULLABLE"] == "YES"
        assert col["COLUMN_DEFAULT"] in (None, "NULL")

    def test_a_run_that_stops_between_its_two_statements_is_finished_by_a_rerun(self):
        from jen.models.migrations import _m046_subnet6_access

        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM users WHERE username='_m046_kept'")
            cur.execute("INSERT INTO users (username, password, role) VALUES ('_m046_kept', 'x', 'viewer')")
            db.commit()
            try:
                # the state after the first statement and before the second: users has the column, api_keys has not
                cur.execute("ALTER TABLE api_keys DROP COLUMN subnet6_access")
                db.commit()
                assert self._column(cur, "users") is not None and self._column(cur, "api_keys") is None
                _m046_subnet6_access(db)
                db.commit()
                assert self._column(cur, "api_keys") is not None
                # and the state before either: neither table has it
                cur.execute("ALTER TABLE users DROP COLUMN subnet6_access")
                cur.execute("ALTER TABLE api_keys DROP COLUMN subnet6_access")
                db.commit()
                assert self._column(cur, "users") is None and self._column(cur, "api_keys") is None
                _m046_subnet6_access(db)
                db.commit()
                _m046_subnet6_access(db)  # a rerun over the final state
                db.commit()
                assert self._column(cur, "users") is not None and self._column(cur, "api_keys") is not None
                cur.execute("SELECT role, subnet6_access FROM users WHERE username='_m046_kept'")
                assert cur.fetchone() == {"role": "viewer", "subnet6_access": None}
            finally:
                _m046_subnet6_access(db)
                cur.execute("DELETE FROM users WHERE username='_m046_kept'")
                db.commit()

    def test_a_list_that_is_stored_survives_a_rerun(self):
        from jen.models.migrations import _m046_subnet6_access

        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM users WHERE username='_m046_list'")
            cur.execute(
                "INSERT INTO users (username, password, role, subnet6_access) VALUES ('_m046_list', 'x', 'viewer', '[5, 7]')"
            )
            db.commit()
            try:
                _m046_subnet6_access(db)
                db.commit()
                cur.execute("SELECT subnet6_access FROM users WHERE username='_m046_list'")
                import json

                assert json.loads(cur.fetchone()["subnet6_access"]) == [5, 7]
            finally:
                cur.execute("DELETE FROM users WHERE username='_m046_list'")
                db.commit()


class TestMigration47ClientProblemsIpv6:
    """(Q283, D18) `client_problems` holds DHCPv6 clients: `ip` VARCHAR(45), `duid` (NULL for a DHCPv4 row) and its NOT NULL key twin `duid_key`, both ASCII, and the
    unique key `uq_client_problem_duid` (server_id, generation, kind, mac, duid_key, ip, scope_key) in place of `uq_client_problem_gen`. SIX DDL statements, each with
    its own guard: stopped after any of them, the next start finishes it; a rerun over the final state changes nothing; no row is touched, by this migration or by a
    rerun of 33 or 36 over its final state."""

    KEY = ["server_id", "generation", "kind", "mac", "duid_key", "ip", "scope_key"]
    GEN_KEY = ["server_id", "generation", "kind", "mac", "ip", "scope_key"]
    LONGEST = "ab" * 130  # a DUID is at most 130 octets (RFC 8415)
    OTHER_LONGEST = (
        "ab" * 129 + "ac"
    )  # the same but for its last octet: a key that held a prefix of the column would call them one

    #: the statements of the migration, in its order, as a run that stops after the n-th has executed them
    STEPS = (
        "ALTER TABLE client_problems MODIFY COLUMN ip VARCHAR(45) NOT NULL DEFAULT ''",
        "ALTER TABLE client_problems ADD COLUMN duid VARCHAR(260) CHARACTER SET ascii COLLATE ascii_bin NULL AFTER mac",
        "ALTER TABLE client_problems ADD COLUMN duid_key VARCHAR(260) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '' AFTER duid",
        "ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem_duid (server_id, generation, kind, mac, duid_key, ip, scope_key)",
        "ALTER TABLE client_problems DROP INDEX uq_client_problem_gen",
    )

    @pytest.fixture(autouse=True)
    def _head_before_and_after(self):
        from jen.models.migrations import _m047_client_problems_ipv6

        def head():
            with jen_db() as db, db.cursor() as cur:
                cur.execute("DELETE FROM client_problems WHERE server_id=96")
                db.commit()
                _m047_client_problems_ipv6(db)
                db.commit()

        head()
        yield
        head()

    @staticmethod
    def _key(cur, name):
        cur.execute(
            "SELECT COLUMN_NAME, SUB_PART, NON_UNIQUE, INDEX_TYPE FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() "
            "AND TABLE_NAME = 'client_problems' AND INDEX_NAME = %s ORDER BY SEQ_IN_INDEX",
            (name,),
        )
        return cur.fetchall()

    def _names(self, cur, name):
        return [r["COLUMN_NAME"] for r in self._key(cur, name)]

    @staticmethod
    def _columns(cur):
        cur.execute(
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT, CHARACTER_SET_NAME, COLLATION_NAME FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'client_problems' AND COLUMN_NAME IN ('ip', 'duid', 'duid_key')"
        )
        return {r["COLUMN_NAME"]: r for r in cur.fetchall()}

    @staticmethod
    def _insert(cur, mac="", duid=None, ip="", scope=-1, kind="refused", generation=0):
        cur.execute(
            "INSERT INTO client_problems (server_id, generation, kind, mac, duid, duid_key, ip, subnet_id, scope_key, first_seen, last_seen) "
            "VALUES (96, %s, %s, %s, %s, COALESCE(%s, ''), %s, NULL, %s, NOW(), NOW())",
            (generation, kind, mac, duid, duid, ip, scope),
        )

    def _to_the_world_before(self, cur):
        """Migration 46's end state: `ip` 15 wide, no DUID column, the six-column key."""
        from jen.models.migrations import _column_missing, _index_exists

        cur.execute("DELETE FROM client_problems")  # rows of two DUIDs are one key to the six-column key
        if not _index_exists(cur, "client_problems", "uq_client_problem_gen"):
            cur.execute(
                "ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem_gen (server_id, generation, kind, mac, ip, scope_key)"
            )
        if _index_exists(cur, "client_problems", "uq_client_problem_duid"):
            cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem_duid")
        for column in ("duid_key", "duid"):
            if not _column_missing(cur, "client_problems", column):
                cur.execute(f"ALTER TABLE client_problems DROP COLUMN {column}")
        cur.execute("ALTER TABLE client_problems MODIFY COLUMN ip VARCHAR(15) NOT NULL DEFAULT ''")

    def test_registered_and_applied(self):
        by_version = {v: fn.__name__ for v, _d, fn in MIGRATIONS}
        assert by_version[47] == "_m047_client_problems_ipv6" and by_version[46] == "_m046_subnet6_access"
        assert MIGRATIONS[-1][0] >= 47 and 47 in applied_versions()

    def test_the_columns(self):
        with jen_db() as db, db.cursor() as cur:
            cols = self._columns(cur)
        assert cols["ip"]["COLUMN_TYPE"].lower() == "varchar(45)" and cols["ip"]["IS_NULLABLE"] == "NO"
        assert cols["duid"]["COLUMN_TYPE"].lower() == "varchar(260)" and cols["duid"]["IS_NULLABLE"] == "YES"
        assert cols["duid_key"]["COLUMN_TYPE"].lower() == "varchar(260)" and cols["duid_key"]["IS_NULLABLE"] == "NO"
        assert str(cols["duid_key"]["COLUMN_DEFAULT"]).strip("'") == ""
        for name in ("duid", "duid_key"):
            # ASCII is what keeps the key under the 767 bytes a COMPACT or REDUNDANT table allows a column (measured: pass/q283/p/keylen.py)
            assert (cols[name]["CHARACTER_SET_NAME"], cols[name]["COLLATION_NAME"]) == ("ascii", "ascii_bin"), name

    def test_the_key_is_the_seven_columns_whole_and_the_old_keys_are_gone(self):
        with jen_db() as db, db.cursor() as cur:
            key = self._key(cur, "uq_client_problem_duid")
            assert [r["COLUMN_NAME"] for r in key] == self.KEY
            assert all(int(r["NON_UNIQUE"]) == 0 for r in key)
            assert all(r["SUB_PART"] is None for r in key), "no column is in the key by a prefix"
            assert {r["INDEX_TYPE"] for r in key} == {"BTREE"}, (
                "an index of the columns themselves: MariaDB makes a unique key that is too long a HASH one without saying so"
            )
            assert self._names(cur, "uq_client_problem_gen") == [] and self._names(cur, "uq_client_problem") == []

    def test_one_row_per_client_of_either_family(self):
        import pymysql

        with jen_db() as db, db.cursor() as cur:
            # two DHCPv6 clients of one kind with no address and no subnet: under the six-column key they were ONE row
            self._insert(cur, duid=self.LONGEST)
            self._insert(cur, duid=self.OTHER_LONGEST)
            self._insert(cur, duid="")  # a row about an address alone, with no address: its own
            self._insert(cur, mac="aa:bb:cc:dd:ee:47", kind="nak")
            self._insert(cur, duid=self.LONGEST, ip="2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128")  # 43 characters
            self._insert(cur, duid=self.LONGEST, generation=1)
            db.commit()
            cur.execute("SELECT COUNT(*) AS n FROM client_problems WHERE server_id=96")
            assert cur.fetchone()["n"] == 6
            for again in (
                {"duid": self.LONGEST},
                {"duid": self.OTHER_LONGEST},
                {"duid": ""},
                {"mac": "aa:bb:cc:dd:ee:47", "kind": "nak"},
            ):
                with pytest.raises(pymysql.err.IntegrityError):
                    self._insert(cur, **again)
                db.rollback()
            cur.execute("SELECT duid, ip FROM client_problems WHERE server_id=96 AND ip <> ''")
            assert cur.fetchone() == {"duid": self.LONGEST, "ip": "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128"}

    def test_a_row_from_before_is_a_dhcp4_row_and_is_not_touched(self):
        from jen.models.migrations import _m047_client_problems_ipv6

        with jen_db() as db, db.cursor() as cur:
            self._to_the_world_before(cur)
            cur.execute(
                "INSERT INTO client_problems (server_id, generation, kind, mac, ip, subnet_id, scope_key, first_seen, last_seen, `count`, detail) "
                "VALUES (96, 3, 'nak', 'aa:bb:cc:dd:ee:47', '10.45.0.9', 2, 2, '2026-12-01 00:00:00', '2026-12-02 00:00:00', 7, 'kept')"
            )
            db.commit()
            _m047_client_problems_ipv6(db)
            db.commit()
            cur.execute(
                "SELECT generation, kind, mac, duid, duid_key, ip, subnet_id, scope_key, `count`, detail FROM client_problems WHERE server_id=96"
            )
            assert cur.fetchall() == [
                {
                    "generation": 3,
                    "kind": "nak",
                    "mac": "aa:bb:cc:dd:ee:47",
                    "duid": None,
                    "duid_key": "",
                    "ip": "10.45.0.9",
                    "subnet_id": 2,
                    "scope_key": 2,
                    "count": 7,
                    "detail": "kept",
                }
            ]

    @pytest.mark.parametrize("done", range(len(STEPS) + 1))
    def test_a_run_that_stops_after_any_statement_is_finished_by_the_next(self, done):
        from jen.models.migrations import _m047_client_problems_ipv6

        with jen_db() as db, db.cursor() as cur:
            self._to_the_world_before(cur)
            cur.execute(
                "INSERT INTO client_problems (server_id, kind, mac, ip, subnet_id, scope_key, first_seen, last_seen) "
                "VALUES (96, 'nak', 'aa:bb:cc:dd:ee:47', '', 1, 1, NOW(), NOW())"
            )
            db.commit()
            for statement in self.STEPS[:done]:
                cur.execute(statement)
            db.commit()
            if 0 < done < len(self.STEPS):
                # at no point is the table without a unique key
                assert self._names(cur, "uq_client_problem_gen") == self.GEN_KEY
            _m047_client_problems_ipv6(db)
            db.commit()
            assert self._names(cur, "uq_client_problem_duid") == self.KEY
            assert self._names(cur, "uq_client_problem_gen") == []
            cols = self._columns(cur)
            assert cols["ip"]["COLUMN_TYPE"].lower() == "varchar(45)" and set(cols) == {"ip", "duid", "duid_key"}
            cur.execute("SELECT mac, duid, duid_key FROM client_problems WHERE server_id=96")
            assert cur.fetchall() == [{"mac": "aa:bb:cc:dd:ee:47", "duid": None, "duid_key": ""}]

    def test_a_key_of_its_name_with_the_wrong_columns_is_replaced(self):
        from jen.models.migrations import _m047_client_problems_ipv6

        with jen_db() as db, db.cursor() as cur:
            cur.execute(
                "ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem_gen (server_id, generation, kind, mac, ip, scope_key)"
            )
            cur.execute("ALTER TABLE client_problems DROP INDEX uq_client_problem_duid")
            cur.execute(
                "ALTER TABLE client_problems ADD UNIQUE KEY uq_client_problem_duid (server_id, generation, kind, mac, ip, scope_key)"
            )
            db.commit()
            _m047_client_problems_ipv6(db)
            db.commit()
            assert self._names(cur, "uq_client_problem_duid") == self.KEY
            assert self._names(cur, "uq_client_problem_gen") == []

    def test_a_rerun_changes_nothing(self):
        from jen.models.migrations import _m047_client_problems_ipv6

        with jen_db() as db, db.cursor() as cur:
            self._insert(cur, duid=self.LONGEST)
            self._insert(cur, mac="aa:bb:cc:dd:ee:47", kind="nak")
            db.commit()
            before = (self._columns(cur), self._key(cur, "uq_client_problem_duid"))
            _m047_client_problems_ipv6(db)
            _m047_client_problems_ipv6(db)
            db.commit()
            assert (self._columns(cur), self._key(cur, "uq_client_problem_duid")) == before
            cur.execute("SELECT COUNT(*) AS n FROM client_problems WHERE server_id=96")
            assert cur.fetchone()["n"] == 2

    def test_a_rerun_of_33_or_36_over_it_brings_no_older_key_back_and_deletes_no_row(self):
        """Migration 33 DELETES every row when it does not find its key, and 36 adds the six-column key when it does not find it: both read 47's key as the
        finished state (their guards, tightened in Q283 as Q178 tightened 33's for 36)."""
        from jen.models.migrations import (
            _client_problems_scope_state,
            _m033_client_problems_scope_key,
            _m036_client_problems_generation,
        )

        with jen_db() as db, db.cursor() as cur:
            self._insert(cur, duid=self.LONGEST)
            self._insert(cur, duid=self.OTHER_LONGEST)
            cur.execute("REPLACE INTO settings (setting_key, setting_value) VALUES ('client_problems_wm:96', 'kept')")
            db.commit()
            try:
                assert _client_problems_scope_state(cur) == (True, True)
                _m033_client_problems_scope_key(db)
                _m036_client_problems_generation(db)
                db.commit()
                assert self._names(cur, "uq_client_problem_duid") == self.KEY
                assert self._names(cur, "uq_client_problem_gen") == [] and self._names(cur, "uq_client_problem") == []
                cur.execute("SELECT COUNT(*) AS n FROM client_problems WHERE server_id=96")
                assert cur.fetchone()["n"] == 2
                cur.execute("SELECT setting_value FROM settings WHERE setting_key='client_problems_wm:96'")
                assert cur.fetchone() == {"setting_value": "kept"}
            finally:
                cur.execute("DELETE FROM settings WHERE setting_key='client_problems_wm:96'")
                db.commit()

    def test_the_new_key_is_added_before_the_old_one_is_dropped(self):
        import inspect

        from jen.models import migrations

        src = inspect.getsource(migrations._m047_client_problems_ipv6)
        assert src.index("ADD UNIQUE KEY uq_client_problem_duid") < src.index("DROP INDEX uq_client_problem_gen")

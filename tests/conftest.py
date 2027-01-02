"""
tests/conftest.py
─────────────────
Pytest fixtures shared across all test modules.
"""

import configparser
import os
import sys
import threading
import traceback
from datetime import datetime, timezone

import pymysql
import pymysql.cursors
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from jen.models.db import SESSION_INIT  # (the path above first)


# ── Test DB config ────────────────────────────────────────────────────────────
# (Q288) Every connection made from TEST_DB (the `db` fixture, the seeds, the e2e helpers) runs as Jen's own do (`jen.models.db.SESSION_INIT`): in UTC, so a
# seeded time and Jen's reading of it are one clock on a database server in any zone, and without `innodb_snapshot_isolation`, so that a fixture that read and
# then cleans up is not refused with error 1020 on MariaDB 11.6 and later.
def _get_test_db_config():
    cfg = configparser.ConfigParser()
    cfg_path = os.environ.get("JEN_CONFIG", "/etc/jen/jen.config")
    if os.path.exists(cfg_path):
        cfg.read(cfg_path)
        return {
            "host": cfg.get("jen_db", "host"),
            "user": cfg.get("jen_db", "user"),
            "password": cfg.get("jen_db", "password"),
            "database": "jen_test",
            "init_command": SESSION_INIT,
        }
    return {
        "host": os.environ.get("JEN_DB_HOST", "localhost"),
        "user": os.environ.get("JEN_DB_USER", "jen"),
        "password": os.environ.get("JEN_DB_PASS", ""),
        "database": "jen_test",
        "init_command": SESSION_INIT,
    }


TEST_DB = _get_test_db_config()


# ── The Kea-side schema for the test DB ─────────────────────────────────────────
# jen_test serves as both kea_db and jen_db in tests (see below), but Jen's own init_jen_db() only creates
# Jen's tables — in production the Kea-side tables come from Kea's own schema installer (`kea-admin
# db-init`), never from Jen.
#
# v5.67.0-beta.13 (Q127) — these tables used to be trimmed to the columns Jen's queries touch: no unique key
# beyond the primary key, no foreign key, no lookup table. That is why nothing in this suite could ever see
# what Kea's real schema does to an import or a migration. The reservation tables below are now Kea's own
# definitions — copied from `SHOW CREATE TABLE` against the database `kea-admin db-init mysql` creates for
# Kea 3.2.0 (schema_version 35.0; 3.0.3 is 30.0 and has the same reservation tables), as recorded by
# tests/kea_compat/test_db_moves.py::test_schema_facts_and_the_scope_kea_gives_a_hosts_options in
# kea-compat.yml run 37078598469 (artifact kea-compat-3.2.0/schema-3.2.0.json) — with three honest
# departures, each commented where it is:
#   * no collation clause (MariaDB's utf8mb4_uca1400_ai_ci does not exist on the MySQL 8 leg);
#   * no foreign key into the config-backend tables (dhcp4_client_class, dhcp4_pool, dhcp4_shared_network,
#     dhcp4_subnet): this suite does not create those tables, and no reservation test touches them;
#   (v5.67.0-beta.16, Q130: a FOURTH departure was removed — ipv6_reservations.address and lease6.address are
#   BINARY(16) here, as in every real 3.x, so a test that seeds an IPv6 address seeds sixteen bytes
#   (`ipaddress.IPv6Address(x).packed`, or INET6_ATON in SQL) and Jen's readers have to convert them, exactly as
#   they do against Kea. lease6.duid is VARBINARY(130) like the real one.)
# What matters for Q127 is all here: the UNIQUE keys on hosts, the options and IPv6 reservations' foreign keys
# to hosts (Kea declares BOTH an ON DELETE CASCADE and a legacy NO ACTION constraint on the options), the
# lookup tables with their rows, `schema_version`, and `client_classes longtext NOT NULL` — which has no
# default, so an INSERT that omits it is an ERROR in strict mode (it was a silent implicit default before
# Q127 made import errors real).
# tests/test_kea_test_schema.py keeps tests/system/compose/mariadb-init.sql, which defines the same tables
# for the system stack, from drifting away from this list.
_KEA_SCHEMA_TABLES = [
    """CREATE TABLE IF NOT EXISTS host_identifier_type (
        type TINYINT NOT NULL,
        name VARCHAR(32) DEFAULT NULL,
        PRIMARY KEY (type)
    ) ENGINE=InnoDB""",
    "INSERT IGNORE INTO host_identifier_type VALUES (0, 'hw-address'), (1, 'duid'), (2, 'circuit-id'), "
    "(3, 'client-id'), (4, 'flex-id')",
    """CREATE TABLE IF NOT EXISTS dhcp_option_scope (
        scope_id TINYINT UNSIGNED NOT NULL,
        scope_name VARCHAR(32) DEFAULT NULL,
        PRIMARY KEY (scope_id)
    ) ENGINE=InnoDB""",
    "INSERT IGNORE INTO dhcp_option_scope VALUES (0, 'global'), (1, 'subnet'), (2, 'client-class'), (3, 'host'), "
    "(4, 'shared-network'), (5, 'pool'), (6, 'pd-pool')",
    """CREATE TABLE IF NOT EXISTS schema_version (
        version INT NOT NULL,
        minor INT DEFAULT NULL,
        PRIMARY KEY (version)
    ) ENGINE=InnoDB""",
    "INSERT IGNORE INTO schema_version VALUES (35, 0)",
    """CREATE TABLE IF NOT EXISTS lease4 (
        address INT UNSIGNED PRIMARY KEY NOT NULL,
        hwaddr VARBINARY(20),
        client_id VARBINARY(255),
        valid_lifetime INT UNSIGNED,
        expire TIMESTAMP NULL,
        subnet_id INT UNSIGNED,
        fqdn_fwd TINYINT(1) DEFAULT 0,
        fqdn_rev TINYINT(1) DEFAULT 0,
        hostname VARCHAR(255),
        state INT UNSIGNED DEFAULT 0,
        user_context TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS hosts (
        host_id INT UNSIGNED NOT NULL AUTO_INCREMENT,
        dhcp_identifier VARBINARY(255) NOT NULL,
        dhcp_identifier_type TINYINT NOT NULL,
        dhcp4_subnet_id INT UNSIGNED DEFAULT NULL,
        dhcp6_subnet_id INT UNSIGNED DEFAULT NULL,
        ipv4_address INT UNSIGNED DEFAULT NULL,
        hostname VARCHAR(255) DEFAULT NULL,
        dhcp4_client_classes VARCHAR(255) DEFAULT NULL,
        dhcp6_client_classes VARCHAR(255) DEFAULT NULL,
        dhcp4_next_server INT UNSIGNED DEFAULT NULL,
        dhcp4_server_hostname VARCHAR(64) DEFAULT NULL,
        dhcp4_boot_file_name VARCHAR(128) DEFAULT NULL,
        user_context TEXT DEFAULT NULL,
        auth_key VARCHAR(32) DEFAULT NULL,
        PRIMARY KEY (host_id),
        UNIQUE KEY key_dhcp4_identifier_subnet_id (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id),
        UNIQUE KEY key_dhcp6_identifier_subnet_id (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id),
        KEY fk_host_identifier_type (dhcp_identifier_type),
        KEY hosts_by_hostname (hostname),
        KEY key_dhcp4_ipv4_address_subnet_id_identifier (ipv4_address, dhcp4_subnet_id),
        CONSTRAINT fk_host_identifier_type FOREIGN KEY (dhcp_identifier_type) REFERENCES host_identifier_type (type)
    ) ENGINE=InnoDB""",
    """CREATE TABLE IF NOT EXISTS dhcp4_options (
        option_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        code TINYINT UNSIGNED NOT NULL,
        value BLOB DEFAULT NULL,
        formatted_value TEXT DEFAULT NULL,
        space VARCHAR(128) DEFAULT NULL,
        persistent TINYINT(1) NOT NULL DEFAULT 0,
        dhcp_client_class VARCHAR(128) DEFAULT NULL,
        dhcp4_subnet_id INT UNSIGNED DEFAULT NULL,
        host_id INT UNSIGNED DEFAULT NULL,
        scope_id TINYINT UNSIGNED NOT NULL,
        user_context TEXT DEFAULT NULL,
        shared_network_name VARCHAR(128) DEFAULT NULL,
        pool_id BIGINT UNSIGNED DEFAULT NULL,
        modification_ts TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        canceled TINYINT(1) NOT NULL DEFAULT 0,
        client_classes LONGTEXT NOT NULL,
        PRIMARY KEY (option_id),
        UNIQUE KEY option_id_UNIQUE (option_id),
        KEY fk_options_host1_idx (host_id),
        KEY fk_dhcp4_option_scope (scope_id),
        CONSTRAINT fk_dhcp4_option_scope FOREIGN KEY (scope_id) REFERENCES dhcp_option_scope (scope_id),
        CONSTRAINT fk_dhcp4_options_Host FOREIGN KEY (host_id) REFERENCES hosts (host_id)
            ON DELETE CASCADE ON UPDATE CASCADE,
        CONSTRAINT fk_options_host1 FOREIGN KEY (host_id) REFERENCES hosts (host_id)
            ON DELETE NO ACTION ON UPDATE NO ACTION
    ) ENGINE=InnoDB""",
    """CREATE TABLE IF NOT EXISTS dhcp6_options (
        option_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        code SMALLINT UNSIGNED NOT NULL,
        value BLOB DEFAULT NULL,
        formatted_value TEXT DEFAULT NULL,
        space VARCHAR(128) DEFAULT NULL,
        persistent TINYINT(1) NOT NULL DEFAULT 0,
        dhcp_client_class VARCHAR(128) DEFAULT NULL,
        dhcp6_subnet_id INT UNSIGNED DEFAULT NULL,
        host_id INT UNSIGNED DEFAULT NULL,
        scope_id TINYINT UNSIGNED NOT NULL,
        user_context TEXT DEFAULT NULL,
        shared_network_name VARCHAR(128) DEFAULT NULL,
        pool_id BIGINT UNSIGNED DEFAULT NULL,
        pd_pool_id BIGINT UNSIGNED DEFAULT NULL,
        modification_ts TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        canceled TINYINT(1) NOT NULL DEFAULT 0,
        client_classes LONGTEXT NOT NULL,
        PRIMARY KEY (option_id),
        UNIQUE KEY option_id_UNIQUE (option_id),
        KEY fk_options_host1_idx (host_id),
        KEY fk_dhcp6_option_scope (scope_id),
        CONSTRAINT fk_dhcp6_option_scope FOREIGN KEY (scope_id) REFERENCES dhcp_option_scope (scope_id),
        CONSTRAINT fk_dhcp6_options_Host FOREIGN KEY (host_id) REFERENCES hosts (host_id)
            ON DELETE CASCADE ON UPDATE CASCADE,
        CONSTRAINT fk_options_host10 FOREIGN KEY (host_id) REFERENCES hosts (host_id)
            ON DELETE NO ACTION ON UPDATE NO ACTION
    ) ENGINE=InnoDB""",
    # v5.0 Phase 1 — lease6, trimmed (Jen only reads it); address BINARY(16) and duid VARBINARY(130) as in Kea.
    """CREATE TABLE IF NOT EXISTS lease6 (
        address BINARY(16) PRIMARY KEY NOT NULL,
        duid VARBINARY(130),
        valid_lifetime INT UNSIGNED,
        expire TIMESTAMP NULL,
        subnet_id INT UNSIGNED,
        pref_lifetime INT UNSIGNED,
        lease_type TINYINT,
        iaid INT UNSIGNED,
        prefix_len TINYINT UNSIGNED,
        fqdn_fwd TINYINT(1) DEFAULT 0,
        fqdn_rev TINYINT(1) DEFAULT 0,
        hostname VARCHAR(255),
        hwaddr VARBINARY(20),
        hwtype SMALLINT UNSIGNED,
        hwaddr_source INT UNSIGNED,
        state INT UNSIGNED DEFAULT 0,
        user_context TEXT
    )""",
    # ipv6_reservations is a real one-to-many junction table off hosts — type 0=IA_NA (address), 2=IA_PD
    # (delegated prefix); prefix_len is 128 for a plain address reservation, less for a delegated prefix.
    # `address` is BINARY(16), as in every real 3.x (Q130).
    """CREATE TABLE IF NOT EXISTS ipv6_reservations (
        reservation_id INT UNSIGNED NOT NULL AUTO_INCREMENT,
        address BINARY(16) NOT NULL,
        prefix_len TINYINT UNSIGNED NOT NULL DEFAULT 128,
        type TINYINT UNSIGNED NOT NULL DEFAULT 0,
        dhcp6_iaid INT UNSIGNED DEFAULT NULL,
        host_id INT UNSIGNED NOT NULL,
        excluded_prefix BINARY(16) DEFAULT NULL,
        excluded_prefix_len TINYINT UNSIGNED NOT NULL DEFAULT 0,
        PRIMARY KEY (reservation_id),
        KEY fk_ipv6_reservations_host_idx (host_id),
        KEY key_dhcp6_address_prefix_len (address, prefix_len),
        CONSTRAINT fk_ipv6_reservations_Host FOREIGN KEY (host_id) REFERENCES hosts (host_id)
            ON DELETE CASCADE ON UPDATE CASCADE
    ) ENGINE=InnoDB""",
]


def _ensure_kea_schema():
    """Create the Kea-side tables in jen_test if they aren't already there.
    Safe to call every test run — CREATE TABLE IF NOT EXISTS is a no-op
    against an already-correct schema."""
    conn = pymysql.connect(**TEST_DB, cursorclass=pymysql.cursors.DictCursor)
    try:
        with conn.cursor() as cur:
            for ddl in _KEA_SCHEMA_TABLES:
                cur.execute(ddl)
        conn.commit()
    finally:
        conn.close()


def _patch_extensions():
    from jen import extensions

    extensions.JEN_DB_HOST = TEST_DB["host"]
    extensions.JEN_DB_USER = TEST_DB["user"]
    extensions.JEN_DB_PASS = TEST_DB["password"]
    extensions.JEN_DB_NAME = TEST_DB["database"]
    extensions.KEA_DB_HOST = TEST_DB["host"]
    extensions.KEA_DB_USER = TEST_DB["user"]
    extensions.KEA_DB_PASS = TEST_DB["password"]
    extensions.KEA_DB_NAME = "jen_test"
    extensions.KEA_API_URL = "http://localhost:18000"
    extensions.KEA_API_USER = "test"
    extensions.KEA_API_PASS = "test"
    # v5.10.0 — reset the connection-mode globals too: a test that calls
    # AppConfig.apply() against an isolated config (test_appconfig,
    # test_kea6_config) writes these directly, and 'ca' must be restored
    # for every test that doesn't care.
    extensions.KEA_CONNECTION_MODE = "ca"
    extensions.KEA_API_CA = ""
    extensions.KEA_API_TLS_VERIFY = True
    extensions.KEA_API_CLIENT_CERT = ""
    extensions.KEA_API_CLIENT_KEY = ""
    # v5.0 — KEA6_* must be reset alongside their v4 counterparts. Any test
    # that calls AppConfig.reload()/apply() against an isolated config (see
    # tests/test_appconfig.py) writes directly to these extensions globals
    # (by design — see jen/config.py), and _kea6_targets_same_db() in
    # jen/models/db.py compares KEA6_DB_HOST against KEA_DB_HOST at
    # connection time. Resetting only the v4 fields here left KEA6_DB_HOST
    # stuck on a stale value from whichever isolated-config test last ran,
    # making the two appear to genuinely differ and triggering a real (and
    # failing) second connection pool for tests that never touch v6 at
    # all. Mirroring KEA_* here is correct for the overwhelming common
    # case this whole fallback exists for.
    extensions.KEA6_API_URL = "http://localhost:18000"
    extensions.KEA6_API_USER = "test"
    extensions.KEA6_API_PASS = "test"
    extensions.KEA6_DB_HOST = TEST_DB["host"]
    extensions.KEA6_DB_USER = TEST_DB["user"]
    extensions.KEA6_DB_PASS = TEST_DB["password"]
    extensions.KEA6_DB_NAME = "jen_test"
    extensions.SUBNET6_MAP = {}
    extensions.KEA_SERVERS = [
        {
            "id": 1,
            "name": "Test Kea",
            "api_url": "http://localhost:18000",
            "api_user": "test",
            "api_pass": "test",
            # v5.10.3 — mirror what derive_kea_servers() produces; a server's
            # v6 endpoint is read off its own dict now, not the KEA6_* globals.
            "api6_url": "",
            "api6_user": "",
            "api6_pass": "",
            "ssh_host": "",
            "ssh_user": "",
            "ssh_key": "",
            "kea_conf": "",
            "role": "primary",
        }
    ]
    extensions.SUBNET_MAP = {1: {"name": "Test Network", "cidr": "10.99.0.0/24"}}
    extensions.HTTP_PORT = 5099
    extensions.HTTPS_PORT = 8499
    extensions.WORKER_THREADS = 8
    extensions.TRUSTED_PROXIES = []
    extensions.CONFIG_FILE = "/tmp/jen_test.config"

    # v5.13.0 — user-writable content is under CONTENT_DIR now. Repoint the
    # whole subtree at a throwaway tmp dir and BOTH plugin trees at absent
    # paths so the app fixture never pulls the real shipped plugins in and
    # never writes into the checkout.
    _content = "/tmp/jen_test_content"
    extensions.CONTENT_DIR = _content
    extensions.CONTENT_ICONS_DIR = os.path.join(_content, "icons")
    extensions.CONTENT_BRANDING_DIR = os.path.join(_content, "branding")
    extensions.CONTENT_BACKUP_DIR = os.path.join(_content, "backups")
    extensions.CONTENT_PLUGIN_DIR = os.path.join(_content, "plugins")
    extensions.CONTENT_PLUGINS_ENABLED_DIR = os.path.join(_content, "plugins-enabled")
    extensions.CONTENT_PLUGIN_REQUESTS_DIR = os.path.join(_content, "plugin-requests")
    extensions.CONTENT_KEYS_DIR = os.path.join(_content, "keys")
    extensions.ICONS_CUSTOM_DIR = extensions.CONTENT_ICONS_DIR
    extensions.NAV_LOGO_PATH = os.path.join(extensions.CONTENT_BRANDING_DIR, "nav_logo")
    extensions.FAVICON_PATH = os.path.join(extensions.CONTENT_BRANDING_DIR, "favicon.ico")
    extensions.PLUGIN_DIR = extensions.CONTENT_PLUGIN_DIR
    extensions.PLUGIN_DIR_BUNDLED = "/tmp/jen_test_plugins_bundled_absent"
    # v5.27.0 (Q23) — the root-owned tree is real production infra
    # (/opt/jen/plugins-installed); tests must never read/write it.
    extensions.PLUGIN_DIR_ROOT = "/tmp/jen_test_plugins_root_absent"
    try:
        import jen.services.dbexport as _dbe

        _dbe.BACKUP_DIR = extensions.CONTENT_BACKUP_DIR
    except Exception:
        pass
    # v5.4.0 — repoint the MFA-secret encryption key off /etc/jen so the
    # suite works on a dev box where /etc/jen isn't writable (CI creates
    # it, a laptop running pytest may not). Same direct-assignment pattern
    # as CONFIG_FILE above. Drop any cached Fernet bound to a stale path.
    extensions.MFA_KEY_PATH = "/tmp/jen_test_mfa_key"
    try:
        from jen.services.crypto import reset_key_cache

        reset_key_cache()
    except Exception:
        pass

    cfg = configparser.ConfigParser()
    cfg["kea"] = {"api_url": "http://localhost:18000", "api_user": "test", "api_pass": "test"}
    cfg["kea_db"] = {
        "host": TEST_DB["host"],
        "user": TEST_DB["user"],
        "password": TEST_DB["password"],
        "database": "jen_test",
    }
    cfg["jen_db"] = {
        "host": TEST_DB["host"],
        "user": TEST_DB["user"],
        "password": TEST_DB["password"],
        "database": "jen_test",
    }
    cfg["server"] = {"http_port": "5099", "https_port": "8499"}
    cfg["subnets"] = {"1": "Test Network, 10.99.0.0/24"}
    with open("/tmp/jen_test.config", "w") as f:
        cfg.write(f)
    extensions.cfg = cfg


# ── Session-scoped: create schema once ───────────────────────────────────────
@pytest.fixture(scope="session", autouse=True)
def test_database():
    _patch_extensions()
    import jen

    # Fix 1: patch ssl_configured to always return False in tests
    # so redirect_to_https never fires a 301
    import jen.config as jen_config
    from jen.models.db import init_jen_db, reset_pools

    jen_config.ssl_configured = lambda: False
    # Also patch the cached version in __init__
    jen._ssl_configured_cache = False

    reset_pools()
    init_jen_db()
    _ensure_kea_schema()
    yield

    try:
        db = pymysql.connect(**TEST_DB, cursorclass=pymysql.cursors.DictCursor)
        with db.cursor() as cur:
            cur.execute("SET FOREIGN_KEY_CHECKS=0")
            cur.execute("SHOW TABLES")
            tables = [list(row.values())[0] for row in cur.fetchall()]
            for t in tables:
                cur.execute(f"DROP TABLE IF EXISTS `{t}`")
            cur.execute("SET FOREIGN_KEY_CHECKS=1")
        db.commit()
        db.close()
    except Exception:
        pass


@pytest.fixture(scope="session")
def app():
    _patch_extensions()
    from jen.models.db import reset_pools

    reset_pools()

    import jen as jen_pkg
    import jen.config as jen_config

    jen_config.ssl_configured = lambda: False

    flask_app = jen_pkg.create_app()
    flask_app.config.update(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-not-for-production",
            "WTF_CSRF_ENABLED": False,
            # Fix 2: no SERVER_NAME — causes 404 on POST routes due to port mismatch
            # Flask test client handles routing without SERVER_NAME set
        }
    )

    # Fix 3: patch _ssl_configured_cached so redirect_to_https never fires 301
    import jen as jen_mod

    jen_mod._ssl_configured_cache = False

    return flask_app


@pytest.fixture
def client(app):
    """v4.4.5 fix: this was scope='session' — a single test_client() (and
    its cookie jar) shared across the entire ~255-test run. Any test that
    logged the shared client into a session via session_transaction() left
    that session active for whichever test happened to run next, so tests
    asserting anonymous-access behavior would silently inherit whatever
    role the previous test's session was in, depending purely on
    execution order. Function scope means every test gets its own client
    with an empty cookie jar. app stays session-scoped (expensive to
    rebuild); test_client() itself is cheap."""
    return app.test_client()


@pytest.fixture
def db():
    conn = pymysql.connect(**TEST_DB, cursorclass=pymysql.cursors.DictCursor)
    yield conn
    conn.close()


# ── (Q265, BO1) a thread never holds two connections of a Kea pool ───────────
# 7.3.0-beta.1 let a route hold one connection of the Kea pool and ask the same pool for a second; ten such requests at once took all ten and waited
# for ever. `jen.models.db` now hands a thread the connection it already holds. This is the check of that for the WHOLE suite, at the one place every
# pooled connection is taken (`PooledDB.connection`): any test in which a thread takes a second connection of a Kea pool while it holds a first one
# fails, with the place of the second take. Jen's own pool is counted and not judged (a nested `jen_db()` is common and commits by itself); with
# `JEN_POOL_NESTING_OUT=<file>` the distinct places that nest it are written there at the end of the run.
_POOL_DEPTHS = threading.local()
_KEA_POOL_NESTINGS = []
_JEN_POOL_NESTINGS = {}


def _pool_take_site() -> str:
    """The nearest frames of Jen's own code above the pool: where a connection was asked for."""
    own = [
        f
        for f in traceback.extract_stack()
        if ("jen" + os.sep in f.filename or "plugins" + os.sep in f.filename)
        and "site-packages" not in f.filename
        and not f.filename.endswith(os.path.join("models", "db.py"))
    ]
    return " <- ".join(f"{os.path.basename(f.filename)}:{f.lineno} {f.name}" for f in reversed(own[-4:]))


@pytest.fixture(scope="session", autouse=True)
def _pool_depth_is_watched():
    from dbutils import pooled_db

    import jen.models.db as dbmod

    real_connection = pooled_db.PooledDB.connection
    real_close = pooled_db.PooledDedicatedDBConnection.close

    def connection(self, *args, **kwargs):
        con = real_connection(self, *args, **kwargs)
        depths = _POOL_DEPTHS.__dict__.setdefault("depths", {})
        depths[id(self)] = depths.get(id(self), 0) + 1
        con.__dict__["_depth_owner"] = (depths, id(self))
        if depths[id(self)] > 1:
            if self is dbmod._kea_pool or self is dbmod._kea6_pool:
                _KEA_POOL_NESTINGS.append(_pool_take_site())
            elif self is dbmod._jen_pool:
                site = _pool_take_site()
                _JEN_POOL_NESTINGS[site] = _JEN_POOL_NESTINGS.get(site, 0) + 1
        return con

    def close(self):
        owner = self.__dict__.pop("_depth_owner", None)
        if owner is not None and self.__dict__.get("_con"):
            depths, key = owner
            depths[key] = max(0, depths.get(key, 0) - 1)
        return real_close(self)

    pooled_db.PooledDB.connection = connection
    pooled_db.PooledDedicatedDBConnection.close = close
    yield
    pooled_db.PooledDB.connection = real_connection
    pooled_db.PooledDedicatedDBConnection.close = real_close
    out = os.environ.get("JEN_POOL_NESTING_OUT")
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            for site, count in sorted(_JEN_POOL_NESTINGS.items()):
                fh.write(f"{count}\t{site}\n")


@pytest.fixture(autouse=True)
def _reset_import_plans():
    """(Q288, LO) The waiting imports are held in the routes module and an account holds at most five: one test's plans never refuse the next
    test's upload."""
    from jen.routes import subnets

    subnets._WIN_IMPORT_PLANS.clear()
    yield
    subnets._WIN_IMPORT_PLANS.clear()


@pytest.fixture(autouse=True)
def _reset_lease_snapshot():
    """(Q265) Jen's one reading of Kea's leases (`api_engine.SNAPSHOT`, where leases are read from Kea itself) is forgotten before and after every
    test: one test's stand-in Kea never answers for the next."""
    from jen.services.kea_store import api_engine, api_engine6

    api_engine.SNAPSHOT.drop()
    api_engine6.SNAPSHOT6.drop()
    yield
    api_engine.SNAPSHOT.drop()
    api_engine6.SNAPSHOT6.drop()


@pytest.fixture(autouse=True)
def _config_reservations_are_inert(request, monkeypatch):
    """(Q268) On an install that reads reservations from Kea's database, every reservation read first asks Kea (`config-get`, kept ten
    seconds) whether its configuration file holds reservations too, and answers from rows when it does. A unit test that does not name
    Kea's configuration gets NO such question: Kea "was not asked", the table's own statements run, and a test that counts the commands
    Kea was sent counts what it always did. A test of the reservations of Kea's configuration carries `real_config_reservations`. What
    was read of Kea's configuration is forgotten before and after every test, either way."""
    from jen.services import kea_store
    from jen.services.kea_store import host6, host_set

    host_set.drop()
    host6.drop6()
    if "real_config_reservations" not in request.fixturenames:
        # (Q277) the same for IPv6: kea-dhcp6's configuration file "holds none" unless the test names it
        monkeypatch.setattr(
            kea_store, "_config6_beside_the_table", lambda fresh=False, whole=False: host6.ConfigPart6((), False)
        )
        monkeypatch.setattr(kea_store, "_config_rows_beside_the_table", lambda: None)
        # (Q269) and no guard asks whether the file's reservations could be read: they are "read", and there are none
        monkeypatch.setattr(kea_store, "_config_unreadable", lambda whole=False: None)
        # (Q275, BW7) nor does the cheap second asking that follows a plugin's read ask whether Kea still answers
        monkeypatch.setattr(kea_store, "_kea_unanswering", lambda: None)
    yield
    host_set.drop()
    host6.drop6()


@pytest.fixture
def real_config_reservations():
    """Opt out of `_config_reservations_are_inert`: this test's Kea is asked for the reservations of its configuration file."""
    return True


@pytest.fixture(autouse=True)
def _no_thread_takes_two_kea_connections(_pool_depth_is_watched):
    del _KEA_POOL_NESTINGS[:]
    yield
    if _KEA_POOL_NESTINGS:
        found = sorted(set(_KEA_POOL_NESTINGS))
        del _KEA_POOL_NESTINGS[:]
        pytest.fail(
            "a thread took a second connection of a Kea pool while it held one (jen.models.db hands a thread the one it holds: "
            "use `kea_db()` / `kea6_db()`, never a raw `get_kea_db()` inside one):\n  " + "\n  ".join(found),
            pytrace=False,
        )


@pytest.fixture(autouse=True)
def _not_a_systemd_host(monkeypatch):
    """v5.67.0-beta.6 (Q118) — GitHub Actions' own hosted runner is itself
    a systemd-managed host (the runner agent is a systemd service), and
    INVOCATION_ID is inherited down through every child process it spawns
    — including this very pytest job. jen.services.runtime.deployment()
    correctly reads that as "systemd," which is exactly right for a real
    Jen unit but wrong for a test suite that has always run as a plain
    dev/CI checkout (and still does — JEN_ROOT is set for exactly this).
    Confirmed by a real CI failure the first time this Q's own tests ran:
    install_plugin() routed to the root-privileged service path a
    dev-checkout test never expected. Cleared before every test; a test
    that wants to exercise the real systemd branch sets either var back
    with its own monkeypatch, same as any other fixture override."""
    monkeypatch.delenv("INVOCATION_ID", raising=False)
    monkeypatch.delenv("JEN_SERVICE_MANAGER", raising=False)


@pytest.fixture(autouse=True)
def _reset_capabilities_cache():
    """v5.64.0 (Q83) — jen.services.capabilities caches a server's Kea version
    for 60 s; every test starts (and ends) with none, so one test's mocked
    Kea can never answer for the next."""
    from jen.services import capabilities

    capabilities.invalidate()
    yield
    capabilities.invalidate()


@pytest.fixture(autouse=True)
def _reset_kea_credentials():
    """(Q291) what `jen.services.kea_credentials` remembers of Kea's configurations (two minutes of a daemon, fifteen of a file) is forgotten before and after every test."""
    from jen.services import kea_credentials

    kea_credentials.forget()
    yield
    kea_credentials.forget()


def clear_kea_health_cache():
    """`jen.services.kea._HEALTH_CACHE` emptied in place - the body of `_reset_kea_health_cache`, by name so tests/test_cache_resets.py can run it."""
    from jen.services import kea

    kea._HEALTH_CACHE.clear()
    kea._LAST_HA6.clear()  # (Q282, H11) what the alert loop last learned of kea-dhcp6's HA state
    from jen.services import kea_ha

    kea_ha._LAST_LOOK.clear()  # (Q284, FI, FZ) what the alert loop last learned of each daemon's partner
    from jen.services import kea_api_config

    kea_api_config._LAST_SETTLEMENT_SET.clear()  # (Q284, S8) the server a settlement's `config-set` was last sent to


@pytest.fixture(autouse=True)
def _reset_kea_health_cache(request):
    """v7.0.0-beta.7 (Q221, AE2) - `jen.services.kea._HEALTH_CACHE` remembers each server's last `version-get` answer for 120 s, and `/api/v1/health` answers from it; every unit test starts (and
    ends) with none, so one test's stubbed Kea never answers in the next. The reader never probes on a miss (`cached_kea_health`), so an empty cache costs nothing. The suites that drive a real
    process are left alone, as `_nav_pill_is_inert` leaves them."""
    if any(request.node.get_closest_marker(m) for m in ("e2e", "system", "kea_compat", "kea_log", "kea_write")):
        yield
        return
    clear_kea_health_cache()
    yield
    clear_kea_health_cache()


@pytest.fixture(autouse=True)
def _reset_restart_pacing():
    """v7.3.0-beta.5 (Q269, BR1) - `jen.services.kea_host` remembers when it sent each daemon's last restarts and makes a fifth inside eleven seconds wait. Every test starts with none
    remembered, so the restarts one test sent to its stub never make the next test wait."""
    from jen.services import kea_host

    # (Q270, BS1, BS17) the hold checks after a restart sleep through `_sleep`: the unit suite never waits for them; and a process that started "just now" is not what a test runs in
    was = (kea_host._sleep, kea_host._process_started)
    kea_host._restart_times.clear()
    kea_host._sleep = lambda _seconds: None
    kea_host._process_started = -1.0e9
    yield
    kea_host._restart_times.clear()
    kea_host._sleep, kea_host._process_started = was


@pytest.fixture(autouse=True)
def _reset_log_tail(monkeypatch):
    """v5.68.0-beta.17 (Q152) - jen.services.log_tail keeps one read of a Kea server's log for 3 s per (server, path), shared by every
    reader. Every test starts (and ends) with none, so one test's stubbed log can never answer for the next.

    v5.69.0-beta.6 (Q175): it also keeps where each server's log IS (`path_for`, one config read per server per two minutes) - cleared the same way - and the one seam
    that read goes through, `_read_server_config`, answers "could not read" here, so no test that stubs `tail_log` opens an SSH session to a fake host for a log path
    (the configured path is what such a test has always been given). A test of the path itself replaces the seam with its own."""
    from jen.services import log_tail

    log_tail.clear()
    monkeypatch.setattr(log_tail, "_read_server_config", lambda server: None)
    yield
    log_tail.clear()


@pytest.fixture(autouse=True)
def _nav_pill_is_inert(request, monkeypatch):
    """v7.0.0-beta.6 (Q220) - jen.services.onboarding keeps the Getting-started nav pill for 300 s per (role, scope), and a miss runs the WHOLE Health check set
    (`build_ctx` -> `health.run_checks`), which is Kea traffic. Every page an admin renders asks for the pill (`inject_plugin_nav`), so once every five minutes of
    suite time that refresh landed in whichever test rendered a page first, with whatever that test had stubbed: v7.0.0-beta.5's release run failed on three
    `kea_command` calls a test asserted absent. Every unit test gets NO pill and an empty cache; a test of the pill itself carries `real_nav_pill`. The browser,
    system and real-Kea suites are left exactly as they were."""
    if any(request.node.get_closest_marker(m) for m in ("e2e", "system", "kea_compat", "kea_log", "kea_write")):
        yield
        return
    from jen.services import onboarding

    onboarding._pill_cache.clear()
    if request.node.get_closest_marker("real_nav_pill") is None:
        monkeypatch.setattr(onboarding, "cached_pill", lambda user, is_superadmin: None)
    yield
    onboarding._pill_cache.clear()


@pytest.fixture(autouse=True)
def _path_units_are_not_watching(request, monkeypatch):
    """v7.1.0-beta.3 (Q213) - `jen.services.privileged.request` asks the box's own systemd whether `jen-update.path` is active and, when it is, writes a request file
    in `/run/jen`. On a box that has Jen installed that is a REAL request for a root run, made by a unit test. Every unit test gets "not watching", which is the
    earlier command through `subprocess.run` - the seam the older tests already fake. The tests of the question itself (`tests/test_sudoers_command_matching.py`) and
    the suites that drive a real process are left alone."""
    if request.module.__name__.rpartition(".")[2] == "test_sudoers_command_matching" or any(
        request.node.get_closest_marker(m) for m in ("e2e", "system", "kea_compat", "kea_log", "kea_write")
    ):
        yield
        return
    from jen.services import privileged

    monkeypatch.setattr(privileged, "path_unit_active", lambda kind: False)
    yield


@pytest.fixture(autouse=True)
def clean_tables(db):
    yield
    with db.cursor() as cur:
        cur.execute("DELETE FROM login_attempts")
        cur.execute("DELETE FROM audit_log")
        cur.execute("DELETE FROM mfa_methods")
        cur.execute("DELETE FROM mfa_trusted_devices")
        cur.execute("DELETE FROM mfa_backup_codes")
        cur.execute("DELETE FROM settings")
        cur.execute("DELETE FROM devices")
        cur.execute("DELETE FROM saved_searches")
        cur.execute("DELETE FROM alert_channels")
        cur.execute("DELETE FROM alert_log")
        from jen.models.user import _invalidate_settings_cache, hash_password

        # v5.69.0-beta.2 (Q171): token_version and must_change_password are part of the admin's state too. A forced password change now bumps token_version (so a fixture
        # session, which carries version 0, falls to the slow path and sees the row), and the seeded admin row is flagged: neither was ever reset between tests.
        cur.execute(
            "UPDATE users SET password=%s, role='superadmin', session_timeout=NULL, must_change_password=0, token_version=0 "
            "WHERE username='admin'",
            (hash_password("admin"),),
        )
        cur.execute("DELETE FROM users WHERE username != 'admin'")
        _invalidate_settings_cache()
    db.commit()


@pytest.fixture
def logged_in_client(client):
    """
    Test client with active admin session.
    Fix 4: last_active must be current time or session timeout fires immediately.
    """
    now = datetime.now(timezone.utc).isoformat()
    with client.session_transaction() as sess:
        sess["_user_cache"] = {"id": 1, "username": "admin", "role": "superadmin", "session_timeout": None}
        sess["_user_id"] = "1"
        sess["_fresh"] = True
        sess["last_active"] = now
        sess["auth_at"] = now  # v5.17.0 — recent_auth_required treats this session as freshly authed
    return client


@pytest.fixture
def ipv6_flag_on():
    """v5.69.0-beta.2 (Q171) - the v6 routes follow the `ipv6_enabled` flag, not the presence of `[subnets6]`: a test of a v6 page or write route switches it on and puts it back."""
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    set_global_setting("ipv6_enabled", "true")
    _invalidate_settings_cache()
    yield
    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()


@pytest.fixture
def mock_kea(monkeypatch):
    from jen.services import kea as kea_svc

    monkeypatch.setattr(
        kea_svc,
        "kea_command",
        lambda *a, **kw: {"result": 0, "text": "mocked", "arguments": {"subnet4": [], "Dhcp4": {}, "hosts": []}},
    )
    monkeypatch.setattr(kea_svc, "kea_is_up", lambda *a, **kw: True)
    monkeypatch.setattr(
        kea_svc,
        "get_active_kea_server",
        lambda: {
            "id": 1,
            "name": "Test Kea",
            "api_url": "http://localhost:18000",
            "api_user": "test",
            "api_pass": "test",
        },
    )
    monkeypatch.setattr(
        kea_svc,
        "get_all_server_status",
        lambda: [
            {
                "server": {"id": 1, "name": "Test Kea"},
                "up": True,
                "ha_state": None,
                "version": "2.4.0",
                "role": "primary",
            }
        ],
    )


# ── Shared test helpers ─────────────────────────────────────────────────────
# Not a fixture — a plain function, imported directly by test modules that
# need a non-superadmin (or subnet-restricted) logged-in client. Originally
# lived only in test_security_fixes.py; moved here in v4.4.5 so
# test_database.py could reuse it instead of duplicating it.
def restricted_client(client, db, allowed_subnets, role="admin", username="restricted1"):
    """Create a DB user restricted to `allowed_subnets` and log the test
    client in as that user (bypassing the login form, same pattern as the
    `logged_in_client` fixture)."""
    import json as _json
    from datetime import datetime, timezone

    from jen.models.user import hash_password

    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO users (username, password, role, subnet_access) VALUES (%s, %s, %s, %s)",
            (username, hash_password("testpass123"), role, _json.dumps(allowed_subnets)),
        )
        user_id = cur.lastrowid
    db.commit()

    with client.session_transaction() as sess:
        sess["_user_cache"] = {
            "id": user_id,
            "username": username,
            "role": role,
            "session_timeout": None,
            "subnet_access": allowed_subnets,
        }
        sess["_user_id"] = str(user_id)
        sess["_fresh"] = True
        _now = datetime.now(timezone.utc).isoformat()
        sess["last_active"] = _now
        sess["auth_at"] = _now
    return client, user_id

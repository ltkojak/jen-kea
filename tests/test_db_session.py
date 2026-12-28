"""Item 3 (Q172): every connection Jen opens runs in UTC - the pooled ones and the direct fallbacks - so NOW() in SQL and datetime.now(utc) in Python are one clock."""

import ast
import pathlib
from datetime import datetime, timezone

import pymysql

from jen.models import db as dbmod


def _zone_and_now(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT @@session.time_zone AS tz, NOW() AS now")
        return cur.fetchone()


class TestEveryConnectionIsUtc:
    def test_the_jen_pool(self):
        with dbmod.jen_db() as conn:
            row = _zone_and_now(conn)
        assert row["tz"] == "+00:00"
        assert abs((row["now"].replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).total_seconds()) < 60

    def test_the_kea_pool(self):
        with dbmod.kea_db() as conn:
            assert _zone_and_now(conn)["tz"] == "+00:00"

    def test_the_direct_fallback(self, monkeypatch):
        monkeypatch.setattr(dbmod, "_jen_pool", None)
        monkeypatch.setattr(dbmod, "_pool_failed_at", {})

        def no_pool():
            raise pymysql.err.OperationalError(2003, "pool: can't connect")

        monkeypatch.setattr(dbmod, "_make_jen_pool", no_pool)
        conn = dbmod.get_jen_db()
        try:
            assert _zone_and_now(conn)["tz"] == "+00:00"
        finally:
            conn.close()

    def test_the_export_and_migration_connections_too(self):
        from jen.services import dbexport

        for make in (dbexport._direct_jen_conn, dbexport._direct_kea_conn):
            conn = make()
            try:
                assert _zone_and_now(conn)["tz"] == "+00:00", make.__name__
            finally:
                conn.close()


def _opens(source: str):
    """Every call in `source` that opens a database connection: `pymysql.connect(...)` (or `connect` imported from it) and `PooledDB(...)`."""
    tree = ast.parse(source)
    drivers, direct = {"pymysql"}, set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            drivers |= {a.asname for a in node.names if a.name == "pymysql" and a.asname}
        elif isinstance(node, ast.ImportFrom) and node.module == "pymysql":
            direct |= {a.asname or a.name for a in node.names if a.name in ("connect", "Connection")}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and (func.id in direct or func.id == "PooledDB"):
            yield func.id, node
        elif (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id in drivers
            and func.attr in ("connect", "Connection")
        ):
            yield "connect", node


def _keyword(node, name):
    value = next((k.value for k in node.keywords if k.arg == name), None)
    return value.id if isinstance(value, ast.Name) else None


class TestNoConnectionIsOpenedWithoutIt:
    """The six places that open one (three pools, three direct fallbacks) and the three export helpers all carry the session's init command (UTC, and no
    snapshot isolation on MariaDB 11.6 and later, Q288), and every pool refuses to run a failed statement again - a source test over the whole tree, so a
    connection added later without it, in any file, fails here and not on a host east of UTC or on MariaDB 11.8."""

    def test_every_connection_the_program_opens(self):
        root = pathlib.Path(__file__).resolve().parent.parent
        files = [
            *root.glob("jen/**/*.py"),
            *root.glob("plugins/**/*.py"),
            *root.glob("tools/*.py"),
            root / "run.py",
            root / "jen-update-root.py",
        ]
        found = {}
        for path in files:
            for kind, node in _opens(path.read_text(encoding="utf-8")):
                where = f"{path.relative_to(root).as_posix()}:{node.lineno}"
                assert _keyword(node, "init_command") == "SESSION_INIT", f"{where}: a connection without SESSION_INIT"
                if kind == "PooledDB":
                    assert _keyword(node, "isfatal") == "_never_run_a_statement_again", (
                        f"{where}: a pool that runs statements again"
                    )
                rel = path.relative_to(root).as_posix()
                found[rel] = found.get(rel, 0) + 1
        assert found == {"jen/models/db.py": 6, "jen/services/dbexport.py": 3}, found

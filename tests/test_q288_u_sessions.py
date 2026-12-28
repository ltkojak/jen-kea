"""Q288 lane U, row E4: MariaDB 11.6.2 and later run with `innodb_snapshot_isolation` ON, and a transaction that has read anything and then writes or locks a
row another connection changed or added since is refused with error 1020 ("Record has changed since last read"). Jen's transactions read and then write as
every MariaDB before it, and MySQL, let them; its own sessions switch the variable off (`jen.models.db.SESSION_INIT`).

What a pooled connection did with such a refusal is the second half: DBUtils ran the failed statement AGAIN, in a new transaction, because Jen never calls
`begin()`. The statement was committed alone, the earlier ones of the block were gone and the caller was told all had worked - for a 1020, for a deadlock and
for a connection lost in the middle of a block (`jen.models.db._never_run_a_statement_again`).

The two-writer tests run Jen's own functions against the real server with a second real connection writing between Jen's read and Jen's write. On a server
with no such variable (MySQL) there is nothing to measure and they are skipped."""

import hashlib
import threading
import time

import pymysql
import pymysql.cursors
import pytest

from jen.models import db as dbmod
from tests.conftest import TEST_DB


def _variable(conn):
    """`innodb_snapshot_isolation` as this session has it, or None where the server has no such variable."""
    with conn.cursor() as cur:
        cur.execute("SHOW SESSION VARIABLES LIKE 'innodb_snapshot_isolation'")
        row = cur.fetchone()
    return None if row is None else row["Value"]


def _session(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT @@session.time_zone AS tz")
        zone = cur.fetchone()["tz"]
    return zone, _variable(conn)


def _other():
    """The second writer: a connection of its own, committing at once."""
    return pymysql.connect(**TEST_DB, autocommit=True)


@pytest.fixture
def only_where_the_server_has_the_variable(db):
    if _variable(db) is None:
        pytest.skip("this server has no innodb_snapshot_isolation variable (MySQL, or a MariaDB older than 10.6.18)")


class TestEveryConnectionJenOpens:
    """Row E4. Each of the nine ways Jen opens a connection, read back on the server."""

    def _check(self, conn, what):
        zone, isolation = _session(conn)
        assert zone == "+00:00", what
        assert isolation in (None, "OFF"), f"{what}: innodb_snapshot_isolation is {isolation}"

    def test_the_three_pools(self, monkeypatch):
        with dbmod.jen_db() as conn:
            self._check(conn, "jen pool")
        with dbmod.kea_db() as conn:
            self._check(conn, "kea pool")
        monkeypatch.setattr(dbmod, "_kea6_targets_same_db", lambda: False)
        monkeypatch.setattr(dbmod, "_kea6_pool", None)
        monkeypatch.setattr(dbmod, "_pool_failed_at", {})
        with dbmod.kea6_db() as conn:
            self._check(conn, "kea6 pool of its own")
        dbmod._drop_pool(dbmod._kea6_pool)

    @pytest.mark.parametrize("which", ["jen", "kea", "kea6"])
    def test_the_direct_fallbacks(self, which, monkeypatch):
        def no_pool():
            raise pymysql.err.OperationalError(2003, "pool: can't connect")

        monkeypatch.setattr(dbmod, f"_{which}_pool", None)
        monkeypatch.setattr(dbmod, "_pool_failed_at", {})
        monkeypatch.setattr(dbmod, f"_make_{which}_pool", no_pool)
        monkeypatch.setattr(dbmod, "_kea6_targets_same_db", lambda: False)
        conn = getattr(dbmod, f"get_{which}_db")()
        try:
            self._check(conn, f"{which} direct")
        finally:
            conn.close()

    def test_the_export_and_migration_connections(self):
        from jen import extensions
        from jen.services import dbexport

        for make in (
            dbexport._direct_jen_conn,
            dbexport._direct_kea_conn,
            lambda: dbexport._direct_conn(
                extensions.KEA_DB_HOST,
                extensions.KEA_DB_PORT,
                extensions.KEA_DB_USER,
                extensions.KEA_DB_PASS,
                extensions.KEA_DB_NAME,
            ),
        ):
            conn = make()
            try:
                self._check(conn, "dbexport")
            finally:
                conn.close()

    def test_the_tests_own_connection_is_one_too(self, db):
        self._check(db, "the tests' db fixture")


class _Between:
    """Runs `write` on a second connection just before Jen's first statement that starts with `before` (and, when given, whose first parameter is `first`):
    after Jen's read, before Jen's write."""

    def __init__(self, monkeypatch, before, write, first=None):
        self.ran = 0
        real = pymysql.cursors.DictCursor.execute

        def execute(cursor, query, args=None):
            if not self.ran and query.lstrip().startswith(before) and (first is None or (args and args[0] == first)):
                self.ran = 1
                other = _other()
                try:
                    with other.cursor() as cur:
                        write(cur)
                finally:
                    other.close()
            return real(cursor, query, args)

        monkeypatch.setattr(pymysql.cursors.DictCursor, "execute", execute)


def _api_key(raw):
    with dbmod.jen_db() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM api_keys WHERE name='q288u'")
        cur.execute(
            "INSERT INTO api_keys (name, key_hash, key_prefix, active, can_write) VALUES ('q288u', %s, %s, 1, 0)",
            (hashlib.sha256(raw.encode()).hexdigest(), raw[:8]),
        )
        return cur.lastrowid


@pytest.mark.usefixtures("only_where_the_server_has_the_variable")
class TestASecondWriterBetweenReadAndWrite:
    """Row E4, on Jen's own functions. Without the session setting each of these is error 1020 on MariaDB 11.8 as installed."""

    def test_two_requests_with_one_api_key(self, app, monkeypatch):
        """`api_auth` reads the key, then stamps `last_used`; another request with the same key stamps it in between. Refused, it answered the request 401."""
        from jen.services.api_auth import api_auth

        raw = "q288u-one-key-two-requests"
        key_id = _api_key(raw)
        between = _Between(
            monkeypatch,
            "UPDATE api_keys",
            lambda cur: cur.execute("UPDATE api_keys SET last_used=UTC_TIMESTAMP() WHERE id=%s", (key_id,)),
        )
        try:
            with app.test_request_context(headers={"Authorization": f"Bearer {raw}"}):
                row = api_auth()
        finally:
            with dbmod.jen_db() as conn, conn.cursor() as cur:
                cur.execute("DELETE FROM api_keys WHERE id=%s", (key_id,))
        assert between.ran == 1
        assert row is not None and row["id"] == key_id

    def test_a_server_s_progress_is_reset_whole_while_another_worker_writes_its_identity(self, monkeypatch):
        """`client_problems._reset_if_endpoint_changed` (a page's request and the scheduler at once): it reads the recorded identity, deletes the server's
        progress keys, counts a new generation and writes the identity. Refused at that last statement, the pool ran it alone: the function answered True,
        the progress keys were still there and no new generation had been counted."""
        from jen.services import client_problems

        server = {"id": 288, "ssh_host": "kea.example.test", "ssh_user": "jen", "kea_conf": "/etc/kea/kea-dhcp4.conf"}
        key, progress = "client_problems_ident:288", f"{client_problems._SERVER_KEY_PREFIXES[0]}288"
        with dbmod.jen_db() as conn, conn.cursor() as cur:
            cur.execute("INSERT INTO settings (setting_key, setting_value) VALUES (%s, 'the earlier host')", (key,))
            cur.execute("INSERT INTO settings (setting_key, setting_value) VALUES (%s, '7')", (progress,))
        between = _Between(
            monkeypatch,
            "INSERT INTO settings",
            lambda cur: cur.execute("UPDATE settings SET setting_value='theirs' WHERE setting_key=%s", (key,)),
            first=key,
        )
        assert client_problems._reset_if_endpoint_changed(server) is True
        assert between.ran == 1
        with dbmod.jen_db() as conn, conn.cursor() as cur:
            cur.execute("SELECT setting_key, setting_value FROM settings")
            stored = {row["setting_key"]: row["setting_value"] for row in cur.fetchall()}
        assert "kea.example.test" in stored[key]
        assert stored.get("client_problems_gen:288") == "1", "the new generation was not counted"
        assert progress not in stored or progress in (key, "client_problems_gen:288"), (
            "the earlier host's progress is still there"
        )

    def test_two_captured_duids_one_of_them_refreshed_by_another_thread(self, monkeypatch):
        """`device_duids.learn` reads the links, then moves each `last_seen`. Refused at the second, the pool ran that one alone and the first was lost."""
        from jen.services import device_duids

        first = device_duids.normalize("00:01:00:01:2a:2b:2c:2d:02:88:00:00:00:01")
        second = device_duids.normalize("00:01:00:01:2a:2b:2c:2d:02:88:00:00:00:02")
        macs = {first: "02:88:00:00:00:01", second: "02:88:00:00:00:02"}
        with dbmod.jen_db() as conn, conn.cursor() as cur:
            for duid, mac in macs.items():
                cur.execute("DELETE FROM device_duids WHERE duid=%s", (duid,))
                cur.execute(
                    "INSERT INTO device_duids (duid, mac, source, last_seen) VALUES (%s, %s, 'captured', '2020-01-01')",
                    (duid, mac),
                )
        monkeypatch.setattr(device_duids, "known_macs", lambda asked: set(macs.values()))
        between = _Between(
            monkeypatch,
            "UPDATE device_duids",
            lambda cur: cur.execute("UPDATE device_duids SET last_seen='2021-01-01' WHERE duid=%s", (second,)),
            first=second,
        )
        try:
            assert device_duids.learn(list(macs.items())) == 2
            with dbmod.jen_db() as conn, conn.cursor() as cur:
                cur.execute(
                    "SELECT duid FROM device_duids WHERE duid IN (%s, %s) AND last_seen > '2022-01-01'", (first, second)
                )
                moved = {row["duid"] for row in cur.fetchall()}
        finally:
            with dbmod.jen_db() as conn, conn.cursor() as cur:
                cur.execute("DELETE FROM device_duids WHERE duid IN (%s, %s)", (first, second))
        assert between.ran == 1
        assert moved == {first, second}

    def test_twelve_requests_at_once_with_one_api_key(self, app):
        """Nothing staged: twelve threads, one key, `last_used` old enough to be written. Every one is authenticated."""
        from jen.services.api_auth import api_auth

        raw = "q288u-twelve-at-once"
        key_id = _api_key(raw)
        refused = []
        try:
            for _round in range(5):
                with dbmod.jen_db() as conn, conn.cursor() as cur:
                    cur.execute("UPDATE api_keys SET last_used=NULL WHERE id=%s", (key_id,))
                gate = threading.Barrier(12)

                def one(gate=gate):
                    with app.test_request_context(headers={"Authorization": f"Bearer {raw}"}):
                        gate.wait(timeout=30)
                        if api_auth() is None:
                            refused.append(1)

                threads = [threading.Thread(target=one) for _ in range(12)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=60)
        finally:
            with dbmod.jen_db() as conn, conn.cursor() as cur:
                cur.execute("DELETE FROM api_keys WHERE id=%s", (key_id,))
        assert len(refused) == 0, f"{len(refused)} of 60 requests were refused"


def _values(*keys):
    other = _other()
    try:
        with other.cursor() as cur:
            cur.execute("SELECT setting_key, setting_value FROM settings WHERE setting_key IN (%s, %s, %s)", keys)
            return dict(cur.fetchall())
    finally:
        other.close()


def _seed(*keys):
    with dbmod.jen_db() as conn, conn.cursor() as cur:
        for key in keys:
            cur.execute("INSERT INTO settings (setting_key, setting_value) VALUES (%s, '0')", (key,))


class TestAStatementIsNeverRunAgain:
    """Row E4, on every server. What a failed statement inside a `with jen_db()` / `kea_db()` block leaves behind: nothing, and the caller is told."""

    KEYS = ("q288u:a", "q288u:b", "q288u:c")

    @pytest.mark.parametrize("opener", ["jen_db", "kea_db"])
    def test_a_connection_lost_between_two_statements(self, opener):
        _seed(*self.KEYS)
        with pytest.raises(pymysql.err.OperationalError), getattr(dbmod, opener)() as conn, conn.cursor() as cur:
            cur.execute("UPDATE settings SET setting_value='first' WHERE setting_key=%s", (self.KEYS[0],))
            cur.execute("SELECT CONNECTION_ID() AS c")
            thread = cur.fetchone()["c"]
            other = _other()
            try:
                other.cursor().execute(f"KILL {int(thread)}")
            finally:
                other.close()
            cur.execute("UPDATE settings SET setting_value='second' WHERE setting_key=%s", (self.KEYS[1],))
        assert _values(*self.KEYS) == dict.fromkeys(self.KEYS, "0")
        # and the pool hands out a working connection again
        with getattr(dbmod, opener)() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1 AS one")
            assert cur.fetchone()["one"] == 1

    @pytest.mark.parametrize("opener", ["jen_db", "kea_db"])
    def test_a_connection_lost_while_it_waited_in_the_pool_is_still_replaced(self, opener):
        """The control of `isfatal`: the pool's ping at checkout (`ping=1`) is what replaces a dead connection, and it still does, with no error to the caller."""
        with getattr(dbmod, opener)() as conn, conn.cursor() as cur:
            cur.execute("SELECT CONNECTION_ID() AS c")
            thread = cur.fetchone()["c"]
        other = _other()
        try:
            other.cursor().execute(f"KILL {int(thread)}")
        finally:
            other.close()
        # the pool is first in, first out: enough checkouts to meet the dead one again
        seen = set()
        for _ in range(30):
            with getattr(dbmod, opener)() as conn, conn.cursor() as cur:
                cur.execute("SELECT CONNECTION_ID() AS c")
                seen.add(cur.fetchone()["c"])
        assert thread not in seen
        assert seen

    def test_a_deadlock(self):
        """Jen is the victim (the other transaction is much the heavier): InnoDB has rolled the whole block back."""
        _seed(*self.KEYS)
        heavy = pymysql.connect(**TEST_DB)
        hc = heavy.cursor()
        hc.executemany(
            "INSERT INTO settings (setting_key, setting_value) VALUES (%s, 'h')", [(f"q288u:h{i}",) for i in range(300)]
        )
        hc.execute("UPDATE settings SET setting_value='theirs' WHERE setting_key=%s", (self.KEYS[1],))

        def their_second_row():
            try:
                hc.execute("UPDATE settings SET setting_value='theirs' WHERE setting_key=%s", (self.KEYS[0],))
            finally:
                heavy.commit()

        theirs = threading.Thread(target=their_second_row)
        try:
            with pytest.raises(pymysql.err.OperationalError) as refused, dbmod.jen_db() as conn, conn.cursor() as cur:
                cur.execute("UPDATE settings SET setting_value='first' WHERE setting_key=%s", (self.KEYS[2],))
                cur.execute("UPDATE settings SET setting_value='second' WHERE setting_key=%s", (self.KEYS[0],))
                theirs.start()
                time.sleep(0.5)
                cur.execute("UPDATE settings SET setting_value='third' WHERE setting_key=%s", (self.KEYS[1],))
        finally:
            if theirs.ident is not None:
                theirs.join(timeout=60)
            heavy.close()
        assert refused.value.args[0] == 1213
        assert _values(*self.KEYS) == {self.KEYS[0]: "theirs", self.KEYS[1]: "theirs", self.KEYS[2]: "0"}

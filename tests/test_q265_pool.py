"""
tests/test_q265_pool.py
───────────────────────
Q265 (a step toward 7.3.0-beta.2), BO1 of the pass on v7.3.0-beta.1: a thread holds ONE connection of a Kea pool, and a wait for a pool ends.

7.3.0-beta.1 put every Kea statement behind `jen.services.kea_store`, where each function opens its own `kea_db()`. Five routes called such a
function while they held a connection of their own, so each request took two of the pool's ten; ten such requests at one slow moment held all ten
and each waited for an eleventh, for ever. The rule is at the one place a Kea connection is handed out (`jen.models.db`):

  TestOneConnectionPerThread     a nested `kea_db()` / `kea6_db()` is the connection the thread holds; the outermost block owns commit and return
  TestTheWaitEnds                a wait for a pool with nothing free ends after `POOL_WAIT_S` with a connection failure (DBUtils waited for ever)
  TestEveryPoolIsBounded         a source test: every pool of `jen/models/db.py` is made by the bounded class
  TestTenAtOnce                  the measured failure itself, on the real pool and a real lock: ten bulk releases at once all answer

The first three need no database (`--noconftest`). `tests/conftest.py` holds the rule for every test of the suite.
"""

import ast
import pathlib
import threading
import time

import pymysql
import pytest

import jen.models.db as dbmod

DB_PY = pathlib.Path(__file__).resolve().parent.parent / "jen" / "models" / "db.py"


class _Conn:
    """A connection that records what its holder did with it."""

    def __init__(self, log, name):
        self.log, self.name = log, name

    def commit(self):
        self.log.append((self.name, "commit"))

    def rollback(self):
        self.log.append((self.name, "rollback"))

    def close(self):
        self.log.append((self.name, "close"))


@pytest.fixture
def opened(monkeypatch):
    """`get_kea_db` and `get_kea6_db` replaced by openers that hand out numbered connections and record everything."""
    log = []
    counter = {"kea": 0, "kea6": 0}

    def opener(kind):
        def open_one():
            counter[kind] += 1
            name = f"{kind}{counter[kind]}"
            log.append((name, "open"))
            return _Conn(log, name)

        return open_one

    monkeypatch.setattr(dbmod, "get_kea_db", opener("kea"))
    monkeypatch.setattr(dbmod, "get_kea6_db", opener("kea6"))
    return log


def _same_db(monkeypatch, same: bool):
    monkeypatch.setattr(dbmod, "_kea6_targets_same_db", lambda: same)


class TestOneConnectionPerThread:
    def test_a_nested_block_is_the_same_connection(self, opened):
        with dbmod.kea_db() as outer, dbmod.kea_db() as inner:
            assert inner is outer
            with dbmod.kea_db() as third:
                assert third is outer
        assert opened == [("kea1", "open"), ("kea1", "commit"), ("kea1", "close")]

    def test_the_inner_block_neither_commits_nor_returns_it(self, opened):
        with dbmod.kea_db():
            with dbmod.kea_db():
                pass
            assert opened == [("kea1", "open")]
        assert opened[-2:] == [("kea1", "commit"), ("kea1", "close")]

    def test_the_next_block_after_the_outermost_opens_a_new_one(self, opened):
        with dbmod.kea_db() as first:
            pass
        with dbmod.kea_db() as second:
            pass
        assert first is not second
        assert [what for _, what in opened] == ["open", "commit", "close", "open", "commit", "close"]

    def test_an_error_caught_inside_the_outer_block_leaves_the_transaction_to_it(self, opened):
        with dbmod.kea_db():
            with pytest.raises(ValueError), dbmod.kea_db():
                raise ValueError("inner")
            assert opened == [("kea1", "open")]
        assert opened == [("kea1", "open"), ("kea1", "commit"), ("kea1", "close")]

    def test_an_error_that_leaves_both_rolls_back_once_and_returns_once(self, opened):
        with pytest.raises(ValueError), dbmod.kea_db(), dbmod.kea_db():
            raise ValueError("through both")
        assert opened == [("kea1", "open"), ("kea1", "rollback"), ("kea1", "close")]
        with dbmod.kea_db():
            pass
        assert opened[3] == ("kea2", "open")

    def test_an_opener_that_fails_leaves_nothing_held(self, monkeypatch, opened):
        def refuse():
            raise pymysql.err.OperationalError(2003, "down")

        good = dbmod.get_kea_db
        monkeypatch.setattr(dbmod, "get_kea_db", refuse)
        with pytest.raises(pymysql.err.OperationalError), dbmod.kea_db():
            pass
        monkeypatch.setattr(dbmod, "get_kea_db", good)
        with dbmod.kea_db() as db:
            assert db.name == "kea1"

    def test_a_fresh_read_inside_a_block_ends_the_holders_transaction_first(self, opened):
        """A read that must see what Kea wrote since the block began used to open a second connection for it. It is the same connection now, and
        `fresh=True` commits it first: under REPEATABLE READ the next read is then made at a new moment."""
        with dbmod.kea_db() as outer:
            with dbmod.kea_db(fresh=True) as inner:
                assert inner is outer
                assert opened == [("kea1", "open"), ("kea1", "commit")]
            with dbmod.kea_db():
                assert opened == [("kea1", "open"), ("kea1", "commit")]
        assert opened == [("kea1", "open"), ("kea1", "commit"), ("kea1", "commit"), ("kea1", "close")]

    def test_a_fresh_read_that_is_not_inside_a_block_is_a_new_connection_and_nothing_more(self, opened):
        with dbmod.kea_db(fresh=True):
            assert opened == [("kea1", "open")]
        assert opened == [("kea1", "open"), ("kea1", "commit"), ("kea1", "close")]

    def test_ipv6_on_the_same_database_is_the_same_connection(self, monkeypatch, opened):
        _same_db(monkeypatch, True)
        with dbmod.kea_db() as four, dbmod.kea6_db() as six:
            assert six is four
        with dbmod.kea6_db() as six, dbmod.kea_db() as four:
            assert four is six
        assert [what for _, what in opened] == ["open", "commit", "close", "open", "commit", "close"]

    def test_ipv6_on_a_database_of_its_own_is_a_connection_of_its_own(self, monkeypatch, opened):
        _same_db(monkeypatch, False)
        with dbmod.kea_db() as four, dbmod.kea6_db() as six:
            assert six is not four
            with dbmod.kea6_db() as again:
                assert again is six
        assert [name for name, what in opened if what == "open"] == ["kea1", "kea61"]

    def test_two_threads_never_share_one(self, opened):
        seen = {}
        inside = threading.Barrier(2, timeout=10)

        def work(key):
            with dbmod.kea_db() as db:
                inside.wait()
                with dbmod.kea_db() as nested:
                    seen[key] = (db, nested)

        threads = [threading.Thread(target=work, args=(key,)) for key in ("a", "b")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        assert seen["a"][0] is seen["a"][1] and seen["b"][0] is seen["b"][1]
        assert seen["a"][0] is not seen["b"][0]

    def test_jen_s_own_pool_is_not_shared_this_way(self, monkeypatch):
        """A nested `jen_db()` is a connection of its own, as it always was: an audit row written inside a block commits by itself."""
        log, count = [], [0]

        def open_one():
            count[0] += 1
            return _Conn(log, f"jen{count[0]}")

        monkeypatch.setattr(dbmod, "get_jen_db", open_one)
        with dbmod.jen_db() as outer:
            with dbmod.jen_db() as inner:
                assert inner is not outer
            assert ("jen2", "commit") in log and ("jen1", "commit") not in log


class _Driver:
    """The least of a DB-API module that DBUtils needs: thread safety, a connect, and its error classes."""

    threadsafety = 1

    class Error(Exception):
        pass

    OperationalError = InterfaceError = InternalError = Error

    class _Cursor:
        def execute(self, *args, **kwargs):
            return 0

        def close(self):
            pass

    class _Connection:
        def cursor(self, *args, **kwargs):
            return _Driver._Cursor()

        def commit(self):
            pass

        def rollback(self):
            pass

        def close(self):
            pass

    @staticmethod
    def connect(**kwargs):
        return _Driver._Connection()


def _small_pool(size=2):
    return dbmod._pool_class()(creator=_Driver, mincached=0, maxcached=size, maxconnections=size, blocking=True)


def _in_a_thread(fn, limit=10.0):
    """Runs `fn` on a thread of its own so a test that would hang fails; `(result, error, seconds)`."""
    box = {}

    def run():
        started = time.monotonic()
        try:
            box["result"] = fn()
        except Exception as error:
            box["error"] = error
        box["seconds"] = time.monotonic() - started

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(limit)
    assert not thread.is_alive(), f"still waiting after {limit} s: the wait for the pool did not end"
    return box.get("result"), box.get("error"), box["seconds"]


class TestTheWaitEnds:
    def test_a_wait_with_nothing_coming_free_ends_with_a_connection_failure(self, monkeypatch):
        monkeypatch.setattr(dbmod, "POOL_WAIT_S", 0.3)
        pool = _small_pool(2)
        held = [pool.connection(), pool.connection()]
        result, error, seconds = _in_a_thread(pool.connection)
        assert result is None
        assert isinstance(error, pymysql.err.OperationalError)
        assert error.args == (1040, dbmod.POOL_BUSY)
        assert 0.25 <= seconds < 5
        for con in held:
            con.close()
        con, error, _ = _in_a_thread(pool.connection)
        assert error is None and con is not None

    def test_a_waiter_is_served_when_one_comes_free_inside_the_limit(self, monkeypatch):
        monkeypatch.setattr(dbmod, "POOL_WAIT_S", 5.0)
        pool = _small_pool(1)
        held = pool.connection()
        threading.Timer(0.3, held.close).start()
        con, error, seconds = _in_a_thread(pool.connection)
        assert error is None and con is not None
        assert seconds < 4

    def test_the_sentence_names_no_host_and_no_account(self):
        assert dbmod.POOL_BUSY == "every connection to this database is in use and none came free in time"

    def test_the_limit_is_twenty_seconds(self):
        assert dbmod.POOL_WAIT_S == 20.0

    def test_dbutils_still_waits_where_this_overrides_it(self):
        """The override is of a private method of DBUtils. If a release renames it, the wait is unbounded again and this says so before a pool hangs."""
        from dbutils.pooled_db import PooledDB

        assert callable(getattr(PooledDB, "_wait_lock", None))
        assert dbmod._pool_class()._wait_lock is not PooledDB._wait_lock
        assert issubclass(dbmod._pool_class(), PooledDB)


class TestEveryPoolIsBounded:
    def test_every_pool_of_the_module_is_made_by_the_bounded_class(self):
        tree = ast.parse(DB_PY.read_text(encoding="utf-8"))
        makers = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name.startswith("_make_")]
        assert sorted(node.name for node in makers) == ["_make_jen_pool", "_make_kea6_pool", "_make_kea_pool"]
        for node in makers:
            source = ast.unparse(node)
            assert "PooledDB = _pool_class()" in source, node.name
            assert "import PooledDB" not in source, node.name

    def test_dbutils_own_class_is_imported_in_one_place(self):
        tree = ast.parse(DB_PY.read_text(encoding="utf-8"))
        where = []
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                for inner in ast.walk(node):
                    if isinstance(inner, ast.ImportFrom) and inner.module == "dbutils.pooled_db":
                        where.append(node.name)
        assert where == ["_pool_class"]

    def test_the_two_kea_context_managers_go_through_the_one_per_thread_door(self):
        tree = ast.parse(DB_PY.read_text(encoding="utf-8"))
        bodies = {node.name: ast.unparse(node) for node in tree.body if isinstance(node, ast.FunctionDef)}
        assert "_one_per_thread('kea', get_kea_db, fresh)" in bodies["kea_db"]
        assert "_one_per_thread('kea' if _kea6_targets_same_db() else 'kea6', get_kea6_db)" in bodies["kea6_db"]
        assert "_one_per_thread" not in bodies["jen_db"]


class TestTenAtOnce:
    """BO1 as it was measured: ten bulk releases at once while a second session holds `hosts` (any slow moment of Kea's database). On 7.3.0-beta.1
    none of the ten answered and no later request did. The real pool, the real routes, a real lock; one thread per request, as gunicorn gives."""

    N = 10

    def test_ten_bulk_releases_at_once_all_answer_and_the_pool_is_free_after(
        self, app, db, logged_in_client, monkeypatch
    ):
        from jen import extensions

        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "S1", "cidr": "10.1.0.0/24"}})
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease4")
            cur.execute("DELETE FROM hosts")
            for last in (5, 6):
                cur.execute(
                    "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, hostname, state) "
                    "VALUES (INET_ATON(%s), UNHEX(%s), 3600, NOW() + INTERVAL 1 HOUR, 1, 'h', 0)",
                    (f"10.1.0.{last}", f"aabbcc00000{last}"),
                )
        db.commit()
        cookie = logged_in_client.get_cookie("session").value
        lock = pymysql.connect(
            host=extensions.KEA_DB_HOST,
            port=int(extensions.KEA_DB_PORT or 3306),
            user=extensions.KEA_DB_USER,
            password=extensions.KEA_DB_PASS,
            database=extensions.KEA_DB_NAME,
            autocommit=True,
        )
        answers = []

        def one():
            client = app.test_client()
            client.set_cookie("session", cookie)
            answers.append(client.post("/leases/bulk-release", data={"ips[]": ["10.1.0.5", "10.1.0.6"]}).status_code)

        try:
            lock.cursor().execute("LOCK TABLES hosts WRITE")
            threads = [threading.Thread(target=one, daemon=True) for _ in range(self.N)]
            for thread in threads:
                thread.start()
            time.sleep(2)
            assert answers == [], (
                "a request answered while the reservation table was held: the test did not reach the point it is about"
            )
            lock.cursor().execute("UNLOCK TABLES")
            for thread in threads:
                thread.join(15)
        finally:
            lock.close()
        assert sorted(answers) == [302] * self.N
        with db.cursor() as cur:
            cur.execute("SELECT state FROM lease4 ORDER BY address")
            assert [row["state"] for row in cur.fetchall()] == []  # (Q266) released is deleted
        after = logged_in_client.get("/api/stats")
        assert after.status_code == 200

"""
tests/test_q266_store.py
────────────────────────
Q266 (7.3.0-beta.2): the door's second half of the lease work, with no database.

  TestLeaseWritesThroughKea      a release and "delete stale" are `lease4-del`, one a lease; result 3 is not a fault; a fault part-way says how many
                                 stand; Jen's reading is forgotten after every write
  TestAReleaseIsADeleteOnMySQL   the SQL engine's release statement deletes the row: it marked it declined (state 1) until this release
  TestNoDatabaseStatements       `no_database.NoReservations`: EVERY statement of the engine is tried on it, and each either answers what an empty
                                 reservation table answers or raises; none dials
  TestWhichStatementsACallerGets `statements(beside_leases=True)` over the four `[kea_db]` shapes; a caller that IS the reservations is refused
  TestRequiredHooks              the hooks an install needs follow where it reads each half
  TestWhatKeaSays                `facts.detect` keeps the types and the hook names and nothing else; the disagreements; the switches
  TestTheCheckedChange           `facts.change_leases`: every refusal writes nothing; a change writes one value and forgets the reading
  TestAddingAHook                `kea_config_edit.add_hook_library`
  TestARouteShowsOnlyTheStoresOwnSentence   the narrow clause above every broad one that answered for a read of the store

`py -m pytest --noconftest tests/test_q266_store.py -q` runs it anywhere.
"""

import ast
import contextlib
import inspect
import pathlib
import time
import types

import pytest

from jen import extensions
from jen.services import health, kea_config_edit, kea_store
from jen.services import kea as kea_svc
from jen.services.kea_store import api_engine, facts, host_set, no_database, sql_engine
from jen.services.kea_store.model import API, SQL, NotOnThisStore, Scope, StoreUnavailable
from tests._kea_leases_standin import KeaInMemory, lease

ROOT = pathlib.Path(__file__).resolve().parent.parent
NOW = int(time.time())
SERVER = {"id": 1, "name": "kea-one"}
EVERY = Scope.ALL


def _leases():
    return [
        lease("10.1.0.10", "aa:bb:cc:00:00:10", 1, "alpha", cltt=NOW - 100, valid_lft=3600),
        lease(
            "10.1.0.11",
            "aa:bb:cc:00:00:11",
            1,
            "bravo",
            cltt=NOW - 100,
            valid_lft=3600,
            client_id="01:aa:bb:cc:00:00:11",
        ),
        lease("10.1.0.14", "aa:bb:cc:00:00:14", 1, "delta", state=1, cltt=NOW - 1000, valid_lft=86400),  # declined
        lease("10.1.0.15", "aa:bb:cc:00:00:15", 1, "echo", state=2, cltt=NOW - 9000, valid_lft=3600),  # reclaimed
        lease(
            "10.2.0.15", "aa:bb:cc:00:00:25", 2, "foxtrot", state=2, cltt=NOW - 9000, valid_lft=3600
        ),  # reclaimed, subnet 2
    ]


@pytest.fixture
def kea(monkeypatch):
    found = KeaInMemory(_leases())
    monkeypatch.setattr(kea_svc, "kea_command", found)
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: SERVER)
    # (Q269) the one server these tests stand in for: a lease delete goes to every configured server
    monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
    monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
    monkeypatch.setattr(api_engine, "_now", lambda: NOW + 1)
    api_engine.SNAPSHOT.drop()
    yield found
    api_engine.SNAPSHOT.drop()


def _config(monkeypatch, host, leases=True, hosts=True):
    monkeypatch.setattr(extensions, "KEA_DB_HOST", host)
    monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", leases)
    monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", hosts)


class TestLeaseWritesThroughKea:
    def test_a_release_deletes_the_lease_and_says_one(self, kea):
        assert kea_store.active_lease_to_release("10.1.0.10", scope=EVERY) == {
            "subnet_id": 1,
            "mac_hex": "AABBCC000010",
            "client_id_hex": "",
        }
        assert kea_store.release_lease("10.1.0.10", scope=EVERY) == 1
        assert kea.calls[-1] == ("lease4-del", {"ip-address": "10.1.0.10"})
        assert kea_store.active_lease_to_release("10.1.0.10", scope=EVERY) is None
        assert [found["ip-address"] for found in kea.leases].count("10.1.0.10") == 0

    def test_the_row_a_release_reads_carries_the_client_identifier(self, kea):
        assert kea_store.active_lease_to_release("10.1.0.11", scope=EVERY)["client_id_hex"] == "01AABBCC000011"

    def test_a_lease_that_is_already_gone_is_zero_and_no_fault(self, kea):
        assert kea_store.release_lease("10.1.0.99", scope=EVERY) == 0
        assert kea.calls == [("lease4-del", {"ip-address": "10.1.0.99"})]

    @pytest.mark.parametrize("text", ["", "not an address", "10.1.0.010", "10.1.0.10 ", "::1"])
    def test_text_that_is_no_address_is_zero_and_asks_kea_nothing(self, kea, text):
        assert kea_store.release_lease(text, scope=EVERY) == 0
        assert kea.calls == []

    def test_the_reading_is_forgotten_after_a_release(self, kea):
        assert kea_store.active_counts([1], scope=EVERY) == {1: 2}
        walks = len([c for c, _ in kea.calls if c == "lease4-get-page"])
        kea_store.release_lease("10.1.0.10", scope=EVERY)
        assert kea_store.active_counts([1], scope=EVERY) == {1: 1}
        assert len([c for c, _ in kea.calls if c == "lease4-get-page"]) == walks + 1

    @pytest.mark.parametrize(
        "reply, sentence",
        [
            ({"result": 2, "text": "'lease4-del' command not supported."}, api_engine.NO_HOOK.format(server="kea-one")),
            (
                {"result": 1, "text": "something inside Kea"},
                api_engine.WRITE_REFUSED.format(server="kea-one", command="lease4-del"),
            ),
            (
                {"result": 1, "text": "timed out", "transport": "timeout"},
                api_engine.NO_ANSWER.format(server="kea-one", text="timed out"),
            ),
            ({"result": True, "text": "a result that is not a number"}, None),
        ],
    )
    def test_a_release_kea_did_not_do_is_an_error_with_its_sentence(self, kea, reply, sentence):
        kea.fail["lease4-del"] = reply
        with pytest.raises(StoreUnavailable) as caught:
            kea_store.release_lease("10.1.0.10", scope=EVERY)
        if sentence is not None:
            assert caught.value.sentence == sentence
        assert caught.value.done == 0
        assert "something inside Kea" not in caught.value.sentence

    def test_delete_stale_deletes_what_is_out_of_state_zero_and_nothing_else(self, kea):
        assert kea_store.delete_stale_leases(scope=EVERY) == 3
        assert sorted(a["ip-address"] for c, a in kea.calls if c == "lease4-del") == [
            "10.1.0.14",
            "10.1.0.15",
            "10.2.0.15",
        ]
        assert sorted(found["ip-address"] for found in kea.leases) == ["10.1.0.10", "10.1.0.11"]

    def test_delete_stale_follows_the_scope(self, kea):
        assert kea_store.delete_stale_leases(scope=Scope.of([2])) == 1
        assert [a["ip-address"] for c, a in kea.calls if c == "lease4-del"] == ["10.2.0.15"]

    def test_delete_stale_reads_kea_now_and_never_an_older_reading(self, kea):
        kea_store.active_counts([1], scope=EVERY)
        kea.leases.append(lease("10.1.0.16", "aa:bb:cc:00:00:16", 1, "golf", state=2, cltt=NOW - 9000, valid_lft=3600))
        assert kea_store.delete_stale_leases(scope=EVERY) == 4

    def test_a_lease_kea_reclaimed_first_is_not_counted_and_is_no_fault(self, kea):
        real = kea._delete

        def gone_first(ip):
            if ip == "10.1.0.14":
                kea.leases = [found for found in kea.leases if found["ip-address"] != ip]
                return False
            return real(ip)

        kea._delete = gone_first
        assert kea_store.delete_stale_leases(scope=EVERY) == 2

    def test_a_fault_part_way_says_how_many_stand(self, kea):
        real = kea.__call__
        seen = []

        class Faulty:
            calls = kea.calls

            def __call__(self, command, *args, **kwargs):
                if command == "lease4-del":
                    seen.append(command)
                    if len(seen) == 3:
                        return {"result": 1, "text": "timed out", "transport": "timeout"}
                return real(command, *args, **kwargs)

        import jen.services.kea as kea_module

        kea_module.kea_command = Faulty()  # the fixture's monkeypatch puts the module back
        with pytest.raises(StoreUnavailable) as caught:
            kea_store.delete_stale_leases(scope=EVERY)
        assert caught.value.done == 2
        assert caught.value.sentence == api_engine.STOPPED_PART_WAY.format(
            server="kea-one", done=2, text=api_engine.NO_ANSWER.format(server="kea-one", text="timed out")
        )
        assert len(kea.leases) == 3

    def test_a_fault_on_the_first_delete_is_the_fault_itself(self, kea):
        kea.fail["lease4-del"] = {"result": 2, "text": "not supported"}
        with pytest.raises(StoreUnavailable) as caught:
            kea_store.delete_stale_leases(scope=EVERY)
        assert caught.value.done == 0 and caught.value.sentence == api_engine.NO_HOOK.format(server="kea-one")

    def test_the_reading_is_forgotten_after_a_delete_that_failed_too(self, kea):
        kea_store.active_counts([1], scope=EVERY)
        kea.fail["lease4-del"] = {"result": 2, "text": "not supported"}
        with pytest.raises(StoreUnavailable):
            kea_store.delete_stale_leases(scope=EVERY)
        assert kea_store.snapshot_facts() is None

    def test_the_delete_command_is_written_in_one_function(self):
        source = (ROOT / "jen/services/kea_store/api_engine.py").read_text(encoding="utf-8")
        assert source.count('"lease4-del"') == 1


class TestAReleaseIsADeleteOnMySQL:
    def test_the_statement_deletes_and_no_statement_of_the_tree_marks_a_lease_declined(self):
        source = inspect.getsource(sql_engine.release_lease)
        assert '"DELETE FROM lease4 WHERE inet_ntoa(address)=%s"' in source
        for path in list((ROOT / "jen").rglob("*.py")) + list((ROOT / "plugins").rglob("*.py")):
            text = " ".join(path.read_text(encoding="utf-8").lower().split())
            assert "update lease4 set state" not in text, path

    def test_the_row_a_release_reads_names_the_client_identifier_on_both_engines(self):
        assert "client_id_hex" in inspect.getsource(sql_engine.active_lease_to_release)
        assert "client_id_hex" in inspect.getsource(api_engine.active_lease_to_release)


def _statement_methods():
    out = []
    for name, found in vars(sql_engine.Statements).items():
        if not inspect.isfunction(found) or name.startswith("_"):
            continue
        if name in ("over", "cursor", "fetchone", "fetchall", "commit", "rollback", "close", "pool_use"):
            continue
        out.append(name)
    return sorted(out)


class _Anything(dict):
    """An argument that stands for whatever a statement is handed: a string where one is formatted, a row where one is read."""

    def __missing__(self, key):
        return "aabbcc000010"

    def format(self, **_kwargs):
        return "dhcp_identifier_type=0 AND dhcp4_subnet_id IS NOT NULL"

    def keys(self):
        return [1]

    def replace(self, *_args):
        return "aabbcc000010"


def _arguments(name):
    parameters = [p for p in inspect.signature(getattr(sql_engine.Statements, name)).parameters if p != "self"]
    values = {
        "where": ["1=1"],
        "params": [],
        "limit": 5,
        "placeholders": "%s",
        "marks": "%s",
        "mac_hexes": ["AABBCC000010"],
        "host_ids": [1],
        "where_str": "1=1",
        "sort_col": "h.ipv4_address",
        "direction": "ASC",
        "limit_clause": "",
        "subnet_filter": 1,
    }
    return {p: values.get(p, _Anything()) for p in parameters}


class TestNoDatabaseStatements:
    @pytest.mark.parametrize("name", _statement_methods())
    def test_every_statement_answers_as_an_empty_table_or_raises(self, name):
        with no_database.statements() as db, db.cursor() as cur:
            assert cur is db
            source = " ".join(inspect.getsource(getattr(sql_engine.Statements, name)).lower().split())
            reads_leases = "lease4" in source or "lease6" in source
            writes = any(word in source for word in ('"insert ', '"update ', '"delete ', '"""insert ', "insert into"))
            try:
                getattr(cur, name)(**_arguments(name))
            except StoreUnavailable as error:
                assert reads_leases or writes, f"{name} only reads the reservation tables and was refused"
                assert error.sentence in (no_database.LEASE_TABLE, no_database.NOT_A_READ)
                return
            assert not reads_leases and not writes, (
                f"{name} was answered and it is not a read of the reservation tables"
            )
            rows = cur.fetchall()
            assert rows in ([], [{"cnt": 0}])
            assert cur.fetchone() in (None, {"cnt": 0})
            assert cur.rowcount == 0

    def test_the_list_above_is_every_statement_of_the_engine(self):
        assert len(_statement_methods()) >= 58  # (Q267) five statements by row id went, three by key came
        assert "reserved_subnets_of_client_id" in _statement_methods()

    def test_a_count_over_an_empty_table_is_one_row_of_zero(self):
        with no_database.statements() as db:
            db.dashboard_api_stats_1(subnet_id=1)
            assert db.fetchone() == {"cnt": 0}
            db.kea6_count_reservations6_by_subnet_1()  # a count per group has no group to answer for
            assert db.fetchall() == []

    def test_it_holds_no_connection_and_its_commit_is_nothing(self):
        with no_database.statements() as db:
            assert db._conn is None
            assert db.commit() is None and db.rollback() is None
            with pytest.raises(StoreUnavailable):
                db.pool_use(1, [])

    def test_the_module_opens_nothing(self):
        tree = ast.parse((ROOT / "jen/services/kea_store/no_database.py").read_text(encoding="utf-8"))
        names = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)} | {
            node.id for node in ast.walk(tree) if isinstance(node, ast.Name)
        }
        assert not names & {"kea_db", "kea6_db", "get_kea_db", "connect", "kea_command"}


class TestWhichStatementsACallerGets:
    """(Q268) `statements()` is never refused for want of reservations in Kea's database: where they are not there it gives `HostRows`,
    the same names answered from Kea. `no_database.NoReservations` is for a caller beside leases on an install with no Kea server to
    ask and no table: `docs` DESIGN table "When which implementation answers"."""

    def _kind(self, monkeypatch, servers, **kwargs):
        opened = []

        held = types.SimpleNamespace(
            _conn=None, _cur=object()
        )  # what a holder's connection has: HostRows reads these two

        @contextlib.contextmanager
        def connection(fresh=False):
            opened.append(fresh)
            yield held

        monkeypatch.setattr(sql_engine, "statements", connection)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"name": "kea-one"}] if servers else [])
        with kea_store.statements(**kwargs) as got:
            if got is held:
                return "database", opened
            return type(got).__name__, opened

    @pytest.mark.parametrize(
        "host, leases, hosts, servers, expected, opened",
        [
            ("db.example", True, True, True, "database", [False]),
            ("db.example", False, True, True, "database", [False]),
            ("db.example", True, False, False, "database", [False]),
            ("db.example", True, False, True, "HostRows", [False]),
            ("db.example", False, False, False, "NoReservations", []),
            ("db.example", False, False, True, "HostRows", []),
            ("", True, True, False, "NoReservations", []),
            ("", True, True, True, "HostRows", []),
        ],
    )
    def test_beside_leases_is_never_refused(self, monkeypatch, host, leases, hosts, servers, expected, opened):
        _config(monkeypatch, host, leases, hosts)
        kind, was_opened = self._kind(monkeypatch, servers, beside_leases=True)
        assert (kind, was_opened) == (expected, opened)

    @pytest.mark.parametrize(
        "host, leases, hosts", [("", True, True), ("db.example", True, False), ("db.example", False, False)]
    )
    def test_a_caller_that_is_the_reservations_is_answered_from_kea_where_the_database_has_none(
        self, monkeypatch, host, leases, hosts
    ):
        _config(monkeypatch, host, leases, hosts)
        kind, _opened = self._kind(monkeypatch, True)
        assert kind == "HostRows"
        assert kea_store.reservations_readable() == (True, "")
        # `available` and `needs_sql` still say whether the DATABASE holds them
        ok, sentence = kea_store.available(kea_store.HOSTS)
        assert not ok
        assert sentence.endswith("This needs Kea's reservations in a MySQL database that Jen reads ([kea_db]).")
        with pytest.raises(StoreUnavailable) as caught:
            kea_store.needs_sql(kea_store.HOSTS)
        assert caught.value.sentence == sentence

    @pytest.mark.parametrize("host, leases", [("", True), ("db.example", False)])
    def test_with_no_kea_server_and_no_table_the_reservations_page_is_told_so(self, monkeypatch, host, leases):
        _config(monkeypatch, host, leases, False)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        assert kea_store.reservations_readable() == (False, host_set.NO_SERVER)

    def test_available_says_yes_with_no_sentence(self, monkeypatch):
        _config(monkeypatch, "db.example")
        assert kea_store.available(kea_store.HOSTS) == (True, "")
        assert kea_store.available(kea_store.LEASES) == (True, "")
        with pytest.raises(ValueError):
            kea_store.available("leases6")

    def test_the_callers_beside_leases_and_the_callers_that_are_the_reservations(self):
        """Every `statements(` of the tree outside the door: which kind each file's callers are. A new caller is added here with its kind."""
        beside, plain = {}, {}
        for path in sorted((ROOT / "jen").rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith("jen/services/kea_store/"):
                continue
            text = path.read_text(encoding="utf-8")
            for alias in ("__store.statements(", "_store.statements("):
                text = text.replace(alias, "STORE.statements(")
            if text.count("STORE.statements(beside_leases=True)"):
                beside[rel] = text.count("STORE.statements(beside_leases=True)")
            rest = text.count("STORE.statements(") - text.count("STORE.statements(beside_leases=True)")
            if rest:
                plain[rel] = rest
        assert beside == {
            "jen/routes/api.py": 1,
            "jen/routes/dashboard.py": 3,
            "jen/routes/ddns.py": 1,
            "jen/routes/devices.py": 1,
            "jen/routes/leases.py": 5,
            "jen/routes/search.py": 1,
            "jen/routes/subnets.py": 2,
            "jen/services/alerts.py": 1,
            "jen/services/client_problems.py": 1,
            "jen/services/client_subject.py": 3,
            "jen/services/health.py": 1,
            # (Q271) the plugins' reads: every current lease, and every reservation Kea would use, each beside the leases
            "jen/services/plugin_store.py": 2,
        }
        # the three REST reservation routes and the Reservations blueprint: refused with the sentence where reservations are not read
        # (Q267) and the notes' own module, which reads the keys of row ids only after it asked that reservations are read from the database
        assert set(plain) == {"jen/routes/api.py", "jen/routes/reservations.py", "jen/services/reservation_notes.py"}
        # (Q268) the notes' module holds three: the identity of the database being read (`_current_identity`), the keys of row ids (`_keys_of_hosts`)
        # and the count of notes with no reservation (`without_a_reservation`)
        # (Q269, BR10) the REST create asks `taken_by_another` on its own read before it writes: five
        assert plain["jen/routes/api.py"] == 5 and plain["jen/services/reservation_notes.py"] == 3


class TestRequiredHooks:
    @pytest.mark.parametrize(
        "host, leases, hosts, expected",
        [
            ("db.example", True, True, {facts.HOST_HOOK}),
            ("db.example", False, True, {facts.HOST_HOOK, facts.LEASE_HOOK}),
            ("db.example", True, False, set()),
            ("", True, True, {facts.LEASE_HOOK}),
        ],
    )
    def test_they_follow_where_each_half_is_read(self, monkeypatch, host, leases, hosts, expected):
        _config(monkeypatch, host, leases, hosts)
        assert set(kea_store.required_hooks()) == expected
        assert all(why for why in kea_store.required_hooks().values())

    def test_an_install_on_keas_mysql_database_needs_what_health_always_named(self, monkeypatch):
        _config(monkeypatch, "db.example")
        # (Q268) the door's sentence now names `reservation-get-page` too (the list is read through it); `health._REQUIRED_HOOKS` keeps the older
        # words, so the library is held equal and every command Health names is in the door's sentence
        found = kea_store.required_hooks()
        assert set(found) == set(health._REQUIRED_HOOKS)
        for library, why in health._REQUIRED_HOOKS.items():
            for command in ("reservation-add", "reservation-del"):
                assert command in why and command in found[library], (library, command)

    def test_health_and_the_wizard_read_the_one_function(self, monkeypatch):
        from jen.services import setup_wizard

        assert "__store.required_hooks()" in inspect.getsource(health._kea_hooks)
        _config(monkeypatch, "")
        assert setup_wizard.hook_loss() == {
            "ha_commands": setup_wizard.HOOK_LOSS["ha_commands"],
            "lease_cmds": setup_wizard.LEASE_HOOK_LOSS,
        }
        _config(monkeypatch, "db.example")
        assert setup_wizard.hook_loss() == setup_wizard.HOOK_LOSS


SECRET = "s3cret-of-the-kea-database"


class TestWhatKeaSays:
    def test_only_the_types_and_the_hook_names_are_kept(self):
        found = facts.detect(
            {
                "lease-database": {"type": "MySQL", "host": "db.internal", "user": "kea", "password": SECRET},
                "hosts-databases": [{"type": "postgresql", "password": SECRET}, {"type": "mysql", "password": SECRET}],
                "hooks-libraries": [
                    {"library": "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_lease_cmds.so"},
                    {"library": "libdhcp_host_cmds.so", "parameters": {"password": SECRET}},
                    "not an entry",
                ],
            }
        )
        assert found == facts.Found("mysql", ("postgresql", "mysql"), frozenset({facts.LEASE_HOOK, facts.HOST_HOOK}))
        assert SECRET not in repr(found) and "db.internal" not in repr(found)

    def test_kea_with_no_lease_database_section_keeps_a_lease_file(self):
        assert facts.detect({}) == facts.Found("memfile", (), frozenset())
        assert facts.detect({"lease-database": {"type": "memfile"}, "hosts-database": {"type": "mysql"}}).hosts == (
            "mysql",
        )

    @pytest.mark.parametrize("reply", [None, [], "Dhcp4", 7])
    def test_what_is_not_a_section_is_no_answer(self, reply):
        assert facts.detect(reply) is None

    def test_ask_reads_the_active_servers_running_configuration(self, monkeypatch):
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: SERVER)
        asked = []

        def command(name, service, server=None, **_kwargs):
            asked.append((name, service, server))
            return {"result": 0, "arguments": {"Dhcp4": {"lease-database": {"type": "postgresql", "password": SECRET}}}}

        monkeypatch.setattr(kea_svc, "kea_command", command)
        assert facts.ask() == facts.Found("postgresql", (), frozenset())
        assert asked == [("config-get", "dhcp4", SERVER)]
        monkeypatch.setattr(kea_svc, "kea_command", lambda *a, **k: {"result": 1, "text": "no", "transport": "connect"})
        assert facts.ask() is None

    @pytest.mark.parametrize(
        "leases, hosts, found, expected",
        [
            (SQL, SQL, facts.Found("mysql", ("mysql",), frozenset()), []),
            (SQL, SQL, facts.Found("memfile", ("mysql",), frozenset()), ["fail"]),
            (SQL, SQL, facts.Found("mysql", (), frozenset()), ["warn"]),
            (API, SQL, facts.Found("memfile", ("mysql",), frozenset()), ["fail"]),
            (API, SQL, facts.Found("memfile", ("mysql",), frozenset({facts.LEASE_HOOK})), []),
            # Q268: with reservations asked of Kea and Kea naming a hosts database, its host hook must load; without a hosts database there is nothing to ask
            (API, API, facts.Found("postgresql", ("postgresql",), frozenset({facts.LEASE_HOOK})), ["fail"]),
            (API, API, facts.Found("mysql", ("mysql",), frozenset({facts.LEASE_HOOK})), ["fail"]),
            (API, API, facts.Found("mysql", ("mysql",), frozenset({facts.LEASE_HOOK, facts.HOST_HOOK})), []),
            (API, API, facts.Found("mysql", (), frozenset({facts.LEASE_HOOK})), []),
            (SQL, API, facts.Found("postgresql", (), frozenset()), ["fail"]),
        ],
    )
    def test_the_disagreements(self, leases, hosts, found, expected):
        info = kea_store.StoreInfo(leases, hosts, "")
        assert [severity for severity, _sentence in facts.mismatches(info, found)] == expected
        for _severity, sentence in facts.mismatches(info, found):
            assert sentence.endswith(".") and "http" not in sentence

    def test_the_switches_an_operators_save_writes(self):
        assert facts.switches(facts.Found("mysql", ("mysql",), frozenset())) == [
            ("kea_db", "leases", "yes"),
            ("kea_db", "reservations", "yes"),
        ]
        assert facts.switches(facts.Found("memfile", ("mysql",), frozenset())) == [
            ("kea_db", "leases", "no"),
            ("kea_db", "reservations", "yes"),
        ]
        assert facts.switches(facts.Found("mysql", ("postgresql",), frozenset())) == [
            ("kea_db", "leases", "yes"),
            ("kea_db", "reservations", "no"),
        ]

    def test_the_engine_is_never_chosen_from_keas_answer(self):
        """KEASTORE-006: `engine()` reads `jen.config` alone. `facts` writes a switch only inside the three functions an operator's own save calls."""
        assert "kea_command" not in inspect.getsource(kea_store.engine) and "facts" not in inspect.getsource(
            kea_store.engine
        )
        source = (ROOT / "jen/services/kea_store/facts.py").read_text(encoding="utf-8")
        # two writers of `[kea_db]` (Q268): `change_leases` writes `leases`, `change_hosts` writes `reservations`; each writes what the caller asked
        # for (`target`), never a value read from Kea's reply
        calls = source.split("write_values(")[1:]
        assert len(calls) == 2
        for call in calls:
            argument = call.splitlines()[0]
            assert "target" in argument and "found" not in argument, argument
        assert sum('("kea_db", "leases", "yes" if target' in call for call in calls) == 1
        assert sum('("kea_db", "reservations", "yes" if target' in call for call in calls) == 1
        writers = []
        for path in sorted((ROOT / "jen").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            if '"kea_db", "leases"' in text or "facts.switches(" in text or "__facts.switches(" in text:
                writers.append(path.relative_to(ROOT).as_posix())
        assert writers == [
            "jen/config.py",
            "jen/routes/settings/infrastructure.py",
            "jen/services/kea_store/facts.py",
            "jen/services/setup_wizard.py",
        ]


class TestTheCheckedChange:
    @pytest.fixture
    def written(self, monkeypatch):
        from jen.config import app_config

        out = []
        monkeypatch.setattr(app_config, "write_values", lambda items, **_kwargs: out.append(list(items)))
        return out

    def test_to_kea_reads_the_leases_once_and_saves(self, kea, written, monkeypatch):
        _config(monkeypatch, "db.example")
        assert facts.change_leases(API) == (True, facts.NOW_FROM_KEA.format(count=5))
        assert written == [[("kea_db", "leases", "no")]]
        assert api_engine.SNAPSHOT.facts() is None

    def test_to_kea_is_refused_when_kea_cannot_be_read(self, kea, written, monkeypatch):
        _config(monkeypatch, "db.example")
        kea.fail["lease4-get-page"] = {"result": 2, "text": "not supported"}
        changed, sentence = facts.change_leases(API)
        assert not changed and sentence == facts.KEA_REFUSED.format(why=api_engine.NO_HOOK.format(server="kea-one"))
        assert written == []

    def test_what_it_already_is_changes_nothing(self, kea, written, monkeypatch):
        _config(monkeypatch, "")
        assert facts.change_leases(API) == (False, facts.ALREADY)
        _config(monkeypatch, "db.example")
        assert facts.change_leases(SQL) == (False, facts.ALREADY)
        assert written == [] and kea.calls == []

    def _to_database(self, monkeypatch, found, rows=7):
        _config(monkeypatch, "db.example", leases=False)
        monkeypatch.setattr(facts, "ask", lambda server=None: found)
        if isinstance(rows, Exception):

            def boom():
                raise rows

            monkeypatch.setattr(sql_engine, "lease_table_rows", boom)
        else:
            monkeypatch.setattr(sql_engine, "lease_table_rows", lambda: rows)
        return facts.change_leases(SQL)

    def test_to_the_database_needs_kea_to_say_mysql_and_the_table_to_answer(self, written, monkeypatch):
        assert self._to_database(monkeypatch, facts.Found("mysql", (), frozenset())) == (
            True,
            facts.NOW_FROM_DATABASE.format(count=7),
        )
        assert written == [[("kea_db", "leases", "yes")]]

    def test_no_database_named(self, written, monkeypatch):
        _config(monkeypatch, "")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
        assert facts.change_leases(SQL) == (False, facts.NO_DATABASE)
        assert written == []

    def test_kea_did_not_say(self, written, monkeypatch):
        assert self._to_database(monkeypatch, None) == (False, facts.KEA_DID_NOT_SAY)
        assert written == []

    @pytest.mark.parametrize("kind", ["memfile", "postgresql"])
    def test_kea_says_its_leases_are_elsewhere(self, written, monkeypatch, kind):
        changed, sentence = self._to_database(monkeypatch, facts.Found(kind, (), frozenset()))
        assert not changed and sentence == facts.KEA_NOT_MYSQL.format(store=facts.store_name(kind))
        assert written == []

    def test_the_table_cannot_be_read(self, written, monkeypatch, caplog):
        changed, sentence = self._to_database(
            monkeypatch,
            facts.Found("mysql", (), frozenset()),
            rows=RuntimeError(f"Access denied using password {SECRET}"),
        )
        assert not changed and sentence == facts.TABLE_UNREADABLE
        assert written == [] and SECRET not in caplog.text

    def test_what_is_neither_place_is_a_programming_error(self):
        with pytest.raises(ValueError):
            facts.change_leases("memfile")


class TestAddingAHook:
    def test_the_bare_name_is_appended_and_the_callers_config_is_not_touched(self):
        cfg = {"Dhcp4": {"hooks-libraries": [{"library": "/x/libdhcp_host_cmds.so"}]}}
        new, code = kea_config_edit.add_hook_library(cfg, "libdhcp_lease_cmds.so")
        assert code == "ok"
        assert new["Dhcp4"]["hooks-libraries"] == [
            {"library": "/x/libdhcp_host_cmds.so"},
            {"library": "libdhcp_lease_cmds.so"},
        ]
        assert cfg["Dhcp4"]["hooks-libraries"] == [{"library": "/x/libdhcp_host_cmds.so"}]

    def test_a_config_with_no_list_gets_one(self):
        new, code = kea_config_edit.add_hook_library({"Dhcp4": {}}, "libdhcp_lease_cmds.so")
        assert code == "ok" and new["Dhcp4"]["hooks-libraries"] == [{"library": "libdhcp_lease_cmds.so"}]

    @pytest.mark.parametrize("there", ["libdhcp_lease_cmds.so", "/usr/lib/kea/hooks/libdhcp_lease_cmds.so"])
    def test_a_library_already_loaded_from_any_directory_is_present(self, there):
        cfg = {"Dhcp4": {"hooks-libraries": [{"library": there, "parameters": {"a": 1}}]}}
        new, code = kea_config_edit.add_hook_library(cfg, "libdhcp_lease_cmds.so")
        assert code == "present" and new == cfg

    @pytest.mark.parametrize(
        "name", ["", "/tmp/libdhcp_lease_cmds.so", "libdhcp_lease_cmds.so; rm", "lease_cmds", "../libdhcp_x.so", None]
    )
    def test_what_is_not_a_bare_hook_file_name_is_refused(self, name):
        cfg = {"Dhcp4": {}}
        new, code = kea_config_edit.add_hook_library(cfg, name)
        assert code == "badname" and new == cfg

    def test_the_route_sends_it_over_the_file_path_only(self):
        source = (ROOT / "jen/routes/settings/infrastructure.py").read_text(encoding="utf-8")
        start = source.index("def add_lease_hook():")
        body = source[start : source.index("\n\n\n", start)]
        assert 'transport="file"' in body and "__facts.LEASE_HOOK" in body


class TestARouteShowsOnlyTheStoresOwnSentence:
    def test_the_two_exceptions_a_route_may_show(self):
        assert (StoreUnavailable, NotOnThisStore) == kea_store.SAID_WHY

    def test_every_rest_route_that_answers_500_answers_503_first_when_the_store_said_why(self):
        tree = ast.parse((ROOT / "jen/routes/api.py").read_text(encoding="utf-8"))
        broad, covered = 0, 0
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            for index, handler in enumerate(node.handlers):
                text = ast.unparse(handler)
                if "Internal error. Check server logs for details." not in text:
                    continue
                broad += 1
                before = [ast.unparse(h) for h in node.handlers[:index]]
                if any("__store.SAID_WHY" in h and "_store_said_why(e)" in h for h in before):
                    covered += 1
        # (Q267) the delete by key; (Q279) the six IPv6 routes: subnets6, leases6, leases6/<duid>, reservations6 and its POST and DELETE
        assert broad == 20 and covered == 20

    def test_the_rest_create_is_refused_before_kea_is_sent_a_reservation(self):
        source = (ROOT / "jen/routes/api.py").read_text(encoding="utf-8")
        start = source.index("def api_v1_reservation_create():")
        body = source[start : source.index("def api_v1_reservation_delete", start)]
        # (Q268) the write is `__writes.kea_add` or `__writes.config_add` now, and the refusal is asked as `reservations_readable()`; both writes come after it
        refusal = body.index("__store.reservations_readable()")
        assert refusal < body.index("__writes.kea_add(") and refusal < body.index("__writes.config_add(")
        assert "return api_error(sentence, 503)" in body

    def test_the_pages_that_show_the_sentence(self):
        counts = {}
        for rel in ("leases", "subnets", "devices", "search", "dashboard"):
            text = (ROOT / f"jen/routes/{rel}.py").read_text(encoding="utf-8")
            counts[rel] = text.count("except __store.SAID_WHY as e:") + text.count(
                "except __store.StoreUnavailable as e:"
            )
        # (Q268) the Windows import: the place reservations are written is asked of the store, and its own sentence is a line of the import's results
        # (Q269, BR22) a release and a bulk release say the store's sentence when whether a client is reserved cannot be told: six in leases
        # (Q275) the IPv6 Leases and Devices lists say the store's sentence where no database is configured for IPv6: seven in leases, two in devices
        # (Q276) releasing an IPv6 lease and a bulk release of them say the store's sentence: nine in leases; the search page says it for the
        # IPv6 leases it could not read as it does for the IPv4 ones: two in search
        # (Q277) the search page says it for the IPv6 reservations it could not read too (that read found nothing and said nothing): three in search
        # (Q278) linking and unlinking a DUID say it when the IPv6 leases that prove the caller may act could not be read: three in devices
        # (Q280) deleting an IPv6 subnet says it when the leases or reservations that decide whether it may go could not be counted: four in subnets
        # (Q285) the import of an IPv6 dhcpd.conf asks the store where kea-dhcp6 keeps reservations, as the Windows import does: five in subnets
        # (Q286, JH) both importers' finish steps and the preview ask through ONE `_reservations_go_to`, so the two handlers of the imports are one:
        # four in subnets
        assert counts == {"leases": 9, "subnets": 4, "devices": 3, "search": 3, "dashboard": 1}


class TestAnUpgradeKeepsKeaDb:
    """R21: the Kea database is optional everywhere, and nothing that runs on an upgrade takes `[kea_db]` or its two switches out of the file."""

    LIVE = "[kea_db]\nhost = \nuser = \npassword = \ndatabase = kea\nleases = no\nreservations = no\n\n[jen_db]\nhost = localhost\n"

    def test_the_installers_merge_keeps_a_blank_host_and_both_switches(self):
        import configparser
        import importlib.util

        spec = importlib.util.spec_from_file_location("config_merge_q266", ROOT / "tools/config_merge.py")
        merge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(merge)
        # the wizard writes the four [kea_db] values it has answers for, blank here, and never the switches
        wizard = "[kea_db]\nhost = \nuser = \npassword = \ndatabase = kea\n\n[jen_db]\nhost = localhost\n"
        merged = configparser.ConfigParser(interpolation=None)
        merged.read_string(merge.merge(self.LIVE, self.LIVE, wizard))
        assert dict(merged["kea_db"]) == {
            "host": "",
            "user": "",
            "password": "",
            "database": "kea",
            "leases": "no",
            "reservations": "no",
        }

    def test_the_installer_the_launcher_and_the_env_example_call_it_optional(self):
        install = (ROOT / "install.sh").read_text(encoding="utf-8")
        assert "optional: only for a Kea that keeps leases or reservations in MySQL" in install
        assert 'if [[ -z "$KEA_DB_HOST" ]]; then' in install  # a blank host is skipped, never an error
        launcher = (ROOT / "run.py").read_text(encoding="utf-8")
        required = launcher[launcher.index("Required env vars for auto-config:") : launcher.index("Kea, each optional")]
        assert "JEN_KEA_DB" not in required and "JEN_DB_HOST" in required
        assert "Leave JEN_KEA_DB_HOST blank for a Kea with a lease file" in (ROOT / ".env.example").read_text(
            encoding="utf-8"
        )

    def test_no_default_of_the_two_switches_is_written_by_the_installer(self):
        install = (ROOT / "install.sh").read_text(encoding="utf-8")
        section = install[install.index("[kea_db]\nhost     = ${KEA_DB_HOST}") :][:200]
        assert "leases" not in section and "reservations" not in section

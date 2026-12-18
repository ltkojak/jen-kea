"""
tests/test_q278_door.py
───────────────────────
Q278 (BZ10) - a reading of the IPv6 reservations that lacks the configuration file's part is never counted, filtered by, stored or
used to decide a write. On an install whose IPv6 reservations are read from Kea's database, kea-dhcp6 is asked for the ones its
configuration file holds; when it does not answer, the table's rows are still LISTED with the door's sentence beside them, and every
reader that does more than list raises the store's refusal instead.

The first class is the whole-tree rule (pure `ast`, no database: `py -m pytest --noconftest tests/test_q278_door.py -k Every`); the
rest run the door on Kea's own tables with a stand-in kea-dhcp6 that can be made silent.
"""

import ast
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent

#: the door's readers that answer "rows, and whether the file's part was read"
READERS = ("reservations6", "_all_rows6", "reservation6_page")
#: the keywords that make a partial reading raise
STRICT = ("whole", "complete")
#: what a caller reads when it shows a partial list and says so
SAYS = ("config_read", "config_sentence")
#: (file, function): a call that passes no strict keyword and reads no flag, reviewed, with the reason. Keep it empty.
REVIEWED: dict = {}


def _calls(tree):
    """`(call, enclosing function, parent)` of every call of a reader in a module."""
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
        if name not in READERS:
            continue
        function = node
        while function in parents and not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
            function = parents[function]
        yield node, name, function, parents.get(node)


def _answers_for_the_file(call, name, function, parent) -> bool:
    if any(keyword.arg in STRICT for keyword in call.keywords):
        return True
    if not isinstance(parent, ast.Assign) or len(parent.targets) != 1:
        return False
    target = parent.targets[0]
    if name == "_all_rows6":
        # `rows, config_read = _all_rows6()`: the second name is kept (not `_...`) and so is used
        return (
            isinstance(target, ast.Tuple)
            and len(target.elts) == 2
            and isinstance(target.elts[1], ast.Name)
            and not target.elts[1].id.startswith("_")
        )
    if not isinstance(target, ast.Name):
        return False
    return any(
        isinstance(node, ast.Attribute)
        and node.attr in SAYS
        and isinstance(node.value, ast.Name)
        and node.value.id == target.id
        for node in ast.walk(function)
    )


def _sites():
    out = []
    for top in ("jen", "plugins"):
        for path in sorted((ROOT / top).rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for call, name, function, parent in _calls(tree):
                where = (path.relative_to(ROOT).as_posix(), getattr(function, "name", "<module>"))
                out.append((where, name, call.lineno, _answers_for_the_file(call, name, function, parent)))
    return out


class TestEveryReaderOfIpv6ReservationsAnswersForTheFile:
    """KEASTORE-031. Every call of `reservations6`, `_all_rows6` and `reservation6_page` in `jen/` and `plugins/` either passes
    `whole=` or `complete=` (a partial reading raises) or keeps the answer and reads `config_read` / `config_sentence` (a partial
    list is shown with its sentence). `reservations6(...).rows` with neither is the defect BZ10 named."""

    def test_no_call_drops_the_answer(self):
        dropped = [
            f"{where[0]}:{line} {where[1]}() calls {name}"
            for where, name, line, ok in _sites()
            if not ok and where not in REVIEWED
        ]
        assert dropped == []

    def test_the_rule_reads_the_tree_it_claims_to(self):
        sites = _sites()
        files = {where[0] for where, _name, _line, _ok in sites}
        # the door itself, the routes that list and write, the cards: a walk that found none of them proves nothing
        assert {
            "jen/services/kea_store/__init__.py",
            "jen/routes/reservations.py",
            "jen/services/ipv6_cards.py",
        } <= files
        assert len(sites) >= 12

    def test_a_reviewed_entry_names_a_call_that_exists(self):
        found = {where for where, _name, _line, ok in _sites() if not ok}
        assert set(REVIEWED) <= found

    @pytest.mark.parametrize(
        "source, ok",
        [
            ("def f():\n    return store.reservations6(scope=s).rows\n", False),
            ("def f():\n    rows = store.reservations6(scope=s).rows\n    return rows\n", False),
            ("def f():\n    found = store.reservations6(scope=s)\n    return found.rows\n", False),
            ("def f():\n    found = store.reservations6(scope=s)\n    return found.rows, found.config_read\n", True),
            (
                "def f():\n    found = store.reservations6(scope=s)\n    return found.rows, found.config_sentence\n",
                True,
            ),
            ("def f():\n    return store.reservations6(scope=s, complete=True).rows\n", True),
            ("def f():\n    return store.reservations6(scope=s, whole=True).rows\n", True),
            ("def f():\n    rows, _read = _all_rows6()\n    return rows\n", False),
            ("def f():\n    rows, read = _all_rows6()\n    return rows, read\n", True),
            ("def f():\n    rows, _read = _all_rows6(complete=True)\n    return rows\n", True),
            ("def f():\n    page = store.reservation6_page(q, scope=s)\n    return page.rows\n", False),
            (
                "def f():\n    page = store.reservation6_page(q, scope=s)\n    return page.rows, page.config_read\n",
                True,
            ),
        ],
    )
    def test_the_rule_itself(self, source, ok):
        (found,) = [_answers_for_the_file(*site) for site in _calls(ast.parse(source))]
        assert found is ok


# ── the door, on Kea's tables, with a kea-dhcp6 that can be silent ───────────────────────────────

SILENT = {"result": 1, "text": "x", "transport": "refused"}
ALPHA = "6~1~duid~00030001aaaaaaaaaa01"  # in the table AND in the file: the file's copy is the one Kea uses


@pytest.fixture
def kea6(db, monkeypatch, real_config_reservations):
    """Kea's tables seeded as `tests/test_q277_engine.py` seeds them (five reservations), read by the SQL engine, and a kea-dhcp6
    whose configuration file holds two in subnet 1: `file-alpha` (the same client as the table's `Alpha`) and `file-only`."""
    import jen.models.db as db_mod
    from jen import extensions
    from jen.services import kea
    from jen.services.kea_store import host6
    from tests._kea_hosts6_standin import Kea6WithHosts
    from tests.test_q277_engine import SERVER, _clear, _seed

    monkeypatch.setattr(db_mod, "get_kea6_db", lambda: db)
    monkeypatch.setattr(db, "close", lambda: None)
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db.example")
    monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
    monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "")
    _seed(db)
    dhcp6 = {
        "subnet6": [
            {
                "id": 1,
                "reservations": [
                    {
                        "duid": "00:03:00:01:aa:aa:aa:aa:aa:01",
                        "ip-addresses": ["2001:db8:1::f"],
                        "hostname": "file-alpha",
                    },
                    {"duid": "00:03:00:01:dd:dd:dd:dd:dd:04", "hostname": "file-only"},
                ],
            }
        ]
    }
    stand_in = Kea6WithHosts(dhcp6, None)
    monkeypatch.setattr(kea, "kea_command", stand_in)
    monkeypatch.setattr(kea, "get_active_kea_server", lambda: SERVER)
    monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
    host6.drop6()
    yield stand_in
    host6.drop6()
    _clear(db)
    with db.cursor() as cur:
        cur.execute("DELETE FROM hosts WHERE hostname = 'q277-v4-only'")
    db.commit()


class TestAPartialReadingIsListedAndNeverCounted:
    def test_the_list_still_shows_the_tables_rows_with_the_sentence(self, kea6):
        from jen.services import kea_store
        from jen.services.kea_store.model import Scope

        kea6.fail["config-get"] = SILENT
        found = kea_store.reservations6(scope=Scope.ALL)
        assert (found.config_read, found.config_sentence) == (False, kea_store.CONFIG6_NOT_SHOWN)
        assert len(found.rows) == 5

    @pytest.mark.parametrize(
        "read",
        [
            lambda store, scope: store.reservation6_counts(scope=scope),
            lambda store, scope: store.reserved6_clients(scope=scope),
            lambda store, scope: store.reservation6_by_key(ALPHA, scope=scope),
            lambda store, scope: store.reservation6_by_key(ALPHA, scope=scope, fresh=True, whole=True),
            lambda store, scope: store.reservations6(scope=scope, complete=True),
        ],
        ids=["counts", "reserved clients", "by key", "by key for a write", "complete"],
    )
    def test_a_reader_that_does_more_than_list_raises_kea_dhcp6s_own_refusal(self, kea6, read):
        from jen.services import kea_store
        from jen.services.kea_store.model import Scope, StoreUnavailable

        kea6.fail["config-get"] = SILENT
        with pytest.raises(StoreUnavailable) as raised:
            read(kea_store, Scope.ALL)
        assert "kea-dhcp6" in raised.value.sentence

    def test_the_refusal_that_was_kept_is_raised_and_kea_dhcp6_is_not_asked_again(self, kea6):
        from jen.services import kea_store
        from jen.services.kea_store.model import Scope, StoreUnavailable

        kea6.fail["config-get"] = SILENT
        kea_store.reservations6(scope=Scope.ALL)
        asked = len(kea6.sent("config-get"))
        for _ in range(3):
            with pytest.raises(StoreUnavailable):
                kea_store.reservation6_counts(scope=Scope.ALL)
        assert asked == 1 and len(kea6.sent("config-get")) == 1

    def test_with_the_file_read_the_counts_and_the_filter_hold_the_files_clients(self, kea6):
        from jen.services import kea_store
        from jen.services.kea_store.model import Scope

        assert {"subnet_id": 1, "rtype": 0, "cnt": 2} in kea_store.reservation6_counts(scope=Scope.ALL)
        clients = kea_store.reserved6_clients(scope=Scope.ALL)
        assert (1, "duid", "00030001DDDDDDDDDD04") in clients  # file-only: the client BZ10's filter hid
        row = kea_store.reservation6_by_key(ALPHA, scope=Scope.ALL, fresh=True, whole=True)
        assert (row["source"], row["hostname"]) == ("config", "file-alpha")

    def test_the_cards_figure_is_not_read_and_never_the_tables_count(self, kea6):
        from jen.services import ipv6_cards

        kea6.fail["config-get"] = SILENT
        counts, why = ipv6_cards.read_reserved_counts([1, 2, 3])
        assert counts is None and "kea-dhcp6" in why

    def test_the_cards_count_a_client_of_both_stores_once(self, kea6):
        from jen.services import ipv6_cards

        counts, why = ipv6_cards.read_reserved_counts([1, 2, 3])
        # subnet 1: Alpha (shadowed by file-alpha, counted once), by-mac, file-only
        assert (counts, why) == ({1: 3, 2: 2, 3: 1}, "")

    def test_the_snapshot_leaves_the_reserved_columns_empty(self, kea6, monkeypatch):
        from jen import extensions
        from jen.services import alerts
        from jen.services import kea6 as kea6_service

        kea6.fail["config-get"] = SILENT
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {1: {"name": "one", "cidr": "2001:db8:1::/64"}})
        monkeypatch.setattr(kea6_service, "count_lease6_by_subnet", lambda: {1: {"IA_NA": 4, "IA_TA": 0, "IA_PD": 1}})
        from jen.models.db import jen_db

        with jen_db() as jdb, jdb.cursor() as cur:
            cur.execute("DELETE FROM lease6_history WHERE subnet_id = 1")
        alerts.take_lease6_snapshot()
        with jen_db() as jdb, jdb.cursor() as cur:
            cur.execute("SELECT active_na, active_pd, reserved_na, reserved_pd FROM lease6_history WHERE subnet_id = 1")
            rows = cur.fetchall()
            cur.execute("DELETE FROM lease6_history WHERE subnet_id = 1")
        assert rows == [{"active_na": 4, "active_pd": 1, "reserved_na": None, "reserved_pd": None}]

    def test_an_install_that_asks_kea_dhcp6_alone_is_unchanged(self, kea6, monkeypatch):
        """Where the reservations are not read from a table there is no partial reading: kea-dhcp6 answered everything or nothing."""
        from jen import extensions
        from jen.services import kea_store
        from jen.services.kea_store.model import Scope, StoreUnavailable

        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", False)
        assert len(kea_store.reservations6(scope=Scope.ALL, complete=True).rows) == 2
        kea6.fail["config-get"] = SILENT
        from jen.services.kea_store import host6

        host6.drop6()
        with pytest.raises(StoreUnavailable):
            kea_store.reservations6(scope=Scope.ALL)


class TestTheInvestigationPageSaysHowMuchItRead:
    DUID = "00030001aaaaaaaaaa01"

    @pytest.fixture
    def v6_on(self, monkeypatch):
        from jen.services import client_subject

        monkeypatch.setattr(client_subject, "_v6_enabled", lambda: True)
        return client_subject

    def test_with_the_file_read_there_is_no_sentence(self, kea6, v6_on):
        rows = v6_on.load_reservations6(duid_hex=self.DUID)
        assert sorted(row["hostname"] for row in rows) == ["alpha-in-two", "file-alpha"]
        assert v6_on.reservations6_unread() == ""

    def test_a_silent_kea_dhcp6_gives_the_databases_rows_and_the_doors_sentence(self, kea6, v6_on):
        from jen.services import kea_store

        kea6.fail["config-get"] = SILENT
        rows = v6_on.load_reservations6(duid_hex=self.DUID)
        assert sorted(row["hostname"] for row in rows) == ["Alpha", "alpha-in-two"]
        assert v6_on.reservations6_unread() == kea_store.CONFIG6_NOT_SHOWN
        subject = v6_on.resolve(self.DUID)
        assert subject.reservations6_not_read == kea_store.CONFIG6_NOT_SHOWN and len(subject.reservations6) == 2

    def test_a_read_the_store_refuses_is_raised_and_the_subject_carries_its_sentence(self, kea6, v6_on, monkeypatch):
        from jen import extensions
        from jen.services import kea_store
        from jen.services.kea_store import host6

        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", False)  # kea-dhcp6 alone holds them, and is silent
        kea6.fail["config-get"] = SILENT
        host6.drop6()
        with pytest.raises(kea_store.SAID_WHY):
            v6_on.load_reservations6(duid_hex=self.DUID)
        subject = v6_on.resolve(self.DUID)
        assert subject.reservations6 == [] and "kea-dhcp6" in subject.reservations6_not_read


class TestThePoolsOfKeaDhcp6:
    DHCP6 = {
        "subnet6": [
            {
                "id": 1,
                "subnet": "2001:db8:1::/64",
                "pools": [
                    {"pool": "2001:db8:1::100 - 2001:db8:1::1ff", "option-data": [{"name": "x", "data": "secret"}]}
                ],
                "relay": {"ip-addresses": ["2001:db8::1"]},
            },
            {"id": 2, "subnet": "2001:db8:2::/64", "pools": [{"pool": "2001:db8:2::/64"}]},
        ],
        "shared-networks": [
            {
                "name": "floor",
                "subnet6": [
                    {
                        "id": 3,
                        "pd-pools": [
                            {
                                "prefix": "2001:db8:8::",
                                "prefix-len": 48,
                                "delegated-len": 56,
                                "excluded-prefix": "2001:db8:8:ff::",
                                "excluded-prefix-len": 64,
                                "client-class": "cpe",
                            }
                        ],
                    }
                ],
            }
        ],
    }

    @pytest.fixture
    def pools(self, monkeypatch):
        from jen import extensions
        from jen.services import kea
        from jen.services.kea_store import host6
        from tests._kea_hosts6_standin import Kea6WithHosts
        from tests.test_q277_engine import SERVER

        stand_in = Kea6WithHosts(self.DHCP6, None)
        monkeypatch.setattr(kea, "kea_command", stand_in)
        monkeypatch.setattr(kea, "get_active_kea_server", lambda: SERVER)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
        host6.drop6()
        yield stand_in
        host6.drop6()

    def test_only_the_pools_are_kept_of_a_subnet(self, pools):
        from jen.services import kea_store

        found = kea_store.pool6_subnets()
        assert found == {
            1: {"id": 1, "pools": ["2001:db8:1::100 - 2001:db8:1::1ff"], "pd-pools": []},
            2: {"id": 2, "pools": ["2001:db8:2::/64"], "pd-pools": []},
            3: {
                "id": 3,
                "pools": [],
                "pd-pools": [{"prefix": "2001:db8:8::", "prefix-len": 48, "delegated-len": 56}],
            },
        }

    def test_the_capacities_and_which_are_finite(self, pools):
        from jen.services import kea_store

        found = kea_store.pool6_capacities()
        assert (found[1].na, found[1].pd) == (256, None)
        assert (found[2].na, found[2].na_total) == (None, 2**64)
        assert (found[3].na, found[3].pd) == (None, 256)

    def test_they_come_with_the_reading_the_reservations_came_with(self, pools):
        from jen.services import kea_store
        from jen.services.kea_store.model import Scope

        kea_store.reservations6(scope=Scope.ALL)
        kea_store.pool6_capacities()
        kea_store.pool6_subnets()
        assert len(pools.sent("config-get")) == 1

    def test_the_use_counts_leases_inside_the_pools_of_finite_subnets_from_one_read(self, pools, monkeypatch):
        from jen.services import kea_store
        from jen.services.kea_store.model import LeasePage, Scope

        def lease(address, subnet_id, lease_type=0, prefix_len=128):
            return {"address": address, "subnet_id": subnet_id, "lease_type": lease_type, "prefix_len": prefix_len}

        reads = []

        def page(query, *, scope):
            reads.append(scope)
            rows = [
                lease("2001:db8:1::100", 1),
                lease("2001:db8:1::101", 1),
                lease("2001:db8:1::5", 1),  # outside the pool
                lease("2001:db8:2::1", 2),  # a subnet with no finite pool
                lease("2001:db8:8:100::", 3, 2, 56),
            ]
            return LeasePage([row for row in rows if scope.allows(row["subnet_id"])], 5, 0)

        monkeypatch.setattr(kea_store, "lease6_page", page)
        assert kea_store.pool6_use(scope=Scope.ALL) == {
            1: {"na": 256, "pd": None, "na_used": 2, "pd_used": 0},
            3: {"na": None, "pd": 256, "na_used": 0, "pd_used": 1},
        }
        assert len(reads) == 1
        assert kea_store.pool6_use(scope=Scope.of([3])) == {3: {"na": None, "pd": 256, "na_used": 0, "pd_used": 1}}

    def test_no_finite_subnet_in_the_scope_reads_no_lease(self, pools, monkeypatch):
        from jen.services import kea_store
        from jen.services.kea_store.model import Scope

        monkeypatch.setattr(kea_store, "lease6_page", lambda query, *, scope: pytest.fail("the leases were read"))
        assert kea_store.pool6_use(scope=Scope.of([2])) == {}

    def test_a_silent_kea_dhcp6_is_raised_and_never_an_empty_answer(self, pools):
        from jen.services import kea_store
        from jen.services.kea_store.model import Scope, StoreUnavailable

        pools.fail["config-get"] = SILENT
        for read in (kea_store.pool6_subnets, kea_store.pool6_capacities, lambda: kea_store.pool6_use(scope=Scope.ALL)):
            with pytest.raises(StoreUnavailable):
                read()

    def test_a_lease_read_that_is_refused_is_raised(self, pools, monkeypatch):
        from jen.services import kea_store
        from jen.services.kea_store.model import Scope, StoreUnavailable

        def refused(query, *, scope):
            raise StoreUnavailable("kea-dhcp6 did not answer.")

        monkeypatch.setattr(kea_store, "lease6_page", refused)
        with pytest.raises(StoreUnavailable):
            kea_store.pool6_use(scope=Scope.ALL)

    def test_no_kea_server_has_no_pool(self, pools, monkeypatch):
        from jen import extensions
        from jen.services import kea_store
        from jen.services.kea_store.model import Scope

        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        assert kea_store.pool6_subnets() == {} and kea_store.pool6_use(scope=Scope.ALL) == {}
        assert pools.calls == []

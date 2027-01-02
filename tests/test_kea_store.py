"""
tests/test_kea_store.py
───────────────────────
Q260 (a step toward 7.3.0-beta.1) - the frame of the door to what Kea keeps (`jen/services/kea_store/`), with nothing read through it yet.

Pure classes first (they run with `--noconftest`): the scope, the reservation key, the engine as a function of `[kea_db]`, what a store supports, the
gate of this release, and the Python spelling of "this lease is current" against the vector file. Then the classes that need the test database: the
SAME vector rows written to `lease4` and judged by `ACTIVE_LEASE4` and by `is_active` read back from the row, the account's scope held equal to
`add_subnet_restriction`, `[kea_db]`'s two switches read by `AppConfig.apply`, and a blank `[kea_db] host` that dials nothing.
"""

import ast
import collections
import configparser
import contextlib
import inspect
import json
import pathlib
import re
import time
import types

import pymysql
import pytest

from jen import extensions
from jen.services import kea_store

from jen.services.kea_store import api_engine, sql_engine  # isort: skip
from jen.services.kea_store.host_rows import HostRows  # isort: skip
from jen.services.kea_store import (
    IDENTIFIER_TYPES,
    INFINITE_LIFETIME,
    Lease,
    NotOnThisStore,
    Reservation,
    Scope,
    StoreUnavailable,
    cltt_of_row,
    is_active,
    parse_reservation_key,
    reservation_key,
    resolve,
)

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "tests" / "vectors" / "kea_store_active.json").read_text(encoding="utf-8"))
CASES = VECTORS["cases"]
NOW = 1_800_000_000


def _lease(case, now, ip="10.73.0.1"):
    return Lease(
        ip=ip,
        mac="",
        client_id="",
        hostname="",
        subnet_id=73,
        state=case["state"],
        cltt=cltt_of_row(now + case["expire_in"], case["valid_lifetime"]),
        valid_lft=case["valid_lifetime"],
    )


class TestTheModelImportsNothingOfJen:
    """The model is values and pure functions: it can be imported, and tested, with no Flask, no database and no Kea."""

    def test_model_imports_the_standard_library_only(self):
        tree = ast.parse((ROOT / "jen/services/kea_store/model.py").read_text(encoding="utf-8"))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                names.add(node.module)
        assert names == {"re", "dataclasses"}

    def test_the_package_reads_the_config_globals_and_nothing_that_asks_kea(self):
        """STORE-006: the engine is a function of `jen.config`. The package's own module imports its model, `jen.extensions` and (Q261) its SQL engine,
        which `engine()`, `supports()` and `needs_sql()` never call."""
        tree = ast.parse((ROOT / "jen/services/kea_store/__init__.py").read_text(encoding="utf-8"))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                names.add(node.module)
                if node.module == "jen":
                    assert [alias.name for alias in node.names] == ["extensions"]
                if node.module == "jen.services":
                    # (Q278) the arithmetic of an IPv6 pool's size: a pure module that imports nothing of Jen
                    assert [alias.name for alias in node.names] == ["pools6"]
        # (Q268) `contextlib` and `dataclasses` (the row statements are a context manager; `ConfigPart` is a dataclass); `host_rows` and `host_set` are
        # `from jen.services.kea_store import ...`, the package's own module name
        assert names == {
            "jen.services.kea_store.model",
            "jen.services.kea_store",
            "jen.services",
            "jen",
            "contextlib",
            "dataclasses",
        }
        pure = ast.parse((ROOT / "jen/services/pools6.py").read_text(encoding="utf-8"))
        # its one import of Jen is the reader of a configuration it was handed, which imports nothing of Jen either
        assert {
            n.module for n in ast.walk(pure) if isinstance(n, ast.ImportFrom) and (n.module or "").startswith("jen")
        } == {"jen.services.kea_config_view"}
        view = ast.parse((ROOT / "jen/services/kea_config_view.py").read_text(encoding="utf-8"))
        assert not [n for n in ast.walk(view) if isinstance(n, ast.ImportFrom) and (n.module or "").startswith("jen")]
        assert not [
            a.name for n in ast.walk(view) if isinstance(n, ast.Import) for a in n.names if a.name.startswith("jen")
        ]
        assert not [
            a.name for n in ast.walk(pure) if isinstance(n, ast.Import) for a in n.names if a.name.startswith("jen")
        ]
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name in ("engine", "supports", "needs_sql"):
                assert "_sql" not in {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}, node.name


class TestScope:
    def test_every_subnet_allows_any_row(self):
        assert Scope.ALL.every_subnet
        for subnet_id in (0, 71, 4294967295, None, "71"):
            assert Scope.ALL.allows(subnet_id)

    def test_a_restricted_scope_allows_its_own_subnets_only(self):
        scope = Scope.of([71, 73])
        assert not scope.every_subnet
        assert scope.allows(71) and scope.allows(73)
        assert not scope.allows(72)

    def test_a_subnet_id_that_is_not_a_whole_number_is_in_no_restricted_scope(self):
        scope = Scope.of([0, 1, 71])
        for subnet_id in (None, "71", 71.0, True, False):
            assert not scope.allows(subnet_id)

    def test_the_scope_of_no_subnet_allows_nothing(self):
        scope = Scope.of([])
        assert not scope.every_subnet
        assert not scope.allows(71) and not scope.allows(0)
        assert scope != Scope.ALL

    @pytest.mark.parametrize("bad", ["71", None, 71.0, True])
    def test_a_scope_is_not_made_from_a_guess(self, bad):
        with pytest.raises(TypeError):
            Scope.of([71, bad])

    def test_a_scope_is_a_value(self):
        assert Scope.of([72, 71]) == Scope.of({71, 72})
        assert len({Scope.of([71]), Scope.of([71]), Scope.ALL}) == 2
        with pytest.raises(AttributeError):
            Scope.ALL.subnets = frozenset()


class TestReservationKey:
    def test_the_key_is_subnet_type_and_hex(self):
        assert reservation_key(71, "hw-address", "AA:BB:CC:DD:EE:01") == "71~hw-address~aabbccddee01"
        assert reservation_key(0, "client-id", "01-aa-bb-cc-dd-ee-02") == "0~client-id~01aabbccddee02"
        assert reservation_key(4294967295, "flex-id", "00") == "4294967295~flex-id~00"

    def test_the_types_are_keas_five_in_the_order_of_its_database_column(self):
        assert IDENTIFIER_TYPES == ("hw-address", "duid", "circuit-id", "client-id", "flex-id")

    @pytest.mark.parametrize("id_type", IDENTIFIER_TYPES)
    def test_a_key_parses_back_to_its_parts(self, id_type):
        key = reservation_key(72, id_type, "0A 1b 2C")
        assert parse_reservation_key(key) == (72, id_type, "0a1b2c")
        assert reservation_key(*parse_reservation_key(key)) == key

    def test_the_longest_identifier_kea_keeps_is_a_key_and_one_byte_more_is_not(self):
        longest = "ab" * 255
        assert parse_reservation_key(reservation_key(1, "flex-id", longest)) == (1, "flex-id", longest)
        with pytest.raises(ValueError):
            reservation_key(1, "flex-id", longest + "ab")
        with pytest.raises(ValueError):
            parse_reservation_key("1~flex-id~" + longest + "ab")

    @pytest.mark.parametrize(
        "subnet_id, id_type, identifier",
        [
            (-1, "hw-address", "aabbccddee01"),
            (4294967296, "hw-address", "aabbccddee01"),
            ("71", "hw-address", "aabbccddee01"),
            (True, "hw-address", "aabbccddee01"),
            (71, "mac", "aabbccddee01"),
            (71, "HW-ADDRESS", "aabbccddee01"),
            (71, "hw-address", ""),
            (71, "hw-address", "aabbccddee0"),
            (71, "hw-address", "aabbccddeezz"),
            (71, "hw-address", "aa~bb"),
            (71, "hw-address", None),
        ],
    )
    def test_a_part_that_is_not_one_makes_no_key(self, subnet_id, id_type, identifier):
        with pytest.raises(ValueError):
            reservation_key(subnet_id, id_type, identifier)

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "71",
            "71~hw-address",
            "71~hw-address~",
            "71~hw-address~AABBCCDDEE01",
            "71~hw-address~aa:bb:cc:dd:ee:01",
            "071~hw-address~aabbccddee01",
            "+71~hw-address~aabbccddee01",
            " 71~hw-address~aabbccddee01",
            "71~hw-address~aabbccddee01\n",
            "71~hw-address~aabbccddee01~",
            "71~mac~aabbccddee01",
            "4294967296~hw-address~aabbccddee01",
            "71~hw-address~aabbccddee0",
            "71/hw-address/aabbccddee01",
            "../71~hw-address~aabbccddee01",
        ],
    )
    def test_a_key_is_read_strictly(self, text):
        """A key arrives in a URL: one spelling per reservation, and anything else is not a key."""
        with pytest.raises(ValueError):
            parse_reservation_key(text)

    @pytest.mark.parametrize("not_text", [None, 71, b"71~hw-address~aabbccddee01", ["71~hw-address~aabbccddee01"]])
    def test_what_is_not_text_is_not_a_key(self, not_text):
        with pytest.raises(ValueError):
            parse_reservation_key(not_text)

    def test_a_reservation_carries_its_key(self):
        key = reservation_key(71, "hw-address", "aa:bb:cc:dd:ee:01")
        row = Reservation(key=key, subnet_id=71, id_type="hw-address", identifier="aabbccddee01", ip="10.71.0.20")
        assert (row.key, row.source, row.host_id, row.option_data) == (
            "71~hw-address~aabbccddee01",
            "database",
            None,
            (),
        )


class TestTheEngineIsAFunctionOfKeaDb:
    """STORE-006. `resolve` is given `[kea_db]`'s host and two switches and nothing else: it cannot ask Kea."""

    @pytest.mark.parametrize(
        "host, leases, reservations, expected",
        [
            ("db.example", "yes", "yes", ("sql", "sql")),
            ("db.example", "", "", ("sql", "sql")),
            ("db.example", "YES", "On", ("sql", "sql")),
            ("db.example", "perhaps", "1", ("sql", "sql")),
            ("db.example", "yes", "no", ("sql", "api")),
            ("db.example", "no", "yes", ("api", "sql")),
            ("db.example", " No ", "FALSE", ("api", "api")),
            ("db.example", "off", "0", ("api", "api")),
            ("db.example", True, False, ("sql", "api")),
            ("db.example", False, True, ("api", "sql")),
            ("", "yes", "yes", ("api", "api")),
            ("   ", "yes", "yes", ("api", "api")),
            (None, "yes", "yes", ("api", "api")),
        ],
    )
    def test_each_half_is_resolved_on_its_own(self, host, leases, reservations, expected):
        info = resolve(host, leases, reservations)
        assert (info.leases, info.hosts) == expected
        assert info.reason.endswith(".")

    def test_the_defaults_are_what_every_install_had(self):
        assert resolve("db.example") == resolve("db.example", "yes", "yes")
        assert (resolve("db.example").leases, resolve("db.example").hosts) == ("sql", "sql")

    def test_a_blank_host_says_so(self):
        assert resolve("").reason == "No Kea database is configured ([kea_db] host is blank)."

    def test_engine_reads_the_three_globals(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", True)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", False)
        assert (kea_store.engine().leases, kea_store.engine().hosts) == ("sql", "api")
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        assert (kea_store.engine().leases, kea_store.engine().hosts) == ("api", "api")


class TestWhatAStoreSupports:
    def test_the_features_are_the_six_left_of_the_plan_and_the_ping(self):
        """(Q277) `ipv6` was the seventh: IPv6 needs no MySQL database of Kea's since 7.4.0-beta.1, so it is no feature to ask for."""
        assert sorted(kea_store.FEATURES) == [
            "atomic_import",
            "database_ping",
            "host_id",
            "identifier_repair",
            "lease_table_export",
            "migrate",
            "raw_export_restore",
        ]

    @pytest.mark.parametrize("feature", sorted(kea_store.FEATURES))
    def test_a_database_that_holds_both_supports_everything(self, feature, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", True)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", True)
        assert kea_store.supports(feature) == (True, "")

    @pytest.mark.parametrize("feature", sorted(kea_store.FEATURES))
    def test_no_database_supports_none_and_says_why(self, feature, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        ok, sentence = kea_store.supports(feature)
        assert ok is False
        assert "needs Kea's MySQL database" in sentence and sentence.endswith("from Kea itself.")

    def test_a_feature_follows_its_own_half(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", True)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", False)
        assert kea_store.supports("lease_table_export")[0] is True
        for feature in ("raw_export_restore", "migrate", "identifier_repair", "atomic_import", "host_id"):
            ok, sentence = kea_store.supports(feature)
            assert ok is False and "reads Kea's reservations from Kea itself" in sentence

    def test_an_unknown_feature_is_a_mistake_of_the_caller(self):
        with pytest.raises(ValueError):
            kea_store.supports("everything")


class TestTheGateOfThisRelease:
    """Reading from Kea itself does not exist yet: a half that is not in Kea's database is refused with a sentence, never answered empty."""

    def test_a_half_in_the_database_passes(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", True)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", True)
        assert kea_store.needs_sql("leases") is None
        assert kea_store.needs_sql("hosts") is None

    def test_no_database_is_refused_for_both_halves(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        with pytest.raises(StoreUnavailable) as leases:
            kea_store.needs_sql("leases")
        assert leases.value.sentence == (
            "No Kea database is configured ([kea_db] host is blank). This needs Kea's leases in a MySQL database that Jen reads ([kea_db])."
        )
        with pytest.raises(StoreUnavailable) as hosts:
            kea_store.needs_sql("hosts")
        # (Q266) the reservation half's sentence, as a page now shows it
        assert hosts.value.sentence == (
            "No Kea database is configured ([kea_db] host is blank). This needs Kea's reservations in a MySQL database that Jen reads ([kea_db])."
        )

    def test_one_half_switched_off_is_refused_and_its_neighbor_passes(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", True)
        assert kea_store.needs_sql("hosts") is None
        with pytest.raises(StoreUnavailable) as refused:
            kea_store.needs_sql("leases")
        assert "[kea_db] leases = no" in refused.value.sentence

    def test_the_refusal_is_not_an_empty_answer(self):
        """STORE-005 as a type: the two refusals are exceptions with a sentence, and neither is a kind of the other or of a lookup that found nothing."""
        for kind in (StoreUnavailable, NotOnThisStore):
            raised = kind("a sentence.")
            assert isinstance(raised, Exception) and raised.sentence == "a sentence." and str(raised) == "a sentence."
            assert not isinstance(raised, (LookupError, ValueError, pymysql.err.Error))
        assert not issubclass(StoreUnavailable, NotOnThisStore) and not issubclass(NotOnThisStore, StoreUnavailable)

    def test_an_unknown_half_is_a_mistake_of_the_caller(self):
        with pytest.raises(ValueError):
            kea_store.needs_sql("reservations")


class TestActiveOnJensClock:
    """STORE-002, the Python spelling. Each case of the vector file is a row of Kea's `lease4`; `python` is what `is_active` must say of it."""

    def test_the_vector_file_is_whole(self):
        assert VECTORS["infinite_lifetime"] == INFINITE_LIFETIME == 4294967295
        assert len(CASES) == 12 and len({case["name"] for case in CASES}) == 12
        for case in CASES:
            assert abs(case["expire_in"]) >= 100, (
                "a case sits at least a hundred seconds from the boundary, so a slow run cannot cross it"
            )

    @pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
    def test_is_active_says_what_the_vector_says(self, case):
        assert is_active(_lease(case, NOW), NOW) is case["python"]

    def test_the_boundary_is_strict_as_the_sql_is(self):
        """`expire > NOW()`: a lease whose last second has come is not current."""
        lease = Lease(
            ip="10.73.0.1", mac="", client_id="", hostname="", subnet_id=73, state=0, cltt=NOW - 600, valid_lft=600
        )
        assert lease.expire == NOW
        assert not is_active(lease, NOW)
        assert is_active(lease, NOW - 1)
        assert not is_active(lease, NOW + 1)

    def test_a_lease_that_never_expires_has_no_expiry_and_is_current_while_its_state_is_zero(self):
        lease = Lease(
            ip="10.73.0.1",
            mac="",
            client_id="",
            hostname="",
            subnet_id=73,
            state=0,
            cltt=NOW - 10**9,
            valid_lft=INFINITE_LIFETIME,
        )
        assert lease.expire is None
        assert is_active(lease, NOW) and is_active(lease, NOW + 10**10)

    def test_cltt_of_a_row(self):
        assert cltt_of_row(NOW, 600) == NOW - 600
        assert cltt_of_row(NOW, INFINITE_LIFETIME) == NOW

    def test_the_two_spellings_differ_on_exactly_the_cases_the_vector_names(self):
        differ = [case["name"] for case in CASES if case["python"] != case["sql"]]
        named = [case["name"] for case in CASES if "differs" in case]
        assert differ == named == ["never expires, renewed an hour ago", "never expires, renewed a hundred seconds ago"]


# ── from here the tests need the test database ───────────────────────────────────────────────────────────────────────────────────────────────


def _ip(n):
    return (10 << 24) + (73 << 16) + n


@pytest.fixture
def vector_rows(db):
    """Each case of the vector file as a real row of `lease4` (10.73.0.1 onward, subnet 73), with `expire` set by the database's own clock."""
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease4 WHERE subnet_id = 73")
        for n, case in enumerate(CASES, start=1):
            cur.execute(
                "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, hostname, state) "
                "VALUES (%s, UNHEX(%s), %s, DATE_ADD(NOW(), INTERVAL %s SECOND), 73, %s, %s)",
                (_ip(n), f"AABBCC7300{n:02X}", case["valid_lifetime"], case["expire_in"], f"q260-{n}", case["state"]),
            )
    db.commit()
    yield {_ip(n): case for n, case in enumerate(CASES, start=1)}
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease4 WHERE subnet_id = 73")
    db.commit()


class TestActiveIsOneDefinitionInTwoSpellings:
    """STORE-002 with nothing stood in: the vector's rows are in the real `lease4`, the SQL spelling is asked of the database through Jen's own
    connection, and the Python spelling is asked of the SAME rows read back."""

    def test_the_sql_predicate_says_what_the_vector_says(self, vector_rows):
        from jen.models.db import kea_db
        from jen.services.leases_sql import ACTIVE_LEASE4

        with kea_db() as conn, conn.cursor() as cur:
            cur.execute(f"SELECT address FROM lease4 WHERE subnet_id = 73 AND {ACTIVE_LEASE4}")
            current = {row["address"] for row in cur.fetchall()}
        assert current == {address for address, case in vector_rows.items() if case["sql"]}

    def test_is_active_on_the_rows_read_back_says_what_the_vector_says(self, vector_rows):
        from jen.models.db import kea_db

        with kea_db() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT address, state, valid_lifetime, UNIX_TIMESTAMP(expire) AS expire, UNIX_TIMESTAMP(NOW()) AS now FROM lease4 WHERE subnet_id = 73"
            )
            rows = cur.fetchall()
        assert len(rows) == len(CASES)
        assert abs(int(rows[0]["now"]) - time.time()) < 300, (
            "Jen's clock and the database's are one clock (every connection runs in UTC)"
        )
        for row in rows:
            case = vector_rows[row["address"]]
            lease = Lease(
                ip="",
                mac="",
                client_id="",
                hostname="",
                subnet_id=73,
                state=int(row["state"]),
                cltt=cltt_of_row(int(row["expire"]), int(row["valid_lifetime"])),
                valid_lft=int(row["valid_lifetime"]),
            )
            assert is_active(lease, int(row["now"])) is case["python"], case["name"]
            assert is_active(lease, time.time()) is case["python"], case["name"]

    def test_the_ipv6_predicate_is_the_same_text(self):
        from jen.services.leases_sql import ACTIVE_LEASE4, ACTIVE_LEASE6

        assert ACTIVE_LEASE6 == ACTIVE_LEASE4 == "state = 0 AND expire > NOW()"


def _account(role, subnet_access):
    from jen.models.user import User

    return User(9001, "q260-account", role, subnet_access=subnet_access)


class TestAnAccountsScopeIsTheSubnetRestriction:
    """STORE-004's first half: `scope_for_user()` is `add_subnet_restriction` as a value. For each kind of account the scope allows exactly the subnets
    the SQL restriction lets through."""

    MAP = {71: {"name": "East", "cidr": "10.71.0.0/24"}, 72: {"name": "West", "cidr": "10.72.0.0/24"}}

    @pytest.mark.parametrize(
        "role, subnet_access",
        [
            ("admin", None),
            ("viewer", None),
            ("superadmin", [71]),
            ("admin", [71]),
            ("admin", [72, 71]),
            ("viewer", [71, 99]),
            ("admin", [99]),
            ("admin", []),
        ],
    )
    def test_the_scope_allows_what_the_restriction_lets_through(self, role, subnet_access, monkeypatch):
        from jen.services import access

        monkeypatch.setattr(extensions, "SUBNET_MAP", dict(self.MAP))
        monkeypatch.setattr(
            access, "current_user", _account(role, json.dumps(subnet_access) if subnet_access is not None else None)
        )
        where, params = access.add_subnet_restriction([], [], "l", "subnet_id")
        scope = access.scope_for_user()
        if not where:
            assert scope is Scope.ALL and params == []
        elif where == ["1=0"]:
            assert scope == Scope.of([]) and params == []
        else:
            assert where == ["l.subnet_id IN (" + ",".join(["%s"] * len(params)) + ")"]
            assert scope == Scope.of(params)
        for subnet_id in (71, 72, 99):
            through = not where or (where != ["1=0"] and subnet_id in params)
            assert scope.allows(subnet_id) is through

    def test_the_kinds_of_account_above_cover_all_three_shapes(self, monkeypatch):
        from jen.services import access

        monkeypatch.setattr(extensions, "SUBNET_MAP", dict(self.MAP))
        shapes = set()
        for role, subnet_access in (("admin", None), ("admin", "[71]"), ("admin", "[99]")):
            monkeypatch.setattr(access, "current_user", _account(role, subnet_access))
            where, _ = access.add_subnet_restriction([], [])
            shapes.add("all" if not where else "none" if where == ["1=0"] else "some")
        assert shapes == {"all", "none", "some"}


class TestAnApiKeysScope:
    @pytest.mark.parametrize(
        "stored, expected",
        [
            (None, Scope.ALL),
            ("[71]", Scope.of([71])),
            ([71, 72], Scope.of([71, 72])),
            ("[]", Scope.of([])),
            ("not json", Scope.of([])),
            ('{"71": true}', Scope.of([71])),
        ],
    )
    def test_a_keys_scope_is_what_key_subnet_ids_reads(self, stored, expected):
        from jen.services import access
        from jen.services.api_auth import key_subnet_ids

        row = {"id": 1, "name": "q260", "subnet_access": stored}
        scope = access.scope_for_key(row)
        assert scope == expected
        ids = key_subnet_ids(row)
        assert scope.every_subnet is (ids is None)

    @pytest.mark.parametrize("no_key", [None, {}, "key", 0])
    def test_no_key_is_not_every_subnet(self, no_key):
        """`key_subnet_ids(None)` is None, "unrestricted"; a caller that has no key row has no scope to pass, and is told so."""
        from jen.services import access

        with pytest.raises(TypeError):
            access.scope_for_key(no_key)


@pytest.fixture
def config_globals():
    """`AppConfig.apply` assigns the real globals, by design: put every one of them back."""
    before = {name: getattr(extensions, name) for name in dir(extensions) if name.isupper()}
    yield
    for name, value in before.items():
        setattr(extensions, name, value)


class TestKeaDbsTwoSwitchesAreRead:
    def _apply(self, kea_db):
        from jen.config import AppConfig

        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read_string(
            "[kea]\napi_url=http://kea4:8000\napi_user=u\napi_pass=p\n[kea_db]\n"
            + kea_db
            + "[jen_db]\nhost=jendb\nuser=j\npassword=p\n"
        )
        AppConfig().apply(cfg)
        return kea_store.engine()

    @pytest.mark.parametrize(
        "kea_db, expected",
        [
            ("host=db4\nuser=u\npassword=p\n", ("sql", "sql")),
            ("host=db4\nuser=u\npassword=p\nleases=yes\nreservations=yes\n", ("sql", "sql")),
            ("host=db4\nuser=u\npassword=p\nleases=\nreservations=\n", ("sql", "sql")),
            ("host=db4\nuser=u\npassword=p\nreservations=no\n", ("sql", "api")),
            ("host=db4\nuser=u\npassword=p\nleases = No\n", ("api", "sql")),
            ("host=db4\nuser=u\npassword=p\nleases=off\nreservations=false\n", ("api", "api")),
            ("host=\nuser=\npassword=\n", ("api", "api")),
            ("user=u\npassword=p\n", ("api", "api")),
        ],
    )
    def test_the_engine_follows_the_file(self, kea_db, expected, config_globals):
        info = self._apply(kea_db)
        assert (info.leases, info.hosts) == expected

    def test_an_install_that_never_heard_of_the_switches_reads_both_from_its_database(self, config_globals):
        self._apply("host=db4\nuser=u\npassword=p\n")
        assert extensions.KEA_DB_HOLDS_LEASES is True and extensions.KEA_DB_HOLDS_HOSTS is True


class TestABlankKeaDatabaseHostDialsNothing:
    """`[kea_db] host =` is "none", what the installer writes until /setup connects a database; PyMySQL reads a blank host as the local machine."""

    @pytest.fixture
    def nothing_may_dial(self, monkeypatch):
        from jen.models import db as jen_db_module

        dialed = []
        monkeypatch.setattr(
            jen_db_module.pymysql, "connect", lambda *a, **kw: dialed.append(("connect", kw.get("host")))
        )
        monkeypatch.setattr(jen_db_module, "_make_kea_pool", lambda: dialed.append(("pool", None)))
        return dialed

    @pytest.mark.parametrize("blank", ["", "   ", None])
    def test_get_kea_db_raises_a_connection_failure_with_the_reason(self, blank, monkeypatch, nothing_may_dial):
        from jen.models import db as jen_db_module

        monkeypatch.setattr(extensions, "KEA_DB_HOST", blank)
        with pytest.raises(pymysql.err.OperationalError) as refused:
            jen_db_module.get_kea_db()
        assert refused.value.args == (2003, "no Kea database is configured ([kea_db] host is blank)")
        assert nothing_may_dial == []

    def test_a_pool_made_for_an_earlier_host_does_not_answer(self, monkeypatch, nothing_may_dial):
        """The host is blanked while Jen runs: the pool of the host it had is still there, and is not handed out."""
        from jen.models import db as jen_db_module

        class _Pool:
            def connection(self):
                nothing_may_dial.append(("the old pool", None))

        monkeypatch.setattr(jen_db_module, "_kea_pool", _Pool())
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        with pytest.raises(pymysql.err.OperationalError):
            jen_db_module.get_kea_db()
        assert nothing_may_dial == []

    def test_the_context_manager_raises_it_too(self, monkeypatch, nothing_may_dial):
        from jen.models import db as jen_db_module

        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        with pytest.raises(pymysql.err.OperationalError) as refused, jen_db_module.kea_db():
            pass
        assert refused.value.args[0] == 2003
        assert nothing_may_dial == []

    def test_a_host_that_is_set_still_connects(self):
        from jen.models.db import kea_db

        assert extensions.KEA_DB_HOST
        with kea_db() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1 AS one")
            assert cur.fetchone()["one"] == 1


# ── Q261: the lease reads of the service modules, behind the door ────────────────────────────────────────────────────────────────────────────

LEASE_READS = (
    "active_count_in_range",
    "active_holder_hex",
    "active_hostname_at",
    "active_lease_at",
    "active_leases_at",
    "active_leases_named",
    "active_leases_of_mac",
    "active_leases_of_macs",  # (Q272) the same for several clients in one read
    "active_subnet_of_mac",
    "declined_leases",
    "lease_expiries",
    "recent_active_leases",
    # Q262: the routes' statements and the two lease writes
    "active_counts",
    "active_lease_to_release",
    "active_leases_of_subnet",
    "active_named_leases",
    "delete_stale_leases",
    "lease_page",
    "leased_addresses_between",
    "leases_for_api",
    "newest_lease_of_device",
    "newest_lease_of_mac",
    "not_active_lease_names",
    "pool_use",
    "recent_active_leases_since",
    "release_lease",
    "search_leases",
)
#: Q262: the reads of IPv6 leases (Q276: `lease6_rows` is gone, `lease6_page` and the release pair replace it). They are read from `[kea6_db]` or
#: from kea-dhcp6 (`engine6()`), so the gate of the IPv4 store is not theirs.
LEASE6_READS = ("active_lease6_counts", "lease6_page", "lease6_to_release", "release_lease6")
#: (Q276) The two that answer for every subnet and take Scope.ALL only; the other two apply the scope they are given.
LEASE6_EVERY_SUBNET_ONLY = ("lease6_to_release", "release_lease6")
#: What each is called with in these tests (the arguments before `scope`).
_ARGS = {
    "active_count_in_range": (73, _ip(1), _ip(200)),
    "active_holder_hex": ("10.73.0.1",),
    "active_hostname_at": ("10.73.0.1",),
    "active_lease_at": ("10.73.0.1",),
    "active_leases_at": ("10.73.0.1",),
    "active_leases_named": ("q260-1",),
    "active_leases_of_mac": ("AABBCC730001",),
    "active_leases_of_macs": (["AABBCC730001"],),
    "active_subnet_of_mac": ("AABBCC730001",),
    "declined_leases": (50,),
    "lease_expiries": ((_ip(1), _ip(3)),),
    "recent_active_leases": (5,),
    "active_counts": ([73],),
    "active_lease_to_release": ("10.73.0.1",),
    "active_leases_of_subnet": (73,),
    "active_named_leases": (),
    "delete_stale_leases": (),
    "lease_page": (kea_store.LeaseQuery(),),
    "leased_addresses_between": (_ip(1), _ip(200)),
    "leases_for_api": (None, "", "", 200),
    "newest_lease_of_device": ("AABBCC730001",),
    "newest_lease_of_mac": ("AABBCC730001",),
    "not_active_lease_names": (),
    "pool_use": (73, ["10.73.0.1 - 10.73.0.200"]),
    "recent_active_leases_since": (86400,),
    "release_lease": ("10.73.0.250",),
    "search_leases": ("q260",),
    "active_lease6_counts": (),
    "lease6_page": (kea_store.Lease6Query(),),
    "lease6_to_release": ("2001:db8::1",),
    "release_lease6": ("2001:db8::1",),
}
#: The reads whose statement carries the scope: the engine writes the restriction.
RESTRICTED_IN_SQL = (
    "recent_active_leases",
    "active_named_leases",
    "delete_stale_leases",
    "lease_page",
    "leases_for_api",
    "recent_active_leases_since",
    "search_leases",
)
#: The reads of subnets the caller names: a subnet outside the scope is refused (or, for the counts of a list, left out of the answer).
OF_NAMED_SUBNETS = ("active_counts", "active_leases_of_subnet", "pool_use")
#: Every other read has no subnet in its statement: it answers for every subnet and takes Scope.ALL only.
EVERY_SUBNET_ONLY = tuple(name for name in LEASE_READS if name not in RESTRICTED_IN_SQL + OF_NAMED_SUBNETS)


class TestEveryLeaseReadOfTheDoor:
    def test_the_door_and_its_engine_have_the_same_functions(self):
        engine_functions = sorted(
            name
            for name, obj in vars(sql_engine).items()
            if inspect.isfunction(obj) and obj.__module__ == sql_engine.__name__
        )
        assert (
            engine_functions
            == sorted(
                LEASE_READS
                + LEASE6_READS
                + (
                    "restrict",
                    "statements",
                    "statements6",
                    "reservation_status_condition",
                    "lease_table_rows",
                    "lease_rows_without_hwaddr",  # (Q267) asked before Kea is asked for a lease: `api_engine.refuse_a_lease_kea_stops_on`
                    "host_table_rows",  # (Q268) the database's own count of reservations, asked before "the database" is saved for them
                    # (Q268) the lease half of a holder's reads, the twins of `api_engine`'s functions of the same names (`lease_count_on` ...)
                    "active_count",
                    "dynamic_count",
                    "active_lease_rows",
                    "active_lease_rows_with_reserved",
                    "active_holders",
                )
            )
        )
        assert len(LEASE_READS) == 27 and len(set(LEASE_READS)) == 27  # (Q272) 27: `active_leases_of_macs`
        assert set(LEASE_READS + LEASE6_READS) <= set(kea_store.__all__)
        assert set(_ARGS) == set(LEASE_READS + LEASE6_READS)
        assert len(EVERY_SUBNET_ONLY) == 17  # (Q272) 17: `active_leases_of_macs`

    @pytest.mark.parametrize("name", LEASE_READS)
    def test_scope_is_keyword_only_and_has_no_default(self, name):
        scope = inspect.signature(getattr(kea_store, name)).parameters["scope"]
        assert scope.kind is inspect.Parameter.KEYWORD_ONLY and scope.default is inspect.Parameter.empty
        with pytest.raises(TypeError):
            getattr(kea_store, name)(*_ARGS[name])

    @pytest.mark.parametrize("name", LEASE_READS)
    @pytest.mark.parametrize("not_a_scope", [None, [73], frozenset({73}), "all"])
    def test_what_is_not_a_scope_is_refused_before_anything_is_read(self, name, not_a_scope, monkeypatch):
        monkeypatch.setattr(sql_engine, name, lambda *a, **kw: pytest.fail("the engine was reached"))
        with pytest.raises(TypeError):
            getattr(kea_store, name)(*_ARGS[name], scope=not_a_scope)

    @pytest.mark.parametrize("name", EVERY_SUBNET_ONLY)
    def test_a_read_with_no_subnet_in_its_statement_takes_every_subnet_only(self, name, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", True)
        monkeypatch.setattr(sql_engine, name, lambda *a, **kw: pytest.fail("the engine was reached"))
        for restricted in (Scope.of([73]), Scope.of([])):
            with pytest.raises(ValueError):
                getattr(kea_store, name)(*_ARGS[name], scope=restricted)

    @pytest.mark.parametrize("name", LEASE_READS)
    def test_with_no_kea_database_the_read_is_asked_of_kea_itself_and_the_database_is_not_dialed(
        self, name, monkeypatch
    ):
        """(Q265) 7.3.0-beta.1 refused here ("reading them from Kea itself is not in this release"). The second engine is that reading."""
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        monkeypatch.setattr(sql_engine, name, lambda *a, **kw: pytest.fail("the SQL engine was reached"))
        monkeypatch.setattr(api_engine, name, lambda *a, **kw: "asked of Kea")
        assert getattr(kea_store, name)(*_ARGS[name], scope=Scope.ALL) == "asked of Kea"

    @pytest.mark.parametrize("name", LEASE_READS)
    def test_leases_switched_off_is_asked_of_kea_too(self, name, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
        monkeypatch.setattr(sql_engine, name, lambda *a, **kw: pytest.fail("the SQL engine was reached"))
        monkeypatch.setattr(api_engine, name, lambda *a, **kw: "asked of Kea")
        assert getattr(kea_store, name)(*_ARGS[name], scope=Scope.ALL) == "asked of Kea"

    @pytest.mark.parametrize("name", LEASE_READS)
    def test_with_the_leases_in_the_database_kea_is_not_asked(self, name, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", True)
        monkeypatch.setattr(
            extensions, "KEA_DB_HOLDS_HOSTS", False
        )  # where the reservations are does not move the leases
        monkeypatch.setattr(api_engine, name, lambda *a, **kw: pytest.fail("Kea was asked"))
        monkeypatch.setattr(sql_engine, name, lambda *a, **kw: "read from the database")
        assert getattr(kea_store, name)(*_ARGS[name], scope=Scope.ALL) == "read from the database"


class TestTheEnginesRestrictionIsTheAccessRestriction:
    """STORE-004's second half: `sql_engine.restrict` writes the clause `add_subnet_restriction` writes, for the scope `scope_for_user` gives."""

    @pytest.mark.parametrize(
        "role, subnet_access",
        [
            ("admin", None),
            ("superadmin", [71]),
            ("admin", [71]),
            ("admin", [72, 71]),
            ("viewer", [71, 99]),
            ("admin", [99]),
            ("admin", []),
        ],
    )
    def test_the_clause_and_its_values_are_the_same(self, role, subnet_access, monkeypatch):
        from jen.services import access

        monkeypatch.setattr(extensions, "SUBNET_MAP", dict(TestAnAccountsScopeIsTheSubnetRestriction.MAP))
        monkeypatch.setattr(
            access, "current_user", _account(role, json.dumps(subnet_access) if subnet_access is not None else None)
        )
        old_where, old_params = access.add_subnet_restriction(["l.x = 1"], ["a"], "l", "subnet_id")
        new_where, new_params = sql_engine.restrict(["l.x = 1"], ["a"], access.scope_for_user(), "l", "subnet_id")
        assert new_where == old_where
        assert new_params[0] == old_params[0] == "a" and sorted(new_params[1:]) == sorted(old_params[1:])
        assert new_params[1:] == sorted(new_params[1:]), (
            "the ids are bound in ascending order: one statement text and one order per scope"
        )

    def test_another_alias_and_column(self):
        where, params = sql_engine.restrict([], [], Scope.of([5, 3]), "h", "dhcp4_subnet_id")
        assert (where, params) == (["h.dhcp4_subnet_id IN (%s,%s)"], [3, 5])


class TestTheReadsAnswerFromTheRealTable:
    """Each read through the door, against the vector's rows in the real `lease4` (10.73.0.1 current, .3 past its expiry, .6 declined)."""

    @pytest.fixture(autouse=True)
    def _a_kea_database(self, vector_rows):
        assert extensions.KEA_DB_HOST

    def test_by_hardware_address(self):
        assert kea_store.active_subnet_of_mac("AABBCC730001", scope=Scope.ALL)["subnet_id"] == 73
        assert kea_store.active_subnet_of_mac("AABBCC730003", scope=Scope.ALL) is None
        rows = kea_store.active_leases_of_mac("AABBCC730001", scope=Scope.ALL)
        assert [(r["ip"], r["subnet_id"], r["hostname"], r["valid_lifetime"]) for r in rows] == [
            ("10.73.0.1", 73, "q260-1", 7200)
        ]
        assert kea_store.active_leases_of_mac("AABBCC730003", scope=Scope.ALL) == []

    def test_by_address(self):
        assert [r["ip"] for r in kea_store.active_leases_at("10.73.0.1", scope=Scope.ALL)] == ["10.73.0.1"]
        assert kea_store.active_leases_at("10.73.0.3", scope=Scope.ALL) == []
        assert kea_store.active_holder_hex("10.73.0.1", scope=Scope.ALL) == {"mac_hex": "AABBCC730001"}
        assert kea_store.active_holder_hex("10.73.0.3", scope=Scope.ALL) is None
        held = kea_store.active_lease_at("10.73.0.2", scope=Scope.ALL)
        assert (held["mac_hex"], held["subnet_id"]) == ("AABBCC730002", 73)
        assert kea_store.active_lease_at("10.73.0.6", scope=Scope.ALL) is None
        assert kea_store.active_hostname_at("10.73.0.2", scope=Scope.ALL) == {"hostname": "q260-2"}
        assert kea_store.active_hostname_at("10.73.0.4", scope=Scope.ALL) is None

    def test_by_hostname_and_by_range(self):
        assert list(kea_store.active_leases_named("q260-1", scope=Scope.ALL)) == [
            {"h": "AABBCC730001", "subnet_id": 73}
        ]
        assert list(kea_store.active_leases_named("q260-3", scope=Scope.ALL)) == []
        current = sum(1 for case in CASES if case["sql"])
        assert kea_store.active_count_in_range(73, _ip(1), _ip(len(CASES)), scope=Scope.ALL) == current == 2
        assert kea_store.active_count_in_range(73, _ip(2), _ip(len(CASES)), scope=Scope.ALL) == 1
        assert kea_store.active_count_in_range(72, _ip(1), _ip(len(CASES)), scope=Scope.ALL) == 0

    def test_declined_and_expiries(self):
        declined = kea_store.declined_leases(50, scope=Scope.ALL)
        assert [r["ip"] for r in declined if r["subnet_id"] == 73] == ["10.73.0.6"]
        assert len(kea_store.declined_leases(0, scope=Scope.ALL)) == 0
        rows = {r["ip"]: r["ts"] for r in kea_store.lease_expiries((_ip(1), _ip(3), _ip(250)), scope=Scope.ALL)}
        assert sorted(rows) == ["10.73.0.1", "10.73.0.3"]
        assert 3500 < float(rows["10.73.0.1"]) - time.time() < 3700

    def test_recent_leases_follow_the_scope(self):
        every = [r["ip"] for r in kea_store.recent_active_leases(500, scope=Scope.ALL) if r["subnet_id"] == 73]
        assert every == ["10.73.0.2", "10.73.0.1"], "newest obtained first: .2 was obtained 500 s ago, .1 an hour ago"
        assert [r["ip"] for r in kea_store.recent_active_leases(500, scope=Scope.of([73]))] == every
        assert [r["ip"] for r in kea_store.recent_active_leases(1, scope=Scope.of([73]))] == ["10.73.0.2"]
        assert list(kea_store.recent_active_leases(500, scope=Scope.of([4000000]))) == []
        assert list(kea_store.recent_active_leases(500, scope=Scope.of([]))) == []


# ── the door is the only way to Kea's database (R3, KEASTORE-001) ────────────────────────────────────────────────────────────────────────────

_KEA_TABLES = "lease4|lease6|hosts|ipv6_reservations|dhcp4_options|dhcp6_options"
_KEA_SQL = re.compile(rf"\b(?:FROM|JOIN|UPDATE|INTO)\s+(?:{_KEA_TABLES})\b", re.I)
_OPENERS = {"kea_db", "kea6_db", "get_kea_db", "get_kea6_db"}
ENGINE = "jen/services/kea_store/sql_engine.py"

#: Text that names one of Kea's tables after FROM, JOIN, UPDATE or INTO, OUTSIDE the door's engine: file -> (how many, why it is there).
#: A number only goes DOWN. A new statement over Kea's tables belongs in the engine, reached through the door.
SQL_OUTSIDE_THE_DOOR = {
    "jen/services/kea_store/api_engine.py": (
        1,
        "(Q267) NO_HWADDR: a sentence shown to the operator that ends with the SELECT they can run to find the leases Kea stops on. "
        "Jen never runs it: its own count is `sql_engine.lease_rows_without_hwaddr`",
    ),
    "jen/routes/leases.py": (
        2,
        "RESERVED_ANY and RESERVED_VISIBLE: the Reserved filter's condition, a fragment the page hands to the door (`LeaseQuery.conditions`). "
        "The reservation rule is written here, where the tests of Q249 to Q257 hold it",
    ),
    "jen/services/kea_identifiers.py": (
        7,
        'the identifier repair: SQL-only by decision (`supports("identifier_repair")`)',
    ),
    "jen/services/pools.py": (
        1,
        "`consumption`: the statement of pool use, run on a cursor it is handed - the door's (`pool_use`, `Statements.pool_use`) in the product",
    ),
}

#: Files that import or reach for a function that opens Kea's database (`kea_db`, `kea6_db`, `get_kea_db`, `get_kea6_db`), outside the engine:
#: file -> (how many references, why). Everything else reads through `jen.services.kea_store`.
OPENERS_OUTSIDE_THE_DOOR = {
    "jen/models/db.py": (4, "the definitions"),
    "jen/plugin_api.py": (3, "the names a plugin imports; they stay exported (a MINOR cannot remove them)"),
    "jen/routes/database.py": (2, "the identifier repair's two routes: SQL-only by decision"),
    "jen/services/health.py": (2, 'the "Kea database" round trip and the identifier check: SQL-only by decision'),
}


def kea_sql_statements(source: str) -> int:
    """How many times a string of `source` that is not a docstring names one of Kea's tables after FROM, JOIN, UPDATE or INTO."""
    tree = ast.parse(source)
    docstrings = {
        id(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
    }
    return sum(
        len(_KEA_SQL.findall(node.value))
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings
    )


def opener_references(source: str) -> int:
    """How many times `source` imports one of the functions that open Kea's database, or reaches for one as an attribute (`__db.kea_db`)."""
    count = 0
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom):
            count += sum(1 for alias in node.names if alias.name in _OPENERS)
        elif (
            isinstance(node, ast.Attribute)
            and node.attr in _OPENERS
            or isinstance(node, ast.FunctionDef)
            and node.name in _OPENERS
        ):
            count += 1
    return count


def _tree_counts(counter):
    found = collections.OrderedDict()
    for tree in ("jen", "plugins"):
        for path in sorted((ROOT / tree).rglob("*.py")):
            count = counter(path.read_text(encoding="utf-8"))
            if count:
                found[path.relative_to(ROOT).as_posix()] = count
    return found


# ── (Q265, BO3 and BO4) the same rule, asked so that it cannot be walked around ───────────────────────────────────────────────────────────────
# The two counters above see a statement written as one piece after FROM, JOIN, UPDATE or INTO, and a call of an opener by its name. The pass on
# 7.3.0-beta.1 wrote sixteen statements a module could add and they saw six; `jen/services/dbexport.py`, which opens Kea's database with
# `pymysql.connect` and names its tables through a variable, was on neither list while the notes said the database "is opened in one module".
# These two ask the rule itself: outside the door, NO text of the program names one of Kea's tables, and NOTHING calls the driver's `connect`,
# except in the files listed, each with its count and its reason. They read `tools/` and the programs at the top of the tree as well.

_DOOR = "jen/services/kea_store/"
_TABLE_WORD = re.compile(r"(?<![\w-])(?:lease4|lease6|ipv6_reservations|dhcp4_options|dhcp6_options)(?![\w-])", re.I)
_HOSTS_WORD = re.compile(r"(?<![\w-])hosts(?![\w-])")
_SQL_WORD = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|FROM|JOIN|INTO|TRUNCATE|REPLACE)\b", re.I)

#: Strings that name one of Kea's tables, outside the door: file -> (how many strings, why). A number only goes DOWN.
TABLE_TEXT_OUTSIDE_THE_DOOR = {
    "jen/routes/api_spec.py": (
        4,
        '(Q268) the description shown to the operator of the delete-by-row-id endpoint, which says "hosts table": prose, not SQL; '
        "(Q279) the name of the IPv6 lease schema of the OpenAPI document, `Lease6`, where it is defined and in the two references to it: "
        "a schema beside `Lease`, not a table (the one time a number here went up, for a name and not for a statement)",
    ),
    "jen/routes/ddns.py": (1, 'the word "hosts" as a key of the reconcile page\'s own answer, not a table'),
    "jen/routes/leases.py": (2, "RESERVED_ANY and RESERVED_VISIBLE (see SQL_OUTSIDE_THE_DOOR)"),
    "jen/routes/reservations.py": (
        1,
        'the word "hosts" as the name the list\'s template is given its rows under, not a table',
    ),
    "jen/routes/settings/infrastructure.py": (
        1,
        '(Q268) the word "hosts" as the name of the form field that says where Jen reads reservations (`save_kea_store_hosts`), not a table',
    ),
    "jen/services/client_subject.py": (1, "a log line that says which lookup failed"),
    "jen/services/dbexport.py": (
        42,
        "the export, the import and the migration of Kea's database: SQL-only by decision, on a connection of their own (`_direct_kea_conn`), "
        "which refuses a blank host as the door does",
    ),
    "jen/services/kea_identifiers.py": (8, "the identifier repair: SQL-only by decision"),
    "jen/services/pools.py": (1, "`consumption` (see SQL_OUTSIDE_THE_DOOR)"),
    "plugins/dns-sync/plugin.py": (
        1,
        "the path `dns/hosts` of Pi-hole's own API, not a table of Kea's (Q271: its two statements are gone)",
    ),
    "plugins/network-discovery/plugin.py": (
        3,
        "the word as a key of its own scan result twice, and a log line about its list of known hosts (Q271: its two statements are gone)",
    ),
}

#: Calls of the driver's own `connect`, in the whole program: file -> (how many, why). Every other connection comes from a pool of `jen/models/db.py`.
DRIVER_CONNECTS = {
    "jen/models/db.py": (3, "the direct connection each pool falls back to when the pool cannot be made"),
    "jen/services/dbexport.py": (
        3,
        "the export and import of Jen's database and of Kea's, and the migration's target: each on a connection of its own, outside the pools",
    ),
}


def kea_table_strings(source: str) -> int:
    """How many strings of `source` that are not docstrings name one of Kea's tables: one of the five names no other thing has, anywhere in the
    string (in backquotes, after a schema, inside a format); or the word `hosts`, when the string is that word alone or also holds a word of SQL."""
    tree = ast.parse(source)
    docstrings = {
        id(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
    }
    count = 0
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Constant) and isinstance(node.value, str)) or id(node) in docstrings:
            continue
        text = node.value
        if _TABLE_WORD.search(text) or text == "hosts" or (_HOSTS_WORD.search(text) and _SQL_WORD.search(text)):
            count += 1
    return count


def driver_connects(source: str) -> int:
    """How many times `source` reaches for the driver's `connect`: `pymysql.connect` under any name the module was imported by, or `connect`
    imported from it."""
    count = 0
    names = {"pymysql"}
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {alias.asname or alias.name for alias in node.names if alias.name == "pymysql"}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "connect"
            and isinstance(node.value, ast.Name)
            and node.value.id in names
        ):
            count += 1
        elif isinstance(node, ast.ImportFrom) and node.module == "pymysql":
            count += sum(1 for alias in node.names if alias.name == "connect")
    return count


def _program_counts(counter):
    """The same over every Python file of the program: `jen/`, `plugins/`, `tools/` and the programs at the top of the tree. The door itself is
    left out of the table words (its engine is where they belong)."""
    found = collections.OrderedDict()
    paths = [path for tree in ("jen", "plugins", "tools") for path in sorted((ROOT / tree).rglob("*.py"))]
    paths += sorted(ROOT.glob("*.py"))
    for path in paths:
        rel = path.relative_to(ROOT).as_posix()
        if counter is kea_table_strings and rel.startswith(_DOOR):
            continue
        count = counter(path.read_text(encoding="utf-8"))
        if count:
            found[rel] = count
    return found


class TestTheDoorIsTheOnlyWayToKeasDatabase:
    """The whole tree, never a file list: every Python file under `jen/` and `plugins/` is read."""

    def test_the_engine_holds_the_statements(self):
        # (Q265) 96: the 90 of 7.3.0-beta.1, the Reservations list's Active condition (moved here from its route), and the five statements that
        # read the reservation half alone for an install whose leases are read from Kea itself
        # (Q266) 98: the lease table's row count (asked before "the database" is saved as where leases are read) and the reservations of a
        # client identifier (BO26). A release is still one statement: a DELETE where it was an UPDATE
        # (Q267) 96: five statements by row id went with the row-id routes (the edit form's and the edit's read of the host, the note's
        # move to a new row id, the two bulk reads); three came: the reservation of a key, the key's parts of row ids, and the count of
        # lease rows with no hardware address
        # (Q268) 102: six came, counted by this test's own method: the hosts row count (`host_table_rows`), the whole `hosts` and `dhcp4_options`
        # tables (`hosts_whole`, `host_options_whole`: what an install on Kea's MySQL database that also has configuration-file reservations is
        # read from), and the lease half of the joined reads that `sql_engine` now answers by itself (`active_count`/`dynamic_count`,
        # `active_lease_rows`, `active_holders`)
        # (Q272) 103: the current leases of several hardware addresses in one statement (`active_leases_of_macs`)
        # (Q276) 108: `lease6_rows` (one) went; `lease6_page` came with four (the fragment read, the count, the expiring-soon count and the page),
        # `lease6_to_release` with one and `release_lease6` with one
        # (Q291) 109: `reservation_dns_entries`, every DNS servers entry of one reservation with the classes it is for, so that the edit form can
        # say what its one field does not show (`reservations_edit_reservation_1` reads the one value the field draws, and stays)
        assert _tree_counts(kea_sql_statements).pop(ENGINE) == 109

    def test_no_file_gained_a_statement_over_keas_tables(self):
        found = _tree_counts(kea_sql_statements)
        found.pop(ENGINE)
        assert dict(found) == {path: count for path, (count, _why) in SQL_OUTSIDE_THE_DOOR.items()}, (
            "a statement over one of Kea's tables belongs in jen/services/kea_store/sql_engine.py, reached through the door; if one MOVED, lower its file's number"
        )
        assert all(why for _count, why in SQL_OUTSIDE_THE_DOOR.values())

    def test_nothing_else_opens_keas_database(self):
        found = _tree_counts(opener_references)
        found.pop(ENGINE)
        assert dict(found) == {path: count for path, (count, _why) in OPENERS_OUTSIDE_THE_DOOR.items()}, (
            "Kea's database is opened by the door's engine only: read through jen.services.kea_store (a function of it, or `statements()`)"
        )

    def test_the_statements_object_cannot_run_a_statement_that_is_not_the_engines(self):
        assert not hasattr(sql_engine.Statements, "execute") and not hasattr(sql_engine.Statements, "executemany")
        named = [
            name
            for name, obj in vars(sql_engine.Statements).items()
            if inspect.isfunction(obj) and re.search(r"_\d+$", name)
        ]
        assert len(named) == 50 and len(set(named)) == 50  # (Q267) the five by row id that went
        for name in named:
            doc = getattr(sql_engine.Statements, name).__doc__ or ""
            assert doc.startswith("From `") and doc.endswith("`."), name

    def test_no_text_outside_the_door_names_a_table_of_keas(self):
        assert dict(_program_counts(kea_table_strings)) == {
            path: count for path, (count, _why) in TABLE_TEXT_OUTSIDE_THE_DOOR.items()
        }, (
            "a string that names one of Kea's tables belongs in jen/services/kea_store/; if one MOVED, lower its file's number"
        )
        assert all(why for _count, why in TABLE_TEXT_OUTSIDE_THE_DOOR.values())

    def test_nothing_else_calls_the_drivers_connect(self):
        assert dict(_program_counts(driver_connects)) == {
            path: count for path, (count, _why) in DRIVER_CONNECTS.items()
        }, "a connection to a database comes from a pool of jen/models/db.py (`jen_db()`, or the door for Kea's)"

    def test_every_file_that_names_a_table_or_opens_a_connection_is_one_the_notes_can_name(self):
        """What "Kea's database is opened by..." may say (BO3): the door's engine, and exactly these, each for its reason."""
        outside = set(OPENERS_OUTSIDE_THE_DOOR) | {"jen/services/dbexport.py"}
        assert {path for path in outside if path.startswith("jen/")} == {
            "jen/models/db.py",
            "jen/plugin_api.py",
            "jen/routes/database.py",
            "jen/services/dbexport.py",
            "jen/services/health.py",
        }

    @pytest.mark.parametrize(
        "source",
        [
            'q = "SELECT address FROM " + "lease4"\n',  # written in two pieces
            'TABLE = "lease4"\nq = f"SELECT 1 FROM {TABLE}"\n',  # the table's name in a variable
            'q = "SELECT 1 FROM `lease4`"\n',  # in backquotes
            'q = "SELECT 1 FROM kea.lease4"\n',  # after a schema
            'q = "SELECT 1 FROM %s WHERE x" % "lease6"\n',  # formatted in
            'q = "TRUNCATE lease4"\n',  # a word of SQL the first counter does not know
            'q = "TRUNCATE TABLE hosts"\n',
            'TABLES = ["hosts", "dhcp4_options"]\n',  # the list a loop builds its statements from
            'q = "delete\\nfrom hosts where host_id=%s"\n',
        ],
    )
    def test_the_wider_counter_sees_what_the_pass_wrote_around_the_first(self, source):
        assert kea_table_strings(source) >= 1

    @pytest.mark.parametrize(
        "source",
        [
            'x = "the Kea hosts this page lists"\n',  # prose
            'x = "/etc/hosts"\n',
            'x = "known_hosts"\n',
            'x = "lease4-get-page"\n',  # a command of Kea's, not a table
            'x = "stat-lease4-get"\n',
            'x = "kea-dhcp4.lease4-logger"\n',
            'def f():\n    """reads lease4 and hosts, in prose"""\n',
        ],
    )
    def test_and_not_what_is_not_a_table(self, source):
        assert kea_table_strings(source) == 0

    def test_the_connect_counter_sees_the_driver_under_any_name(self):
        assert driver_connects("import pymysql\nc = pymysql.connect(host=h)\n") == 1
        assert driver_connects("import pymysql as db\nc = db.connect(host=h)\n") == 1
        assert driver_connects("from pymysql import connect\nc = connect(host=h)\n") == 1
        assert driver_connects("import socket\ns = socket.connect(a)\n") == 0

    def test_what_these_counters_do_not_see_is_said(self):
        """A name put together at run time (`getattr(db, "kea" + "_db")`) is seen by no counter here. It is seen when it runs: `tests/conftest.py`
        fails a test in which a thread takes a second connection of a Kea pool, and a blank host is refused inside the openers themselves."""
        assert opener_references('import jen.models.db as d\nopen_it = getattr(d, "kea" + "_db")\n') == 0

    def test_the_export_refuses_a_blank_host_and_dials_nothing(self, monkeypatch):
        """BO2: `dbexport` handed the driver `host=""`, which the driver reads as the local machine."""
        import pymysql

        from jen import extensions
        from jen.services import dbexport

        dialed = []
        monkeypatch.setattr(pymysql, "connect", lambda **kwargs: dialed.append(kwargs))
        for blank in ("", "   ", None):
            monkeypatch.setattr(extensions, "KEA_DB_HOST", blank)
            with pytest.raises(pymysql.err.OperationalError) as caught:
                dbexport._direct_kea_conn()
            assert caught.value.args == (2003, "no Kea database is configured ([kea_db] host is blank)")
        assert dialed == []
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        dbexport._direct_kea_conn()
        assert len(dialed) == 1 and dialed[0]["host"] == "db.example"

    def test_the_counters_see_a_statement_and_not_prose(self):
        assert kea_sql_statements('def f(cur):\n    cur.execute("SELECT 1 FROM lease4 WHERE x=%s", (1,))\n') == 1
        assert (
            kea_sql_statements('def f(cur):\n    cur.execute(f"SELECT 1 FROM hosts h JOIN dhcp4_options o ON {x}")\n')
            == 2
        )
        assert kea_sql_statements('def f(cur):\n    cur.execute("update Lease4 set state=1")\n') == 1
        assert kea_sql_statements('def f():\n    """reads from hosts, in prose"""\n    return "hosts"\n') == 0
        assert opener_references("from jen.models.db import kea_db, jen_db\n") == 1
        assert opener_references("import jen.models.db as d\nx = d.kea6_db\n") == 1
        assert opener_references("kea_db = 1\nprint(kea_db)\n") == 0


# ── Q262: the routes' statements behind the door ─────────────────────────────────────────────────────────────────────────────────────────────


class TestTheIpv6ReadsOfTheDoor:
    @pytest.mark.parametrize("name", LEASE6_READS)
    def test_scope_is_keyword_only_and_has_no_default(self, name, monkeypatch):
        scope = inspect.signature(getattr(kea_store, name)).parameters["scope"]
        assert scope.kind is inspect.Parameter.KEYWORD_ONLY and scope.default is inspect.Parameter.empty
        monkeypatch.setattr(sql_engine, name, lambda *a, **kw: pytest.fail("the engine was reached"))
        with pytest.raises(TypeError):
            getattr(kea_store, name)(*_ARGS[name], scope=None)

    @pytest.mark.parametrize("name", LEASE6_EVERY_SUBNET_ONLY)
    def test_a_read_that_answers_for_every_subnet_refuses_a_narrower_scope(self, name, monkeypatch):
        monkeypatch.setattr(sql_engine, name, lambda *a, **kw: pytest.fail("the engine was reached"))
        with pytest.raises(ValueError):
            getattr(kea_store, name)(*_ARGS[name], scope=Scope.of([1]))

    @pytest.mark.parametrize("name", LEASE6_READS)
    def test_the_gate_of_the_ipv4_store_is_not_theirs(self, name, monkeypatch):
        """IPv6 leases are read from `[kea6_db]`, which may be a database of its own: a blank `[kea_db] host` does not refuse them here."""
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db6.example")
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_LEASES", True)
        monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", False)
        monkeypatch.setattr(sql_engine, name, lambda *a, **kw: ["reached"])
        assert getattr(kea_store, name)(*_ARGS[name], scope=Scope.ALL) == ["reached"]


class TestAReadOfNamedSubnetsFollowsTheScope:
    @pytest.fixture(autouse=True)
    def _a_kea_database(self, vector_rows):
        assert extensions.KEA_DB_HOST

    def test_counts_leave_out_a_subnet_outside_the_scope(self):
        assert kea_store.active_counts([73, 4000000], scope=Scope.ALL) == {73: 2, 4000000: 0}
        assert kea_store.active_counts([73, 4000000], scope=Scope.of([73])) == {73: 2}
        assert kea_store.active_counts([73], scope=Scope.of([4000000])) == {}
        assert kea_store.active_counts([73], scope=Scope.of([])) == {}

    def test_one_named_subnet_outside_the_scope_is_refused(self, monkeypatch):
        pools = ["10.73.0.1 - 10.73.0.200"]
        assert (
            kea_store.pool_use(73, pools, scope=Scope.ALL) == kea_store.pool_use(73, pools, scope=Scope.of([73])) == 2
        )
        assert [r["ip"] for r in kea_store.active_leases_of_subnet(73, scope=Scope.of([73]))] == [
            "10.73.0.1",
            "10.73.0.2",
        ]
        monkeypatch.setattr(sql_engine, "pool_use", lambda *a, **kw: pytest.fail("the engine was reached"))
        monkeypatch.setattr(
            sql_engine, "active_leases_of_subnet", lambda *a, **kw: pytest.fail("the engine was reached")
        )
        monkeypatch.setattr(sql_engine, "lease_page", lambda *a, **kw: pytest.fail("the engine was reached"))
        for outside in (Scope.of([72]), Scope.of([])):
            with pytest.raises(ValueError):
                kea_store.pool_use(73, pools, scope=outside)
            with pytest.raises(ValueError):
                kea_store.active_leases_of_subnet(73, scope=outside)
            with pytest.raises(ValueError):
                kea_store.lease_page(kea_store.LeaseQuery(subnet_id=73), scope=outside)


class TestTheLeasePageThroughTheDoor:
    @pytest.fixture(autouse=True)
    def _a_kea_database(self, vector_rows):
        assert extensions.KEA_DB_HOST

    def _ips(self, query, scope):
        return [r["ip"] for r in kea_store.lease_page(query, scope=scope).rows if r["subnet_id"] == 73]

    def test_the_live_list_of_one_subnet(self):
        page = kea_store.lease_page(kea_store.LeaseQuery(subnet_id=73, sort="ip", desc=False), scope=Scope.of([73]))
        assert [r["ip"] for r in page.rows] == ["10.73.0.1", "10.73.0.2"]
        assert (page.total, page.expiring_soon) == (2, 2), (
            "an hour left and a hundred seconds left: both expire within the hour"
        )
        assert [r["expires_soon"] for r in page.rows] == [1, 1]

    def test_the_scope_is_the_restriction_when_no_subnet_is_named(self):
        every = kea_store.LeaseQuery(sort="ip", desc=False)
        assert self._ips(every, Scope.of([73])) == ["10.73.0.1", "10.73.0.2"]
        assert kea_store.lease_page(every, scope=Scope.of([73])).total == 2
        assert kea_store.lease_page(every, scope=Scope.of([4000000])).rows == []
        assert kea_store.lease_page(every, scope=Scope.of([])).total == 0

    def test_history_sort_search_paging_and_a_condition(self):
        history = kea_store.LeaseQuery(subnet_id=73, show_expired=True, sort="ip", desc=True)
        page = kea_store.lease_page(history, scope=Scope.ALL)
        assert page.total == len(CASES) and page.expiring_soon == 0
        assert [r["ip"] for r in page.rows][:2] == ["10.73.0.12", "10.73.0.11"]
        second = kea_store.LeaseQuery(subnet_id=73, show_expired=True, sort="ip", desc=False, per_page=5, page=2)
        assert [r["ip"] for r in kea_store.lease_page(second, scope=Scope.ALL).rows] == [
            f"10.73.0.{n}" for n in range(6, 11)
        ]
        found = kea_store.LeaseQuery(subnet_id=73, show_expired=True, search="q260-1", sort="ip", desc=False)
        assert [r["ip"] for r in kea_store.lease_page(found, scope=Scope.ALL).rows] == [
            "10.73.0.1",
            "10.73.0.10",
            "10.73.0.11",
            "10.73.0.12",
        ]
        soon = kea_store.LeaseQuery(subnet_id=73, expiring=True)
        assert [r["ip"] for r in kea_store.lease_page(soon, scope=Scope.ALL).rows] == ["10.73.0.1", "10.73.0.2"], (
            "newest expiry first"
        )
        one = kea_store.LeaseQuery(subnet_id=73, conditions=(("l.hostname = %s", ("q260-1",)),))
        assert [r["ip"] for r in kea_store.lease_page(one, scope=Scope.ALL).rows] == ["10.73.0.1"]

    def test_what_is_not_a_query_or_not_a_sort_is_refused(self):
        with pytest.raises(TypeError):
            kea_store.lease_page({"subnet_id": 73}, scope=Scope.ALL)
        with pytest.raises(ValueError):
            kea_store.lease_page(kea_store.LeaseQuery(sort="l.address; DROP TABLE lease4"), scope=Scope.ALL)
        assert kea_store.LEASE_SORTS == ("ip", "hostname", "mac", "subnet", "obtained", "expires")
        assert kea_store.EXPIRING_SOON == "l.expire <= NOW() + INTERVAL 1 HOUR"


class TestTheTwoLeaseWritesThroughTheDoor:
    def _state(self, db, n):
        with db.cursor() as cur:
            cur.execute("SELECT state FROM lease4 WHERE address = %s", (_ip(n),))
            row = cur.fetchone()
        db.commit()
        return None if row is None else row["state"]

    def test_release_deletes_the_one_lease_and_says_how_many(self, vector_rows, db):
        assert kea_store.active_lease_to_release("10.73.0.1", scope=Scope.ALL) == {
            "subnet_id": 73,
            "mac_hex": "AABBCC730001",
            "client_id_hex": "",
        }
        assert kea_store.active_lease_to_release("10.73.0.3", scope=Scope.ALL) is None
        assert kea_store.release_lease("10.73.0.1", scope=Scope.ALL) == 1
        # (Q266) a released lease is deleted: state 1 is Kea's DECLINED, and the row said so for a day
        assert self._state(db, 1) is None and self._state(db, 2) == 0
        assert kea_store.release_lease("10.73.0.250", scope=Scope.ALL) == 0
        assert kea_store.active_lease_to_release("10.73.0.1", scope=Scope.ALL) is None

    def test_delete_stale_removes_only_the_rows_out_of_state_zero_of_the_scope(self, vector_rows, db):
        out_of_zero = sum(1 for case in CASES if case["state"] != 0)
        assert out_of_zero == 5
        assert kea_store.delete_stale_leases(scope=Scope.of([4000000])) == 0
        assert kea_store.delete_stale_leases(scope=Scope.of([])) == 0
        assert self._state(db, 6) == 1, "nothing of subnet 73 went with a scope that does not hold it"
        assert kea_store.delete_stale_leases(scope=Scope.of([73])) == out_of_zero
        assert self._state(db, 6) is None and self._state(db, 3) == 0, (
            "a state-0 row past its expiry is Kea's own to reclaim"
        )


# ── Q263: the connection that runs the engine's named statements ─────────────────────────────────────────────────────────────────────────────


class TestTheStatementsConnection:
    def test_it_is_answered_from_kea_when_the_reservations_are_not_in_keas_database(self, monkeypatch):
        """(Q265, BO6) Its statements are the reservation half's. 7.3.0-beta.1 refused it for either half, so `leases = no` took the reservation
        pages away too; the lease statements a holder runs on it now go through the door, which asks Kea where the leases are not here.
        (Q268) Where the reservations are not in Kea's database it is no longer refused: it is `HostRows`, the same names answered from Kea
        (`kea_store.reservations_readable()` is what a page asks first); it opens the database only where a half of the store is there."""
        monkeypatch.setattr(sql_engine, "statements", lambda: pytest.fail("the engine was reached"))
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        with kea_store.statements() as held:
            assert isinstance(held, HostRows) and held.base is None
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", False)
        with kea_store.statements() as held:
            assert isinstance(held, HostRows) and held.base is None
        # a database that holds the leases is the holder's connection for their half
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", True)

        stand_in = types.SimpleNamespace(
            _conn=None, _cur=object()
        )  # what a holder's connection has: HostRows reads these two

        @contextlib.contextmanager
        def connection():
            yield stand_in

        monkeypatch.setattr(sql_engine, "statements", connection)
        with kea_store.statements() as held:
            assert isinstance(held, HostRows) and held.base is stand_in
        # and where the reservations are in it, with none in Kea's configuration file, it is the connection itself
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", True)
        with kea_store.statements() as held:
            assert held is stand_in

    def test_the_ipv6_connection_is_not_gated_by_the_ipv4_store(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        monkeypatch.setattr(sql_engine, "statements6", lambda: "reached")
        assert kea_store.statements6() == "reached"

    def test_over_a_cursor_it_opens_nothing_and_keeps_its_own_kind(self):
        class _Cursor:
            rowcount = 3

            def fetchone(self):
                return {"n": 1}

        cursor = _Cursor()
        over = kea_store.statements_over(cursor)
        assert isinstance(over, sql_engine.Statements) and over.fetchone() == {"n": 1} and over.rowcount == 3
        assert kea_store.statements_over(over) is over
        assert over.cursor() is over
        with over as same:
            assert same is over

    def test_a_named_statement_runs_on_the_real_table_and_the_caller_fetches(self, vector_rows):
        with kea_store.statements() as db, db.cursor() as cur:
            assert cur is db
            cur.alerts_build_daily_summary_2(subnet_id=73)
            assert cur.fetchone()["cnt"] == 2
            cur.alerts_check_alerts_1()
            mine = sorted(row["ip"] for row in cur.fetchall() if row["subnet_id"] == 73)
        assert mine == ["10.73.0.1", "10.73.0.2"]

    def test_the_alert_loops_two_reads_answer_from_the_real_tables(self, vector_rows, db):
        """Row 60 of the inventory: the two statements inside the alert loop's thread, which no test can call there. Here they run where they landed."""
        with db.cursor() as cur:
            cur.execute("DELETE FROM hosts WHERE dhcp4_subnet_id = 73")
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) VALUES "
                "(UNHEX('AABBCC730001'), 0, 73, INET_ATON('10.73.0.1'), 'q263-res'), (UNHEX('AABBCC730002'), 3, 73, INET_ATON('10.73.0.2'), 'q263-by-client-id')"
            )
        db.commit()
        try:
            with kea_store.statements() as conn, conn.cursor() as cur:
                cur.alerts_check_alerts_1()
                first = {row["ip"]: row for row in cur.fetchall() if row["subnet_id"] == 73}
                cur.alerts_check_alerts_2()
                second = {row["ip"]: row for row in cur.fetchall() if row["subnet_id"] == 73}
        finally:
            with db.cursor() as cur:
                cur.execute("DELETE FROM hosts WHERE dhcp4_subnet_id = 73")
            db.commit()
        with_mark, without = (first, second) if "is_reserved" in next(iter(first.values())) else (second, first)
        assert sorted(with_mark) == sorted(without) == ["10.73.0.1", "10.73.0.2"], (
            "the current leases, and no lease past its expiry"
        )
        assert {ip: bool(row["is_reserved"]) for ip, row in with_mark.items()} == {
            "10.73.0.1": True,
            "10.73.0.2": False,
        }, "reserved is a reservation by hardware address in the lease's own subnet: one by client id is not"
        assert (
            bytes(without["10.73.0.1"]["hwaddr"]).hex().upper() == "AABBCC730001"
            and without["10.73.0.1"]["hostname"] == "q260-1"
        )

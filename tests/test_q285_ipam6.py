# ruff: noqa: F811 - the fixtures `seeded`, `plugin_app` and `pclient` are imported from earlier tests and asked for by name
"""
tests/test_q285_ipam6.py
────────────────────────
Q285 lane 11, IPAM Lite 1.10.0: the IPv6 prefix view through Jen's own application object, with every bundled plugin enabled
(`plugin_app`), the real database, the real `jen.plugin_api` and the door's SQL engine over Kea's own `lease6`, `hosts` and
`ipv6_reservations` tables.

  TestTheMigrations               17 to 29 on tables with rows: the whole list, twice, and interrupted after each statement
  TestThePrefixView               the overview's section (three reads however many subnets) and the page of one prefix
  TestEntries                     one spelling per address, inside the prefix only, the designation rule, a conflict, delete
  TestAnIpv6SubnetIdIsNotAnIpv4SubnetId  the same number in both numberings: neither family's rows are the other's
  TestAnAccountLimitedToSomeSubnets  `restricted_client`: every route and every row, with the unrestricted account as the control
  TestIpv6Off                     no section, no link, every IPv6 route 404, nothing read; the IPv4 page as it was
  TestTheApiWithAKeyLimitedToSomeSubnets  the REST routes over the same rows
  TestCsv                         the export of a prefix comes back through the import; the IPv4 export has no new column
  TestTheConflictJob              one alert per new IPv6 conflict, its row kept while IPv6 is not read, dropped when resolved
  TestSearch                      the search provider's IPv6 half and whom it answers
  TestTheTwoPluginsReadIpv4Only   dns-sync's and watchdog's reads of IPAM's table, each with the read of before as its control

STAND-INS, named where used: kea-dhcp6's `config-get` (the pools) is a configuration handed to the real `subnet6_context`; the alert
and the Timeline event of the conflict job are caught at `jen.plugin_api.send_alert` and `emit`. Everything else is real.

The IPv6 subnets of this file are numbered to COLLIDE with the IPv4 subnets of `tests/test_authz_matrix.py` (1 is the limited
account's, 2 is not): IPv6 subnet 2 is paired with IPv4 subnet 1, IPv6 subnet 1 with IPv4 subnet 2. Code that read one numbering
as the other shows the limited account the wrong prefix.
"""

import csv
import inspect
import io
import json
from pathlib import Path

import pymysql
import pytest

from jen import extensions, plugin_api
from jen.services import kea_store, subnet_context
from jen.services import plugins as plugins_svc
from jen.services.kea_store import host6
from tests.test_authz_matrix import (  # noqa: F401 - `_subnets` is autouse: IPv4 subnets 1 and 2
    B_NAME,
    _caller,
    _subnets,
    seeded,
)
from tests.test_authz_matrix_plugins import pclient, plugin_app  # noqa: F401
from tests.test_ipam_import_through_the_app import _hidden_fields
from tests.test_q272_plugins import _all, _connect, _exec, _load, _one
from tests.test_q279_plugins_dns_sync import _insert_host6, _insert_lease6

pytestmark = pytest.mark.usefixtures("seeded")

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = json.loads((ROOT / "plugins" / "ipam" / "manifest.json").read_text(encoding="utf-8"))
IPAM_TABLES = ("ipam_conflict_state", "ipam_assignment_history", "ipam_static_entries", "ipam_subnets")

S6_MINE, S6_THEIRS, S6_ALONE = 2, 1, 2853
P_MINE, P_THEIRS, P_ALONE = "2001:db8:285:a", "2001:db8:285:b", "2001:db8:285:c"
SUBNET6_MAP = {
    S6_MINE: {"name": "q285-mine6", "cidr": f"{P_MINE}::/64", "paired_subnet4_id": 1},
    S6_THEIRS: {"name": "q285-theirs6", "cidr": f"{P_THEIRS}::/64", "paired_subnet4_id": 2},
    S6_ALONE: {"name": "q285-alone6", "cidr": f"{P_ALONE}::/64", "paired_subnet4_id": None},
}
DUID_NAS = "000300015254002850a1"
DUID_TV = "000300015254002850b2"
DUID_FAR = "000300015254002850c3"
MAC_NAS = "5254002850A1"
LABEL = "q285-ipam6"

#: kea-dhcp6's configuration, handed to the real `subnet6_context` in place of a `config-get`
CFG6 = {
    "subnet6": [
        {
            "id": S6_MINE,
            "subnet": f"{P_MINE}::/64",
            "pools": [{"pool": f"{P_MINE}::100 - {P_MINE}::1ff"}],
            "pd-pools": [{"prefix": "2001:db8:285:8000::", "prefix-len": 52, "delegated-len": 56}],
            "option-data": [{"name": "dns-servers", "code": 23, "data": f"{P_MINE}::1"}],
        },
        {"id": S6_THEIRS, "subnet": f"{P_THEIRS}::/64", "pools": [], "pd-pools": []},
        {"id": S6_ALONE, "subnet": f"{P_ALONE}::/64", "pools": [], "pd-pools": []},
    ]
}


def _wipe(db):
    ids = (S6_MINE, S6_THEIRS, S6_ALONE)
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease6 WHERE subnet_id IN (%s, %s, %s)", ids)
        cur.execute(
            "DELETE r FROM ipv6_reservations r JOIN hosts h ON h.host_id = r.host_id WHERE h.dhcp6_subnet_id IN (%s, %s, %s)",
            ids,
        )
        cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IN (%s, %s, %s)", ids)
        cur.execute("DELETE FROM ipam_static_entries WHERE family=6 OR label LIKE %s", (LABEL + "%",))
        cur.execute("DELETE FROM ipam_assignment_history WHERE family=6 OR label LIKE %s", (LABEL + "%",))
        cur.execute("DELETE FROM ipam_conflict_state WHERE family=6")
    db.commit()


@pytest.fixture
def world(db, monkeypatch, plugin_app):
    """Kea's IPv6 side in the test database, read by the door's SQL engine, with Jen's switch for IPv6 OFF (`v6` turns it on).

    mine (IPv6 subnet 2):   a lease of `nas` (DUID and MAC), a delegated /56 of `nas`, a reservation of `tv` with one address
    theirs (IPv6 subnet 1): a lease and a reservation of `far`
    alone (unpaired):       a lease of `far`"""
    import jen.models.db as db_mod

    _wipe(db)
    _insert_lease6(db, f"{P_MINE}::110", DUID_NAS, S6_MINE, "nas", mac=MAC_NAS)
    _insert_lease6(db, "2001:db8:285:8100::", DUID_NAS, S6_MINE, "nas", kind=2, prefix_len=56)
    _insert_host6(db, DUID_TV, S6_MINE, "tv", [(f"{P_MINE}::50", 128, 0)])
    _insert_lease6(db, f"{P_THEIRS}::110", DUID_FAR, S6_THEIRS, "far-host")
    _insert_host6(db, DUID_FAR, S6_THEIRS, "far-res", [(f"{P_THEIRS}::50", 128, 0)])
    _insert_lease6(db, f"{P_ALONE}::110", DUID_FAR, S6_ALONE, "alone-host")
    monkeypatch.setattr(db_mod, "get_kea6_db", lambda: db)
    monkeypatch.setattr(db, "close", lambda: None)
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db.example")
    monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_LEASES", True)
    monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
    monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "")
    monkeypatch.setattr(extensions, "KEA_SERVERS", [])  # no Kea to ask: no configuration file to miss
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in SUBNET6_MAP.items()})
    real_context = subnet_context.subnet6_context
    monkeypatch.setattr(plugin_api, "subnet6_context", lambda sid: real_context(sid, dhcp6_cfg=CFG6))
    host6.drop6()
    assert kea_store.engine6() == kea_store.SQL
    yield db
    host6.drop6()
    _wipe(db)


@pytest.fixture
def v6(world, ipv6_flag_on):
    """`world` with IPv6 on in Jen."""
    return world


@pytest.fixture
def ipam(plugin_app):
    """The module of the plugin that `plugin_app` loaded: the one whose routes `pclient` reaches."""
    return inspect.unwrap(plugin_app.view_functions["ipam.prefix_detail"]).__globals__


def _entries(db, subnet_id=S6_MINE, family=6):
    db.commit()
    return {
        r["ip"]: r
        for r in _all(
            db,
            "SELECT ip, label, owner, notes, hostname, mac, duid, entry_status, family FROM ipam_static_entries "
            "WHERE subnet_kind='kea' AND subnet_id=%s AND family=%s",
            (subnet_id, family),
        )
    }


def _seed_entry(db, ip, subnet_id=S6_MINE, family=6, status="static", label=LABEL, duid=None, mac=None):
    _exec(
        db,
        "INSERT INTO ipam_static_entries (ip, subnet_kind, subnet_id, family, label, duid, mac, is_static, entry_status) "
        "VALUES (%s, 'kea', %s, %s, %s, %s, %s, %s, %s)",
        (ip, subnet_id, family, label, duid, mac, 1 if status == "static" else 0, status),
    )


def _save(client, subnet_id=S6_MINE, **form):
    form.setdefault("ipam_status", "static")
    form.setdefault("label", LABEL)
    return client.post(f"/network/ipam/prefix/{subnet_id}/entry", data=form)


def _flashes(client):
    with client.session_transaction() as sess:
        return " | ".join(str(message) for _category, message in sess.get("_flashes", []))


# ── the migrations ───────────────────────────────────────────────────────────

_TOLERATED = {1060, 1061, 1091}  # what `jen.services.plugins.run_plugin_migrations` records as already in effect


def apply_migrations(conn, versions=None):
    """The manifest's migrations in version order, each as the runner treats it: one plain statement, and 1060, 1061 and 1091 are
    already in effect."""
    assert set(plugins_svc._DDL_ALREADY_IN_EFFECT) == _TOLERATED, (
        "the runner's tolerated codes moved: this helper must follow"
    )
    for migration in sorted(MANIFEST["db_migrations"], key=lambda m: m["version"]):
        if versions is not None and migration["version"] not in versions:
            continue
        try:
            _exec(conn, migration["sql"])
        except pymysql.err.MySQLError as e:
            if e.args[0] not in _TOLERATED:
                raise


def _columns(conn, table):
    return {
        r["COLUMN_NAME"]: r
        for r in _all(
            conn,
            "SELECT COLUMN_NAME, COLUMN_TYPE, COLUMN_DEFAULT, IS_NULLABLE FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s",
            (table,),
        )
    }


def _unique_keys(conn, table):
    return {
        r["INDEX_NAME"]
        for r in _all(
            conn,
            "SELECT INDEX_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND NON_UNIQUE=0",
            (table,),
        )
        if r["INDEX_NAME"] != "PRIMARY"
    }


@pytest.fixture
def old_schema(plugin_app):
    """IPAM's four tables as 1.9.0 left them (migrations 1 to 16), with rows in them. The whole list is put back at the end."""
    conn = _connect()
    for table in IPAM_TABLES:
        _exec(conn, f"DROP TABLE IF EXISTS {table}")
    apply_migrations(conn, versions=set(range(1, 17)))
    _exec(
        conn,
        "INSERT INTO ipam_static_entries (ip, subnet_kind, subnet_id, label, is_static, entry_status) VALUES "
        "('10.98.1.5', 'kea', 1, 'q285-old-nas', 1, 'static'), ('10.77.0.6', 'kea', 2, 'q285-old-tv', 0, 'planned')",
    )
    _exec(
        conn,
        "INSERT INTO ipam_assignment_history (ip, subnet_kind, subnet_id, action, acted_by) VALUES ('10.98.1.5', 'kea', 1, 'static', 'q285')",
    )
    _exec(conn, "INSERT INTO ipam_conflict_state (ip, subnet_kind, subnet_id) VALUES ('10.98.1.5', 'kea', 1)")
    _exec(conn, "INSERT INTO ipam_subnets (name, cidr, gateway) VALUES ('q285-unmanaged', '192.0.2.0/24', '192.0.2.1')")
    yield conn
    for table in IPAM_TABLES:
        _exec(conn, f"DROP TABLE IF EXISTS {table}")
    apply_migrations(conn)
    conn.close()


class TestTheMigrations:
    NEW = list(range(17, 30))

    def _final(self, conn):
        for table in ("ipam_static_entries", "ipam_assignment_history", "ipam_conflict_state"):
            cols = _columns(conn, table)
            assert (
                cols["family"]["COLUMN_TYPE"].startswith("tinyint") and str(cols["family"]["COLUMN_DEFAULT"]) == "4"
            ), table
            assert cols["ip"]["COLUMN_TYPE"] == "varchar(45)" and cols["ip"]["IS_NULLABLE"] == "NO", table
        assert _columns(conn, "ipam_static_entries")["duid"]["COLUMN_TYPE"] == "varchar(260)"
        assert _unique_keys(conn, "ipam_static_entries") == {"uniq_ip_kind_subnet_family"}
        assert _unique_keys(conn, "ipam_conflict_state") == {"uniq_conflict_family"}
        subnets = _columns(conn, "ipam_subnets")
        assert subnets["cidr"]["COLUMN_TYPE"] == "varchar(49)" and subnets["gateway"]["COLUMN_TYPE"] == "varchar(45)"
        # the rows of before are as they were, and each is family 4
        rows = _all(
            conn, "SELECT ip, subnet_id, label, entry_status, family, duid FROM ipam_static_entries ORDER BY ip"
        )
        assert [(r["ip"], r["subnet_id"], r["label"], r["entry_status"], r["family"], r["duid"]) for r in rows] == [
            ("10.77.0.6", 2, "q285-old-tv", "planned", 4, None),
            ("10.98.1.5", 1, "q285-old-nas", "static", 4, None),
        ], "rows from before were changed"
        assert _one(conn, "SELECT family FROM ipam_assignment_history WHERE ip='10.98.1.5'")["family"] == 4
        assert _one(conn, "SELECT family FROM ipam_conflict_state WHERE ip='10.98.1.5'")["family"] == 4
        assert _one(conn, "SELECT cidr, gateway FROM ipam_subnets WHERE name='q285-unmanaged'") == {
            "cidr": "192.0.2.0/24",
            "gateway": "192.0.2.1",
        }
        # the longest IPv6 address fits, in the subnet id an IPv4 row already has; the IPv4 address is still one row
        longest = "2001:db8:285:a:ffff:ffff:ffff:ffff"
        _exec(
            conn,
            "INSERT INTO ipam_static_entries (ip, subnet_kind, subnet_id, family) VALUES (%s, 'kea', 1, 6)",
            (longest,),
        )
        _exec(
            conn,
            "INSERT INTO ipam_conflict_state (ip, subnet_kind, subnet_id, family) VALUES (%s, 'kea', 1, 6)",
            (longest,),
        )
        for table in ("ipam_static_entries", "ipam_conflict_state"):
            with pytest.raises(pymysql.err.IntegrityError):
                _exec(conn, f"INSERT INTO {table} (ip, subnet_kind, subnet_id) VALUES ('10.98.1.5', 'kea', 1)")
            with pytest.raises(pymysql.err.IntegrityError):
                _exec(
                    conn,
                    f"INSERT INTO {table} (ip, subnet_kind, subnet_id, family) VALUES (%s, 'kea', 1, 6)",
                    (longest,),
                )
            _exec(conn, f"DELETE FROM {table} WHERE family=6")

    def test_control_the_tables_of_before_take_no_ipv6_address(self, old_schema):
        """What the migrations are for: 1.9.0's column is fifteen characters wide and its key has no family."""
        assert _columns(old_schema, "ipam_static_entries")["ip"]["COLUMN_TYPE"] == "varchar(15)"
        assert "family" not in _columns(old_schema, "ipam_static_entries")
        assert _unique_keys(old_schema, "ipam_static_entries") == {"uniq_ip_kind_subnet"}

    def test_the_whole_list_on_tables_with_rows(self, old_schema):
        apply_migrations(old_schema)
        self._final(old_schema)

    def test_the_whole_list_twice(self, old_schema):
        apply_migrations(old_schema)
        apply_migrations(old_schema)
        self._final(old_schema)

    @pytest.mark.parametrize("stop", NEW)
    def test_interrupted_after_each_statement_and_run_again(self, old_schema, stop):
        conn = old_schema
        apply_migrations(conn, versions=set(range(17, stop + 1)))  # the runner died after statement `stop`
        # at every point an IPv4 entry can still be written the way 1.9.0 writes it, and one address is still one row
        _exec(
            conn,
            "INSERT INTO ipam_static_entries (ip, subnet_kind, subnet_id, label) VALUES ('10.98.1.9', 'kea', 1, 'mid')",
        )
        _exec(conn, "DELETE FROM ipam_static_entries WHERE label='mid'")
        for table in ("ipam_static_entries", "ipam_conflict_state"):
            assert _unique_keys(conn, table), f"{table} has no unique key after statement {stop}"
            with pytest.raises(pymysql.err.IntegrityError):
                _exec(conn, f"INSERT INTO {table} (ip, subnet_kind, subnet_id) VALUES ('10.98.1.5', 'kea', 1)")
        apply_migrations(conn)  # the next start runs everything again; what was applied is in effect already
        self._final(conn)

    def test_the_real_runner_finishes_an_interrupted_list(self, old_schema):
        """Jen's own `run_plugin_migrations`, with its record saying 16 were applied and three more in effect that it never recorded."""
        conn = old_schema
        apply_migrations(conn, versions={17, 18, 19})
        _exec(conn, "DELETE FROM plugin_schema_migrations WHERE plugin_id='ipam' AND version > 16")
        ok, msg, count = plugins_svc.run_plugin_migrations(MANIFEST)
        assert ok is True, msg
        assert count == 13, count
        self._final(conn)


# ── the prefix view ──────────────────────────────────────────────────────────


class TestThePrefixView:
    def test_the_overview_lists_each_prefix_from_three_reads(self, pclient, db, v6, monkeypatch):
        calls = {"leases6": 0, "reservations6": 0}
        real_leases, real_reservations = plugin_api.leases6, plugin_api.reservations6

        def leases6():
            calls["leases6"] += 1
            return real_leases()

        def reservations6():
            calls["reservations6"] += 1
            return real_reservations()

        monkeypatch.setattr(plugin_api, "leases6", leases6)
        monkeypatch.setattr(plugin_api, "reservations6", reservations6)
        monkeypatch.setattr(
            plugin_api, "leases6_of_subnet", lambda sid: pytest.fail("a read per subnet on the overview")
        )
        _seed_entry(db, f"{P_MINE}::70")
        _caller(pclient, db, "superadmin")
        page = pclient.get("/network/ipam/")
        assert page.status_code == 200
        text = page.data.decode()
        section = text[text.index('data-ipam-section="ipv6"') :]
        for sid, info in SUBNET6_MAP.items():
            assert f'data-ipam-prefix="{sid}"' in section and info["name"] in section and info["cidr"] in section
            assert f"/network/ipam/prefix/{sid}" in section
        assert calls == {"leases6": 1, "reservations6": 1}, calls
        mine = section[
            section.index(f'data-ipam-prefix="{S6_MINE}"') : section.index(f'data-ipam-prefix="{S6_THEIRS}"')
        ]
        assert "2^64 addresses" in mine and "1 address pool " in mine and "1 prefix-delegation pool" in mine
        assert "2 leased" in mine and "1 reserved" in mine and "1 static" in mine, mine

    def test_the_page_of_one_prefix(self, pclient, db, v6):
        _seed_entry(db, f"{P_MINE}::70", label=LABEL + "-printer")
        _caller(pclient, db, "superadmin")
        page = pclient.get(f"/network/ipam/prefix/{S6_MINE}")
        assert page.status_code == 200
        text = page.data.decode()
        assert "<script" not in text[text.index('class="page-header ip6-head"') : text.index("ipam6-table")], (
            "the page has a script"
        )
        # the prefix and its pools, by arithmetic
        assert "/64" in text and "2^64 addresses" in text
        assert f"{P_MINE}::100 - {P_MINE}::1ff" in text and "256 addresses" in text
        assert "2001:db8:285:8000::/52" in text and "16 prefixes of /56" in text
        # one row for each thing known: the DNS server, the reservation, the entry, the lease, and the delegated prefix last
        rows = [line.split('data-ip="')[1].split('"')[0] for line in text.splitlines() if "<tr data-status=" in line]
        assert rows == [f"{P_MINE}::1", f"{P_MINE}::50", f"{P_MINE}::70", f"{P_MINE}::110", "2001:db8:285:8100::/56"], (
            rows
        )
        assert (
            "00:03:00:01:52:54:00:28:50:a1" in text and "52:54:00:28:50:a1" in text and "nas" in text and "tv" in text
        )
        assert LABEL + "-printer" in text
        assert '/client?q=52%3A54%3A00%3A28%3A50%3Aa1"' in text, "no Investigate link for the client of the lease"
        assert '/client?q=00%3A03%3A00%3A01%3A52%3A54%3A00%3A28%3A50%3Ab2"' in text, (
            "no Investigate link for the reservation's DUID"
        )
        # nothing of the two subnets that are not this one
        assert P_THEIRS not in text and P_ALONE not in text and "far-host" not in text

    @pytest.mark.parametrize(
        ("query", "found"),
        [
            ("a::11", [f"{P_MINE}::110"]),
            ("2001:0DB8:0285:000A::0050", [f"{P_MINE}::50"]),
            ("00:28:50:b2", [f"{P_MINE}::50"]),
            ("5254002850a1", [f"{P_MINE}::110", "2001:db8:285:8100::/56"]),
            ("nas", [f"{P_MINE}::110", "2001:db8:285:8100::/56"]),
            ("q285-ipam6", [f"{P_MINE}::70"]),
            ("nothing-like-it", []),
        ],
    )
    def test_search_on_the_page(self, pclient, db, v6, query, found):
        _seed_entry(db, f"{P_MINE}::70")
        _caller(pclient, db, "superadmin")
        text = pclient.get(f"/network/ipam/prefix/{S6_MINE}", query_string={"q": query}).data.decode()
        rows = [line.split('data-ip="')[1].split('"')[0] for line in text.splitlines() if "<tr data-status=" in line]
        assert rows == found
        if not found:
            assert "Nothing in this prefix matches." in text

    def test_a_read_that_did_not_answer_is_said_and_never_shown_as_nothing(self, pclient, db, v6, monkeypatch):
        _seed_entry(db, f"{P_MINE}::70")

        def down(_sid):
            raise RuntimeError("kea is away")

        monkeypatch.setattr(plugin_api, "leases6_of_subnet", down)
        _caller(pclient, db, "superadmin")
        text = pclient.get(f"/network/ipam/prefix/{S6_MINE}").data.decode()
        assert 'data-ipam-note="kea6-unavailable"' in text and f"{P_MINE}::70" in text and "kea is away" not in text
        export = pclient.get(f"/network/ipam/prefix/{S6_MINE}/export")
        assert export.status_code == 302, "a list that was not read in full was exported as if it were"

    def test_pools_that_were_not_read_say_so(self, pclient, db, v6, monkeypatch):
        monkeypatch.setattr(subnet_context, "dhcp6_config", lambda force=False: None)
        monkeypatch.setattr(plugin_api, "subnet6_context", subnet_context.subnet6_context)
        _caller(pclient, db, "superadmin")
        text = pclient.get(f"/network/ipam/prefix/{S6_MINE}").data.decode()
        assert 'data-ipam-note="config6-unread"' in text and "None. kea-dhcp6 leases no address" not in text


# ── entries ──────────────────────────────────────────────────────────────────


class TestEntries:
    def test_two_spellings_of_one_address_are_one_row(self, pclient, db, v6):
        _caller(pclient, db, "superadmin")
        assert _save(pclient, ip="2001:DB8:285:A:0:0:0:70", owner="first").status_code == 302
        assert _save(pclient, ip="2001:0db8:0285:000a::0070", owner="second").status_code == 302
        entries = _entries(db)
        assert list(entries) == [f"{P_MINE}::70"], entries
        assert entries[f"{P_MINE}::70"]["owner"] == "second" and entries[f"{P_MINE}::70"]["family"] == 6
        history = _all(db, "SELECT ip, family FROM ipam_assignment_history WHERE label=%s", (LABEL,))
        assert [(h["ip"], h["family"]) for h in history] == [(f"{P_MINE}::70", 6)] * 2

    def test_control_the_two_spellings_written_as_typed_are_two_rows(self, db, v6):
        """The table itself does not know one spelling from another: the canonical form is what makes them one."""
        _seed_entry(db, "2001:DB8:285:A:0:0:0:70")
        _seed_entry(db, f"{P_MINE}::70")
        assert len(_entries(db)) == 2

    @pytest.mark.parametrize(
        ("typed", "said"),
        [
            (f"{P_THEIRS}::70", "is not inside"),
            ("2001:db8::1", "is not inside"),
            ("fe80::1%eth0", "Invalid IPv6 address"),
            (f"{P_MINE}::/64", "Invalid IPv6 address"),
            ("10.98.1.70", "Invalid IPv6 address"),
            ("", "Invalid IPv6 address"),
        ],
    )
    def test_an_address_that_is_not_inside_the_prefix_is_refused(self, pclient, db, v6, typed, said):
        _caller(pclient, db, "superadmin")
        # (Q286, KV) a refusal draws the page with the form in it, so the sentence is on the page
        assert said in _save(pclient, ip=typed).data.decode()
        assert _entries(db) == {} and _entries(db, S6_THEIRS) == {}

    def test_a_garbled_duid_or_mac_is_refused(self, pclient, db, v6):
        _caller(pclient, db, "superadmin")
        assert b"Invalid DUID" in _save(pclient, ip=f"{P_MINE}::70", duid="zz:zz").data
        assert b"Invalid MAC" in _save(pclient, ip=f"{P_MINE}::70", mac="not-a-mac").data
        assert _entries(db) == {}

    def test_an_address_kea_reserves_is_designated_only_for_the_client_of_the_reservation(self, pclient, db, v6):
        reserved = f"{P_MINE}::50"
        _caller(pclient, db, "superadmin")
        assert b"is a Kea reservation" in _save(pclient, ip=reserved).data and _entries(db) == {}
        other = _save(pclient, ip=reserved, duid="00:03:00:01:52:54:00:28:50:a1")  # another client's DUID
        assert b"is a Kea reservation" in other.data and _entries(db) == {}
        _save(pclient, ip=reserved, duid="00:03:00:01:52:54:00:28:50:B2")  # the reservation's own
        assert _entries(db)[reserved]["duid"] == DUID_TV
        text = pclient.get(f"/network/ipam/prefix/{S6_MINE}").data.decode()
        assert 'data-status="conflict"' not in text, (
            "the reservation of the client the entry names was read as a conflict"
        )

    def test_a_note_on_a_leased_address_is_always_allowed(self, pclient, db, v6):
        _caller(pclient, db, "superadmin")
        _save(pclient, ip=f"{P_MINE}::110", ipam_status="available", notes="the nas")
        assert _entries(db)[f"{P_MINE}::110"]["entry_status"] == "available"

    def test_a_lease_of_another_client_on_a_static_address_is_a_conflict(self, pclient, db, v6):
        address = f"{P_MINE}::70"
        _caller(pclient, db, "superadmin")
        _save(pclient, ip=address, duid=DUID_NAS)
        _insert_lease6(db, address, DUID_TV, S6_MINE, "squatter")
        text = pclient.get(f"/network/ipam/prefix/{S6_MINE}").data.decode()
        row = text[text.index(f'data-ip="{address}"') :]
        row = row[: row.index("</tr>")]
        assert 'data-status="conflict"' in text and "Conflict" in row and "squatter" in row
        assert "1 conflict" in text

    def test_control_the_same_clients_own_lease_is_no_conflict(self, pclient, db, v6):
        address = f"{P_MINE}::70"
        _caller(pclient, db, "superadmin")
        _save(pclient, ip=address, duid=DUID_NAS)
        _insert_lease6(db, address, DUID_NAS, S6_MINE, "nas")
        text = pclient.get(f"/network/ipam/prefix/{S6_MINE}").data.decode()
        assert 'data-status="conflict"' not in text

    def test_the_edit_form_opens_on_the_entry_and_delete_removes_it(self, pclient, db, v6):
        address = f"{P_MINE}::70"
        _caller(pclient, db, "superadmin")
        _save(pclient, ip=address, duid=DUID_NAS, owner="ops team", notes="rack 2")
        form = pclient.get(f"/network/ipam/prefix/{S6_MINE}", query_string={"edit": "2001:DB8:285:A::70"}).data.decode()
        assert f"Edit the entry for {address}" in form and 'value="ops team"' in form and "rack 2" in form
        assert 'value="00:03:00:01:52:54:00:28:50:a1"' in form
        gone = pclient.post(f"/network/ipam/prefix/{S6_MINE}/entry/delete", data={"ip": "2001:DB8:285:A::70"})
        assert gone.status_code == 302 and _entries(db) == {}

    def test_a_viewer_reads_the_page_and_writes_nothing(self, pclient, db, v6):
        from tests.conftest import restricted_client

        restricted_client(pclient, db, allowed_subnets=None, role="viewer", username="q285_viewer")
        page = pclient.get(f"/network/ipam/prefix/{S6_MINE}")
        assert page.status_code == 200 and b"Add Entry" not in page.data and b"/entry/delete" not in page.data
        assert _save(pclient, ip=f"{P_MINE}::70").status_code == 302
        assert _entries(db) == {}


class TestAnIpv6SubnetIdIsNotAnIpv4SubnetId:
    """IPv6 subnet 2 and IPv4 subnet 2 are two subnets. So are the two subnets numbered 1."""

    def test_an_ipv6_entry_is_no_row_of_the_ipv4_subnet_with_its_number(self, pclient, db, v6, ipam):
        _caller(pclient, db, "superadmin")
        _save(pclient, ip=f"{P_MINE}::70", label=LABEL + "-six")
        _seed_entry(db, "10.77.0.77", subnet_id=2, family=4, label=LABEL + "-four")
        assert list(ipam["_load_entries"]("kea", 2)) == ["10.77.0.77"]
        assert list(ipam["_load_entries"]("kea", 2, family=6)) == [f"{P_MINE}::70"]
        six = pclient.get(f"/network/ipam/prefix/{S6_MINE}").data.decode()  # this page also shows the save's own notice
        assert LABEL + "-six" in six and LABEL + "-four" not in six and "10.77.0.77" not in six
        four = pclient.get("/network/ipam/subnet/kea/2").data.decode()
        assert LABEL + "-four" in four and LABEL + "-six" not in four and f"{P_MINE}::70" not in four

    def test_deleting_in_one_family_leaves_the_row_of_the_same_number_in_the_other(self, pclient, db, v6):
        _caller(pclient, db, "superadmin")
        _seed_entry(db, f"{P_MINE}::70")
        _seed_entry(db, "10.77.0.77", subnet_id=2, family=4)
        # the IPv4 routes are given the IPv6 address, and the IPv6 route the IPv4 one: neither finds a row to remove
        pclient.post("/network/ipam/entry/kea/2/delete", data={"ip": f"{P_MINE}::70"})
        pclient.post(f"/network/ipam/prefix/{S6_MINE}/entry/delete", data={"ip": "10.77.0.77"})
        assert list(_entries(db)) == [f"{P_MINE}::70"] and list(_entries(db, 2, family=4)) == ["10.77.0.77"]


# ── an account limited to some subnets ───────────────────────────────────────

IPV6_GETS = ["/network/ipam/prefix/{sid}", "/network/ipam/prefix/{sid}/export"]
IPV6_POSTS = [
    "/network/ipam/prefix/{sid}/entry",
    "/network/ipam/prefix/{sid}/entry/delete",
    "/network/ipam/prefix/{sid}/import/preview",
    "/network/ipam/prefix/{sid}/import/commit",
]


class TestAnAccountLimitedToSomeSubnets:
    """`admin_A` may see IPv4 subnet 1 only: IPv6 subnet 2 (paired with it) is its own, IPv6 subnet 1 and the unpaired one are not."""

    def test_its_own_prefix_answers(self, pclient, db, v6):
        _caller(pclient, db, "admin_A")
        for path in IPV6_GETS:
            assert pclient.get(path.format(sid=S6_MINE)).status_code == 200, path
        assert _save(pclient, ip=f"{P_MINE}::70").status_code == 302
        assert list(_entries(db)) == [f"{P_MINE}::70"]

    @pytest.mark.parametrize("sid", [S6_THEIRS, S6_ALONE, 999])
    def test_every_route_of_a_prefix_that_is_not_its_own_is_404(self, pclient, db, v6, sid):
        if sid != 999:
            _seed_entry(db, f"{SUBNET6_MAP[sid]['cidr'][:-5]}::70", subnet_id=sid, label=LABEL + "-hidden")
        _caller(pclient, db, "admin_A")
        for path in IPV6_GETS:
            answer = pclient.get(path.format(sid=sid))
            assert answer.status_code == 404, (path, answer.status_code)
            assert LABEL.encode() not in answer.data and b"far-" not in answer.data and b"alone-host" not in answer.data
        payload = json.dumps([{"ip": f"{P_THEIRS}::71", "status": "static", "label": LABEL}])
        bodies = [
            {"ip": f"{P_THEIRS}::71", "label": LABEL, "ipam_status": "static"},
            {"ip": f"{P_THEIRS}::70"},
            {
                "import_format": "jen",
                "import_file": (io.BytesIO(f"ip,label\n{P_THEIRS}::71,{LABEL}\n".encode()), "x.csv"),
            },
            {"payload": payload},
        ]
        for path, body in zip(IPV6_POSTS, bodies, strict=True):
            assert pclient.post(path.format(sid=sid), data=body).status_code == 404, path
        if sid != 999:
            assert len(_entries(db, sid)) == 1, "a refused request changed a row"

    @pytest.mark.parametrize("sid", [S6_THEIRS, S6_ALONE])
    def test_control_the_account_with_every_subnet_is_answered(self, pclient, db, v6, sid):
        _caller(pclient, db, "superadmin")
        for path in IPV6_GETS:
            assert pclient.get(path.format(sid=sid)).status_code == 200, path

    def test_the_overview_shows_its_own_prefix_and_names_no_other(self, pclient, db, v6):
        _caller(pclient, db, "admin_A")
        text = pclient.get("/network/ipam/").data.decode()
        assert "q285-mine6" in text and f"/network/ipam/prefix/{S6_MINE}" in text
        for hidden in ("q285-theirs6", "q285-alone6", P_THEIRS, P_ALONE, f'/network/ipam/prefix/{S6_THEIRS}"'):
            assert hidden not in text, hidden

    def test_a_viewer_limited_to_some_subnets_reads_its_own_prefix_only(self, pclient, db, v6):
        _caller(pclient, db, "viewer_A")
        assert pclient.get(f"/network/ipam/prefix/{S6_MINE}").status_code == 200
        assert pclient.get(f"/network/ipam/prefix/{S6_THEIRS}").status_code == 404

    def test_an_account_that_is_not_signed_in_is_sent_to_sign_in(self, pclient, db, v6):
        answer = pclient.get(f"/network/ipam/prefix/{S6_MINE}")
        assert answer.status_code in (302, 401) and b"q285-mine6" not in answer.data


# ── IPv6 off ─────────────────────────────────────────────────────────────────


class TestIpv6Off:
    def test_every_ipv6_route_is_404_and_changes_nothing(self, pclient, db, world):
        _seed_entry(db, f"{P_MINE}::70")
        _caller(pclient, db, "superadmin")
        for path in IPV6_GETS:
            assert pclient.get(path.format(sid=S6_MINE)).status_code == 404, path
        for path in IPV6_POSTS:
            assert (
                pclient.post(path.format(sid=S6_MINE), data={"ip": f"{P_MINE}::70", "label": "x"}).status_code == 404
            ), path
        assert list(_entries(db)) == [f"{P_MINE}::70"] and _entries(db)[f"{P_MINE}::70"]["label"] == LABEL

    def test_control_with_ipv6_on_the_same_requests_are_answered(self, pclient, db, v6):
        _caller(pclient, db, "superadmin")
        for path in IPV6_GETS:
            assert pclient.get(path.format(sid=S6_MINE)).status_code == 200, path

    def test_the_overview_has_no_ipv6_section_no_link_and_reads_nothing(self, pclient, db, world, monkeypatch):
        for name in ("leases6", "reservations6", "leases6_of_subnet", "subnet6_context"):
            monkeypatch.setattr(
                plugin_api, name, lambda *a, _n=name, **k: pytest.fail(f"{_n} was called with IPv6 off")
            )
        _caller(pclient, db, "superadmin")
        page = pclient.get("/network/ipam/")
        text = page.data.decode()
        assert page.status_code == 200
        for absent in ("IPv6 prefixes", "/network/ipam/prefix/", "q285-mine6", P_MINE, "ip6-", "IPv4 addresses only"):
            assert absent not in text, absent

    def test_the_ipv4_page_is_as_it_was(self, pclient, db, world):
        _seed_entry(db, "10.98.1.77", subnet_id=1, family=4, label=LABEL + "-four")
        _caller(pclient, db, "superadmin")
        page = pclient.get("/network/ipam/subnet/kea/1")
        assert page.status_code == 200 and (LABEL + "-four").encode() in page.data
        assert b"/network/ipam/prefix/" not in page.data

    def test_the_api_answers_404_for_family_6(self, pclient, db, world):
        headers = _caller(pclient, db, "key_write")
        assert pclient.get(f"/api/v1/plugins/ipam/prefix/{S6_MINE}", headers=headers).status_code == 404
        assert (
            pclient.get(f"/api/v1/plugins/ipam/entries?subnet_id={S6_MINE}&family=6", headers=headers).status_code
            == 404
        )
        body = {"subnet_id": S6_MINE, "family": 6, "ip": f"{P_MINE}::70", "label": LABEL}
        assert pclient.post("/api/v1/plugins/ipam/entries", headers=headers, json=body).status_code == 404
        assert _entries(db) == {}


# ── the REST routes ──────────────────────────────────────────────────────────


class TestTheApiWithAKeyLimitedToSomeSubnets:
    """The key of `_caller` is limited to IPv4 subnet 1: IPv6 subnet 2 is its own, IPv6 subnet 1 and the unpaired one are not."""

    def test_the_prefix_view_as_json(self, pclient, db, v6):
        _seed_entry(db, f"{P_MINE}::70", duid=DUID_NAS)
        headers = _caller(pclient, db, "key_read")
        answer = pclient.get(f"/api/v1/plugins/ipam/prefix/{S6_MINE}", headers=headers)
        assert answer.status_code == 200, answer.data
        body = answer.get_json()
        assert (body["family"], body["cidr"], body["prefix_len"], body["config_read"]) == (
            6,
            f"{P_MINE}::/64",
            64,
            True,
        )
        assert body["pools"] == [{"pool": f"{P_MINE}::100 - {P_MINE}::1ff"}]
        assert body["pd_pools"] == [{"prefix": "2001:db8:285:8000::", "prefix_len": 52, "delegated_len": 56}]
        rows = {r["ip"]: r for r in body["rows"]}
        assert list(rows) == [
            f"{P_MINE}::1",
            f"{P_MINE}::50",
            f"{P_MINE}::70",
            f"{P_MINE}::110",
            "2001:db8:285:8100::/56",
        ]
        assert rows[f"{P_MINE}::110"] == {
            "ip": f"{P_MINE}::110",
            "kind": "address",
            "status": "dynamic",
            "hostname": "nas",
            "duid": "00:03:00:01:52:54:00:28:50:a1",
            "mac": "52:54:00:28:50:a1",
            "label": "",
            "owner": "",
            "notes": "",
            "in_pool": True,
        }
        assert rows[f"{P_MINE}::70"]["status"] == "static" and rows["2001:db8:285:8100::/56"]["kind"] == "prefix"

    @pytest.mark.parametrize("sid", [S6_THEIRS, S6_ALONE, 999])
    def test_a_prefix_that_is_not_the_keys_is_refused_alike(self, pclient, db, v6, sid):
        headers = _caller(pclient, db, "key_write")
        answer = pclient.get(f"/api/v1/plugins/ipam/prefix/{sid}", headers=headers)
        assert answer.status_code == 403 and b"far-" not in answer.data and b"2001:db8" not in answer.data
        listed = pclient.get(f"/api/v1/plugins/ipam/entries?subnet_id={sid}&family=6", headers=headers)
        assert listed.status_code == 403
        body = {"subnet_id": sid, "family": 6, "ip": f"{P_THEIRS}::70", "label": LABEL}
        assert pclient.post("/api/v1/plugins/ipam/entries", headers=headers, json=body).status_code == 403
        assert _entries(db, sid) == {}

    def test_an_entry_posted_is_stored_in_the_one_spelling_and_listed(self, pclient, db, v6):
        headers = _caller(pclient, db, "key_write")
        body = {
            "subnet_id": S6_MINE,
            "family": 6,
            "ip": "2001:DB8:285:A:0::70",
            "label": LABEL,
            "duid": DUID_NAS.upper(),
        }
        answer = pclient.post("/api/v1/plugins/ipam/entries", headers=headers, json=body)
        assert answer.status_code == 200 and answer.get_json() == {
            "ok": True,
            "ip": f"{P_MINE}::70",
            "status": "static",
            "family": 6,
        }
        assert _entries(db)[f"{P_MINE}::70"]["duid"] == DUID_NAS
        listed = pclient.get(f"/api/v1/plugins/ipam/entries?subnet_id={S6_MINE}&family=6", headers=headers).get_json()
        assert listed["family"] == 6 and [e["ip"] for e in listed["entries"]] == [f"{P_MINE}::70"]
        assert listed["entries"][0]["duid"] == "00:03:00:01:52:54:00:28:50:a1"

    def test_the_number_2_without_a_family_is_the_ipv4_subnet_which_is_not_the_keys(self, pclient, db, v6):
        """`subnet_id=2` is the key's own IPv6 subnet with `family=6` and IPv4 subnet B, not the key's, without it."""
        _seed_entry(db, f"{P_MINE}::70")
        headers = _caller(pclient, db, "key_write")
        assert pclient.get("/api/v1/plugins/ipam/entries?subnet_id=2&family=6", headers=headers).status_code == 200
        four = pclient.get("/api/v1/plugins/ipam/entries?subnet_id=2", headers=headers)
        assert four.status_code == 403 and P_MINE.encode() not in four.data
        # and IPv4 subnet 1, the key's own, lists no IPv6 entry of IPv6 subnet 1 or 2
        own = pclient.get("/api/v1/plugins/ipam/entries?subnet_id=1", headers=headers)
        assert own.status_code == 200 and "2001:db8" not in own.get_data(as_text=True)

    def test_what_the_post_refuses(self, pclient, db, v6):
        headers = _caller(pclient, db, "key_write")
        post = lambda **body: pclient.post("/api/v1/plugins/ipam/entries", headers=headers, json=body)  # noqa: E731
        assert post(subnet_id=S6_MINE, family=5, ip=f"{P_MINE}::70").status_code == 400
        assert post(subnet_id=S6_MINE, family=6, ip=f"{P_THEIRS}::70").status_code == 400  # outside the prefix
        assert post(subnet_id=S6_MINE, family=6, ip="10.98.1.70").status_code == 400
        assert post(subnet_id=S6_MINE, family=6, ip=f"{P_MINE}::70", duid="zz").status_code == 400
        assert post(subnet_id=S6_MINE, family=6, ip=f"{P_MINE}::50", label=LABEL).status_code == 409  # Kea reserves it
        assert (
            pclient.get(f"/api/v1/plugins/ipam/entries?subnet_id={S6_MINE}&family=7", headers=headers).status_code
            == 400
        )
        assert _entries(db) == {}

    def test_a_key_that_may_not_write_posts_nothing(self, pclient, db, v6):
        headers = _caller(pclient, db, "key_read")
        body = {"subnet_id": S6_MINE, "family": 6, "ip": f"{P_MINE}::70", "label": LABEL}
        assert pclient.post("/api/v1/plugins/ipam/entries", headers=headers, json=body).status_code == 403
        assert _entries(db) == {}


# ── CSV ──────────────────────────────────────────────────────────────────────


class TestCsv:
    def test_the_export_of_a_prefix_comes_back_through_the_import(self, pclient, db, v6):
        _caller(pclient, db, "superadmin")
        _save(
            pclient,
            ip=f"{P_MINE}::70",
            label=LABEL + "-printer",
            owner="ops",
            notes="rack 2",
            duid=DUID_NAS,
            hostname="prn",
        )
        _save(pclient, ip=f"{P_MINE}::80", label=LABEL + "-later", ipam_status="planned", mac="52:54:00:28:50:e5")
        export = pclient.get(f"/network/ipam/prefix/{S6_MINE}/export")
        assert export.status_code == 200 and export.headers["Content-Type"].startswith("text/csv")
        assert "ipv6" in export.headers["Content-Disposition"]
        rows = list(csv.DictReader(io.StringIO(export.data.decode())))
        assert list(rows[0]) == [
            "family",
            "ip",
            "kind",
            "status",
            "hostname",
            "duid",
            "mac",
            "label",
            "owner",
            "notes",
            "in_pool",
        ]
        assert {r["family"] for r in rows} == {"6"}
        assert [(r["ip"], r["kind"], r["status"]) for r in rows] == [
            (f"{P_MINE}::1", "address", "infrastructure"),
            (f"{P_MINE}::50", "address", "reserved"),
            (f"{P_MINE}::70", "address", "static"),
            (f"{P_MINE}::80", "address", "planned"),
            (f"{P_MINE}::110", "address", "dynamic"),
            ("2001:db8:285:8100::/56", "prefix", "dynamic"),
        ]
        before = _entries(db)
        _exec(db, "DELETE FROM ipam_static_entries WHERE family=6")
        shown = pclient.post(
            f"/network/ipam/prefix/{S6_MINE}/import/preview",
            data={"import_format": "jen", "import_file": (io.BytesIO(export.data), "prefix.csv")},
            content_type="multipart/form-data",
        )
        assert shown.status_code == 200, _flashes(pclient)
        page = shown.data.decode()
        assert "Confirm Import (2)" in page and f"/network/ipam/prefix/{S6_MINE}/import/commit" in page
        done = pclient.post(f"/network/ipam/prefix/{S6_MINE}/import/commit", data=_hidden_fields(page))
        assert done.status_code == 302 and "Imported 2 addresses" in _flashes(pclient)
        assert _entries(db) == before, "what was exported is not what came back"

    def test_two_spellings_in_one_file_are_one_row_and_rows_outside_the_prefix_are_left_out(self, pclient, db, v6):
        _caller(pclient, db, "superadmin")
        text = (
            "ip,status,label\n"
            f"2001:DB8:285:A::70,static,{LABEL}-first\n"
            f"2001:db8:285:a:0:0:0:70,static,{LABEL}-second\n"
            f"{P_THEIRS}::70,static,{LABEL}-outside\n"
            f"10.98.1.70,static,{LABEL}-four\n"
            f"{P_MINE}::50,static,{LABEL}-reserved-in-kea\n"
        )
        shown = pclient.post(
            f"/network/ipam/prefix/{S6_MINE}/import/preview",
            data={"import_format": "generic", "import_file": (io.BytesIO(text.encode()), "any.csv")},
            content_type="multipart/form-data",
        )
        page = shown.data.decode()
        assert shown.status_code == 200 and "Confirm Import (2)" in page
        pclient.post(f"/network/ipam/prefix/{S6_MINE}/import/commit", data=_hidden_fields(page))
        entries = _entries(db)
        # the address Kea reserves is refused at the commit, as a save of it is
        assert list(entries) == [f"{P_MINE}::70"] and entries[f"{P_MINE}::70"]["label"] == LABEL + "-second"
        assert _entries(db, S6_THEIRS) == {} and _entries(db, 1, family=4) == {}

    def test_a_commit_judges_every_row_again(self, pclient, db, v6):
        """The payload comes back from the browser: a row outside the prefix or of a garbled address is not written."""
        _caller(pclient, db, "superadmin")
        payload = [
            {"ip": f"{P_THEIRS}::70", "status": "static", "label": LABEL},
            {"ip": "10.98.1.70", "status": "static", "label": LABEL},
            {"ip": f"{P_MINE}::70", "status": "static", "label": LABEL, "duid": "zz"},
            "not a row",
            {"ip": "2001:DB8:285:A::71", "status": "static", "label": LABEL},
        ]
        pclient.post(f"/network/ipam/prefix/{S6_MINE}/import/commit", data={"payload": json.dumps(payload)})
        assert list(_entries(db)) == [f"{P_MINE}::71"] and _entries(db, S6_THEIRS) == {}
        assert "Imported 1 address (4 skipped)" in _flashes(pclient)

    def test_the_ipv4_export_has_no_new_column(self, pclient, db, v6):
        _caller(pclient, db, "superadmin")
        export = pclient.get("/network/ipam/subnet/kea/1/export")
        assert export.status_code == 200
        header = export.data.decode().splitlines()[0].lower()
        assert "family" not in header and "duid" not in header, header

    def test_an_ipv6_file_brings_nothing_into_an_ipv4_subnet(self, pclient, db, v6):
        _caller(pclient, db, "superadmin")
        text = f"family,ip,status,label\n6,{P_MINE}::70,static,{LABEL}\n6,10.98.1.70,static,{LABEL}\n"
        shown = pclient.post(
            "/network/ipam/subnet/kea/1/import/preview",
            data={"import_format": "jen", "import_file": (io.BytesIO(text.encode()), "six.csv")},
            content_type="multipart/form-data",
        )
        assert shown.status_code == 302, "a file that says family 6 was previewed for an IPv4 subnet"
        assert _entries(db, 1, family=4) == {}


# ── the conflict job ─────────────────────────────────────────────────────────


@pytest.fixture
def announced(monkeypatch):
    """The alert and the Timeline event of the conflict job, caught at `jen.plugin_api` (the stand-in of this class)."""
    sent = {"alerts": [], "events": []}
    monkeypatch.setattr(plugin_api, "send_alert", lambda kind, **kw: sent["alerts"].append((kind, kw)))
    monkeypatch.setattr(plugin_api, "emit", lambda kind, **kw: sent["events"].append((kind, kw)))
    return sent


def _conflict_rows(db):
    db.commit()
    return [
        (r["ip"], r["subnet_id"], r["family"])
        for r in _all(db, "SELECT ip, subnet_id, family FROM ipam_conflict_state WHERE family=6")
    ]


class TestTheConflictJob:
    ADDRESS = f"{P_MINE}::70"

    def _a_conflict(self, db):
        _seed_entry(db, self.ADDRESS, duid=DUID_NAS)
        _insert_lease6(db, self.ADDRESS, DUID_TV, S6_MINE, "squatter")

    def test_a_new_ipv6_conflict_is_announced_once_and_forgotten_when_it_ends(
        self, db, v6, ipam, announced, plugin_app
    ):
        self._a_conflict(db)
        with plugin_app.app_context():
            ipam["_check_conflicts"]()
            assert _conflict_rows(db) == [(self.ADDRESS, S6_MINE, 6)]
            mine = [(kind, kw) for kind, kw in announced["alerts"] if kw.get("ip") == self.ADDRESS]
            assert len(mine) == 1, announced["alerts"]
            kind, kw = mine[0]
            # the alert goes by the IPv4 subnet the IPv6 subnet is paired with, as an alert about one subnet
            assert (kw["subnet_id"], kw["scoped"], kw["hostname"], kw["designated"]) == (1, True, "squatter", "static")
            assert kw["mac"] == "00:03:00:01:52:54:00:28:50:b2", "the holder has no MAC: the alert names its DUID"
            events = [kw for _k, kw in announced["events"] if kw.get("ip") == self.ADDRESS]
            assert len(events) == 1 and events[0]["subnet_id"] == 1 and events[0]["mac"] is None

            ipam["_check_conflicts"]()
            assert len([1 for _k, kw in announced["alerts"] if kw.get("ip") == self.ADDRESS]) == 1, "announced twice"

            _exec(db, "DELETE FROM lease6 WHERE subnet_id=%s AND hostname='squatter'", (S6_MINE,))
            ipam["_check_conflicts"]()
            assert _conflict_rows(db) == []

    def test_control_the_clients_own_lease_is_announced_to_nobody(self, db, v6, ipam, announced, plugin_app):
        _seed_entry(db, self.ADDRESS, duid=DUID_NAS)
        _insert_lease6(db, self.ADDRESS, DUID_NAS, S6_MINE, "nas")
        with plugin_app.app_context():
            ipam["_check_conflicts"]()
        assert _conflict_rows(db) == [] and not [1 for _k, kw in announced["alerts"] if kw.get("ip") == self.ADDRESS]

    def test_with_ipv6_off_nothing_of_ipv6_is_announced_and_a_row_of_before_is_kept(
        self, db, world, ipam, announced, plugin_app
    ):
        self._a_conflict(db)
        _exec(
            db,
            "INSERT INTO ipam_conflict_state (ip, subnet_kind, subnet_id, family) VALUES (%s, 'kea', %s, 6)",
            (f"{P_MINE}::99", S6_MINE),
        )
        with plugin_app.app_context():
            ipam["_check_conflicts"]()
        assert _conflict_rows(db) == [(f"{P_MINE}::99", S6_MINE, 6)], (
            "IPv6 was not read: its rows are neither added nor dropped"
        )
        assert not [1 for _k, kw in announced["alerts"] if str(kw.get("ip", "")).startswith("2001:")]

    def test_a_run_that_could_not_read_kea_keeps_the_rows_it_has(
        self, db, v6, ipam, announced, plugin_app, monkeypatch
    ):
        self._a_conflict(db)
        with plugin_app.app_context():
            ipam["_check_conflicts"]()
            assert _conflict_rows(db) == [(self.ADDRESS, S6_MINE, 6)]

            def down():
                raise RuntimeError("kea is away")

            monkeypatch.setattr(plugin_api, "leases6", down)
            ipam["_check_conflicts"]()
        assert _conflict_rows(db) == [(self.ADDRESS, S6_MINE, 6)], (
            "an unread Kea read as 'no conflict' and the row was dropped"
        )


# ── search ───────────────────────────────────────────────────────────────────


class TestSearch:
    @pytest.fixture
    def three(self, db, v6):
        _seed_entry(db, f"{P_MINE}::70", label=LABEL + "-mine", duid=DUID_NAS)
        _seed_entry(db, f"{P_THEIRS}::70", subnet_id=S6_THEIRS, label=LABEL + "-theirs")
        _seed_entry(db, f"{P_ALONE}::70", subnet_id=S6_ALONE, label=LABEL + "-alone")

    def test_an_account_with_every_subnet_finds_all_three(self, three, ipam, plugin_app):
        with plugin_app.app_context():
            found = ipam["_ipam_search6"](LABEL, [], True)
        assert sorted(r["title"] for r in found) == [LABEL + "-alone", LABEL + "-mine", LABEL + "-theirs"]
        mine = next(r for r in found if r["title"] == LABEL + "-mine")
        assert mine["href"] == f"/network/ipam/prefix/{S6_MINE}?q={P_MINE}::70" and mine["subnet_id"] == 1

    def test_an_account_limited_to_ipv4_subnet_1_finds_the_prefix_paired_with_it_only(self, three, ipam, plugin_app):
        with plugin_app.app_context():
            found = ipam["_ipam_search6"](LABEL, [1], False)
            assert [r["title"] for r in found] == [LABEL + "-mine"]
            assert ipam["_ipam_search6"](LABEL, [], False) == []
            # the whole provider, both families: nothing of IPv6 subnet 1 for the account of IPv4 subnet 1
            both = ipam["_ipam_search"](LABEL, [1], False)
        assert [r["title"] for r in both] == [LABEL + "-mine"]

    def test_by_address_fragment_and_by_duid(self, three, ipam, plugin_app):
        with plugin_app.app_context():
            assert [r["title"] for r in ipam["_ipam_search6"]("285:a::7", [], True)] == [LABEL + "-mine"]
            assert [r["title"] for r in ipam["_ipam_search6"]("52:54:00:28:50:a1", [], True)] == [LABEL + "-mine"]

    def test_with_ipv6_off_the_provider_has_no_ipv6_half(self, db, world, ipam, plugin_app):
        _seed_entry(db, f"{P_MINE}::70", label=LABEL + "-mine")
        with plugin_app.app_context():
            assert ipam["_ipam_search6"](LABEL, [], True) == []
            assert ipam["_ipam_search"](LABEL, [], True) == []


# ── the two plugins that read IPAM's table ───────────────────────────────────

OLD_DNS_SYNC_READ = (
    "SELECT ip, label AS hostname, subnet_id FROM ipam_static_entries WHERE subnet_kind='kea' AND entry_status IN ('static','planned') "
    "AND label IS NOT NULL AND label != '' AND subnet_id IN (%s)"
)
OLD_WATCHDOG_READ = "SELECT ip, mac, label, subnet_id FROM ipam_static_entries WHERE subnet_kind='kea' AND entry_status IN ('static','planned')"


class TestTheTwoPluginsReadIpv4Only:
    @pytest.fixture
    def both_families(self, db, world):
        """One IPv4 entry of IPv4 subnet 2 and one IPv6 entry of IPv6 subnet 2: the same number, two subnets."""
        _seed_entry(db, "10.77.0.77", subnet_id=2, family=4, label=LABEL + "-four")
        _seed_entry(db, f"{P_MINE}::70", subnet_id=S6_MINE, family=6, label=LABEL + "-six")
        db.commit()

    def test_dns_sync_reads_the_ipv4_entry_only(self, both_families, db, plugin_app):
        dns_sync = _load("dns-sync")
        with plugin_app.app_context():
            rows = dns_sync._ipam_for_subnets([2])
        assert [(r["ip"], r["hostname"]) for r in rows if r["hostname"].startswith(LABEL)] == [
            ("10.77.0.77", LABEL + "-four")
        ]

    def test_control_dns_syncs_read_of_before_takes_the_ipv6_entry_for_ipv4_subnet_2(self, both_families, db):
        rows = _all(db, OLD_DNS_SYNC_READ, (2,))
        assert sorted(r["ip"] for r in rows if r["hostname"].startswith(LABEL)) == ["10.77.0.77", f"{P_MINE}::70"]

    def test_watchdogs_picker_offers_the_ipv4_entry_only(self, both_families, db, pclient, plugin_app):
        watchdog = inspect.unwrap(plugin_app.view_functions["watchdog.index"]).__globals__
        _caller(pclient, db, "superadmin")
        with pclient:
            pclient.get("/network/watchdog/")  # a request of the signed-in account: the picker is asked inside it
            hosts, _unread = watchdog["_candidates"]()
        mine = [(h["ip"], h["label"]) for h in hosts if h["source"] == "ipam" and h["label"].startswith(LABEL)]
        assert mine == [("10.77.0.77", LABEL + "-four")]

    def test_control_watchdogs_read_of_before_takes_both(self, both_families, db):
        rows = _all(db, OLD_WATCHDOG_READ)
        assert sorted(r["ip"] for r in rows if (r["label"] or "").startswith(LABEL)) == ["10.77.0.77", f"{P_MINE}::70"]

    def test_with_an_ipam_lite_of_before_both_read_as_they_always_did(self, old_schema, db, pclient, plugin_app):
        """1.9.0's table has no `family` column (MySQL's 1054 on the new read) and holds IPv4 only: the old read answers."""
        dns_sync = _load("dns-sync")
        with plugin_app.app_context():
            rows = dns_sync._ipam_for_subnets([1, 2])
        assert sorted((r["ip"], r["hostname"]) for r in rows) == [
            ("10.77.0.6", "q285-old-tv"),
            ("10.98.1.5", "q285-old-nas"),
        ]
        watchdog = inspect.unwrap(plugin_app.view_functions["watchdog.index"]).__globals__
        _caller(pclient, db, "superadmin")
        with pclient:
            pclient.get("/network/watchdog/")
            hosts, _unread = watchdog["_candidates"]()
        assert sorted(h["ip"] for h in hosts if h["source"] == "ipam") == ["10.77.0.6", "10.98.1.5"]

    def test_a_failure_that_is_not_the_missing_column_still_stops_dns_sync(self, db, plugin_app, monkeypatch):
        """The fallback is for 1054 alone: any other failure of the read is a failed source, never an empty one."""
        dns_sync = _load("dns-sync")

        class Down:
            def cursor(self):
                raise pymysql.err.OperationalError(2006, "MySQL server has gone away")

            def close(self):
                pass

        monkeypatch.setattr(dns_sync, "_get_db", Down)
        with plugin_app.app_context(), pytest.raises(dns_sync._SourceFailed):
            dns_sync._ipam_for_subnets([1])

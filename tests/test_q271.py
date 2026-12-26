"""
tests/test_q271.py
──────────────────
Q271 (7.3.0-beta.7): the plugins read Kea's leases and reservations through Jen.

  TestTheFourReadsOnMySQL        `plugin_api.leases4`, `leases4_of_subnet`, `leases4_of_mac`, `reservations4` over Kea's own tables: the shapes,
                                 "current" (an expired and a declined row are not there), the newest first, a global reservation
  TestTheFourReadsFromKea        the same four on an install with no Kea database: the leases from Kea's lease commands, the reservations
                                 from Kea's configuration; and ONE seeded lease table read both ways gives equal rows
  TestAStoreThatCannotBeRead     each of the four RAISES when the store cannot be read; none answers an empty list
  TestTheManifestKey             `kea_stores`: absent is `("sql",)`; the question `kea_store_ok` on both kinds of install
  TestTheChipAndHealth           the Plugins page's chip and Health's row for a plugin that reads Kea's tables itself
  TestTheBundledPlugins          every bundled plugin says `["sql", "api"]`, and none of them names Kea's tables or opens Kea's database

STAND-INS, named where used: on the no-database install Kea is `tests/test_q268_b.World` (its lease commands are
`tests/_kea_leases_standin.KeaWithLeases` over the test database's own lease table, `config-get` is the helper fake's file). The real Kea is the
compatibility workflow's.
"""

import json
from pathlib import Path

import pytest
from markupsafe import escape

from jen import extensions, plugin_api
from jen.services import kea_store
from jen.services import plugins as plugins_svc
from tests.test_q268_b import CFG_MAC, EAST, EAST_NET, WEST, WEST_NET, World

ROOT = Path(__file__).resolve().parent.parent

SUBNET_A, SUBNET_B = 271, 272
NET_A, NET_B = "10.71.1", "10.71.2"
MAC_ONE, MAC_TWO = "AABBCC710001", "AABBCC710002"
LEASE_KEYS = {"ip", "hostname", "mac_hex", "subnet_id"}
RESERVATION_KEYS = {"ip", "hostname", "ident_hex", "ident_type", "subnet_id"}


def _wipe(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease4 WHERE subnet_id IN (%s, %s, %s, %s)", (SUBNET_A, SUBNET_B, EAST, WEST))
        cur.execute("DELETE FROM hosts WHERE HEX(dhcp_identifier) LIKE '%%AABBCC71%%'")
    db.commit()


def _lease(db, ip, mac_hex, subnet_id, hostname, seconds_left=3600, state=0):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, hostname, state) "
            "VALUES (INET_ATON(%s), UNHEX(%s), 7200, NOW() + INTERVAL %s SECOND, %s, %s, %s)",
            (ip, mac_hex, seconds_left, subnet_id, hostname, state),
        )
    db.commit()


def _host(db, mac_hex, id_type, subnet_id, ip, hostname):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
            "VALUES (UNHEX(%s), %s, %s, INET_ATON(%s), %s)",
            (mac_hex, id_type, subnet_id, ip, hostname),
        )
    db.commit()


@pytest.fixture
def tables(db):
    """Kea's own tables, seeded: two current leases of one client (the later one in subnet B), one of a second client, one expired, one
    declined; a reservation in A, a global one, one by client id with no hostname."""
    _wipe(db)
    _lease(db, f"{NET_A}.10", MAC_ONE, SUBNET_A, "one-a", seconds_left=600)
    _lease(db, f"{NET_B}.10", MAC_ONE, SUBNET_B, "one-b", seconds_left=3000)
    _lease(db, f"{NET_A}.11", MAC_TWO, SUBNET_A, None)
    _lease(db, f"{NET_A}.12", "AABBCC710003", SUBNET_A, "expired", seconds_left=-60)
    _lease(db, f"{NET_A}.13", "AABBCC710004", SUBNET_A, "declined", state=1)
    _host(db, "AABBCC71000A", 0, SUBNET_A, f"{NET_A}.50", "res-a")
    _host(db, "AABBCC71000B", 0, 0, f"{NET_A}.51", "res-global")
    _host(db, "01AABBCC71000C", 3, SUBNET_B, f"{NET_B}.50", None)
    yield db
    _wipe(db)


def _mine(rows):
    return [row for row in rows if row["subnet_id"] in (SUBNET_A, SUBNET_B)]


class TestTheFourReadsOnMySQL:
    def test_every_current_lease(self, app, tables):
        rows = _mine(plugin_api.leases4())
        assert all(set(row) == LEASE_KEYS for row in rows)
        assert sorted(row["ip"] for row in rows) == [f"{NET_A}.10", f"{NET_A}.11", f"{NET_B}.10"]
        two = next(row for row in rows if row["ip"] == f"{NET_A}.11")
        assert two == {"ip": f"{NET_A}.11", "hostname": "", "mac_hex": MAC_TWO, "subnet_id": SUBNET_A}

    def test_the_current_leases_of_one_subnet(self, app, tables):
        rows = plugin_api.leases4_of_subnet(SUBNET_A)
        assert all(set(row) == LEASE_KEYS for row in rows)
        assert sorted((row["ip"], row["hostname"], row["mac_hex"], row["subnet_id"]) for row in rows) == [
            (f"{NET_A}.10", "one-a", MAC_ONE, SUBNET_A),
            (f"{NET_A}.11", "", MAC_TWO, SUBNET_A),
        ]
        assert plugin_api.leases4_of_subnet(str(SUBNET_B))[0]["subnet_id"] == SUBNET_B

    @pytest.mark.parametrize("spelling", ["aa:bb:cc:71:00:01", "AA-BB-CC-71-00-01", MAC_ONE, MAC_ONE.lower()])
    def test_the_current_leases_of_one_client_the_newest_first(self, app, tables, spelling):
        rows = plugin_api.leases4_of_mac(spelling)
        assert rows == [
            {"ip": f"{NET_B}.10", "hostname": "one-b", "mac_hex": MAC_ONE, "subnet_id": SUBNET_B},
            {"ip": f"{NET_A}.10", "hostname": "one-a", "mac_hex": MAC_ONE, "subnet_id": SUBNET_A},
        ]

    def test_a_client_with_no_current_lease_and_an_empty_address(self, app, tables):
        assert plugin_api.leases4_of_mac("aa:bb:cc:71:00:03") == []  # its only lease is past its expiry
        assert plugin_api.leases4_of_mac("aa:bb:cc:71:00:04") == []  # its only lease is declined
        assert plugin_api.leases4_of_mac("") == []
        assert plugin_api.leases4_of_mac(None) == []

    def test_every_reservation(self, app, tables):
        rows = [row for row in plugin_api.reservations4() if row["ident_hex"].startswith(("AABBCC71", "01AABBCC71"))]
        assert all(set(row) == RESERVATION_KEYS for row in rows)
        assert sorted(rows, key=lambda row: row["ip"]) == [
            {
                "ip": f"{NET_A}.50",
                "hostname": "res-a",
                "ident_hex": "AABBCC71000A",
                "ident_type": 0,
                "subnet_id": SUBNET_A,
            },
            {
                "ip": f"{NET_A}.51",
                "hostname": "res-global",
                "ident_hex": "AABBCC71000B",
                "ident_type": 0,
                "subnet_id": None,
            },
            {
                "ip": f"{NET_B}.50",
                "hostname": "",
                "ident_hex": "01AABBCC71000C",
                "ident_type": 3,
                "subnet_id": SUBNET_B,
            },
        ]


@pytest.fixture
def from_kea(app, db, monkeypatch):
    """An install with no Kea database: `tests/test_q268_b.World`, whose Kea answers the lease commands from the test database's lease
    table and has three reservations in its configuration file."""
    _wipe(db)
    world = World(monkeypatch, db)
    kea_store.drop_lease_snapshot()
    yield world
    kea_store.drop_lease_snapshot()
    kea_store.drop_reservations()
    _wipe(db)


class TestTheFourReadsFromKea:
    def test_this_install_reads_both_halves_from_kea(self, from_kea):
        info = kea_store.engine()
        assert (info.leases, info.hosts) == (kea_store.API, kea_store.API)

    def test_the_leases(self, from_kea, db):
        _lease(db, f"{EAST_NET}.110", MAC_ONE, EAST, "one-east", seconds_left=600)
        _lease(db, f"{WEST_NET}.110", MAC_ONE, WEST, "one-west", seconds_left=3000)
        _lease(db, f"{EAST_NET}.111", MAC_TWO, EAST, None)
        _lease(db, f"{EAST_NET}.112", "AABBCC710003", EAST, "expired", seconds_left=-60)
        kea_store.drop_lease_snapshot()
        every = plugin_api.leases4()
        assert all(set(row) == LEASE_KEYS for row in every)
        assert sorted(row["ip"] for row in every) == [f"{EAST_NET}.110", f"{EAST_NET}.111", f"{WEST_NET}.110"]
        assert sorted((row["ip"], row["hostname"], row["mac_hex"]) for row in plugin_api.leases4_of_subnet(EAST)) == [
            (f"{EAST_NET}.110", "one-east", MAC_ONE),
            (f"{EAST_NET}.111", "", MAC_TWO),
        ]
        assert plugin_api.leases4_of_mac("aa:bb:cc:71:00:01") == [
            {"ip": f"{WEST_NET}.110", "hostname": "one-west", "mac_hex": MAC_ONE, "subnet_id": WEST},
            {"ip": f"{EAST_NET}.110", "hostname": "one-east", "mac_hex": MAC_ONE, "subnet_id": EAST},
        ]
        assert any(call[0].startswith("lease4-") for call in from_kea.kea.calls), "Kea's lease commands were not asked"

    def test_the_reservations_of_the_configuration_file(self, from_kea):
        rows = plugin_api.reservations4()
        assert all(set(row) == RESERVATION_KEYS for row in rows)
        assert sorted(rows, key=lambda row: row["ip"]) == [
            {
                "ip": f"{EAST_NET}.50",
                "hostname": "cfg-one",
                "ident_hex": CFG_MAC.replace(":", "").upper(),
                "ident_type": 0,
                "subnet_id": EAST,
            },
            {
                "ip": f"{EAST_NET}.51",
                "hostname": "cfg-cid",
                "ident_hex": "01AABBCC680002",
                "ident_type": 3,
                "subnet_id": EAST,
            },
            {
                "ip": f"{WEST_NET}.50",
                "hostname": "cfg-west",
                "ident_hex": "AABBCC680003",
                "ident_type": 0,
                "subnet_id": WEST,
            },
        ]

    def test_one_lease_table_read_both_ways_gives_equal_rows(self, app, db, monkeypatch):
        """The same seeded rows through Kea's tables and through Kea's lease commands: what a plugin gets does not depend on the store."""
        _wipe(db)
        try:
            _lease(db, f"{EAST_NET}.120", MAC_ONE, EAST, "one-east", seconds_left=600)
            _lease(db, f"{WEST_NET}.120", MAC_ONE, WEST, "one-west", seconds_left=3000)
            _lease(db, f"{EAST_NET}.121", MAC_TWO, EAST, None)

            def read():
                return (
                    sorted(
                        (r["ip"], r["hostname"], r["mac_hex"], r["subnet_id"])
                        for r in plugin_api.leases4()
                        if r["subnet_id"] in (EAST, WEST)
                    ),
                    sorted(
                        (r["ip"], r["hostname"], r["mac_hex"], r["subnet_id"])
                        for r in plugin_api.leases4_of_subnet(EAST)
                    ),
                    plugin_api.leases4_of_mac(MAC_ONE),
                )

            assert kea_store.engine().leases == kea_store.SQL
            from_tables = read()
            with monkeypatch.context() as patch:
                World(patch, db)
                kea_store.drop_lease_snapshot()
                assert kea_store.engine().leases == kea_store.API
                from_commands = read()
            kea_store.drop_lease_snapshot()
            kea_store.drop_reservations()
            assert from_tables == from_commands
            assert len(from_tables[0]) == 3
        finally:
            _wipe(db)


class TestAStoreThatCannotBeRead:
    """An empty list means "asked, none". A store that could not be asked raises, so a plugin's own `except` decides, as it did for a query
    that failed."""

    def test_kea_does_not_answer_its_lease_commands(self, from_kea):
        refusal = {"result": 1, "text": "the lease backend is away"}
        for command in ("lease4-get-page", "lease4-get-by-hw-address", "lease4-get"):
            from_kea.kea.fail[command] = refusal
        kea_store.drop_lease_snapshot()
        for read in (
            plugin_api.leases4,
            lambda: plugin_api.leases4_of_subnet(EAST),
            lambda: plugin_api.leases4_of_mac(MAC_ONE),
        ):
            with pytest.raises(kea_store.StoreUnavailable):
                read()

    def test_kea_does_not_give_its_configuration(self, from_kea, monkeypatch):
        from jen.services import kea as kea_svc

        def silent(command, *args, **kwargs):
            return {"result": 1, "text": "no route to host"}  # `kea_command` never raises

        monkeypatch.setattr(kea_svc, "kea_command", silent)
        monkeypatch.setattr(from_kea.fake, "configs", {})
        kea_store.drop_reservations()
        with pytest.raises(kea_store.StoreUnavailable):
            plugin_api.reservations4()

    def test_keas_database_is_away(self, app, monkeypatch):
        """Where the leases and reservations are Kea's tables, the driver's own error comes through: it is not turned into "none"."""
        import pymysql

        from jen.models import db as db_module

        def away(*args, **kwargs):
            raise pymysql.err.OperationalError(2003, "Can't connect to MySQL server")

        monkeypatch.setattr(db_module, "get_kea_db", away)
        for read in (
            plugin_api.leases4,
            lambda: plugin_api.leases4_of_subnet(SUBNET_A),
            lambda: plugin_api.leases4_of_mac(MAC_ONE),
            plugin_api.reservations4,
        ):
            with pytest.raises(pymysql.err.OperationalError):
                read()


class TestTheManifestKey:
    @pytest.mark.parametrize(
        "manifest, stores",
        [
            ({}, ("sql",)),
            ({"kea_stores": ["sql"]}, ("sql",)),
            ({"kea_stores": ["sql", "api"]}, ("sql", "api")),
            ({"kea_stores": ["api", "sql"]}, ("sql", "api")),
            ({"kea_stores": ["api"]}, ("api",)),
            ({"kea_stores": "api"}, ("sql",)),
            ({"kea_stores": []}, ()),  # (Q272) an empty list says "none"
            ({"kea_stores": ["postgresql"]}, ("sql",)),
            ({"kea_stores": None}, ("sql",)),
            ({"kea_stores": [["api"]]}, ("sql",)),
        ],
    )
    def test_what_a_manifest_names(self, manifest, stores):
        assert plugins_svc.kea_stores_of(manifest) == stores

    def test_every_plugin_is_fine_where_kea_keeps_both_in_its_database(self, app):
        info = kea_store.engine()
        assert (info.leases, info.hosts) == (kea_store.SQL, kea_store.SQL)
        assert plugins_svc.kea_store_ok({}) is True
        assert plugins_svc.kea_store_ok({"kea_stores": ["sql"]}) is True

    @pytest.mark.parametrize("leases, hosts", [(False, True), (True, False), (False, False)])
    def test_a_half_read_from_kea_needs_a_plugin_that_reads_through_jen(self, app, monkeypatch, leases, hosts):
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", leases)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", hosts)
        assert plugins_svc.kea_store_ok({}) is False
        assert plugins_svc.kea_store_ok({"kea_stores": ["sql"]}) is False
        assert plugins_svc.kea_store_ok({"kea_stores": ["sql", "api"]}) is True

    def test_no_kea_database_at_all(self, app, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        assert plugins_svc.kea_store_ok({}) is False
        assert plugins_svc.kea_store_ok({"kea_stores": ["api"]}) is True


def _plugin_dir(tmp_path, monkeypatch, **manifests):
    base = tmp_path / "bundled"
    for plugin_id, extra in manifests.items():
        folder = base / plugin_id
        folder.mkdir(parents=True)
        manifest = {"id": plugin_id, "name": f"Plugin {plugin_id}", "version": "1.0.0", "requires_jen": "5.0.0"}
        manifest.update(extra)
        (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(extensions, "PLUGIN_DIR_BUNDLED", str(base))
    monkeypatch.setattr(extensions, "PLUGIN_DIR_ROOT", str(tmp_path / "absent-root"))
    monkeypatch.setattr(extensions, "PLUGIN_DIR", str(tmp_path / "absent-writable"))
    monkeypatch.setattr(plugins_svc, "_is_enabled", lambda plugin_id: True)


class TestTheChipAndHealth:
    def _health(self):
        from jen.services import health

        return health._plugin_stores({})

    def test_no_chip_and_a_skipped_health_row_on_a_mysql_install(self, app, logged_in_client, tmp_path, monkeypatch):
        _plugin_dir(tmp_path, monkeypatch, older={}, newer={"kea_stores": ["sql", "api"]})
        assert all(p["store_ok"] for p in plugins_svc.discover_plugins())
        page = logged_in_client.get("/settings/plugins").get_data(as_text=True)
        assert "Plugin older" in page and str(escape(plugins_svc.KEA_STORE_CHIP)) not in page
        assert self._health().status == "skip"

    def test_the_chip_and_the_warning_where_leases_are_read_from_kea(
        self, app, logged_in_client, tmp_path, monkeypatch
    ):
        _plugin_dir(tmp_path, monkeypatch, older={}, newer={"kea_stores": ["sql", "api"]})
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
        found = {p["id"]: p["store_ok"] for p in plugins_svc.discover_plugins()}
        assert found == {"older": False, "newer": True}
        page = logged_in_client.get("/settings/plugins").get_data(as_text=True)
        assert (
            page.count(f"{escape(plugins_svc.KEA_STORE_CHIP)}</div>") == 1
        )  # once as the chip; its tooltip says the words too
        row = self._health()
        assert row.status == "warn" and row.id == "plugin_stores"
        assert "Plugin older" in row.detail and "Plugin newer" not in row.detail
        assert row.fix_url == "/settings/plugins"

    def test_health_is_green_when_every_enabled_plugin_reads_through_jen(self, app, tmp_path, monkeypatch):
        _plugin_dir(tmp_path, monkeypatch, newer={"kea_stores": ["sql", "api"]})
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", False)
        assert self._health().status == "ok"

    def test_a_disabled_plugin_is_not_named(self, app, tmp_path, monkeypatch):
        _plugin_dir(tmp_path, monkeypatch, older={})
        monkeypatch.setattr(plugins_svc, "_is_enabled", lambda plugin_id: False)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
        assert self._health().status == "ok"

    def test_the_check_is_one_of_healths_own(self):
        from jen.services import health

        assert "plugin_stores" in health.CHECK_IDS
        assert health._CHECKS[health.CHECK_IDS.index("plugin_stores")] is health._plugin_stores


BUNDLED = sorted(path.name for path in (ROOT / "plugins").iterdir() if (path / "manifest.json").is_file())
NOT_IN_A_PLUGIN = (
    "lease4",
    "FROM hosts",
    "JOIN hosts",
    "get_kea_db",
    "kea_db(",
    "ACTIVE_LEASE4",
    # (Q279) the IPv6 side of the same rule: a plugin reads kea-dhcp6's leases and reservations through `plugin_api` too
    "lease6",
    "ipv6_reservations",
    "kea6_db(",
    "ACTIVE_LEASE6",
)
#: The plugins that read Kea's leases or reservations, and so need the release of Jen that offers the four reads.
READERS = ("dns-sync", "ipam", "network-discovery", "presence", "watchdog", "wol")
#: (Q279) The plugins that use the IPv6 reads as well, and so need the release of Jen that offers those. Switch Port Locator is one of them
#: and is not a reader of the four: it asks only for the IPv6 leases of a device.
#: (Q285 lane 11) IPAM Lite 1.10.0 is one too: its prefix view reads the IPv6 leases and reservations.
#: (Q285) So are Network Discovery 1.5.0, Presence 1.4.0 and Wake-on-LAN 1.4.0: each reads the IPv6 leases of the devices it shows. All seven now.
READERS6 = ("dns-sync", "ipam", "network-discovery", "presence", "switchport", "watchdog", "wol")


class TestTheBundledPlugins:
    def test_there_are_seven(self):
        assert len(BUNDLED) == 7 and set(READERS) < set(BUNDLED)

    @pytest.mark.parametrize("plugin_id", BUNDLED)
    def test_it_says_it_reads_through_jen(self, plugin_id):
        manifest = json.loads((ROOT / "plugins" / plugin_id / "manifest.json").read_text(encoding="utf-8"))
        assert manifest.get("kea_stores") == ["sql", "api"]
        assert plugins_svc.kea_stores_of(manifest) == ("sql", "api")

    @pytest.mark.parametrize("plugin_id", READERS)
    def test_a_plugin_that_uses_the_four_reads_needs_the_jen_that_has_them(self, plugin_id):
        manifest = json.loads((ROOT / "plugins" / plugin_id / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["requires_jen"] == ("7.4.0" if plugin_id in READERS6 else "7.3.0")

    @pytest.mark.parametrize("plugin_id", BUNDLED)
    def test_a_plugin_that_uses_an_ipv6_read_needs_the_jen_that_has_it(self, plugin_id):
        """(Q279) Both ways: a plugin whose source calls one of the IPv6 reads asks for 7.4.0, and no other plugin does."""
        plugin = ROOT / "plugins" / plugin_id
        manifest = json.loads((plugin / "manifest.json").read_text(encoding="utf-8"))
        source = (plugin / "plugin.py").read_text(encoding="utf-8")
        uses = any(
            name in source for name in ("leases6", "reservations6", "subnet6_map", "subnet6_for_ip", "ipv6_enabled")
        )
        assert uses == (plugin_id in READERS6)
        assert (manifest["requires_jen"] == "7.4.0") == uses

    @pytest.mark.parametrize("plugin_id", BUNDLED)
    def test_it_names_none_of_keas_tables_and_opens_no_kea_database(self, plugin_id):
        source = (ROOT / "plugins" / plugin_id / "plugin.py").read_text(encoding="utf-8")
        assert [word for word in NOT_IN_A_PLUGIN if word in source] == []

    def test_the_registry_says_what_the_manifests_say(self):
        registry = {
            entry["id"]: entry for entry in json.loads((ROOT / "plugins" / "registry.json").read_text(encoding="utf-8"))
        }
        for plugin_id in BUNDLED:
            manifest = json.loads((ROOT / "plugins" / plugin_id / "manifest.json").read_text(encoding="utf-8"))
            assert registry[plugin_id]["version"] == manifest["version"]
            assert registry[plugin_id]["requires_jen"] == manifest["requires_jen"]


class TestAReservationsOptionsAreKeasDefaults:
    """Beta 6's debt (BS46): Kea writes five keys into every option of a reservation in its configuration file (`always-send`, `code`,
    `csv-format`, `never-send`, `space`). The recorded vectors did not name them, so a file whose reservation carries an option was read
    as NOT the daemon's configuration. Recorded by kea-compat run 47543580005 on 3.0.5, 3.2.1 and 3.3.3, both backends alike."""

    FIVE = {"always-send", "code", "csv-format", "never-send", "space"}

    @pytest.mark.parametrize("minor", [0, 2, 3])
    def test_the_vector_names_the_five(self, minor):
        from jen.services import kea_api_config as api

        paths = api.load_vector(f"3.{minor}.0")[0]
        assert {f"subnet4[].reservations[].option-data[].{key}" for key in self.FIVE} <= set(paths)

    @pytest.mark.parametrize("minor", [0, 2, 3])
    def test_a_file_whose_reservation_has_an_option_is_the_daemons_configuration(self, minor):
        from jen.services import kea_api_config as api

        option = {"name": "domain-name-servers", "data": "10.71.0.2"}
        said = {"hw-address": "aa:bb:cc:71:00:0d", "ip-address": "10.71.0.60", "option-data": [dict(option)]}
        runs = dict(said)
        runs["option-data"] = [
            dict(option, **{"always-send": False, "code": 6, "csv-format": True, "never-send": False, "space": "dhcp4"})
        ]
        file_cfg = {"Dhcp4": {"subnet4": [{"id": 71, "subnet": "10.71.0.0/24", "reservations": [said]}]}}
        live_cfg = {"Dhcp4": {"subnet4": [{"id": 71, "subnet": "10.71.0.0/24", "reservations": [runs]}]}}
        assert api.file_in_daemon(file_cfg, live_cfg, "dhcp4", api.load_vector(f"3.{minor}.0")[0])
        runs["option-data"][0]["user-context"] = {"by": "hand"}
        assert not api.file_in_daemon(file_cfg, live_cfg, "dhcp4", api.load_vector(f"3.{minor}.0")[0])

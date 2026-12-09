"""
tests/test_q272.py
──────────────────
Q272 (7.3.0-beta.8): what a plugin is told about Kea's data is the whole of it, or the read raises.

  TestEveryReservationOrARaise   `plugin_api.reservations4` on an install that reads reservations from Kea's database while Kea's configuration
                                 file holds some too: both sources, a Kea that does not answer (after a read, before any read, between the check
                                 and the read), a file last read with none in it, and Kea back again
  TestSeveralClientsInOneRead    `plugin_api.leases4_of_macs`: the rows of `leases4_of_mac` for each address, from one read, on Kea's own tables
                                 and from Kea itself; a store that cannot be read raises
  TestAManifestThatReadsNothing  `"kea_stores": []` is a plugin that reads nothing of Kea's: no chip, no Health warning

STAND-INS, named where used: `tests/test_q269_n.YesWorld` (Kea's `config-get` is the helper fake's file, its `hosts` table is the test
database's; `go_down` makes `config-get` answer a transport failure and nothing else) and `tests/test_q271`'s seeded lease table. The real
Kea is the compatibility workflow's.
"""

import pytest

from jen import extensions, plugin_api
from jen.services import kea_store
from jen.services import plugins as plugins_svc
from jen.services.kea_store import host_set, sql_engine
from tests.test_q267 import api_keys, kea, world  # noqa: F401
from tests.test_q268_b import CFG_MAC, EAST, EAST_NET, WEST, WEST_NET
from tests.test_q269_n import yes_world  # noqa: F401
from tests.test_q271 import (  # noqa: F401
    MAC_ONE,
    MAC_TWO,
    NET_A,
    NET_B,
    SUBNET_A,
    SUBNET_B,
    _lease,
    _plugin_dir,
    from_kea,
    tables,
)

DB_ONLY = "q269n-dbonly"  # the fixture's own clean-up removes every `q269n-` reservation
DB_ONLY_HEX = "AABBCC6800D1"


def _idents(rows):
    return {row["ident_hex"] for row in rows}


@pytest.fixture
def both(yes_world):  # noqa: F811
    """A reservation only Kea's database holds, beside the ones only Kea's configuration file holds."""
    yes_world.twin(identifier=DB_ONLY_HEX.lower(), ip=f"{EAST_NET}.151", hostname=DB_ONLY)
    host_set.drop()
    return yes_world


class TestEveryReservationOrARaise:
    def test_this_install_reads_reservations_from_keas_database(self, both):
        assert kea_store.engine().hosts == kea_store.SQL

    def test_both_sources_are_in_the_answer(self, both):
        found = _idents(plugin_api.reservations4())
        assert DB_ONLY_HEX in found, "the database's reservation is missing"
        assert CFG_MAC.replace(":", "").upper() in found, "the configuration file's reservation is missing"

    def test_a_kea_that_stops_answering_is_a_raise_and_never_the_databases_rows_alone(self, both):
        assert CFG_MAC.replace(":", "").upper() in _idents(plugin_api.reservations4())
        both.go_down()
        with pytest.raises(kea_store.StoreUnavailable) as refused:
            plugin_api.reservations4()
        assert "did not answer" in refused.value.sentence

    def test_a_kea_that_has_never_answered_this_process_is_a_raise(self, both):
        both.go_down()
        with pytest.raises(kea_store.StoreUnavailable):
            plugin_api.reservations4()

    def test_a_kea_that_stops_between_the_check_and_the_read_is_a_raise(self, both, monkeypatch):
        real = kea_store.statements

        def stops_first(*args, **kwargs):
            both.go_down()
            return real(*args, **kwargs)

        monkeypatch.setattr(kea_store, "statements", stops_first)
        with pytest.raises(kea_store.StoreUnavailable):
            plugin_api.reservations4()

    def test_a_file_last_read_with_none_in_it_is_a_raise_too_when_kea_stops(self, both):
        """(Q273, BU10 of the pass on v7.3.0-beta.8) Until 7.3.1 Kea's database alone was the answer here, and a reservation moved into
        the file after that read was left out of it: DNS Sync removed its record."""
        for subnet in both.dhcp4["subnet4"]:
            subnet["reservations"] = []
        host_set.drop()
        assert DB_ONLY_HEX in _idents(plugin_api.reservations4())  # a read that shows the file holds none
        both.go_down()
        with pytest.raises(kea_store.StoreUnavailable):
            plugin_api.reservations4()

    def test_the_whole_answer_is_back_when_kea_answers_again(self, both):
        both.go_down()
        with pytest.raises(kea_store.StoreUnavailable):
            plugin_api.reservations4()
        both.come_back()
        found = _idents(plugin_api.reservations4())
        assert DB_ONLY_HEX in found and CFG_MAC.replace(":", "").upper() in found


class TestSeveralClientsInOneRead:
    ASKED = ("aa:bb:cc:71:00:01", "AA-BB-CC-71-00-02", "aabbcc710003", "AABBCC710004", "aa:bb:cc:71:00:99", "", None)

    def test_on_keas_tables_it_is_the_rows_of_the_read_for_one_client(self, app, tables):  # noqa: F811
        found = plugin_api.leases4_of_macs(self.ASKED)
        assert found == {
            MAC_ONE: [
                {"ip": f"{NET_B}.10", "hostname": "one-b", "mac_hex": MAC_ONE, "subnet_id": SUBNET_B},
                {"ip": f"{NET_A}.10", "hostname": "one-a", "mac_hex": MAC_ONE, "subnet_id": SUBNET_A},
            ],
            MAC_TWO: [{"ip": f"{NET_A}.11", "hostname": "", "mac_hex": MAC_TWO, "subnet_id": SUBNET_A}],
        }
        assert found == {mac: plugin_api.leases4_of_mac(mac) for mac in (MAC_ONE, MAC_TWO)}

    def test_it_is_one_call_of_the_engine_and_none_for_one_client(self, app, tables, monkeypatch):  # noqa: F811
        calls = []
        real = sql_engine.active_leases_of_macs
        monkeypatch.setattr(sql_engine, "active_leases_of_macs", lambda macs: calls.append(list(macs)) or real(macs))
        monkeypatch.setattr(sql_engine, "active_leases_of_mac", lambda mac: pytest.fail("one read for each client"))
        many = [f"AABBCC72{n:04X}" for n in range(1000)] + [MAC_ONE]
        assert set(plugin_api.leases4_of_macs(many)) == {MAC_ONE}
        assert len(calls) == 1 and len(calls[0]) == 1001

    @pytest.mark.parametrize("size", [1, 2, 500])
    def test_the_answer_does_not_depend_on_how_many_one_statement_names(self, app, tables, monkeypatch, size):  # noqa: F811
        whole = plugin_api.leases4_of_macs(self.ASKED)
        monkeypatch.setattr(sql_engine, "MACS_PER_STATEMENT", size)
        assert plugin_api.leases4_of_macs(self.ASKED) == whole and set(whole) == {MAC_ONE, MAC_TWO}

    def test_no_address_asks_nothing_and_answers_none(self, app, tables, monkeypatch):  # noqa: F811
        monkeypatch.setattr(sql_engine, "active_leases_of_macs", lambda macs: pytest.fail("asked for no address"))
        assert plugin_api.leases4_of_macs([]) == {} and plugin_api.leases4_of_macs(["", None]) == {}

    def test_from_kea_it_is_the_same_rows_from_one_read_of_the_leases(self, from_kea, db):  # noqa: F811
        _lease(db, f"{EAST_NET}.110", MAC_ONE, EAST, "one-east", seconds_left=600)
        _lease(db, f"{WEST_NET}.110", MAC_ONE, WEST, "one-west", seconds_left=3000)
        _lease(db, f"{EAST_NET}.111", MAC_TWO, EAST, None)
        _lease(db, f"{EAST_NET}.112", "AABBCC710003", EAST, "expired", seconds_left=-60)
        kea_store.drop_lease_snapshot()
        del from_kea.kea.calls[:]
        found = plugin_api.leases4_of_macs(self.ASKED)
        asked = [call[0] for call in from_kea.kea.calls if call[0].startswith("lease4-")]
        assert asked and "lease4-get-by-hw-address" not in asked, asked
        assert found == {
            MAC_ONE: [
                {"ip": f"{WEST_NET}.110", "hostname": "one-west", "mac_hex": MAC_ONE, "subnet_id": WEST},
                {"ip": f"{EAST_NET}.110", "hostname": "one-east", "mac_hex": MAC_ONE, "subnet_id": EAST},
            ],
            MAC_TWO: [{"ip": f"{EAST_NET}.111", "hostname": "", "mac_hex": MAC_TWO, "subnet_id": EAST}],
        }
        assert found == {mac: plugin_api.leases4_of_mac(mac) for mac in (MAC_ONE, MAC_TWO)}

    def test_a_kea_that_does_not_answer_is_a_raise(self, from_kea):  # noqa: F811
        refusal = {"result": 1, "text": "the lease backend is away"}
        for command in ("lease4-get-page", "lease4-get-by-hw-address", "lease4-get"):
            from_kea.kea.fail[command] = refusal
        kea_store.drop_lease_snapshot()
        with pytest.raises(kea_store.StoreUnavailable):
            plugin_api.leases4_of_macs([MAC_ONE])

    def test_keas_database_away_is_the_drivers_own_error(self, app, monkeypatch):
        import pymysql

        from jen.models import db as db_module

        def away(*args, **kwargs):
            raise pymysql.err.OperationalError(2003, "Can't connect to MySQL server")

        monkeypatch.setattr(db_module, "get_kea_db", away)
        with pytest.raises(pymysql.err.OperationalError):
            plugin_api.leases4_of_macs([MAC_ONE])

    def test_it_is_a_name_of_the_plugin_api(self):
        assert "leases4_of_macs" in plugin_api.__all__


class TestAManifestThatReadsNothing:
    @pytest.mark.parametrize(
        "manifest, stores",
        [
            ({"kea_stores": []}, ()),
            ({}, ("sql",)),
            ({"kea_stores": None}, ("sql",)),
            ({"kea_stores": ["postgresql"]}, ("sql",)),
            ({"kea_stores": [[]]}, ("sql",)),
            ({"kea_stores": ()}, ("sql",)),
        ],
    )
    def test_only_an_empty_list_says_none(self, manifest, stores):
        assert plugins_svc.kea_stores_of(manifest) == stores

    @pytest.mark.parametrize("leases, hosts", [(True, True), (False, True), (True, False), (False, False)])
    def test_it_is_fine_on_every_install(self, app, monkeypatch, leases, hosts):
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", leases)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", hosts)
        assert plugins_svc.kea_store_ok({"kea_stores": []}) is True

    def test_no_chip_and_no_health_warning_where_leases_are_read_from_kea(
        self, app, logged_in_client, tmp_path, monkeypatch
    ):
        from markupsafe import escape

        from jen.services import health

        _plugin_dir(tmp_path, monkeypatch, nothing={"kea_stores": []}, newer={"kea_stores": ["sql", "api"]})
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
        assert {p["id"]: p["store_ok"] for p in plugins_svc.discover_plugins()} == {"nothing": True, "newer": True}
        page = logged_in_client.get("/settings/plugins").get_data(as_text=True)
        assert "Plugin nothing" in page and str(escape(plugins_svc.KEA_STORE_CHIP)) not in page
        assert health._plugin_stores({}).status == "ok"

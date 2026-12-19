"""
tests/test_q279_plugin_reads.py
───────────────────────────────
Q279 (7.4.0-beta.2): what a plugin is told about kea-dhcp6's leases and reservations is the whole of it, or the read raises.

  TestTheLeaseRowsOnKeasDatabase       `plugin_api.leases6`, `leases6_of_subnet`, `leases6_of_duid` over Kea's `lease6` table: the exact keys,
                                       the lease type names, a delegated prefix's length, `mac_hex` only for a CAPTURED hardware address
  TestTheLeaseRowsFromKeaDhcp6         the same three from kea-dhcp6's lease commands, an IA_TA lease, and a lease past its end
  TestBothEnginesGiveTheSameLeaseRows  ONE seeded `lease6` table read both ways gives equal rows
  TestTheReservationRows               `plugin_api.reservations6` on both engines: the exact keys, a global reservation's `subnet_id`, a
                                       shadowed database copy left out, the file's reservations beside the table's
  TestBothEnginesGiveTheSameReservations  ONE set of reservations read from Kea's tables and from kea-dhcp6 gives equal rows
  TestAReadThatCouldNotBeMadeRaises    each read RAISES `StoreUnavailable` and never answers `[]`: IPv6 off, kea-dhcp6 silent, a hook not
                                       loaded, the file's part of the reservations unread
  TestTheSubnets                       `subnet6_map` is a copy, `subnet6_for_ip`, `ipv6_enabled`
  TestTheSurface                       every new name is in `plugin_api.__all__`, is `plugin_store`'s own object, and the version is still 3

STAND-INS, named where used: `tests/_kea_leases6_standin` (kea-dhcp6 and its lease commands, over a list or over the test database's `lease6`
table) and `tests/_kea_hosts6_standin` (kea-dhcp6, its configuration file and its hosts database). Both answer as the real daemons were
recorded answering (`tests/vectors/`); the real kea-dhcp6 is the compatibility workflow's (`tests/kea_compat/test_lease6_reads.py`, `tests/kea_compat/test_reservations6.py`).
"""

import pytest

from jen import extensions, plugin_api
from jen.services import kea as kea_svc
from jen.services import kea6 as kea6_svc
from jen.services import kea_store, plugin_store
from jen.services.kea_store import api_engine6, host6
from tests._kea_hosts6_standin import Kea6WithHosts
from tests._kea_leases6_standin import Kea6InMemory, lease6
from tests.test_q276_engine import (  # noqa: F401
    EVERY,
    LEASES,
    PREFIX,
    S1,
    S2,
    _on_kea,
    _through_kea,
    kea,
    seeded,
)
from tests.test_q277_engine import SEED, SERVER, _as_kea, table  # noqa: F401
from tests.test_q277_host6 import DUID_A, HEX_A, HEX_B, kea6  # noqa: F401

IPV6_IS_OFF = "IPv6 is off in Jen."
LEASE_KEYS = {"address", "prefix_len", "lease_type", "duid_hex", "iaid", "mac_hex", "hostname", "subnet_id"}
RESERVATION_KEYS = {"addresses", "prefixes", "hostname", "ident_hex", "ident_type", "subnet_id"}

NAME_A = "0003000102760000000A"  # tests/test_q276_engine.DUID_A, a DUID-LL: a hardware address inside it
NAME_B = "000100012B000000027600 00000B".replace(" ", "")  # DUID_B, a DUID-LLT: a hardware address inside it
NAME_C = "00020000AB110276"  # DUID_C, a DUID-EN: none


@pytest.fixture
def ipv6_on(monkeypatch):
    """IPv6 is on in Jen: the one function the four reads ask."""
    monkeypatch.setattr(kea6_svc, "is_ipv6_enabled", lambda: True)


@pytest.fixture
def ipv6_off(monkeypatch):
    monkeypatch.setattr(kea6_svc, "is_ipv6_enabled", lambda: False)


def _lease(address, subnet, kind, name, iaid, host="", length=128, mac=""):
    return {
        "address": address,
        "prefix_len": length,
        "lease_type": kind,
        "duid_hex": name,
        "iaid": iaid,
        "mac_hex": mac,
        "hostname": host,
        "subnet_id": subnet,
    }


def _by_address(rows):
    return sorted(rows, key=lambda row: (row["subnet_id"], row["address"]))


#: what the seven current leases of `tests/test_q276_engine.LEASES` are as a plugin reads them from the SEEDED table (a lease that never
#: expires is not seeded: its row keeps the renewal moment, the two engines would answer differently for it). A lease past its end, a declined
#: one and the delegated prefix past its end are not here.
SEEDED_ROWS = [
    _lease(
        f"{PREFIX}6::10", S1, "IA_NA", NAME_A, 10, "alpha.example.org"
    ),  # a DUID-LL: Jen can read a MAC out of it, Kea captured none
    _lease(f"{PREFIX}6::11", S1, "IA_NA", NAME_B, 11, "Bravo"),
    _lease(f"{PREFIX}6::12", S1, "IA_NA", NAME_C, 12, "printer_hall"),
    _lease(f"{PREFIX}6::15", S1, "IA_NA", NAME_C, 15, "", mac="027600000015"),  # Kea captured this one
    _lease(f"{PREFIX}6:8100::", S1, "IA_PD", NAME_A, 20, "alpha.example.org", length=56),
    _lease(f"{PREFIX}7::10", S2, "IA_NA", NAME_A, 30, "alpha.example.org"),
    _lease(f"{PREFIX}7::12", S2, "IA_NA", NAME_C, 32, "zulu"),
    _lease(f"{PREFIX}7:8100::", S2, "IA_PD", NAME_C, 33, "zulu", length=60),
]


class TestTheLeaseRowsOnKeasDatabase:
    @pytest.fixture(autouse=True)
    def _on(self, ipv6_on, seeded):  # noqa: F811
        return seeded

    def test_every_current_lease_with_exactly_these_keys(self):
        rows = plugin_api.leases6()
        assert all(set(row) == LEASE_KEYS for row in rows)
        assert _by_address(rows) == _by_address(SEEDED_ROWS)

    def test_a_delegated_prefix_has_its_length_and_an_address_has_128(self):
        rows = {row["address"]: row for row in plugin_api.leases6()}
        assert (rows[f"{PREFIX}6:8100::"]["lease_type"], rows[f"{PREFIX}6:8100::"]["prefix_len"]) == ("IA_PD", 56)
        assert (rows[f"{PREFIX}7:8100::"]["lease_type"], rows[f"{PREFIX}7:8100::"]["prefix_len"]) == ("IA_PD", 60)
        assert (rows[f"{PREFIX}6::10"]["lease_type"], rows[f"{PREFIX}6::10"]["prefix_len"]) == ("IA_NA", 128)

    def test_mac_hex_is_the_address_kea_captured_and_never_one_read_out_of_a_duid(self):
        rows = {row["address"]: row for row in plugin_api.leases6()}
        assert rows[f"{PREFIX}6::15"]["mac_hex"] == "027600000015"
        # DUID-LL (::10) and DUID-LLT (::11) carry a hardware address; Kea captured none, and the row says "" and not the DUID's
        assert rows[f"{PREFIX}6::10"]["mac_hex"] == "" and rows[f"{PREFIX}6::11"]["mac_hex"] == ""
        assert rows[f"{PREFIX}6::12"]["mac_hex"] == ""  # a DUID-EN has none

    def test_a_lease_past_its_end_and_a_declined_one_are_not_current(self):
        addresses = {row["address"] for row in plugin_api.leases6()}
        assert f"{PREFIX}6::13" not in addresses  # past its end
        assert f"{PREFIX}6::14" not in addresses  # declined
        assert f"{PREFIX}6:8200::" not in addresses  # a prefix past its end

    def test_the_leases_of_one_subnet(self):
        rows = plugin_api.leases6_of_subnet(S2)
        assert _by_address(rows) == _by_address([row for row in SEEDED_ROWS if row["subnet_id"] == S2])
        assert _by_address(plugin_api.leases6_of_subnet(str(S1))) == _by_address(
            [row for row in SEEDED_ROWS if row["subnet_id"] == S1]
        )

    def test_a_subnet_with_no_lease_is_an_empty_answer(self):
        assert plugin_api.leases6_of_subnet(2769) == []

    @pytest.mark.parametrize(
        "spelling",
        [
            "00:03:00:01:02:76:00:00:00:0a",
            "00-03-00-01-02-76-00-00-00-0A",
            "0003000102760000000a",
            NAME_A,
        ],
    )
    def test_the_leases_of_one_duid_in_any_spelling(self, spelling):
        rows = plugin_api.leases6_of_duid(spelling)
        assert _by_address(rows) == _by_address([row for row in SEEDED_ROWS if row["duid_hex"] == NAME_A])
        assert len(rows) == 3  # two addresses and a prefix

    def test_a_duid_with_no_current_lease_is_an_empty_answer(self):
        assert plugin_api.leases6_of_duid("00:03:00:01:de:ad:be:ef:00:01") == []

    @pytest.mark.parametrize(
        "spelling", ["", None, "not a duid", "xyz", "0003000", "00:03:0", "00 03 00 01", "0x0003", "::1"]
    )
    def test_a_spelling_that_is_not_hex_answers_nothing(self, spelling):
        assert plugin_api.leases6_of_duid(spelling) == []


class TestTheLeaseRowsFromKeaDhcp6:
    @pytest.fixture(autouse=True)
    def _on(self, ipv6_on):
        return None

    def test_every_current_lease(self, kea):  # noqa: F811
        rows = plugin_api.leases6()
        assert all(set(row) == LEASE_KEYS for row in rows)
        by_address = {row["address"]: row for row in rows}
        # twelve leases: one past its end, one declined, one prefix past its end are not current; the one that never expires is
        assert len(rows) == 9
        assert by_address["2001:db8:277::11"] == _lease("2001:db8:277::11", 2, "IA_NA", NAME_C, 31, "bootp")
        assert by_address["2001:db8:276::15"]["mac_hex"] == "027600000015"
        assert by_address["2001:db8:276:8100::"] == _lease(
            "2001:db8:276:8100::", 1, "IA_PD", NAME_A, 20, "alpha.example.org", length=56
        )
        assert "2001:db8:276::13" not in by_address and "2001:db8:276::14" not in by_address
        assert any(call[0] == "lease6-get-page" for call in kea.calls)

    def test_the_leases_of_one_subnet_and_of_one_duid(self, kea):  # noqa: F811
        assert sorted(row["address"] for row in plugin_api.leases6_of_subnet(2)) == [
            "2001:db8:277:8100::",
            "2001:db8:277::10",
            "2001:db8:277::11",
            "2001:db8:277::12",
        ]
        rows = plugin_api.leases6_of_duid("00:03:00:01:02:76:00:00:00:0A")
        assert sorted(row["address"] for row in rows) == ["2001:db8:276:8100::", "2001:db8:276::10", "2001:db8:277::10"]
        assert all(row["mac_hex"] == "" for row in rows)  # a DUID-LL, and Kea captured none

    def test_a_temporary_address_is_named_so(self, monkeypatch):
        found = Kea6InMemory(
            [
                lease6(
                    "2001:db8:276::77", "00:02:00:00:ab:11:02:76", 1, "temp", kind="IA_TA", cltt=1, valid_lft=4294967295
                )
            ]
        )
        _on_kea(monkeypatch, found)
        (row,) = plugin_api.leases6()
        assert (row["lease_type"], row["prefix_len"], row["hostname"]) == ("IA_TA", 128, "temp")

    def test_an_empty_kea_dhcp6_is_an_answer(self, monkeypatch):
        _on_kea(monkeypatch, Kea6InMemory([]))
        assert plugin_api.leases6() == []
        assert plugin_api.leases6_of_subnet(1) == []
        assert plugin_api.leases6_of_duid("0003000102760000000A") == []


class TestBothEnginesGiveTheSameLeaseRows:
    def test_one_seeded_table_read_both_ways(self, ipv6_on, seeded, db, monkeypatch):  # noqa: F811
        def read():
            return (
                _by_address(plugin_api.leases6()),
                _by_address(plugin_api.leases6_of_subnet(S1)),
                _by_address(plugin_api.leases6_of_subnet(S2)),
                _by_address(plugin_api.leases6_of_duid(NAME_A)),
                _by_address(plugin_api.leases6_of_duid(NAME_C.lower())),
                plugin_api.leases6_of_duid("00:03:00:01:de:ad:be:ef:00:01"),
            )

        assert kea_store.engine6() == kea_store.SQL
        from_table = read()
        assert from_table[0] == _by_address(SEEDED_ROWS)
        _through_kea(db, monkeypatch)
        assert kea_store.engine6() == kea_store.API
        from_commands = read()
        assert from_table == from_commands
        assert len(from_table[0]) == 8 and len(from_table[3]) == 3 and len(from_table[4]) == 4


def _reservation(addresses, prefixes, host, ident, kind, subnet):
    return {
        "addresses": addresses,
        "prefixes": prefixes,
        "hostname": host,
        "ident_hex": ident,
        "ident_type": kind,
        "subnet_id": subnet,
    }


def _by_host(rows):
    return sorted(rows, key=lambda row: (row["hostname"], row["subnet_id"] or 0, row["ident_hex"]))


#: the five reservations of `tests/test_q277_engine.SEED` as a plugin reads them
TABLE_ROWS = [
    _reservation(("2001:db8:1::10",), ("2001:db8:a000::/56",), "Alpha", "00030001AAAAAAAAAA01", 1, 1),
    _reservation(("2001:db8:1::11",), (), "by-mac", "AABBCC000001", 0, 1),
    _reservation(("2001:db8:2::b",), (), "beta", "00030001BBBBBBBBBB02", 1, 2),
    _reservation((), (), "", "00030001CCCCCCCCCC03", 1, 3),
    _reservation(("2001:db8:2::a",), (), "alpha-in-two", "00030001AAAAAAAAAA01", 1, 2),
]


class TestTheReservationRows:
    @pytest.fixture(autouse=True)
    def _on(self, ipv6_on):
        return None

    def test_on_keas_database_every_reservation_with_exactly_these_keys(self, table):  # noqa: F811
        rows = plugin_api.reservations6()
        assert all(set(row) == RESERVATION_KEYS for row in rows)
        assert _by_host(rows) == _by_host(TABLE_ROWS)
        assert all(isinstance(row["addresses"], tuple) and isinstance(row["prefixes"], tuple) for row in rows)

    def test_from_kea_dhcp6_a_global_reservation_has_no_subnet_a_shadowed_copy_is_left_out(self, kea6):  # noqa: F811
        rows = plugin_api.reservations6()
        assert all(set(row) == RESERVATION_KEYS for row in rows)
        assert _by_host(rows) == _by_host(
            [
                _reservation(("2001:db8:2::b",), (), "beta", HEX_B, 1, 2),
                _reservation((), (), "global-host", "00030001000000000099", 1, None),
                _reservation(("2001:db8:1::10",), (), "Alpha", HEX_A, 1, 1),
                _reservation((), ("2001:db8:a000::/56",), "by-mac", "AABBCC000001", 0, 1),
                _reservation(("2001:db8:3::20", "2001:db8:3::21"), (), "", HEX_B, 1, 3),
            ]
        )
        # the database's copy of Alpha's client in subnet 1 is the one the file shadows
        assert "shadowed" not in {row["hostname"] for row in rows}
        assert [row["subnet_id"] for row in rows if row["hostname"] == "global-host"] == [None]

    def test_the_file_beside_the_table_shadows_the_tables_copy(self, table, real_config_reservations, monkeypatch):  # noqa: F811
        dhcp6 = {
            "subnet6": [
                {
                    "id": 1,
                    "reservations": [
                        {
                            "duid": DUID_A.replace("00:03:00:01:aa:aa:aa:aa:aa:01", "00:03:00:01:aa:aa:aa:aa:aa:01"),
                            "ip-addresses": ["2001:db8:1::f"],
                            "hostname": "file-alpha",
                        },
                        {"duid": "00:03:00:01:dd:dd:dd:dd:dd:04", "hostname": "file-only"},
                    ],
                }
            ]
        }
        monkeypatch.setattr(kea_svc, "kea_command", Kea6WithHosts(dhcp6, None))
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: SERVER)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
        host6.drop6()
        rows = plugin_api.reservations6()
        assert _by_host(rows) == _by_host(
            [row for row in TABLE_ROWS if row["hostname"] != "Alpha"]
            + [
                _reservation(("2001:db8:1::f",), (), "file-alpha", "00030001AAAAAAAAAA01", 1, 1),
                _reservation((), (), "file-only", "00030001DDDDDDDDDD04", 1, 1),
            ]
        )

    def test_the_file_is_asked_now_and_not_remembered(self, kea6):  # noqa: F811
        plugin_api.reservations6()
        plugin_api.reservations6()
        assert len(kea6.sent("config-get")) == 2  # `whole=True`: Kea is asked for its file each time


class TestBothEnginesGiveTheSameReservations:
    def test_one_set_read_from_the_tables_and_from_kea_dhcp6(self, ipv6_on, table, monkeypatch):  # noqa: F811
        stand_in = Kea6WithHosts({"subnet6": [{"id": n} for n in (1, 2, 3)]}, _as_kea())
        monkeypatch.setattr(kea_svc, "kea_command", stand_in)
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: SERVER)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
        assert kea_store.engine6_hosts() == kea_store.SQL
        from_table = plugin_api.reservations6()
        monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", False)
        host6.drop6()
        assert kea_store.engine6_hosts() == kea_store.API
        from_kea = plugin_api.reservations6()
        assert _by_host(from_table) == _by_host(TABLE_ROWS)
        assert _by_host(from_table) == _by_host(from_kea)


class TestAReadThatCouldNotBeMadeRaises:
    """An empty list means "asked, none". A read that could not be made is an error with a sentence."""

    @staticmethod
    def _reads():
        return (
            plugin_api.leases6,
            lambda: plugin_api.leases6_of_subnet(1),
            lambda: plugin_api.leases6_of_duid("0003000102760000000A"),
            plugin_api.reservations6,
        )

    def test_ipv6_off_is_a_raise_and_nothing_is_asked(self, ipv6_off, kea, kea6):  # noqa: F811
        for read in self._reads():
            with pytest.raises(kea_store.StoreUnavailable) as raised:
                read()
            assert raised.value.sentence == IPV6_IS_OFF
        assert kea.calls == [] and kea6.calls == []

    @pytest.mark.parametrize("spelling", ["not hex", "", None, "abc"])
    def test_ipv6_off_is_a_raise_for_a_spelling_that_is_not_hex_too(self, ipv6_off, spelling):
        with pytest.raises(kea_store.StoreUnavailable) as raised:
            plugin_api.leases6_of_duid(spelling)
        assert raised.value.sentence == IPV6_IS_OFF

    def test_the_switch_is_jens_own_setting(self, app, kea):  # noqa: F811
        """No stand-in for the switch: the setting `ipv6_enabled` of the settings table, off and then on."""
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "false")
        _invalidate_settings_cache()
        try:
            with pytest.raises(kea_store.StoreUnavailable) as raised:
                plugin_api.leases6()
            assert raised.value.sentence == IPV6_IS_OFF and plugin_api.ipv6_enabled() is False
            set_global_setting("ipv6_enabled", "true")
            _invalidate_settings_cache()
            assert plugin_api.ipv6_enabled() is True and len(plugin_api.leases6()) == 9
        finally:
            set_global_setting("ipv6_enabled", "false")
            _invalidate_settings_cache()

    def test_kea_dhcp6_does_not_answer(self, ipv6_on, kea):  # noqa: F811
        kea.fail["lease6-get-page"] = {"result": 1, "text": "Kea API request timed out.", "transport": "timeout"}
        for read in self._reads()[:3]:
            api_engine6.SNAPSHOT6.drop()
            with pytest.raises(kea_store.StoreUnavailable) as raised:
                read()
            assert "kea-dhcp6" in raised.value.sentence and "did not answer" in raised.value.sentence

    def test_a_lease_answer_jen_cannot_read_is_never_a_shorter_list(self, ipv6_on, kea):  # noqa: F811
        kea.fail["lease6-get-page"] = {
            "result": 0,
            "text": "found",
            "arguments": {"leases": [{"ip-address": "2001:db8::1"}]},
        }
        with pytest.raises(kea_store.StoreUnavailable):
            plugin_api.leases6()

    def test_there_is_no_kea_server(self, ipv6_on, kea, monkeypatch):  # noqa: F811
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: None)
        for read in self._reads()[:3]:
            api_engine6.SNAPSHOT6.drop()
            with pytest.raises(kea_store.StoreUnavailable) as raised:
                read()
            assert raised.value.sentence == api_engine6.NO_SERVER

    def test_the_lease_hook_is_not_loaded(self, ipv6_on, kea):  # noqa: F811
        kea.fail["lease6-get-page"] = {"result": 2, "text": "'lease6-get-page' command not supported."}
        for read in self._reads()[:3]:
            api_engine6.SNAPSHOT6.drop()
            with pytest.raises(kea_store.StoreUnavailable) as raised:
                read()
            assert "libdhcp_lease_cmds.so" in raised.value.sentence

    @pytest.mark.parametrize(
        "command, reply, sentence",
        [
            ("reservation-get-page", {"result": 2, "text": "not supported"}, "libdhcp_host_cmds.so"),
            ("reservation-get-page", {"result": 1, "text": "x", "transport": "timeout"}, "did not answer"),
            ("config-get", {"result": 1, "text": "x", "transport": "refused"}, "did not answer"),
        ],
    )
    def test_kea_dhcp6_does_not_give_its_reservations(self, ipv6_on, kea6, command, reply, sentence):  # noqa: F811
        kea6.fail[command] = reply
        with pytest.raises(kea_store.StoreUnavailable) as raised:
            plugin_api.reservations6()
        assert sentence in raised.value.sentence

    def test_the_reservations_of_the_file_were_not_read_so_the_tables_rows_alone_are_not_the_answer(
        self,
        ipv6_on,
        table,  # noqa: F811
        real_config_reservations,
        monkeypatch,
    ):
        """BZ10's world: reservations in Kea's tables, and kea-dhcp6 does not say what its configuration file holds."""
        stand_in = Kea6WithHosts({"subnet6": [{"id": 1}]}, None)
        stand_in.fail["config-get"] = {"result": 1, "text": "x", "transport": "refused"}
        monkeypatch.setattr(kea_svc, "kea_command", stand_in)
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: SERVER)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
        host6.drop6()
        # the door LISTS the table's five rows and says the file was not read ...
        listed = kea_store.reservations6(scope=kea_store.Scope.ALL)
        assert listed.config_read is False and len(listed.rows) == 5
        # ... and a plugin is told these are ALL of them, so it is told nothing
        with pytest.raises(kea_store.StoreUnavailable) as raised:
            plugin_api.reservations6()
        assert "kea-dhcp6" in raised.value.sentence

    def test_a_database_that_is_away_comes_through_as_its_own_error(self, ipv6_on, table, monkeypatch):  # noqa: F811
        import pymysql

        import jen.models.db as db_mod

        def away(*args, **kwargs):
            raise pymysql.err.OperationalError(2003, "Can't connect to MySQL server")

        monkeypatch.setattr(db_mod, "get_kea6_db", away)
        for read in (plugin_api.leases6, plugin_api.reservations6):
            with pytest.raises((pymysql.err.OperationalError, kea_store.StoreUnavailable)):
                read()


class TestTheSubnets:
    MAP = {
        1: {"name": "wide", "cidr": "2001:db8:10::/48", "paired_subnet4_id": None},
        2: {"name": "narrow", "cidr": "2001:db8:10:1::/64", "paired_subnet4_id": 7},
        3: {"name": "other", "cidr": "2001:db8:20::/64", "paired_subnet4_id": None},
    }

    @pytest.fixture(autouse=True)
    def _map(self, monkeypatch):
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {sid: dict(info) for sid, info in self.MAP.items()})

    def test_the_map_is_what_is_configured(self):
        assert plugin_api.subnet6_map() == self.MAP

    def test_the_map_is_a_copy(self):
        found = plugin_api.subnet6_map()
        found[99] = {"name": "x", "cidr": "2001:db8:99::/64", "paired_subnet4_id": None}
        found[1]["name"] = "changed"
        found[2]["paired_subnet4_id"] = 123
        del found[3]
        assert plugin_api.subnet6_map() == self.MAP
        assert extensions.SUBNET6_MAP == self.MAP

    def test_the_map_is_there_whether_or_not_ipv6_is_on(self, ipv6_off):
        assert plugin_api.subnet6_map() == self.MAP

    def test_an_install_with_no_ipv6_subnets_has_an_empty_map(self, monkeypatch):
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {})
        assert plugin_api.subnet6_map() == {}
        assert plugin_api.subnet6_for_ip("2001:db8::1") is None

    @pytest.mark.parametrize(
        "address, subnet",
        [
            ("2001:db8:10:1::5", 2),  # in the /48 and the /64: the longer prefix
            ("2001:db8:10:2::5", 1),  # in the /48 alone
            ("2001:DB8:20::ABCD", 3),
            ("2001:0db8:0020:0000:0000:0000:0000:0001", 3),
            ("  2001:db8:20::1  ", 3),
            ("2001:db8:10:1::5%eth0", 2),  # a zone index is not part of the address
            ("2001:db8:30::1", None),  # in none
            ("fe80::1", None),
            ("garbage", None),
            ("", None),
            ("2001:db8:10:1::5/64", None),  # a network, not an address
            ("2001:db8:10:1::g", None),
            ("10.0.0.5", None),  # an IPv4 address
            ("::ffff:10.0.0.5", None),
            (None, None),
            (12, None),
        ],
    )
    def test_the_subnet_of_an_address(self, address, subnet):
        assert plugin_api.subnet6_for_ip(address) == subnet

    def test_a_subnet_with_a_cidr_that_is_not_one_is_passed_over(self, monkeypatch):
        broken = {sid: dict(info) for sid, info in self.MAP.items()}
        broken[2]["cidr"] = "not a network"
        broken[1].pop("cidr")
        monkeypatch.setattr(extensions, "SUBNET6_MAP", broken)
        assert plugin_api.subnet6_for_ip("2001:db8:10:1::5") is None
        assert plugin_api.subnet6_for_ip("2001:db8:20::1") == 3

    def test_ipv6_enabled_is_a_bool_that_follows_the_switch(self, monkeypatch):
        monkeypatch.setattr(kea6_svc, "is_ipv6_enabled", lambda: 1)
        assert plugin_api.ipv6_enabled() is True
        monkeypatch.setattr(kea6_svc, "is_ipv6_enabled", lambda: 0)
        assert plugin_api.ipv6_enabled() is False


NEW_NAMES = (
    "ipv6_enabled",
    "leases6",
    "leases6_of_duid",
    "leases6_of_subnet",
    "reservations6",
    "subnet6_for_ip",
    "subnet6_map",
)


class TestTheSurface:
    @pytest.mark.parametrize("name", NEW_NAMES)
    def test_it_is_a_name_of_the_plugin_api_and_the_one_the_store_defines(self, name):
        assert name in plugin_api.__all__
        assert getattr(plugin_api, name) is getattr(plugin_store, name)

    def test_the_version_is_still_three(self):
        assert plugin_api.PLUGIN_API_VERSION == 3

    def test_the_api_module_stays_sorted_and_complete(self):
        assert list(plugin_api.__all__) == sorted(plugin_api.__all__)

    def test_a_row_is_judged_with_the_ipv6_rule_which_the_api_also_has(self):
        from jen.services import access

        assert plugin_api.can_access_subnet6 is access.can_access_subnet6

"""
tests/test_q277_host6.py
────────────────────────
Q277 - IPv6 reservations through the door, on the engine that asks kea-dhcp6 itself: the row of every source, the key, the scope, the
search, the sort, the page, and the writes. Nothing here needs a database: kea-dhcp6 is `tests/_kea_hosts6_standin.Kea6WithHosts`
(run it alone with `py -m pytest --noconftest tests/test_q277_host6.py`). The same reads on Kea's own tables, and the two engines side
by side, are `tests/test_q277_engine.py`.
"""

import copy

import pytest

from jen import extensions
from jen.services import kea_config_edit, kea_store
from jen.services.kea_store import host6, host6_writes, model
from jen.services.kea_store.model import Reservation6Query, Scope, StoreUnavailable
from tests._kea_hosts6_standin import Kea6WithHosts

DUID_A = "00:03:00:01:aa:aa:aa:aa:aa:01"
DUID_B = "00:03:00:01:bb:bb:bb:bb:bb:02"
HEX_A = DUID_A.replace(":", "").upper()
HEX_B = DUID_B.replace(":", "").upper()
SERVER = {"id": 1, "name": "kea-1"}


def _dhcp6():
    return {
        "reservations": [{"duid": "00:03:00:01:00:00:00:00:00:99", "hostname": "global-host"}],
        "subnet6": [
            {
                "id": 1,
                "subnet": "2001:db8:1::/64",
                "reservations": [
                    {"duid": DUID_A, "ip-addresses": ["2001:db8:1::10"], "hostname": "Alpha"},
                    {"hw-address": "AA:BB:CC:00:00:01", "prefixes": ["2001:db8:a000::/56"], "hostname": "by-mac"},
                ],
            },
            {"id": 2, "subnet": "2001:db8:2::/64", "reservations": []},
        ],
        "shared-networks": [
            {
                "name": "net",
                "subnet6": [
                    {
                        "id": 3,
                        "subnet": "2001:db8:3::/64",
                        "reservations": [{"duid": DUID_B, "ip-addresses": ["2001:0db8:0003::0020", "2001:db8:3::21"]}],
                    }
                ],
            }
        ],
    }


def _database():
    return [
        {
            "subnet-id": 2,
            "duid": DUID_B,
            "ip-addresses": ["2001:db8:2::b"],
            "hostname": "beta",
            "client-classes": ["c1"],
        },
        {"subnet-id": 1, "duid": DUID_A, "ip-addresses": ["2001:db8:1::dead"], "hostname": "shadowed"},
    ]


@pytest.fixture
def kea6(monkeypatch):
    """A kea-dhcp6 with reservations in its file and in a hosts database, asked through the door's API engine."""
    from jen.services import kea

    stand_in = Kea6WithHosts(_dhcp6(), _database())
    monkeypatch.setattr(kea, "kea_command", stand_in)
    monkeypatch.setattr(kea, "get_active_kea_server", lambda: SERVER)
    monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
    monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "")
    host6.drop6()
    yield stand_in
    host6.drop6()


class TestTheKey:
    def test_an_ipv6_key_is_the_ipv4_key_with_the_family_in_front(self):
        key = model.reservation_key6(5, "duid", DUID_A)
        assert key == "6~5~duid~" + HEX_A.lower()
        assert model.parse_reservation_key6(key) == (5, "duid", HEX_A.lower())

    @pytest.mark.parametrize("subnet", [0, 5, 6, 60, 4294967295])
    def test_no_text_is_a_key_of_both_families(self, subnet):
        four = model.reservation_key(subnet, "duid", DUID_A)
        six = model.reservation_key6(subnet, "duid", DUID_A)
        assert four != six
        with pytest.raises(ValueError):
            model.parse_reservation_key(six)
        with pytest.raises(ValueError):
            model.parse_reservation_key6(four)

    @pytest.mark.parametrize("text", ["", "6~", "6~5~duid~AA", "6~05~duid~aa", "7~5~duid~aa", "6~5~duid~aa ", None, 6])
    def test_anything_else_is_refused(self, text):
        with pytest.raises(ValueError):
            model.parse_reservation_key6(text)

    def test_the_longest_key_is_534_characters(self):
        assert len(model.reservation_key6(4294967295, "hw-address", "ab" * 255)) == 534


class TestARow:
    def test_a_file_reservation(self):
        row = host6.rows_of_config6(_dhcp6())[1]
        assert row["key"] == "6~1~duid~" + HEX_A.lower()
        assert (row["subnet_id"], row["id_type"], row["id_name"], row["identifier_hex"]) == (1, 1, "duid", HEX_A)
        assert (row["hostname"], row["addresses"], row["prefixes"]) == ("Alpha", ("2001:db8:1::10",), ())
        assert (row["source"], row["host_id"], row["shadowed"]) == ("config", None, False)
        assert row["duid_hex"] == HEX_A and row["dhcp_identifier_type"] == 1 and row["client_classes"] == ""
        assert row["reservations"] == [
            {
                "reservation_id": None,
                "address": "2001:db8:1::10",
                "excluded_prefix": "",
                "excluded_prefix_len": 0,
                "prefix_len": 128,
                "type": 0,
                "type_name": "IA_NA",
                "iaid": None,
            }
        ]

    def test_the_order_is_global_then_each_subnet_then_shared_networks(self):
        rows = host6.rows_of_config6(_dhcp6())
        assert [(r["subnet_id"], r["hostname"]) for r in rows] == [
            (0, "global-host"),
            (1, "Alpha"),
            (1, "by-mac"),
            (3, ""),
        ]

    def test_a_prefix_and_a_hardware_address(self):
        row = host6.rows_of_config6(_dhcp6())[2]
        assert (row["id_name"], row["identifier_hex"]) == ("hw-address", "AABBCC000001")
        assert row["prefixes"] == ("2001:db8:a000::/56",) and row["addresses"] == ()
        assert (row["reservations"][0]["type"], row["reservations"][0]["prefix_len"]) == (2, 56)
        assert row["reservations"][0]["type_name"] == "IA_PD"

    def test_addresses_are_canonical_whatever_the_file_spells(self):
        assert host6.rows_of_config6(_dhcp6())[3]["addresses"] == ("2001:db8:3::20", "2001:db8:3::21")

    def test_an_excluded_prefix_is_paired_with_its_prefix(self):
        raw = {"duid": DUID_A, "prefixes": ["2001:db8:a000::/56"], "excluded-prefixes": ["2001:db8:a000:ff::/64"]}
        entry = host6.row6_of(raw, 1, "database")["reservations"][0]
        assert (entry["excluded_prefix"], entry["excluded_prefix_len"]) == ("2001:db8:a000:ff::", 64)

    @pytest.mark.parametrize(
        "raw",
        [
            None,
            "text",
            {"hostname": "no identifier"},
            {"duid": DUID_A, "ip-addresses": ["192.0.2.1"]},
            {"duid": DUID_A, "prefixes": ["2001:db8::"]},
            {"duid": DUID_A, "prefixes": ["2001:db8::/0"]},
        ],
    )
    def test_what_is_no_ipv6_reservation_is_no_row(self, raw):
        assert host6.row6_of(raw, 1, "config") is None

    def test_a_subnet_that_is_no_number_is_no_row(self):
        assert host6.row6_of({"duid": DUID_A}, None, "database") is None
        assert host6.row6_of({"duid": DUID_A}, True, "database") is None

    def test_an_identifier_jen_cannot_read_is_a_row_with_no_key(self):
        row = host6.row6_of({"flex-id": "zz"}, 1, "config")
        assert row is not None and row["key"] is None and row["identifier_hex"] == ""

    def test_a_reservation_of_a_name_only_is_a_row(self):
        row = host6.row6_of({"duid": DUID_A, "hostname": "name-only"}, 1, "config")
        assert row["reservations"] == [] and row["key"]


class TestTheDoorAsksKeaDhcp6:
    def test_the_engine_is_kea_dhcp6_itself_with_no_ipv6_database(self, kea6):
        assert kea_store.engine6_hosts() == model.API
        assert kea_store.reservations6_readable() == (True, "")

    def test_every_reservation_database_first_then_the_file(self, kea6):
        found = kea_store.reservations6(scope=Scope.ALL)
        assert found.config_read is True and found.config_sentence == ""
        assert [(r["source"], r["subnet_id"], r["hostname"]) for r in found.rows] == [
            ("database", 2, "beta"),
            ("database", 1, "shadowed"),
            ("config", 0, "global-host"),
            ("config", 1, "Alpha"),
            ("config", 1, "by-mac"),
            ("config", 3, ""),
        ]

    def test_a_database_row_the_file_also_reserves_is_shadowed(self, kea6):
        rows = kea_store.reservations6(scope=Scope.ALL).rows
        assert [r["hostname"] for r in rows if r["shadowed"]] == ["shadowed"]

    def test_the_walk_starts_at_the_database_and_reads_every_page_of_it(self, kea6, monkeypatch):
        monkeypatch.setattr(host6, "HOST_PAGE_LIMIT", 1)
        rows = kea_store.reservations6(scope=Scope.ALL).rows
        assert sum(1 for r in rows if r["source"] == "database") == 2
        pages = kea6.sent("reservation-get-page")
        assert pages[0] == {"limit": 1, "from": 0, "source-index": 1}
        assert all("operation-target" not in page for page in pages)
        assert [(page["from"], page["source-index"]) for page in pages] == [(0, 1), (1, 1), (2, 1)]

    def test_a_page_of_the_file_is_left_out_whatever_kea_starts_with(self, kea6, monkeypatch):
        """A Kea that began at its file all the same (source 0): those rows are not taken for the database's."""
        real = kea6._page
        monkeypatch.setattr(
            kea6,
            "_page",
            lambda arguments: (
                real({"limit": arguments["limit"]})
                if arguments.get("from") == 0 and arguments.get("source-index") == 1
                else real(arguments)
            ),
        )
        monkeypatch.setattr(host6, "HOST_PAGE_LIMIT", 3)
        rows = kea_store.reservations6(scope=Scope.ALL).rows
        assert [r["hostname"] for r in rows if r["source"] == "database"] == ["beta", "shadowed"]

    def test_no_hosts_database_means_no_page_is_asked_for(self, kea6):
        kea6.database = None
        rows = kea_store.reservations6(scope=Scope.ALL).rows
        assert {r["source"] for r in rows} == {"config"} and kea6.sent("reservation-get-page") == []

    def test_the_configuration_is_kept_ten_seconds_and_a_write_forgets_it(self, kea6):
        kea_store.reservations6(scope=Scope.ALL)
        kea_store.reservations6(scope=Scope.ALL)
        assert len(kea6.sent("config-get")) == 1
        kea_store.drop_reservations6()
        kea_store.reservations6(scope=Scope.ALL)
        assert len(kea6.sent("config-get")) == 2

    def test_whole_asks_now(self, kea6):
        kea_store.reservations6(scope=Scope.ALL)
        kea_store.reservations6(scope=Scope.ALL, whole=True)
        assert len(kea6.sent("config-get")) == 2

    def test_nothing_of_the_configuration_is_kept_but_the_rows(self, kea6):
        kea_store.reservations6(scope=Scope.ALL)
        (held,) = host6._config_cache.values()
        assert "not-shown" not in repr(held)


class TestAReadThatCouldNotBeMadeIsNeverAnEmptyAnswer:
    @pytest.mark.parametrize(
        "command, reply, sentence",
        [
            ("config-get", {"result": 1, "text": "x", "transport": "refused"}, "did not answer"),
            (
                "config-get",
                {"result": 1, "text": "kea-dhcp6 has no address here", "said_by_jen": True},
                "no address here",
            ),
            ("config-get", {"result": 1, "text": "no"}, "did not give its configuration"),
            ("config-get", {"result": 0, "arguments": {"Dhcp4": {}}}, "did not give its configuration"),
            ("reservation-get-page", {"result": 2, "text": "not supported"}, "libdhcp_host_cmds.so"),
            ("reservation-get-page", {"result": 1, "text": "no"}, "refused the command"),
            ("reservation-get-page", {"result": 0, "arguments": {}}, "cannot read as reservations"),
            (
                "reservation-get-page",
                {"result": 0, "arguments": {"hosts": [{"duid": "00:01"}]}},
                "cannot read as reservations",
            ),
            ("reservation-get-page", {"result": 1, "text": "x", "transport": "timeout"}, "did not answer"),
        ],
    )
    def test_the_store_says_why(self, kea6, command, reply, sentence):
        kea6.fail[command] = reply
        with pytest.raises(StoreUnavailable) as raised:
            kea_store.reservations6(scope=Scope.ALL)
        assert sentence in raised.value.sentence and "kea-dhcp6" in raised.value.sentence

    def test_every_reading_function_raises_it(self, kea6):
        kea6.fail["config-get"] = {"result": 1, "text": "x", "transport": "refused"}
        for ask in (
            lambda: kea_store.reservation6_counts(scope=Scope.ALL),
            lambda: kea_store.reservation6_page(Reservation6Query(), scope=Scope.ALL),
            lambda: kea_store.reservation6_by_key("6~1~duid~" + HEX_A.lower(), scope=Scope.ALL),
            lambda: kea_store.reserved6_clients(scope=Scope.ALL),
        ):
            host6.drop6()
            with pytest.raises(StoreUnavailable):
                ask()

    def test_a_refusal_is_kept_as_long_as_an_answer(self, kea6):
        kea6.fail["config-get"] = {"result": 1, "text": "x", "transport": "refused"}
        for _ in range(3):
            with pytest.raises(StoreUnavailable):
                kea_store.reservations6(scope=Scope.ALL)
        assert len(kea6.sent("config-get")) == 1

    def test_no_kea_server_is_said_before_anything_is_asked(self, kea6, monkeypatch):
        from jen.services import kea

        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        monkeypatch.setattr(kea, "get_active_kea_server", lambda: None)
        assert kea_store.reservations6_readable() == (False, host6.NO_SERVER)
        with pytest.raises(StoreUnavailable) as raised:
            kea_store.reservations6(scope=Scope.ALL)
        assert raised.value.sentence == host6.NO_SERVER and kea6.calls == []


class TestTheScope:
    def test_a_scope_is_required(self, kea6):
        for ask in (kea_store.reservations6, kea_store.reservation6_counts, kea_store.reserved6_clients):
            with pytest.raises(TypeError):
                ask()
            with pytest.raises(TypeError):
                ask(scope=None)
        with pytest.raises(TypeError):
            kea_store.reservation6_page(Reservation6Query())
        with pytest.raises(TypeError):
            kea_store.reservation6_by_key("6~1~duid~00")

    def test_only_the_scopes_subnets_are_answered(self, kea6):
        scope = Scope.of([2, 3])
        assert {r["subnet_id"] for r in kea_store.reservations6(scope=scope).rows} == {2, 3}
        assert {c["subnet_id"] for c in kea_store.reservation6_counts(scope=scope)} == {2, 3}
        assert {c[0] for c in kea_store.reserved6_clients(scope=scope)} == {2, 3}
        page = kea_store.reservation6_page(Reservation6Query(), scope=scope)
        assert page.total == 2 and {r["subnet_id"] for r in page.rows} == {2, 3}

    def test_an_empty_scope_answers_nothing(self, kea6):
        assert kea_store.reservations6(scope=Scope.of([])).rows == ()
        assert kea_store.reservation6_page(Reservation6Query(), scope=Scope.of([])).total == 0

    def test_a_global_reservation_is_in_no_restricted_scope_but_subnet_zeros(self, kea6):
        assert 0 not in {r["subnet_id"] for r in kea_store.reservations6(scope=Scope.of([1, 2, 3])).rows}

    def test_a_named_subnet_outside_the_scope_is_refused(self, kea6):
        with pytest.raises(ValueError):
            kea_store.reservation6_page(Reservation6Query(subnet_id=1), scope=Scope.of([2]))

    def test_a_search_never_finds_a_hidden_subnets_reservation(self, kea6):
        for text in ("alpha", "2001:db8:1::10", HEX_A, "aa:aa", "2001"):
            page = kea_store.reservation6_page(Reservation6Query(search=text), scope=Scope.of([2, 3]))
            assert all(r["subnet_id"] in (2, 3) for r in page.rows), text

    def test_by_key_answers_for_every_subnet_and_says_so(self, kea6):
        with pytest.raises(ValueError):
            kea_store.reservation6_by_key("6~1~duid~" + HEX_A.lower(), scope=Scope.of([1]))


class TestThePage:
    @pytest.fixture(autouse=True)
    def _no_leases(self, monkeypatch):
        self.leases = []
        monkeypatch.setattr(
            kea_store,
            "_current_lease6_by_address",
            lambda scope: {(r["lease_type"] == 2, r["address"]): r for r in self.leases},
        )

    def test_counts_are_entries_per_subnet_and_type_without_the_shadowed(self, kea6):
        assert kea_store.reservation6_counts(scope=Scope.ALL) == [
            {"subnet_id": 1, "rtype": 0, "cnt": 1},
            {"subnet_id": 1, "rtype": 2, "cnt": 1},
            {"subnet_id": 2, "rtype": 0, "cnt": 1},
            {"subnet_id": 3, "rtype": 0, "cnt": 2},
        ]

    @pytest.mark.parametrize(
        "text, names",
        [
            ("ALPHA", ["Alpha"]),
            ("aa:aa:aa", ["Alpha", "shadowed"]),
            ("AAAAAA", ["Alpha", "shadowed"]),
            ("2001:db8:1::10", ["Alpha"]),
            ("2001:0db8:0001", ["Alpha", "shadowed"]),
            ("a000", ["by-mac"]),
            ("::", ["Alpha", "by-mac", "beta", "shadowed", ""]),
            ("nothing-has-this", []),
        ],
    )
    def test_the_search(self, kea6, text, names):
        page = kea_store.reservation6_page(Reservation6Query(search=text), scope=Scope.ALL)
        assert sorted(r["hostname"] for r in page.rows) == sorted(names)

    def test_one_subnet(self, kea6):
        page = kea_store.reservation6_page(Reservation6Query(subnet_id=1), scope=Scope.ALL)
        assert sorted(r["hostname"] for r in page.rows) == ["Alpha", "by-mac", "shadowed"]

    @pytest.mark.parametrize("sort", model.RESERVATION6_SORTS)
    def test_each_sort_runs_both_ways_and_is_the_reverse(self, kea6, sort):
        up = kea_store.reservation6_page(Reservation6Query(sort=sort), scope=Scope.ALL).rows
        down = kea_store.reservation6_page(Reservation6Query(sort=sort, desc=True), scope=Scope.ALL).rows
        assert len(up) == len(down) == 6
        key = host6.SORT_KEYS[sort]
        assert [key(r) for r in up] == sorted(key(r) for r in up)
        assert [key(r) for r in down] == sorted((key(r) for r in down), reverse=True)

    def test_hostnames_sort_without_regard_to_case_and_none_comes_last(self, kea6):
        rows = kea_store.reservation6_page(Reservation6Query(sort="hostname"), scope=Scope.ALL).rows
        assert [r["hostname"] for r in rows] == ["Alpha", "beta", "by-mac", "global-host", "shadowed", ""]

    def test_paging_reads_every_row_once(self, kea6):
        seen = []
        for page in (1, 2, 3, 4):
            got = kea_store.reservation6_page(Reservation6Query(per_page=2, page=page), scope=Scope.ALL)
            assert got.total == 6
            seen += [(r["source"], r["key"]) for r in got.rows]
        assert len(seen) == 6 and len(set(seen)) == 6

    def test_unknown_sort_and_status_are_refused(self, kea6):
        with pytest.raises(ValueError):
            kea_store.reservation6_page(Reservation6Query(sort="expires"), scope=Scope.ALL)
        with pytest.raises(ValueError):
            kea_store.reservation6_page(Reservation6Query(status="x"), scope=Scope.ALL)
        with pytest.raises(TypeError):
            kea_store.reservation6_page({"sort": "hostname"}, scope=Scope.ALL)

    def test_a_current_lease_makes_a_reservation_active(self, kea6):
        self.leases = [
            {"lease_type": 0, "address": "2001:db8:1::10", "duid_hex": HEX_A, "expire": "when"},
            {"lease_type": 2, "address": "2001:db8:a000::", "duid_hex": "0001", "expire": "later"},
            {"lease_type": 0, "address": "2001:db8:2::b", "duid_hex": "FFFF", "expire": "soon"},
        ]
        rows = {r["hostname"]: r for r in kea_store.reservation6_page(Reservation6Query(), scope=Scope.ALL).rows}
        assert (rows["Alpha"]["is_active"], rows["Alpha"]["is_conflict"], rows["Alpha"]["lease_expire"]) == (
            True,
            False,
            "when",
        )
        assert rows["by-mac"]["is_active"] is True and rows["by-mac"]["is_conflict"] is False
        assert (rows["beta"]["is_active"], rows["beta"]["is_conflict"], rows["beta"]["lease_duid_hex"]) == (
            True,
            True,
            "FFFF",
        )
        assert rows["global-host"]["is_active"] is False
        active = kea_store.reservation6_page(Reservation6Query(status="active"), scope=Scope.ALL)
        inactive = kea_store.reservation6_page(Reservation6Query(status="inactive"), scope=Scope.ALL)
        assert active.total == 3 and inactive.total == 3

    def test_an_address_lease_does_not_activate_a_prefix_at_that_address(self, kea6):
        self.leases = [{"lease_type": 0, "address": "2001:db8:a000::", "duid_hex": "0001", "expire": "x"}]
        rows = {r["hostname"]: r for r in kea_store.reservation6_page(Reservation6Query(), scope=Scope.ALL).rows}
        assert rows["by-mac"]["is_active"] is False

    def test_leases_that_were_not_read_are_not_a_no(self, kea6, monkeypatch):
        def refuse(scope):
            raise StoreUnavailable("kea-dhcp6 (kea-1) did not answer when Jen asked it for its leases: x")

        monkeypatch.setattr(kea_store, "_current_lease6_by_address", refuse)
        page = kea_store.reservation6_page(Reservation6Query(), scope=Scope.ALL)
        assert page.leases_read is False and "did not answer" in page.leases_sentence and page.total == 6
        assert all(r["is_active"] is None for r in page.rows)
        for status in ("active", "inactive"):
            with pytest.raises(StoreUnavailable):
                kea_store.reservation6_page(Reservation6Query(status=status), scope=Scope.ALL)


class TestByKey:
    def test_the_files_copy_is_the_one_a_key_names(self, kea6):
        row = kea_store.reservation6_by_key("6~1~duid~" + HEX_A.lower(), scope=Scope.ALL)
        assert (row["source"], row["hostname"]) == ("config", "Alpha")

    def test_a_database_reservation(self, kea6):
        row = kea_store.reservation6_by_key("6~2~duid~" + HEX_B.lower(), scope=Scope.ALL)
        assert (row["source"], row["hostname"], row["classes"]) == ("database", "beta", "c1")

    @pytest.mark.parametrize("key", ["1~duid~" + HEX_A.lower(), "6~9~duid~" + HEX_A.lower(), "", "6~1~duid~ZZ", None])
    def test_an_ipv4_key_an_unknown_one_and_text_that_is_no_key_are_none(self, kea6, key):
        assert kea_store.reservation6_by_key(key, scope=Scope.ALL) is None

    def test_text_that_is_no_key_asks_kea_nothing(self, kea6):
        kea_store.reservation6_by_key("1~duid~00", scope=Scope.ALL)
        assert kea6.calls == []


class TestTheReservedFilterOfTheLeases:
    def test_reserved_clients_are_named_by_subnet_type_and_hex(self, kea6):
        assert kea_store.reserved6_clients(scope=Scope.of([1])) == frozenset(
            {(1, "duid", HEX_A), (1, "hw-address", "AABBCC000001")}
        )

    def test_a_lease_is_reserved_by_its_duid_or_its_hardware_address_in_its_own_subnet(self):
        reserved = frozenset({(1, "duid", HEX_A), (1, "hw-address", "AABBCC000001")})
        lease = {"subnet_id": 1, "duid_hex": HEX_A, "mac": ""}
        assert kea_store._lease6_is_reserved(lease, reserved)
        assert not kea_store._lease6_is_reserved({**lease, "subnet_id": 2}, reserved)
        assert kea_store._lease6_is_reserved({"subnet_id": 1, "duid_hex": "00", "mac": "aa:bb:cc:00:00:01"}, reserved)
        assert not kea_store._lease6_is_reserved({"subnet_id": 1, "duid_hex": "00", "mac": ""}, reserved)

    def test_the_door_filters_counts_and_cuts_after_the_engine(self, monkeypatch):
        rows = [
            {"subnet_id": 1, "duid_hex": HEX_A, "mac": "", "expires_soon": 1, "address": "a"},
            {"subnet_id": 1, "duid_hex": "FF", "mac": "", "expires_soon": 1, "address": "b"},
            {"subnet_id": 1, "duid_hex": HEX_A, "mac": "", "expires_soon": 0, "address": "c"},
        ]
        asked = []

        class Engine:
            @staticmethod
            def lease6_page(query, scope):
                asked.append(query)
                return model.LeasePage(list(rows), 3, 2)

        monkeypatch.setattr(kea_store, "_lease6_engine", lambda: Engine)
        query = model.Lease6Query(reserved=frozenset({(1, "duid", HEX_A)}), per_page=1, page=2)
        page = kea_store.lease6_page(query, scope=Scope.ALL)
        assert (page.total, page.expiring_soon, [r["address"] for r in page.rows]) == (2, 1, ["c"])
        assert (asked[0].per_page, asked[0].page, asked[0].reserved) == (None, 1, None)

    def test_without_the_filter_the_engines_answer_is_returned_as_it_is(self, monkeypatch):
        answer = model.LeasePage([], 0, 0)

        class Engine:
            @staticmethod
            def lease6_page(query, scope):
                return answer

        monkeypatch.setattr(kea_store, "_lease6_engine", lambda: Engine)
        assert kea_store.lease6_page(model.Lease6Query(), scope=Scope.ALL) is answer


class TestWhatTheReadSaysOfUniqueAddresses:
    def test_it_is_kea_dhcp6s_own_setting_and_true_unless_it_says_false(self, kea6):
        assert kea_store.reservations6(scope=Scope.ALL, whole=True).ip_unique is True
        kea6.dhcp6["ip-reservations-unique"] = False
        host6.drop6()
        assert kea_store.reservations6(scope=Scope.ALL, whole=True).ip_unique is False
        asked = len(kea6.sent("config-get"))
        assert kea_store.reservations6(scope=Scope.ALL).ip_unique is False
        assert len(kea6.sent("config-get")) == asked  # the reading the rows came with, not asked again


class TestTheReservationOfALease:
    RESERVED = frozenset({(1, "duid", "0003AA"), (2, "hw-address", "AABBCC000001")})

    @pytest.mark.parametrize(
        "lease, key",
        [
            ({"subnet_id": 1, "duid_hex": "0003aa", "mac": ""}, "6~1~duid~0003aa"),
            ({"subnet_id": 2, "duid_hex": "0003aa", "mac": ""}, None),
            ({"subnet_id": 2, "duid_hex": "0003ff", "mac": "aa:bb:cc:00:00:01"}, "6~2~hw-address~aabbcc000001"),
            ({"subnet_id": 1, "duid_hex": "0003ff", "mac": "aa:bb:cc:00:00:01"}, None),
            ({"subnet_id": 1, "duid_hex": None, "mac": None}, None),
        ],
    )
    def test_by_its_duid_then_its_hardware_address_in_its_own_subnet(self, lease, key):
        assert kea_store.lease6_reservation_key(lease, self.RESERVED) == key
        assert kea_store._lease6_is_reserved(lease, self.RESERVED) is (key is not None)


class TestTaken:
    def test_a_client_and_an_address_another_reservation_holds(self, kea6):
        rows = kea_store.reservations6(scope=Scope.ALL).rows
        assert host6.taken6(rows, 1, "duid", HEX_A, [], []) == (True, [])
        assert host6.taken6(rows, 2, "duid", HEX_A, ["2001:db8:2::b"], []) == (False, ["2001:db8:2::b"])
        assert host6.taken6(rows, 1, "duid", "00FF", [], ["2001:db8:a000::/56"]) == (False, ["2001:db8:a000::/56"])
        assert host6.taken6(rows, 2, "duid", "00FF", ["2001:db8:1::10"], []) == (False, [])

    def test_the_one_being_edited_is_left_out(self, kea6):
        rows = kea_store.reservations6(scope=Scope.ALL).rows
        key = "6~2~duid~" + HEX_B.lower()
        assert host6.taken6(rows, 2, "duid", HEX_B, ["2001:db8:2::b"], [], except_key=key) == (False, [])

    def test_no_address_is_taken_where_kea_allows_two_clients_at_one(self, kea6):
        rows = kea_store.reservations6(scope=Scope.ALL).rows
        assert host6.taken6(rows, 2, "duid", "00FF", ["2001:db8:2::b"], [], ip_unique=False) == (False, [])


class TestWritesToTheDatabase:
    def test_where_a_new_one_goes(self, kea6):
        assert host6_writes.new_goes_to6() == "database"
        kea6.database = None
        host6.drop6()
        assert host6_writes.new_goes_to6() == "config"

    def test_every_command_names_the_database_beside_its_arguments(self, kea6):
        new = {"subnet-id": 2, **host6_writes.reservation6("duid", "00FF", "new", ["2001:db8:2::c"], [])}
        assert host6_writes.kea_add6(new)["result"] == 0
        assert host6_writes.kea_get6(2, "duid", "00ff")["arguments"]["hostname"] == "new"
        assert host6_writes.kea_update6({**new, "hostname": "newer"})["result"] == 0
        assert host6_writes.kea_delete6(2, "duid", "00ff")["result"] == 0
        for command in ("reservation-add", "reservation-get", "reservation-update", "reservation-del"):
            (sent,) = kea6.sent(command)
            assert sent["operation-target"] == "database", command
            assert "operation-target" not in (sent.get("reservation") or {}), command

    def test_get_in_the_database_does_not_answer_the_files_copy(self, kea6):
        assert host6_writes.kea_get6(1, "hw-address", "aabbcc000001")["result"] == 3
        assert host6_writes.kea_get6(1, "duid", HEX_A)["arguments"]["hostname"] == "shadowed"

    def test_a_write_forgets_the_reading(self, kea6):
        kea_store.reservations6(scope=Scope.ALL)
        host6_writes.kea_delete6(2, "duid", HEX_B)
        assert host6._config_cache == {}
        assert "beta" not in [r["hostname"] for r in kea_store.reservations6(scope=Scope.ALL).rows]

    def test_a_new_reservation_as_kea_takes_one(self):
        assert host6_writes.reservation6("duid", "0003AB", "h", ["2001:db8::1"], ["2001:db8:a::/56"]) == {
            "duid": "00:03:ab",
            "ip-addresses": ["2001:db8::1"],
            "prefixes": ["2001:db8:a::/56"],
            "hostname": "h",
        }
        assert host6_writes.reservation6("hw-address", "AABBCC000001", "", [], []) == {
            "hw-address": "aa:bb:cc:00:00:01"
        }

    def test_an_edit_keeps_everything_the_form_does_not_change(self):
        raw = {
            "subnet-id": 2,
            "duid": DUID_B,
            "ip-addresses": ["2001:db8:2::b"],
            "hostname": "beta",
            "client-classes": ["c1"],
            "option-data": [{"name": "dns-servers", "data": "2001:db8::53"}],
            "user-context": {"k": 1},
        }
        out = host6_writes.edited6(raw, "", ["2001:db8:2::c", "2001:db8:2::d"], ["2001:db8:b::/56"])
        assert out == {
            "duid": DUID_B,
            "ip-addresses": ["2001:db8:2::c", "2001:db8:2::d"],
            "prefixes": ["2001:db8:b::/56"],
            "client-classes": ["c1"],
            "option-data": [{"name": "dns-servers", "data": "2001:db8::53"}],
            "user-context": {"k": 1},
        }
        assert raw["hostname"] == "beta"

    def test_an_edit_leaves_the_prefixes_of_a_reservation_with_excluded_prefixes(self):
        raw = {"duid": DUID_B, "prefixes": ["2001:db8:a000::/56"], "excluded-prefixes": ["2001:db8:a000:ff::/64"]}
        out = host6_writes.edited6(raw, "h", [], [])
        assert out["prefixes"] == ["2001:db8:a000::/56"] and out["excluded-prefixes"] == ["2001:db8:a000:ff::/64"]


class TestTheConfigurationFileEdits:
    def _cfg(self):
        return {"Dhcp6": _dhcp6()}

    def test_add_to_a_subnet_a_shared_networks_subnet_and_the_global_list(self):
        new = {"duid": "00:ff", "ip-addresses": ["2001:db8:2::1"], "subnet-id": 2}
        cfg, code = kea_config_edit.add_reservations6(
            self._cfg(), [(2, new), (3, {"duid": "00:fe"}), (0, {"hw-address": "aa:bb:cc:00:00:09"})]
        )
        assert code == "ok"
        assert cfg["Dhcp6"]["subnet6"][1]["reservations"] == [{"duid": "00:ff", "ip-addresses": ["2001:db8:2::1"]}]
        assert cfg["Dhcp6"]["shared-networks"][0]["subnet6"][0]["reservations"][-1] == {"duid": "00:fe"}
        assert cfg["Dhcp6"]["reservations"][-1] == {"hw-address": "aa:bb:cc:00:00:09"}

    @pytest.mark.parametrize(
        "subnet, reservation, code",
        [
            (9, {"duid": "00:ff"}, "nosubnet"),
            (1, {"hostname": "x"}, "invalid"),
            (1, {"duid": DUID_A.upper()}, "exists"),
            (1, {"duid": "00:ff", "ip-addresses": ["2001:0db8:0001::0010"]}, "exists"),
            (1, {"duid": "00:ff", "prefixes": ["2001:db8:a000::/56"]}, "exists"),
            (2, {"duid": DUID_A, "ip-addresses": ["2001:db8:1::10"]}, "ok"),
        ],
    )
    def test_add_codes(self, subnet, reservation, code):
        before = self._cfg()
        cfg, got = kea_config_edit.add_reservations6(before, [(subnet, reservation)])
        assert got == code
        if code != "ok":
            assert cfg == before == self._cfg()

    def test_a_refused_item_adds_no_part_of_the_list(self):
        cfg, code = kea_config_edit.add_reservations6(self._cfg(), [(2, {"duid": "00:ff"}), (9, {"duid": "00:fe"})])
        assert code == "nosubnet"
        # the caller applies nothing unless the code is ok: the change set never adds a part of what was asked

    def test_two_clients_may_share_an_address_where_kea_allows_it(self):
        cfg = self._cfg()
        cfg["Dhcp6"]["ip-reservations-unique"] = False
        _cfg, code = kea_config_edit.add_reservations6(
            cfg, [(1, {"duid": "00:ff", "ip-addresses": ["2001:db8:1::10"]})]
        )
        assert code == "ok"
        _cfg, code = kea_config_edit.add_reservations6(cfg, [(1, {"duid": DUID_A})])
        assert code == "exists"

    def test_replace(self):
        new = {"duid": DUID_A, "ip-addresses": ["2001:db8:1::11"], "hostname": "Alpha2"}
        cfg, code = kea_config_edit.replace_reservation6(self._cfg(), 1, "duid", HEX_A, new)
        assert code == "ok" and cfg["Dhcp6"]["subnet6"][0]["reservations"][0] == new
        assert cfg["Dhcp6"]["subnet6"][0]["reservations"][1]["hostname"] == "by-mac"
        same = copy.deepcopy(self._cfg()["Dhcp6"]["subnet6"][0]["reservations"][0])
        assert kea_config_edit.replace_reservation6(self._cfg(), 1, "duid", HEX_A, same)[1] == "nochange"
        assert kea_config_edit.replace_reservation6(self._cfg(), 2, "duid", HEX_A, new)[1] == "notfound"
        assert kea_config_edit.replace_reservation6(self._cfg(), 1, "hw-address", HEX_A, new)[1] == "notfound"
        taken = {"duid": DUID_A, "prefixes": ["2001:db8:a000::/56"]}
        assert kea_config_edit.replace_reservation6(self._cfg(), 1, "duid", HEX_A, taken)[1] == "exists"

    def test_delete(self):
        cfg, code = kea_config_edit.delete_reservations6(
            self._cfg(), [(1, "duid", HEX_A), (3, "duid", HEX_B), (2, "duid", HEX_A)]
        )
        assert code == "ok"
        assert [r["hostname"] for r in cfg["Dhcp6"]["subnet6"][0]["reservations"]] == ["by-mac"]
        assert cfg["Dhcp6"]["shared-networks"][0]["subnet6"][0]["reservations"] == []
        assert kea_config_edit.delete_reservations6(self._cfg(), [(2, "duid", HEX_A)])[1] == "notfound"

    def test_a_configuration_with_no_dhcp6_section_is_left_alone(self):
        assert kea_config_edit.add_reservations6({"Dhcp4": {}}, [(0, {"duid": "00:ff"})])[1] == "nosubnet"
        assert kea_config_edit.delete_reservations6({"Dhcp4": {}}, [(0, "duid", "00FF")])[1] == "notfound"


class TestWritesToTheConfigurationFile:
    @pytest.fixture
    def change_set(self, monkeypatch):
        """`kea_changeset.apply_change` run on one configuration in memory: the mutation is real, the transport is not."""
        from jen.services import kea_changeset

        state = {"cfg": {"Dhcp6": _dhcp6()}, "calls": []}

        class Result:
            def __init__(self, status, code):
                self.status, self.last_code, self.lines = status, code, [f"code {code}"]

        def apply_change(service, mutate, summary, code_messages=None):
            state["calls"].append((service, summary, code_messages))
            cfg, code = mutate(state["cfg"])
            if code == "ok":
                state["cfg"] = cfg
            return Result("ok" if code == "ok" else "noop", code)

        monkeypatch.setattr(kea_changeset, "apply_change", apply_change)
        return state

    def test_one_change_set_for_every_row_of_an_import(self, change_set):
        applied, _lines, code = host6_writes.config_add6(
            [(2, {"duid": "00:ff"}), (2, {"duid": "00:fe"}), (1, {"duid": "00:fd"})], "import 3"
        )
        assert (applied, code) == (True, "ok") and len(change_set["calls"]) == 1
        assert change_set["calls"][0] == ("dhcp6", "import 3", host6_writes.CONFIG_CODES)
        assert len(change_set["cfg"]["Dhcp6"]["subnet6"][1]["reservations"]) == 2

    def test_replace_and_delete_take_the_row(self, change_set):
        row = host6.rows_of_config6(change_set["cfg"]["Dhcp6"])[1]
        new = host6_writes.edited6(row["raw"], "Alpha2", ["2001:db8:1::12"], [])
        assert host6_writes.config_replace6(row, new, "edit")[0] is True
        assert change_set["cfg"]["Dhcp6"]["subnet6"][0]["reservations"][0]["hostname"] == "Alpha2"
        gone = {**row, "subnet_id": 2}
        applied, _lines, code, found = host6_writes.config_delete6([row, gone], "delete 2")
        assert (applied, code) == (True, "ok") and found == [row]
        assert len(change_set["calls"]) == 2

    def test_a_delete_that_found_none_deleted_none(self, change_set):
        row = {**host6.rows_of_config6(change_set["cfg"]["Dhcp6"])[1], "subnet_id": 2}
        applied, _lines, code, found = host6_writes.config_delete6([row], "delete")
        assert (applied, code, found) == (False, "notfound", [])

    def test_the_notice_says_whether_the_file_can_be_written(self, monkeypatch):
        from jen.services import kea_changeset

        monkeypatch.setattr(
            kea_changeset, "first_write_target", lambda service="dhcp4": {"id": 1} if service == "dhcp6" else None
        )
        assert host6_writes.notice_for_config6() == host6_writes.RESTARTS_KEA6
        monkeypatch.setattr(kea_changeset, "first_write_target", lambda service="dhcp4": None)
        assert host6_writes.notice_for_config6() == host6_writes.NO_FILE_WRITE6


class TestOnlyTheseModulesSendAReservationCommandToDhcp6:
    def test_no_reservation_command_is_sent_to_dhcp6_outside_the_two_modules(self):
        """A whole-tree source test: `reservation-` commands for dhcp6 are sent by `host6.py` (the page read, `reservation-get-page` only) and
        `host6_writes.py` only; `kea6.py` no longer sends one, and never `operation-target: memory` anywhere. (Q278, BZ8) Read from the syntax
        (`tests/_reservation_senders.py`): `service="dhcp6"` as a keyword, a command named by keyword and `reservation-get-page` /
        `reservation-get-all` are caught as the positional spelling is; a module that sends one on purpose is named there with the reason."""
        import pathlib
        import re

        from tests import _reservation_senders as senders

        root = pathlib.Path(__file__).resolve().parent.parent
        offenders = []
        for path in list((root / "jen").rglob("*.py")) + list((root / "plugins").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            if re.search(r"""operation-target["']\s*:\s*["']memory""", text):
                offenders.append((path.relative_to(root).as_posix(), "memory"))
        offenders += senders.second_senders()
        assert offenders == []

    def test_the_guard_catches_the_spellings_that_slipped_past_it(self):
        """The guard is itself tested: each spelling of a second sender is found in a module that is not allowed to send one."""
        import ast

        from tests import _reservation_senders as senders

        for source in (
            'kea_command("reservation-get-page", service="dhcp6", arguments={})',
            'kea_command(command="reservation-get", service="dhcp6")',
            'kea_command("reservation-get-all", "dhcp6", {})',
            'kea6_command("reservation-get", {})',
            'kea_command("reservation-get", "dhcp6", {})',
        ):
            assert senders.sends_to_dhcp6(ast.parse(source)), source
        for source in (
            'kea_command("reservation-get", "dhcp4", {})',
            'kea_command("reservation-get-page", arguments={})',
            'kea_command("config-get", service="dhcp6")',
        ):
            assert not senders.sends_to_dhcp6(ast.parse(source)), source
        assert senders.named_commands(ast.parse('command = "reservation-get-page"'))
        assert not senders.named_commands(ast.parse('"""the reply of `reservation-get-page`"""'))


class TestAnIdentifierIsWholeBytes:
    """Kea shifts an identifier with an odd number of hex digits (lane K's measurement: `abc` is stored as `0abc`), so the reservation Jen asked for is
    not the one Kea keeps. Jen refuses it before anything is sent: every IPv6 form and the import read an identifier through this one function."""

    @pytest.mark.parametrize("text", ["abc", "0:1:2", "00010203040", "a"])
    def test_an_odd_number_of_hex_digits_is_refused(self, text):
        from jen.services.kea_store import model

        with pytest.raises(ValueError):
            model.normalize_identifier(text)

    def test_whole_bytes_are_kept_as_written(self):
        from jen.services.kea_store import model

        assert model.normalize_identifier("00:01:AB-cd ef") == "0001abcdef"

"""
tests/test_q268_set.py
──────────────────────
Q268: reading Kea's reservations (`jen/services/kea_store/host_set.py`), with no database.

  TestRow                          `row_of`: every identifier type, an address of none, an IPv6 address (no row), options, classes
  TestRowsOfConfig                 `rows_of_config`: global, top-level subnets, subnets in a shared network; a `subnet-id` inside a file reservation
  TestRowsOfKea                    `rows_of_kea`: a hosts database's reservations as Kea gives them
  TestRowsOfTable                  `rows_of_table`: the `hosts` table read whole, through a stand-in of the door's two statements
  TestIdentifierSpellings          `tests/vectors/reservation_identifiers.json`: the two copies of the reading hold it
  TestConfigPart                   `config_part`: asked once within the ten seconds, a Kea that is silent is remembered too, no secret is kept
  TestDatabaseRowsFromKea          `reservation-get-page`: pages, the end, the refusals, the one limit and the one target
  TestRead                         `read`: where the database rows come from, `shadowed`, `by_key`

The Kea of these tests is `Kea` below: a stand-in that answers `config-get` and `reservation-get-page` from lists the test gives it and counts
every command it was sent. `py -m pytest --noconftest tests/test_q268_set.py -q` runs it anywhere.
"""

import json
import pathlib
import types

import pytest

from jen.services import kea as kea_svc
from jen.services import kea_config_edit
from jen.services.kea_store import host_set
from jen.services.kea_store.model import MAX_IDENTIFIER_BYTES, StoreUnavailable

VECTORS = pathlib.Path(__file__).parent / "vectors" / "reservation_identifiers.json"
SERVER = {"id": 7, "name": "kea-one"}

HW1 = {"hw-address": "aa:bb:cc:dd:ee:01", "ip-address": "10.0.0.5", "hostname": "alpha"}


def dhcp4_of(global_reservations=None, subnets=None, shared=None, **extra):
    """A `Dhcp4` section. `subnets`: `{subnet id: [reservations]}`; `shared`: the same for the subnets of one shared network."""
    out = {**extra}
    if global_reservations is not None:
        out["reservations"] = global_reservations
    out["subnet4"] = [
        {"id": sid, "subnet": f"10.{sid}.0.0/24", "reservations": found} for sid, found in (subnets or {}).items()
    ]
    if shared:
        out["shared-networks"] = [
            {
                "name": "floor",
                "subnet4": [
                    {"id": sid, "subnet": f"10.{sid}.0.0/24", "reservations": found} for sid, found in shared.items()
                ],
            }
        ]
    return out


class Kea:
    """STAND-IN: a Kea that answers `config-get` with `dhcp4` and `reservation-get-page` as kea-dhcp4 3.0.5 was measured to (lane K of Q268, on
    a real daemon): whatever `operation-target` is named, the configuration file's reservations (`file_hosts`, source 0) come first and the hosts
    database's (`hosts`, source 1) after them, in pages of `page` rows, and EVERY page that holds a reservation carries `next` with the source it
    came from; the read ends on result 3. `.calls` is every `(command, arguments)` it was sent; `.fail[command] = reply` makes one command answer
    that reply."""

    def __init__(self, dhcp4=None, hosts=(), page=1000, file_hosts=()):
        self.dhcp4 = dhcp4 if dhcp4 is not None else {}
        self.hosts = list(hosts)
        self.file_hosts = list(file_hosts)
        self.page = page
        self.calls = []
        self.fail = {}

    def count(self, command):
        return sum(1 for name, _ in self.calls if name == command)

    def __call__(self, command, service="dhcp4", arguments=None, server=None, timeout=10):
        self.calls.append((command, dict(arguments) if arguments else None))
        if command in self.fail:
            reply = self.fail[command]
            return reply(arguments) if callable(reply) else reply
        if command == "config-get":
            return {"result": 0, "arguments": {"Dhcp4": self.dhcp4}}
        if command == "reservation-get-page":
            start = int(arguments.get("from", 0)) if arguments else 0
            source = int(arguments.get("source-index", 0)) if arguments else 0
            for index in (0, 1):
                if index < source:
                    continue
                rows = self.file_hosts if index == 0 else self.hosts
                found = rows[start : start + self.page] if index == source else rows[: self.page]
                if found:
                    first = start if index == source else 0
                    out = {
                        "hosts": found,
                        "count": len(found),
                        "next": {"from": first + len(found), "source-index": index},
                    }
                    return {"result": 0, "text": f"{len(found)} IPv4 host(s) found.", "arguments": out}
            return {"result": 3, "text": "0 IPv4 host(s) found.", "arguments": {"hosts": [], "count": 0}}
        return {"result": 2, "text": f"'{command}' command not supported."}


@pytest.fixture
def kea(monkeypatch):
    found = Kea()
    monkeypatch.setattr(kea_svc, "kea_command", found)
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: SERVER)
    host_set.drop()
    yield found
    host_set.drop()


@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(host_set, "time", types.SimpleNamespace(monotonic=lambda: now[0]))
    return now


class TestRow:
    @pytest.mark.parametrize(
        "name, id_type", [("hw-address", 0), ("duid", 1), ("circuit-id", 2), ("client-id", 3), ("flex-id", 4)]
    )
    def test_every_identifier_type_is_its_number_and_its_key(self, name, id_type):
        row = host_set.row_of({name: "01:02:ab", "ip-address": "10.0.0.7"}, 4, "config")
        assert row["id_type"] == id_type
        assert row["mac_hex"] == "0102AB"
        assert row["key"] == f"4~{name}~0102ab"
        assert row["subnet_id"] == 4
        assert row["source"] == "config" and row["host_id"] is None and row["shadowed"] is False

    def test_the_address_is_dotted_and_a_number(self):
        row = host_set.row_of(HW1, 1, "config")
        assert row["ip"] == "10.0.0.5" and row["ipv4_address"] == 167772165
        assert row["hostname"] == "alpha" and row["mac_hex"] == "AABBCCDDEE01"
        assert row["raw"] is HW1

    @pytest.mark.parametrize("given", [{}, {"ip-address": ""}, {"ip-address": None}])
    def test_a_reservation_with_no_address_is_the_zero_address(self, given):
        row = host_set.row_of({"hw-address": "aa:bb", **given}, 1, "config")
        assert (row["ip"], row["ipv4_address"]) == ("0.0.0.0", 0)

    def test_an_ipv6_address_is_no_row(self):
        assert host_set.row_of({"hw-address": "aa:bb", "ip-address": "2001:db8::1"}, 1, "config") is None
        assert host_set.row_of({"hw-address": "aa:bb", "ip-address": "not an address"}, 1, "config") is None

    @pytest.mark.parametrize("raw", [None, "text", 5, [], {}, {"hostname": "no identifier"}, {"unknown-id": "aa"}])
    def test_what_has_no_identifier_type_is_no_row(self, raw):
        assert host_set.row_of(raw, 1, "config") is None

    @pytest.mark.parametrize(
        "bad", ["zz", "", "'", "''", "1::2", None, 12]
    )  # (Q270) "abc" is `0ABC` to the daemon: see test_q270_r
    def test_an_identifier_jen_cannot_read_is_a_row_with_no_key(self, bad):
        row = host_set.row_of({"hw-address": bad, "ip-address": "10.0.0.8"}, 1, "config")
        assert row is not None and row["mac_hex"] == "" and row["key"] is None

    def test_a_subnet_id_that_is_not_a_number_is_no_row(self):
        assert host_set.row_of({"hw-address": "aa:bb", "subnet-id": "x"}, 1, "config") is None
        assert host_set.row_of({"hw-address": "aa:bb"}, None, "database") is None

    def test_the_reservations_own_subnet_id_wins_over_the_one_given(self):
        assert host_set.row_of({"hw-address": "aa:bb", "subnet-id": 9}, 1, "database")["subnet_id"] == 9

    def test_a_key_too_long_for_a_key_is_a_row_with_no_key(self):
        longest = host_set.row_of({"hw-address": "aa" * MAX_IDENTIFIER_BYTES}, 1, "config")
        assert (
            longest is not None and longest["key"] is not None and len(longest["mac_hex"]) == 2 * MAX_IDENTIFIER_BYTES
        )
        row = host_set.row_of({"hw-address": "aa" * (MAX_IDENTIFIER_BYTES + 1)}, 1, "config")
        assert row is not None and row["key"] is None and len(row["mac_hex"]) == 2 * (MAX_IDENTIFIER_BYTES + 1)

    def test_options_csv_and_hex_and_the_dns_override(self):
        raw = {
            **HW1,
            "option-data": [
                {"name": "domain-name-servers", "data": "10.0.0.2, 10.0.0.3"},
                {"code": 43, "csv-format": False, "data": "01:02:ff"},
                {"code": 66, "data": "tftp.example"},
                "not an option",
            ],
        }
        row = host_set.row_of(raw, 1, "config")
        assert row["options"] == [
            {"code": 6, "formatted_value": "10.0.0.2, 10.0.0.3", "value_hex": None},
            {"code": 43, "formatted_value": None, "value_hex": "0102FF"},
            {"code": 66, "formatted_value": "tftp.example", "value_hex": None},
        ]
        assert row["dns_override"] == "10.0.0.2, 10.0.0.3"

    def test_the_dns_option_by_its_code(self):
        row = host_set.row_of({**HW1, "option-data": [{"code": 6, "data": "10.0.0.9"}]}, 1, "config")
        assert row["dns_override"] == "10.0.0.9"

    def test_no_dns_option_is_the_empty_string(self):
        assert host_set.row_of(HW1, 1, "config")["dns_override"] == ""
        assert host_set.row_of({**HW1, "option-data": [{"code": 66, "data": "x"}]}, 1, "config")["dns_override"] == ""

    def test_classes_are_comma_separated(self):
        assert host_set.row_of({**HW1, "client-classes": ["a", "b"]}, 1, "config")["classes"] == "a,b"
        assert host_set.row_of({**HW1, "client-classes": "a"}, 1, "config")["classes"] == ""
        assert host_set.row_of(HW1, 1, "config")["classes"] == ""

    def test_a_missing_hostname_is_the_empty_string(self):
        assert host_set.row_of({"hw-address": "aa:bb"}, 1, "config")["hostname"] == ""


class TestRowsOfConfig:
    def test_global_then_each_subnet_then_the_shared_networks(self):
        dhcp4 = dhcp4_of(
            global_reservations=[{"hw-address": "aa:aa", "ip-address": "10.9.0.1"}],
            subnets={
                1: [{"hw-address": "aa:01"}, {"duid": "01:02", "hostname": "d"}],
                2: [],
                3: [{"client-id": "01:aa"}],
            },
            shared={4: [{"hw-address": "aa:04", "ip-address": "10.4.0.4"}]},
        )
        rows = host_set.rows_of_config(dhcp4)
        assert [(row["subnet_id"], row["mac_hex"], row["id_type"]) for row in rows] == [
            (0, "AAAA", 0),
            (1, "AA01", 0),
            (1, "0102", 1),
            (3, "01AA", 3),
            (4, "AA04", 0),
        ]
        assert {row["source"] for row in rows} == {"config"}

    def test_a_subnet_id_inside_a_file_reservation_is_ignored(self):
        rows = host_set.rows_of_config(dhcp4_of(subnets={5: [{"hw-address": "aa:01", "subnet-id": 99}]}))
        assert [row["subnet_id"] for row in rows] == [5]
        assert rows[0]["key"] == "5~hw-address~aa01"
        assert "subnet-id" not in rows[0]["raw"]

    def test_the_global_ones_with_a_subnet_id_are_subnet_zero(self):
        rows = host_set.rows_of_config(dhcp4_of(global_reservations=[{"hw-address": "aa:01", "subnet-id": 3}]))
        assert [row["subnet_id"] for row in rows] == [0]

    @pytest.mark.parametrize("given", [None, {}, [], "text", {"subnet4": "no"}, {"reservations": "no"}])
    def test_what_is_not_a_configuration_holds_no_reservation(self, given):
        assert host_set.rows_of_config(given) == []

    def test_a_subnet_without_a_whole_number_id_is_skipped(self):
        dhcp4 = {
            "subnet4": [
                {"id": "x", "reservations": [{"hw-address": "aa:01"}]},
                {"reservations": [{"hw-address": "aa:02"}]},
            ]
        }
        assert host_set.rows_of_config(dhcp4) == []

    def test_an_entry_that_is_not_a_reservation_is_skipped_and_the_rest_are_kept(self):
        rows = host_set.rows_of_config(dhcp4_of(subnets={1: ["no", {"hostname": "x"}, {"hw-address": "aa:01"}]}))
        assert [row["mac_hex"] for row in rows] == ["AA01"]

    def test_the_input_is_not_changed(self):
        dhcp4 = dhcp4_of(subnets={1: [{"hw-address": "aa:01", "subnet-id": 9}]})
        before = json.dumps(dhcp4, sort_keys=True)
        host_set.rows_of_config(dhcp4)
        assert json.dumps(dhcp4, sort_keys=True) == before


class TestRowsOfKea:
    def test_the_rows_of_a_hosts_database(self):
        rows = host_set.rows_of_kea(
            [
                {"subnet-id": 1, "hw-address": "aa:01", "ip-address": "10.1.0.1"},
                {"subnet-id": 0, "client-id": "01:02"},
            ]
        )
        assert [(row["subnet_id"], row["mac_hex"], row["source"]) for row in rows] == [
            (1, "AA01", "database"),
            (0, "0102", "database"),
        ]

    def test_a_row_with_no_subnet_id_or_no_identifier_is_dropped_and_the_rest_are_kept(self):
        rows = host_set.rows_of_kea(
            [{"hw-address": "aa:01"}, "no", {"subnet-id": 1}, {"subnet-id": 2, "hw-address": "aa:02"}]
        )
        assert [row["subnet_id"] for row in rows] == [2]

    def test_none_is_none(self):
        assert host_set.rows_of_kea([]) == []


class FakeTable:
    """STAND-IN: the two statements `rows_of_table` runs, answering from lists."""

    def __init__(self, hosts, options):
        self._hosts, self._options, self._answer = hosts, options, []

    def hosts_whole(self):
        self._answer = list(self._hosts)

    def host_options_whole(self):
        self._answer = list(self._options)

    def fetchall(self):
        found, self._answer = self._answer, []
        return found


def _host(host_id, ip, mac_hex, id_type, subnet_id, hostname="", classes=""):
    import ipaddress

    return {
        "host_id": host_id,
        "ip": ip,
        "ipv4_address": int(ipaddress.IPv4Address(ip)) if ip else None,
        "hostname": hostname,
        "mac_hex": mac_hex,
        "id_type": id_type,
        "subnet_id": subnet_id,
        "classes": classes,
    }


class TestRowsOfTable:
    def test_a_row_of_the_table(self):
        table = FakeTable(
            [
                _host(11, "10.1.0.5", "AABBCCDDEE01", 0, 1, "alpha", "a,b"),
                _host(12, "0.0.0.0", "00010203", 1, None, None, None),
                _host(13, "10.0.0.9", "AA", 3, 0),
            ],
            [
                {"host_id": 11, "code": 6, "formatted_value": "10.1.0.2", "value_hex": None},
                {"host_id": 11, "code": 66, "formatted_value": "tftp", "value_hex": None},
                {"host_id": 99, "code": 6, "formatted_value": "10.9.9.9", "value_hex": None},
            ],
        )
        one, six, glob = host_set.rows_of_table(table)
        assert one["host_id"] == 11 and one["source"] == "database" and one["raw"] is None
        assert one["key"] == "1~hw-address~aabbccddee01"
        assert one["dns_override"] == "10.1.0.2" and one["classes"] == "a,b"
        assert [o["code"] for o in one["options"]] == [6, 66]
        assert six["subnet_id"] is None and six["key"] is None, "an IPv6-only row has no IPv4 key"
        assert six["classes"] is None and six["dns_override"] == "" and six["options"] == []
        assert glob["key"] == "0~client-id~aa"

    def test_a_row_with_no_identifier_has_no_key(self):
        row = host_set.rows_of_table(FakeTable([_host(1, "10.0.0.1", "", 0, 1)], []))[0]
        assert row["key"] is None


class TestIdentifierSpellings:
    CASES = json.loads(VECTORS.read_text(encoding="utf-8"))["cases"]

    def test_the_vector_has_enough_spellings(self):
        assert len(self.CASES) >= 20
        assert any(case["hex"] is None for case in self.CASES) and any(case["hex"] for case in self.CASES)

    def test_both_copies_of_the_reading_give_what_the_vector_says(self):
        wrong = []
        for case in self.CASES:
            for name, read in (
                ("host_set._hex_of", host_set._hex_of),
                ("kea_config_edit.reservation_identifier_hex", kea_config_edit.reservation_identifier_hex),
            ):
                got = read(case["spelling"])
                if got != case["hex"]:
                    wrong.append((name, case["spelling"], got, case["hex"]))
        assert not wrong


class TestConfigPart:
    def test_asked_once_within_the_ttl(self, kea, clock):
        kea.dhcp4 = dhcp4_of(subnets={1: [HW1]})
        first = host_set.config_part()
        clock[0] += host_set.CONFIG_TTL - 1
        second = host_set.config_part()
        assert kea.count("config-get") == 1
        assert first is second and len(first.rows) == 1 and first.has_database is False

    def test_asked_again_after_the_ttl(self, kea, clock):
        host_set.config_part()
        clock[0] += host_set.CONFIG_TTL + 1
        host_set.config_part()
        assert kea.count("config-get") == 2

    def test_asked_again_after_drop(self, kea, clock):
        host_set.config_part()
        host_set.drop()
        host_set.config_part()
        assert kea.count("config-get") == 2

    def test_asked_now_with_fresh(self, kea, clock):
        host_set.config_part()
        host_set.config_part(fresh=True)
        assert kea.count("config-get") == 2

    def test_config_get_is_sent_to_dhcp4_with_the_server(self, monkeypatch):
        seen = []

        def ask(command, service="dhcp4", arguments=None, server=None, timeout=10):
            seen.append((command, service, server))
            return {"result": 0, "arguments": {"Dhcp4": {}}}

        monkeypatch.setattr(kea_svc, "kea_command", ask)
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: SERVER)
        host_set.drop()
        host_set.config_part()
        host_set.drop()
        assert seen == [("config-get", "dhcp4", SERVER)]

    def test_a_kea_that_does_not_answer_is_remembered_for_the_ttl_as_well(self, kea, clock):
        kea.fail["config-get"] = {"result": 1, "text": "Cannot connect", "transport": "connect"}
        for _ in range(2):
            with pytest.raises(StoreUnavailable) as caught:
                host_set.config_part()
            assert caught.value.sentence == host_set.NO_ANSWER.format(server="kea-one", text="Cannot connect")
        assert kea.count("config-get") == 1
        clock[0] += host_set.CONFIG_TTL + 1
        kea.fail.clear()
        assert host_set.config_part().rows == ()
        assert kea.count("config-get") == 2

    def test_fresh_asks_a_silent_kea_again(self, kea, clock):
        kea.fail["config-get"] = {"result": 1, "text": "x", "transport": "timeout"}
        with pytest.raises(StoreUnavailable):
            host_set.config_part()
        kea.fail.clear()
        assert host_set.config_part(fresh=True).rows == ()

    def test_no_server_is_a_sentence(self, kea, monkeypatch):
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: None)
        with pytest.raises(StoreUnavailable) as caught:
            host_set.config_part()
        assert caught.value.sentence == host_set.NO_SERVER

    @pytest.mark.parametrize(
        "reply",
        [
            {"result": 0, "arguments": {}},
            {"result": 0},
            {"result": 0, "arguments": {"Dhcp4": "text"}},
            {"result": 1, "text": "nope secret detail", "arguments": {"Dhcp4": {}}},
        ],
    )
    def test_a_reply_with_no_dhcp4_is_a_sentence_and_not_an_empty_list(self, kea, reply):
        kea.fail["config-get"] = reply
        with pytest.raises(StoreUnavailable) as caught:
            host_set.config_part()
        assert caught.value.sentence == host_set.NO_CONFIG.format(server="kea-one")
        assert "secret detail" not in caught.value.sentence

    def test_nothing_of_the_reply_but_rows_and_the_flag_is_kept(self, kea):
        kea.dhcp4 = dhcp4_of(
            subnets={1: [HW1]},
            **{
                "hosts-database": {"type": "mysql", "host": "db.example", "user": "kea", "password": "SECRET-PW-1"},
                "hosts-databases": [{"type": "postgresql", "password": "SECRET-PW-2"}],
                "lease-database": {"type": "mysql", "password": "SECRET-PW-3"},
            },
        )
        part = host_set.config_part()
        assert part.has_database is True and len(part.rows) == 1
        held = repr(part) + repr(host_set._config_cache)
        for secret in ("SECRET-PW-1", "SECRET-PW-2", "SECRET-PW-3", "db.example"):
            assert secret not in held
        # Q269: a third field, one boolean (Kea's own ip-reservations-unique); still nothing of a database's description
        assert set(type(part).__dataclass_fields__) == {"rows", "has_database", "ip_unique"}

    @pytest.mark.parametrize(
        "extra, named",
        [
            ({}, False),
            ({"hosts-database": {"type": "mysql"}}, True),
            ({"hosts-databases": [{"type": "mysql"}]}, True),
            ({"hosts-databases": []}, False),
            ({"lease-database": {"type": "mysql"}}, False),
        ],
    )
    def test_the_flag_is_whether_kea_names_a_hosts_database(self, kea, extra, named):
        kea.dhcp4 = {**extra}
        assert host_set.config_part().has_database is named


def _db_host(subnet, mac, ip="10.1.0.1"):
    return {"subnet-id": subnet, "hw-address": mac, "ip-address": ip}


class TestDatabaseRowsFromKea:
    def test_pages_are_followed_by_next_and_end_on_result_3(self, kea):
        kea.hosts = [_db_host(1, f"aa:bb:cc:00:00:{i:02x}") for i in range(5)]
        kea.page = 2
        rows = host_set.database_rows_from_kea()
        assert [row["mac_hex"] for row in rows] == [f"AABBCC0000{i:02X}" for i in range(5)]
        assert [call[1].get("from") for call in kea.calls] == [None, 2, 4, 5]
        assert [call[1].get("source-index") for call in kea.calls] == [None, 1, 1, 1]

    def test_the_pages_of_the_configuration_file_are_left_out(self, kea):
        """What a real kea-dhcp4 3.0.5 does (lane K): asked for `database`, it answers the file's reservations first (source 0). Read as database
        rows they put every file reservation on the list twice. Only a page of source 1 and up is a hosts database's."""
        kea.file_hosts = [_db_host(1, "ff:01", "10.1.0.8"), _db_host(1, "ff:02", "10.1.0.9")]
        kea.hosts = [_db_host(1, "aa:01"), _db_host(1, "aa:02"), _db_host(1, "aa:03")]
        kea.page = 2
        rows = host_set.database_rows_from_kea()
        assert [row["mac_hex"] for row in rows] == ["AA01", "AA02", "AA03"]
        assert all(row["source"] == "database" for row in rows)

    def test_a_page_that_does_not_say_its_source_is_refused(self, kea):
        """Every page of a real Kea that holds a reservation says which source it came from. One that does not cannot be told from the file's."""
        for following in (
            None,
            {},
            {"from": 2},
            {"from": 2, "source-index": "1"},
            {"from": 2, "source-index": True},
            {"source-index": 1},
        ):
            arguments = {"hosts": [_db_host(1, "aa:01")]}
            if following is not None:
                arguments["next"] = following
            kea.fail["reservation-get-page"] = {"result": 0, "arguments": arguments}
            with pytest.raises(StoreUnavailable) as caught:
                host_set.database_rows_from_kea()
            assert caught.value.sentence == host_set.NOT_READABLE.format(
                server="kea-one", command="reservation-get-page"
            )

    def test_result_3_on_the_first_page_is_no_reservation(self, kea):
        assert host_set.database_rows_from_kea() == []

    def test_every_call_sends_the_target_and_the_one_limit(self, kea):
        kea.hosts = [_db_host(1, f"aa:{i:02x}") for i in range(3)]
        kea.page = 1
        host_set.database_rows_from_kea()
        assert len(kea.calls) == 4
        for command, arguments in kea.calls:
            assert command == "reservation-get-page"
            # (Q270, outside review finding 3) Kea reads no `operation-target` for a page (FACTS.md K4): only the one limit is sent
            assert "operation-target" not in arguments and arguments["limit"] == host_set.HOST_PAGE_LIMIT == 1000

    def test_result_2_names_the_hook(self, kea):
        kea.fail["reservation-get-page"] = {"result": 2, "text": "'reservation-get-page' command not supported."}
        with pytest.raises(StoreUnavailable) as caught:
            host_set.database_rows_from_kea()
        assert caught.value.sentence == host_set.NO_HOOK.format(server="kea-one")
        assert "libdhcp_host_cmds.so" in caught.value.sentence

    def test_a_transport_reply_is_no_answer(self, kea):
        kea.fail["reservation-get-page"] = {"result": 1, "text": "timed out", "transport": "timeout"}
        with pytest.raises(StoreUnavailable) as caught:
            host_set.database_rows_from_kea()
        assert caught.value.sentence == host_set.NO_ANSWER.format(server="kea-one", text="timed out")

    def test_a_refusal_keeps_keas_text_in_the_log_only(self, kea, caplog):
        kea.fail["reservation-get-page"] = {"result": 1, "text": "internal detail 10.9.9.9"}
        with pytest.raises(StoreUnavailable) as caught:
            host_set.database_rows_from_kea()
        assert caught.value.sentence == host_set.REFUSED.format(server="kea-one", command="reservation-get-page")
        assert "internal detail" not in caught.value.sentence and "internal detail" in caplog.text

    @pytest.mark.parametrize(
        "reply",
        [
            {"result": 0},
            {"result": 0, "arguments": {"count": 1}},
            {"result": 0, "arguments": {"hosts": "many"}},
            {"result": 0, "arguments": []},
        ],
    )
    def test_a_reply_with_no_list_of_hosts_is_a_sentence(self, kea, reply):
        kea.fail["reservation-get-page"] = reply
        with pytest.raises(StoreUnavailable) as caught:
            host_set.database_rows_from_kea()
        assert caught.value.sentence == host_set.NOT_READABLE.format(server="kea-one", command="reservation-get-page")

    def test_a_fault_on_a_later_page_is_a_sentence_and_not_the_pages_before(self, kea):
        kea.hosts = [_db_host(1, f"aa:{i:02x}") for i in range(4)]
        kea.page = 2

        def second(arguments):
            if arguments.get("from"):
                return {"result": 1, "text": "gone", "transport": "connect"}
            return {
                "result": 0,
                "arguments": {"hosts": kea.hosts[:2], "next": {"from": 2, "source-index": 1}},
            }

        kea.fail["reservation-get-page"] = second
        with pytest.raises(StoreUnavailable):
            host_set.database_rows_from_kea()

    def test_it_stops_after_max_pages(self, kea, monkeypatch, caplog):
        monkeypatch.setattr(host_set, "MAX_PAGES", 3)
        kea.fail["reservation-get-page"] = {
            "result": 0,
            "arguments": {"hosts": [_db_host(1, "aa:01")], "next": {"from": 1, "source-index": 1}},
        }
        with pytest.raises(StoreUnavailable) as caught:
            host_set.database_rows_from_kea()
        assert caught.value.sentence == host_set.NOT_READABLE.format(server="kea-one", command="reservation-get-page")
        assert kea.count("reservation-get-page") == 3

    def test_an_empty_page_with_a_next_ends_the_read(self, kea):
        kea.fail["reservation-get-page"] = {
            "result": 0,
            "arguments": {"hosts": [], "next": {"from": 1, "source-index": 1}},
        }
        assert host_set.database_rows_from_kea() == []
        assert kea.count("reservation-get-page") == 1


class TestRead:
    def test_with_no_database_in_kea_and_no_table_only_the_file_is_read_and_kea_is_not_asked_for_hosts(self, kea):
        kea.dhcp4 = dhcp4_of(subnets={1: [HW1]})
        kea.hosts = [_db_host(1, "aa:99")]
        found = host_set.read()
        assert [row["source"] for row in found.rows] == ["config"]
        assert kea.count("reservation-get-page") == 0

    def test_a_hosts_database_in_keas_configuration_is_asked_of_kea(self, kea):
        kea.dhcp4 = dhcp4_of(subnets={1: [HW1]}, **{"hosts-database": {"type": "mysql"}})
        kea.hosts = [_db_host(1, "aa:99", "10.1.0.9")]
        found = host_set.read()
        assert [(row["source"], row["mac_hex"]) for row in found.rows] == [
            ("database", "AA99"),
            ("config", "AABBCCDDEE01"),
        ]
        assert kea.count("reservation-get-page") == 2  # the page, and the result 3 that ends the read

    def test_a_table_given_is_read_and_kea_is_not_asked_for_hosts_even_when_it_names_a_database(self, kea):
        kea.dhcp4 = dhcp4_of(subnets={1: [HW1]}, **{"hosts-database": {"type": "mysql"}})
        table = FakeTable([_host(5, "10.1.0.7", "AA77", 0, 1)], [])
        found = host_set.read(table_db=table)
        assert [(row["source"], row["host_id"]) for row in found.rows] == [("database", 5), ("config", None)]
        assert kea.count("reservation-get-page") == 0

    def test_a_table_given_with_a_kea_that_names_no_database(self, kea):
        table = FakeTable([_host(5, "10.1.0.7", "AA77", 0, 1)], [])
        assert [row["host_id"] for row in host_set.read(table_db=table).rows] == [5]

    def test_a_database_row_the_file_also_holds_is_shadowed_and_the_files_is_not(self, kea):
        kea.dhcp4 = dhcp4_of(subnets={1: [{"hw-address": "aa:bb:cc:dd:ee:01", "ip-address": "10.1.0.5"}]})
        table = FakeTable([_host(5, "10.1.0.6", "AABBCCDDEE01", 0, 1), _host(6, "10.1.0.7", "AABBCCDDEE01", 0, 2)], [])
        found = host_set.read(table_db=table)
        marks = [(row["source"], row["subnet_id"], row["shadowed"]) for row in found.rows]
        assert marks == [("database", 1, True), ("database", 2, False), ("config", 1, False)]

    def test_a_row_with_no_key_is_never_shadowed(self, kea):
        kea.dhcp4 = dhcp4_of(subnets={1: [{"hw-address": "zz"}]})
        table = FakeTable([_host(5, "10.1.0.6", "", 0, 1)], [])
        assert [row["shadowed"] for row in host_set.read(table_db=table).rows] == [False, False]

    def test_by_key_prefers_the_file_even_when_it_comes_after(self, kea):
        kea.dhcp4 = dhcp4_of(subnets={1: [{"hw-address": "aa:bb:cc:dd:ee:01", "ip-address": "10.1.0.5"}]})
        table = FakeTable([_host(5, "10.1.0.6", "AABBCCDDEE01", 0, 1)], [])
        found = host_set.read(table_db=table)
        assert found.by_key("1~hw-address~aabbccddee01")["source"] == "config"
        only = host_set.HostSet(tuple(row for row in found.rows if row["source"] == "database"))
        assert only.by_key("1~hw-address~aabbccddee01")["host_id"] == 5

    @pytest.mark.parametrize("key", [None, "", "1~hw-address~00"])
    def test_by_key_of_nothing_is_none(self, kea, key):
        kea.dhcp4 = dhcp4_of(subnets={1: [{"hw-address": "zz"}]})
        assert host_set.read().by_key(key) is None

    def test_each_row_is_a_new_dict_a_caller_may_add_to(self, kea):
        kea.dhcp4 = dhcp4_of(subnets={1: [HW1]})
        first = host_set.read().rows[0]
        first["note"] = "mine"
        assert "note" not in host_set.read().rows[0]

    def test_a_silent_kea_is_a_sentence_never_an_empty_set(self, kea):
        kea.fail["config-get"] = {"result": 1, "text": "x", "transport": "connect"}
        with pytest.raises(StoreUnavailable):
            host_set.read()
        with pytest.raises(StoreUnavailable):
            host_set.read(table_db=FakeTable([], []))

    def test_a_database_that_cannot_be_read_is_a_sentence_never_the_files_rows_alone(self, kea):
        kea.dhcp4 = dhcp4_of(subnets={1: [HW1]}, **{"hosts-database": {"type": "mysql"}})
        kea.fail["reservation-get-page"] = {"result": 2, "text": "not supported"}
        with pytest.raises(StoreUnavailable):
            host_set.read()

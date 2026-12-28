"""v7.3.0-beta.5 (Q269) - four rows of the pass on v7.3.0-beta.4, each at the one function that was wrong.

BR1: a restart is paced where it is sent (`kea_host.service_action`), so systemd's start limit is not reached by Jen's own restarts.
BR2: a Kea that took the whole wait to say nothing is remembered from the moment its (non-)answer arrived.
BR4: the file and the daemon are compared with a reservation list paired by identifier and an identifier read as its bytes - Kea's own two
     re-renderings, measured on kea-dhcp4 3.0.5, 3.2.1 and 3.3.4 (reader D of that pass; the shapes below are that reader's).
BR6: a reservation that reserves no address is not "0.0.0.0, outside its subnet, reserved twice".

No database, no Kea, no Flask: `py -m pytest --noconftest tests/test_q269_a.py`."""

import copy

import pytest

from jen.services import config_doctor, kea_api_config, kea_host
from jen.services.kea_store import host_set
from jen.services.kea_store.model import StoreUnavailable

# ── BR1 ──────────────────────────────────────────────────────────────────────


@pytest.fixture
def paced(monkeypatch):
    """`service_action` with a clock this test owns, a sleep that only moves it, and a helper that always says yes. Yields (clock, sleeps, sent)."""
    clock, sleeps, sent = [1000.0], [], []

    def sleep(seconds):
        sleeps.append(seconds)
        clock[0] += seconds

    def act(server, service, action):
        sent.append((server.get("id"), service, action, clock[0]))
        return {"ok": True, "code": "ok", "via": "helper"}

    monkeypatch.setattr(kea_host, "_clock", lambda: clock[0])
    monkeypatch.setattr(kea_host, "_sleep", sleep)
    monkeypatch.setattr(kea_host, "_service_action", act)
    monkeypatch.setattr(
        kea_host, "RESTART_HOLD_CHECKS", ()
    )  # (Q270, BS1) these tests are about pacing; the hold checks have their own in test_q270_s.py
    monkeypatch.setattr(kea_host, "_process_started", -1.0e9)  # (Q270, BS17)
    kea_host._restart_times.clear()
    yield clock, sleeps, sent
    kea_host._restart_times.clear()


SERVER = {"id": 1, "name": "kea-a", "ssh_host": "10.0.0.2"}


class TestARestartIsPaced:
    def test_the_limit_is_under_systemds_default(self):
        """systemd's default, and the ISC unit's: 5 starts in 10 s. Jen sends at most 4 in a window longer than that."""
        assert kea_host.RESTART_BURST == 4
        assert kea_host.RESTART_WINDOW > 10.0

    def test_four_restarts_in_a_row_do_not_wait(self, paced):
        clock, sleeps, sent = paced
        for _ in range(4):
            answer = kea_host.service_action(SERVER, "dhcp4", "restart")
            assert answer["ok"] and "waited" not in answer
            clock[0] += 1.0
        assert sleeps == [] and len(sent) == 4

    def test_the_fifth_waits_and_is_still_sent(self, paced):
        """The burst of reader K: saves a second apart. The fifth restart waits for the first to leave the window; it is never refused."""
        clock, sleeps, sent = paced
        for _ in range(4):
            kea_host.service_action(SERVER, "dhcp4", "restart")
            clock[0] += 1.0
        answer = kea_host.service_action(SERVER, "dhcp4", "restart")
        assert answer["ok"] is True
        assert answer["waited"] == pytest.approx(7.0)
        assert sleeps == [pytest.approx(7.0)] and len(sent) == 5

    @pytest.mark.parametrize("gap", [0.0, 0.3, 1.0, 2.4, 2.75, 5.0])
    def test_no_ten_seconds_ever_hold_five_restarts(self, paced, gap):
        """The property itself, over forty restarts at a fixed pace: any five in a row span more than systemd's ten seconds."""
        clock, _sleeps, sent = paced
        for _ in range(40):
            kea_host.service_action(SERVER, "dhcp4", "restart")
            clock[0] += gap
        times = [at for *_rest, at in sent]
        assert len(times) == 40
        assert all(times[i + 4] - times[i] > 10.0 for i in range(len(times) - 4))

    def test_a_failed_restart_counts_too(self, paced, monkeypatch):
        """systemd counts a start it attempted. The rollback's restart after a failed one is the case that mattered."""
        clock, sleeps, _sent = paced
        monkeypatch.setattr(
            kea_host, "_service_action", lambda *a: {"ok": False, "code": "error", "detail": "x", "via": "helper"}
        )
        for _ in range(4):
            kea_host.service_action(SERVER, "dhcp4", "restart")
        assert sleeps == []
        answer = kea_host.service_action(SERVER, "dhcp4", "restart")
        assert answer["ok"] is False and answer["waited"] == pytest.approx(kea_host.RESTART_WINDOW)

    def test_each_daemon_of_each_server_has_its_own_count(self, paced):
        _clock, sleeps, sent = paced
        for server in (SERVER, {"id": 2, "name": "kea-b"}):
            for service in ("dhcp4", "dhcp6"):
                for _ in range(4):
                    kea_host.service_action(server, service, "restart")
        assert sleeps == [] and len(sent) == 16

    def test_a_server_with_no_id_is_counted_by_its_host(self, paced):
        _clock, sleeps, _sent = paced
        for _ in range(5):
            kea_host.service_action({"ssh_host": "10.0.0.9"}, "dhcp4", "restart")
        assert len(sleeps) == 1

    @pytest.mark.parametrize("action", ["status", "enable", "disable"])
    def test_nothing_else_is_paced(self, paced, action):
        _clock, sleeps, sent = paced
        for _ in range(12):
            assert "waited" not in kea_host.service_action(SERVER, "dhcp4", action)
        assert sleeps == [] and len(sent) == 12
        assert kea_host._restart_times == {}

    def test_an_exception_from_the_channel_is_still_an_answer(self, paced, monkeypatch):
        def boom(*_a):
            raise EOFError("channel closed")

        monkeypatch.setattr(kea_host, "_service_action", boom)
        answer = kea_host.service_action(SERVER, "dhcp4", "restart")
        assert answer["ok"] is False and answer["transport"] is True


# ── BR2 ──────────────────────────────────────────────────────────────────────


class TestAKeaThatDidNotAnswerIsHeld:
    @pytest.fixture
    def world(self, monkeypatch):
        clock, asked = [500.0], []
        monkeypatch.setattr(host_set, "_server", lambda: {"id": 7, "name": "kea-a"})
        monkeypatch.setattr(host_set.time, "monotonic", lambda: clock[0])
        host_set.drop()
        yield clock, asked
        host_set.drop()

    def test_a_ten_second_silence_is_asked_for_once(self, world, monkeypatch):
        """Opus's control (`eng/test_o268_blackhole.py`): a Kea that accepts and never answers costs the whole wait. The page's second statement must not pay it again."""
        clock, asked = world

        def hung(server):
            asked.append(clock[0])
            clock[0] += 10.0  # `kea_command`'s own wait
            raise StoreUnavailable("kea-a did not answer")

        monkeypatch.setattr(host_set, "_ask_config", hung)
        for _ in range(3):
            with pytest.raises(StoreUnavailable):
                host_set.config_part()
            clock[0] += 0.01
        assert len(asked) == 1

    def test_it_is_asked_again_once_the_time_is_up(self, world, monkeypatch):
        clock, asked = world

        def hung(server):
            asked.append(clock[0])
            clock[0] += 10.0
            raise StoreUnavailable("kea-a did not answer")

        monkeypatch.setattr(host_set, "_ask_config", hung)
        with pytest.raises(StoreUnavailable):
            host_set.config_part()
        clock[0] += host_set.CONFIG_TTL + 0.1
        with pytest.raises(StoreUnavailable):
            host_set.config_part()
        assert len(asked) == 2

    def test_a_slow_good_answer_is_held_from_its_arrival_too(self, world, monkeypatch):
        clock, asked = world
        part = host_set.ConfigPart((), False)

        def slow(server):
            asked.append(clock[0])
            clock[0] += 9.0
            return part

        monkeypatch.setattr(host_set, "_ask_config", slow)
        assert host_set.config_part() is part
        clock[0] += 5.0
        assert host_set.config_part() is part
        assert len(asked) == 1

    def test_fresh_still_asks(self, world, monkeypatch):
        _clock, asked = world
        monkeypatch.setattr(host_set, "_ask_config", lambda server: asked.append(1) or host_set.ConfigPart((), False))
        host_set.config_part()
        host_set.config_part(fresh=True)
        assert len(asked) == 2


# ── BR4 ──────────────────────────────────────────────────────────────────────

# A file as a person writes one from ISC's documentation, and what kea-dhcp4 answers `config-get` with for it: the reservations in
# ascending order of the identifier's bytes, `client-id` / `circuit-id` / `flex-id` as plain hex in capitals, `hw-address` and `duid`
# in lower case with colons (reader D: `pass/q268pass/d/r1_order.sh`, the same on 3.0.5, 3.2.1 and 3.3.4).
FILE = {
    "Dhcp4": {
        "subnet4": [
            {
                "id": 1,
                "subnet": "10.50.0.0/24",
                "reservations": [
                    {"flex-id": "'d-flex'", "hostname": "by-flex"},
                    {"circuit-id": "65:74:68:30", "ip-address": "10.50.0.14"},
                    {"duid": "00:03:00:01:AA:BB:CC:99:00:05", "ip-address": "10.50.0.15"},
                    {"client-id": "01:aa:bb:cc:99:00:02", "ip-address": "10.50.0.12"},
                    {"hw-address": "AA:BB:CC:99:00:01", "ip-address": "10.50.0.11", "hostname": "by-hw"},
                ],
            }
        ],
        "reservations": [
            {"hw-address": "ff:ee:dd:00:00:03", "hostname": "global-b"},
            {"client-id": "00:11", "hostname": "global-a"},
        ],
    }
}
DAEMON = {
    "Dhcp4": {
        "valid-lifetime": 4000,
        "subnet4": [
            {
                "id": 1,
                "subnet": "10.50.0.0/24",
                "valid-lifetime": 4000,
                "reservations": [
                    {"duid": "00:03:00:01:aa:bb:cc:99:00:05", "ip-address": "10.50.0.15", "option-data": []},
                    {"client-id": "01AABBCC990002", "ip-address": "10.50.0.12", "option-data": []},
                    {"flex-id": "642D666C6578", "hostname": "by-flex", "option-data": []},
                    {"circuit-id": "65746830", "ip-address": "10.50.0.14", "option-data": []},
                    {
                        "hw-address": "aa:bb:cc:99:00:01",
                        "ip-address": "10.50.0.11",
                        "hostname": "by-hw",
                        "option-data": [],
                    },
                ],
            }
        ],
        "reservations": [
            {"client-id": "0011", "hostname": "global-a", "option-data": []},
            {"hw-address": "ff:ee:dd:00:00:03", "hostname": "global-b", "option-data": []},
        ],
    }
}


def _changed(base, edit):
    out = copy.deepcopy(base)
    edit(out["Dhcp4"])
    return out


class TestAReservationListIsComparedByIdentifier:
    def test_a_file_in_the_documentations_spelling_is_the_daemons(self):
        assert kea_api_config.file_in_daemon(FILE, DAEMON, "dhcp4") is True
        assert kea_api_config.difference_text(FILE, DAEMON, "dhcp4") == ""

    def test_the_file_in_any_order_is_the_daemons(self):
        for turn in range(5):
            shuffled = _changed(
                FILE,
                lambda d, n=turn: d["subnet4"][0].update(
                    reservations=d["subnet4"][0]["reservations"][n:] + d["subnet4"][0]["reservations"][:n]
                ),
            )
            assert kea_api_config.file_in_daemon(shuffled, DAEMON, "dhcp4") is True

    def test_first_difference_and_carries_agree(self):
        running, said = DAEMON["Dhcp4"], FILE["Dhcp4"]
        assert kea_api_config._carries(running, said) is True
        assert kea_api_config.first_difference(running, said) == ""

    @pytest.mark.parametrize(
        "key,value",
        [("ip-address", "10.50.0.99"), ("hostname", "renamed"), ("next-server", "10.50.0.1")],
    )
    def test_anything_else_of_a_reservation_is_compared_exactly(self, key, value):
        """The pairing is for the order and the identifier's spelling, nothing more: the paired entry's own keys still have to be the daemon's."""
        edited = _changed(FILE, lambda d: d["subnet4"][0]["reservations"][4].update({key: value}))
        assert kea_api_config.file_in_daemon(edited, DAEMON, "dhcp4") is False
        text = kea_api_config.difference_text(edited, DAEMON, "dhcp4")
        assert f"reservations[4].{key}" in text  # named at the DAEMON's index for that client
        assert value in text

    def test_another_clients_identifier_is_a_difference(self):
        edited = _changed(
            FILE, lambda d: d["subnet4"][0]["reservations"][4].update({"hw-address": "aa:bb:cc:99:00:07"})
        )
        assert kea_api_config.file_in_daemon(edited, DAEMON, "dhcp4") is False

    def test_the_same_bytes_under_another_identifier_type_are_a_difference(self):
        """`client-id 0011` is not `hw-address 00:11`: the key name is part of who the reservation is for."""
        edited = _changed(
            FILE, lambda d: d["reservations"].__setitem__(1, {"hw-address": "00:11", "hostname": "global-a"})
        )
        assert kea_api_config.file_in_daemon(edited, DAEMON, "dhcp4") is False

    def test_one_reservation_more_or_fewer_is_a_difference(self):
        fewer = _changed(FILE, lambda d: d["subnet4"][0]["reservations"].pop())
        more = _changed(FILE, lambda d: d["subnet4"][0]["reservations"].append({"hw-address": "aa:bb:cc:99:00:09"}))
        assert kea_api_config.file_in_daemon(fewer, DAEMON, "dhcp4") is False
        assert kea_api_config.file_in_daemon(more, DAEMON, "dhcp4") is False

    def test_the_same_identifier_twice_falls_back_to_position(self):
        twice = _changed(
            FILE, lambda d: d["reservations"].__setitem__(0, {"client-id": "00:11", "hostname": "global-a"})
        )
        assert kea_api_config.file_in_daemon(twice, DAEMON, "dhcp4") is False

    def test_a_key_the_daemon_runs_and_the_file_lacks_is_found_through_the_pairing(self):
        """The reverse walk pairs the same way: a `next-server` the daemon runs for one client, absent from the file's entry for THAT client, is the difference."""
        running = _changed(DAEMON, lambda d: d["subnet4"][0]["reservations"][4].update({"next-server": "10.50.0.1"}))
        defaults = kea_api_config.DefaultsSet(
            {
                "valid-lifetime",
                "subnet4[].valid-lifetime",
                "subnet4[].reservations[].option-data",
                "reservations[].option-data",
            }
        )
        assert kea_api_config.file_in_daemon(FILE, DAEMON, "dhcp4", defaults) is True
        assert kea_api_config.file_in_daemon(FILE, running, "dhcp4", defaults) is False
        assert "reservations[4].next-server" in kea_api_config.difference_text(FILE, running, "dhcp4", defaults)

    def test_a_list_that_kea_keeps_in_order_is_still_by_position(self):
        """Nothing Kea keeps in the order it was sent is re-sorted: a relay's addresses are compared in the file's order. (Until Q288 this used a subnet's pools, which Kea reports
        by address: row MR of the pass on Q286, `test_q288_c_order.py`.)"""
        file_cfg = {
            "Dhcp4": {
                "subnet4": [
                    {
                        "id": 1,
                        "subnet": "10.0.0.0/24",
                        "relay": {"ip-addresses": ["10.0.0.1", "10.0.0.2"]},
                    }
                ]
            }
        }
        live = _changed(file_cfg, lambda d: d["subnet4"][0]["relay"]["ip-addresses"].reverse())
        assert kea_api_config.file_in_daemon(file_cfg, live, "dhcp4") is False

    def test_a_user_context_is_never_reordered_or_respelled(self):
        file_cfg = {
            "Dhcp4": {
                "user-context": {
                    "reservations": [{"hw-address": "AA:BB:CC:00:00:01"}, {"hw-address": "aa:bb:cc:00:00:02"}]
                }
            }
        }
        respelled = _changed(
            file_cfg, lambda d: d["user-context"]["reservations"][0].update({"hw-address": "aa:bb:cc:00:00:01"})
        )
        reordered = _changed(file_cfg, lambda d: d["user-context"]["reservations"].reverse())
        assert kea_api_config.file_in_daemon(file_cfg, respelled, "dhcp4") is False
        assert kea_api_config.file_in_daemon(file_cfg, reordered, "dhcp4") is False

    @pytest.mark.parametrize(
        "path,expected",
        [
            ("reservations", True),
            ("Dhcp4.reservations", True),
            ("Dhcp4.subnet4[3].reservations", True),
            ("shared-networks[0].subnet4[1].reservations", True),
            ("Dhcp4.subnet4[3].reservations[0].option-data", False),
            ("Dhcp4.user-context.reservations", False),
            ("Dhcp4.subnet4[0].user-context.x.reservations", False),
            ("Dhcp4.reservations-global", False),
        ],
    )
    def test_which_paths_are_a_reservation_list(self, path, expected):
        assert kea_api_config._is_reservation_list(path) is expected

    @pytest.mark.parametrize(
        "path,expected",
        [
            ("Dhcp4.subnet4[0].reservations[2].hw-address", True),
            ("reservations[0].flex-id", True),
            ("Dhcp4.subnet4[0].reservations[2].hostname", False),
            ("Dhcp4.subnet4[0].reservations[2].option-data[0].client-id", False),
            ("Dhcp4.subnet4[0].reservations[2].user-context.hw-address", False),
            ("Dhcp4.client-id", False),
        ],
    )
    def test_which_paths_are_an_identifier(self, path, expected):
        assert kea_api_config._is_reservation_identifier(path) is expected

    @pytest.mark.parametrize(
        "a,b,same",
        [
            ("01:aa:bb:cc:99:00:02", "01AABBCC990002", True),
            ("'d-flex'", "642D666C6578", True),
            ("0x65746830", "65:74:68:30", True),
            ("aa:bb:cc:99:00:01", "aa:bb:cc:99:00:02", False),
            ("not hex", "not hex", True),
            ("not hex", "NOT HEX", False),
            (
                "abc",
                "0ABC",
                True,
            ),  # (Q270, BS9) Kea runs an odd count of digits with ONE leading zero (reader F, 3.0.5)
        ],
    )
    def test_an_identifier_is_its_bytes(self, a, b, same):
        assert kea_api_config._same_identifier(a, b) is same
        assert kea_api_config._same_identifier(b, a) is same


# ── BR6 ──────────────────────────────────────────────────────────────────────

CONFIG = {"subnet4": [{"id": 1, "subnet": "10.50.0.0/24", "pools": [{"pool": "10.50.0.100-10.50.0.200"}]}]}


def _host(identifier, ip):
    return {"subnet_id": 1, "identifier_type": 0, "identifier": identifier, "ip": ip, "hostname": ""}


class TestAReservationWithNoAddress:
    @pytest.mark.parametrize("nothing", ["0.0.0.0", "", None, " 0.0.0.0 "])
    def test_two_of_them_are_not_one_address_reserved_twice_outside_the_subnet(self, nothing):
        """Reader B's and Opus's case: two reservations by hardware address, one with a hostname only, one with a class only. Three FAILs on the tag."""
        hosts = [_host("AABBCC990001", nothing), _host("AABBCC990002", nothing)]
        assert config_doctor._check_reservation_outside_subnet(CONFIG, hosts) == []
        assert config_doctor._check_duplicate_reservations(CONFIG, hosts) == []

    def test_a_real_address_outside_the_subnet_is_still_found(self):
        found = config_doctor._check_reservation_outside_subnet(CONFIG, [_host("AABBCC990001", "10.51.0.5")])
        assert [f["id"] for f in found] == ["reservation_outside_subnet"]

    def test_a_real_address_reserved_twice_is_still_found(self):
        hosts = [
            _host("AABBCC990001", "10.50.0.5"),
            _host("AABBCC990002", "10.50.0.5"),
            _host("AABBCC990003", "0.0.0.0"),
        ]
        found = config_doctor._check_duplicate_reservations(CONFIG, hosts)
        assert [f["id"] for f in found] == ["duplicate_reservation_address"]
        assert "2 reservations" in found[0]["detail"]

    def test_the_same_identifier_twice_is_still_found_with_no_address(self):
        hosts = [_host("AABBCC990001", "0.0.0.0"), _host("AABBCC990001", "0.0.0.0")]
        assert [f["id"] for f in config_doctor._check_duplicate_reservations(CONFIG, hosts)] == [
            "duplicate_reservation_identifier"
        ]

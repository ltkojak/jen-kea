"""
tests/test_q285_plugins_pure.py
───────────────────────────────
Q285 lane 12 (7.4.0-beta.4): IPv6 for the three bundled plugins that had none, the PURE half. No database, no app:
`py -m pytest --noconftest tests/test_q285_plugins_pure.py`.

  TestWolCandidates              kea-dhcp6's reservations as wake candidates: a hardware address is wakeable, a DUID is not and says why,
                                 one hardware address is ONE candidate, scope before anything else, the pair decides the wake's subnet
  TestWolSendsWhatItAlwaysSent   the magic packet and where it goes are untouched; the source holds no IPv6 socket and no multicast group
  TestPresenceParsers            `ip -6 neigh show` and `ip -6 -o addr show`, the family words, what may be asked
  TestPresenceCombine            the two halves of a pass: IPv6 alone is present, one family not asked is not a miss, IPv6 off is 1.3.1
  TestPresenceIpv6Pass           the IPv6 half over stand-ins: a privacy-address device by its neighbor entry, a leased one asked at its
                                 lease, a DUID-only lease matching nobody, nothing run while IPv6 is off
  TestPresenceProbeOrder         `probe_batch` takes an IPv6 address (it raised), and orders IPv4 as it did
  TestDiscoveryNeighbors         `ip -6 neigh show` for the passive page
  TestDiscoveryPassiveRows       the page's rows: each status, link-local, scope first, the IPv4 link, what could not be read
  TestDiscoveryNeverSweeps       the source of Network Discovery: no walk of an IPv6 prefix, no probe, no multicast, no IPv6 nmap

Every rule has its CONTROL beside it: the same input through the older code, or a mutation of the source the check must refuse.

STAND-INS, named where used: `subprocess.run` (a canned `ip` answer), the lease read, the socket send and the wait of Presence's pass.
"""

import ast
import importlib.util
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load(plugin_id):
    name = "q285_" + plugin_id.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, ROOT / "plugins" / plugin_id / "plugin.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _source(plugin_id):
    return (ROOT / "plugins" / plugin_id / "plugin.py").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def wol():
    return _load("wol")


@pytest.fixture
def presence():
    return _load("presence")  # a fresh copy a test: the pass tests replace its functions


@pytest.fixture(scope="module")
def discovery():
    return _load("network-discovery")


MAC = "aa:bb:cc:85:00:01"
MAC_HEX = "AABBCC850001"
DUID_HEX = "000300010000000002AA"
MAP6 = {
    10: {"name": "six-a", "cidr": "2001:db8:285:a::/64", "paired_subnet4_id": 1},
    20: {"name": "six-b", "cidr": "2001:db8:285:b::/64", "paired_subnet4_id": 2},
    30: {"name": "six-u", "cidr": "2001:db8:285:c::/64", "paired_subnet4_id": None},
}


def _res(ident_hex, ident_type, subnet_id, addresses=(), prefixes=(), hostname=""):
    return {
        "addresses": tuple(addresses),
        "prefixes": tuple(prefixes),
        "hostname": hostname,
        "ident_hex": ident_hex,
        "ident_type": ident_type,
        "subnet_id": subnet_id,
    }


def _lease(address, subnet_id, duid_hex=DUID_HEX, mac_hex="", hostname="", lease_type="IA_NA", prefix_len=128):
    return {
        "address": address,
        "prefix_len": prefix_len,
        "lease_type": lease_type,
        "duid_hex": duid_hex,
        "iaid": 1,
        "mac_hex": mac_hex,
        "hostname": hostname,
        "subnet_id": subnet_id,
    }


def everything(_sid):
    return True


def only(*ids):
    return lambda sid: sid in ids


# ── Wake & Actions ───────────────────────────────────────────────────────────


class TestWolCandidates:
    def test_a_hardware_address_is_wakeable_and_a_duid_is_not_and_says_why(self, wol):
        rows = [
            _res(MAC_HEX, 0, 10, ["2001:0db8:0285:000a:0000:0000:0000:0005"], hostname="nas"),
            _res(DUID_HEX, 1, 10, ["2001:db8:285:a::6"], hostname="phone"),
            _res("0102", 4, 20, ["2001:db8:285:b::7"], hostname="flex"),
        ]
        wakeable, not_wakeable = wol.ipv6_wake_rows(rows, MAP6, everything)
        assert [(r["mac"], r["label"], r["addresses"], r["subnets"]) for r in wakeable] == [
            (MAC, "nas", ["2001:db8:285:a::5"], ["six-a"])
        ], "the address is compressed"
        assert [(r["label"], r["kind"], r["reason"]) for r in not_wakeable] == [
            ("flex", "flex-id", wol.NOT_WAKEABLE_NO_MAC),
            ("phone", "DUID", wol.NOT_WAKEABLE_DUID),
        ]
        assert "a magic packet needs the hardware address" in wol.NOT_WAKEABLE_DUID.lower()
        assert not_wakeable[1]["identifier"] == "00:03:00:01:00:00:00:00:02:aa"

    def test_a_hardware_address_reserved_in_two_subnets_is_one_row(self, wol):
        rows = [
            _res(MAC_HEX, 0, 10, ["2001:db8:285:a::5"], hostname="nas"),
            _res(MAC_HEX.lower(), 0, 20, ["2001:db8:285:b::5"], prefixes=["2001:db8:285:f000::/56"]),
        ]
        wakeable, _no = wol.ipv6_wake_rows(rows, MAP6, everything)
        assert len(wakeable) == 1
        assert wakeable[0]["addresses"] == ["2001:db8:285:a::5", "2001:db8:285:b::5", "2001:db8:285:f000::/56"]
        assert wakeable[0]["subnet6_ids"] == [10, 20] and wakeable[0]["paired_subnet4_ids"] == [1, 2]

    def test_a_reservation_the_caller_may_not_see_contributes_nothing(self, wol):
        rows = [
            _res(MAC_HEX, 0, 10, ["2001:db8:285:a::5"], hostname="mine"),
            _res(MAC_HEX, 0, 20, ["2001:db8:285:b::5"], hostname="hidden-name"),
            _res(DUID_HEX, 1, 20, ["2001:db8:285:b::6"], hostname="hidden-duid"),
            _res("AABBCC850002", 0, None, ["2001:db8:285:a::9"], hostname="global-one"),
        ]
        wakeable, not_wakeable = wol.ipv6_wake_rows(rows, MAP6, only(10))
        text = json.dumps([wakeable, not_wakeable])
        assert [r["mac"] for r in wakeable] == [MAC] and not_wakeable == []
        for hidden in ("hidden", "285:b::", "six-b", "global-one", "aa:bb:cc:85:00:02"):
            assert hidden not in text, hidden
        # the control: the caller who may see everything is shown all four
        wakeable, not_wakeable = wol.ipv6_wake_rows(rows, MAP6, everything)
        assert len(wakeable) == 2 and len(not_wakeable) == 1

    def test_one_hardware_address_known_from_both_families_is_one_candidate(self, wol):
        four = [{"mac": MAC, "ip": "10.1.0.5", "label": "nas", "subnet_id": 1}]
        six = [
            {"mac": MAC, "label": "nas6", "addresses": ["2001:db8:285:a::5"]},
            {"mac": "aa:bb:cc:85:00:02", "label": "six-only", "addresses": ["2001:db8:285:a::6"]},
        ]
        merged = wol.merge_candidates(four, six)
        assert [c["mac"] for c in merged] == [MAC, "aa:bb:cc:85:00:02"], "one entry per hardware address"
        assert merged[0] == {
            "mac": MAC,
            "ip": "10.1.0.5",
            "label": "nas",
            "subnet_id": 1,
            "ip6": ["2001:db8:285:a::5"],
        }
        assert merged[1]["ip"] == "" and merged[1]["ip6"] == ["2001:db8:285:a::6"], (
            "an IPv6 address is never offered as the saved host's IPv4 address"
        )
        # the control: without the merge the two lists together name the hardware address twice
        assert [c["mac"] for c in four + six].count(MAC) == 2

    def test_the_wake_of_a_host_only_kea_dhcp6_knows_goes_to_the_paired_ipv4_subnet(self, wol):
        rows = [
            _res(MAC_HEX, 0, 20, ["2001:db8:285:b::5"]),
            _res(MAC_HEX, 0, 10, ["2001:db8:285:a::5"]),
            _res("AABBCC850002", 0, 30, ["2001:db8:285:c::5"]),
            _res(DUID_HEX, 1, 10, ["2001:db8:285:a::6"]),
        ]
        assert wol.paired_wake_subnet(MAC, rows, MAP6) == 1, (
            "the lowest IPv6 subnet id decides, not the order of the rows"
        )
        assert wol.paired_wake_subnet(MAC, list(reversed(rows)), MAP6) == 1
        assert wol.paired_wake_subnet("aa:bb:cc:85:00:02", rows, MAP6) is None, (
            "an IPv6 subnet with no pair gives no subnet"
        )
        assert wol.paired_wake_subnet("aa:bb:cc:85:00:09", rows, MAP6) is None
        assert wol.paired_wake_subnet("00:03:00:01:00:00", rows, MAP6) is None, (
            "a DUID is never read as a hardware address"
        )

    def test_with_ipv6_off_nothing_of_kea_dhcp6_is_asked(self, wol, monkeypatch):
        asked = []
        monkeypatch.setattr(wol, "_ipv6_on", lambda: False)
        monkeypatch.setattr(wol, "_reservations6", lambda: asked.append("reservations6") or [])
        assert wol._candidates6() is None
        assert wol._paired_subnet_for_mac6(MAC) is None
        assert asked == []
        # the control: with it on, the same two calls read kea-dhcp6
        monkeypatch.setattr(wol, "_ipv6_on", lambda: True)
        monkeypatch.setattr(wol, "_subnet6_map", lambda: MAP6)
        monkeypatch.setattr(wol, "_can6", everything)
        monkeypatch.setattr(wol, "_can", everything)
        monkeypatch.setattr(wol, "_current_subnet_for_mac", lambda mac: None)
        assert wol._candidates6() == {"wakeable": [], "not_wakeable": [], "unread": ""}
        assert asked == ["reservations6"]

    def test_a_kea_dhcp6_that_could_not_be_read_is_a_sentence_and_never_the_error_text(self, wol, monkeypatch):
        def broken():
            raise RuntimeError("Access denied for user 'jen'@'10.9.9.9' marker-q285")

        monkeypatch.setattr(wol, "_ipv6_on", lambda: True)
        monkeypatch.setattr(wol, "_reservations6", broken)
        found = wol._candidates6()
        assert found["wakeable"] == [] and found["not_wakeable"] == []
        assert found["unread"].startswith("Jen could not read kea-dhcp6's reservations; the details are in Jen's log.")
        assert "marker-q285" not in found["unread"] and "Access denied" not in found["unread"]
        assert wol._paired_subnet_for_mac6(MAC) is None, "unread is no subnet: for accounts that see every subnet only"


class TestWolSendsWhatItAlwaysSent:
    def test_the_packet_and_its_targets_are_the_ones_of_1_3_1(self, wol):
        packet = wol.build_magic_packet(MAC)
        assert packet == b"\xff" * 6 + bytes.fromhex(MAC_HEX) * 16 and len(packet) == 102
        assert wol.wake_targets("192.168.2.0/24") == {"255.255.255.255", "192.168.2.255"}
        assert wol.wake_targets(None) == {"255.255.255.255"}
        assert wol.wake_targets("2001:db8:285:a::/64") == {"255.255.255.255"}, "an IPv6 prefix is never a wake target"

    @staticmethod
    def _ipv6_sends(source):
        """What in a source would be an IPv6 wake: an IPv6 socket family, or a multicast group."""
        return sorted(set(re.findall(r"AF_INET6|IPV6_MULTICAST\w*|IPPROTO_IPV6|ff0[0-9a-f]::", source, re.I)))

    def test_no_ipv6_wake_is_invented(self):
        assert self._ipv6_sends(_source("wol")) == []

    def test_the_control_the_check_sees_an_ipv6_send(self):
        mutated = (
            _source("wol")
            + '\nsock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)\nsock.sendto(p, ("ff02::1", 9))\n'
        )
        assert self._ipv6_sends(mutated) == ["AF_INET6", "ff02::"]


# ── Presence ─────────────────────────────────────────────────────────────────

NEIGH6 = """fe80::1 dev eth0 lladdr 00:11:22:33:44:55 router REACHABLE
2001:db8:285:a::5 dev eth0 lladdr aa:bb:cc:85:00:01 STALE
fe80::a8bb:ccff:fe85:1 dev eth0 lladdr aa:bb:cc:85:00:01 REACHABLE
2001:db8:285:a:1c2d:3eff:fe4f:5a6b dev eth0 lladdr aa:bb:cc:85:00:02 DELAY
2001:db8:285:a::dead dev eth0 FAILED
2001:db8:285:a::beef dev eth0 INCOMPLETE
garbage line
10.0.0.5 dev eth0 lladdr aa:bb:cc:85:00:09 REACHABLE
"""


class TestPresenceParsers:
    def test_the_ipv6_neighbor_table(self, presence):
        entries = presence.parse_neighbor_entries6(NEIGH6)
        assert [(e["address"], e["mac"], e["state"], e["link_local"]) for e in entries] == [
            ("fe80::1", "00:11:22:33:44:55", "REACHABLE", True),
            ("2001:db8:285:a::5", MAC, "STALE", False),
            ("fe80::a8bb:ccff:fe85:1", MAC, "REACHABLE", True),
            ("2001:db8:285:a:1c2d:3eff:fe4f:5a6b", "aa:bb:cc:85:00:02", "DELAY", False),
        ], "a line with no hardware address names no device; an IPv4 line is not an IPv6 entry"
        assert all(e["dev"] == "eth0" for e in entries)

    def test_the_hosts_ipv6_prefixes_leave_out_loopback_and_link_local(self, presence):
        text = (
            "1: lo    inet6 ::1/128 scope host \n"
            "2: eth0    inet6 2001:db8:285:a::2/64 scope global \n"
            "2: eth0    inet6 fe80::2/64 scope link \n"
            "2: eth0    inet 10.0.0.2/24 brd 10.0.0.255 scope global eth0\n"
        )
        assert presence.parse_interface_networks6(text) == [ipaddress.IPv6Network("2001:db8:285:a::/64")]

    def test_the_family_words(self, presence):
        assert presence.seen_family(True, False) == "ipv4"
        assert presence.seen_family(False, True) == "ipv6"
        assert presence.seen_family(True, True) == "ipv4+ipv6"
        assert presence.seen_family(False, False) is None
        assert set(presence.FAMILY_WORDS) == {"ipv4", "ipv6", "ipv4+ipv6"}

    def test_only_addresses_jen_already_holds_for_the_device_are_asked(self, presence):
        entries = presence.parse_neighbor_entries6(NEIGH6)
        leases = {
            MAC: [
                _lease("2001:0db8:0285:000a::0077", 10, mac_hex=MAC_HEX),
                _lease("2001:db8:285:f000::", 10, mac_hex=MAC_HEX, lease_type="IA_PD", prefix_len=56),
            ]
        }
        targets = presence.probe_targets6([e for e in entries if e["mac"] == MAC], leases)
        assert targets == {MAC: ["2001:db8:285:a::5", "fe80::a8bb:ccff:fe85:1%eth0", "2001:db8:285:a::77"]}, (
            "its neighbor entries (a link-local one with its interface) and its address lease; never the delegated prefix"
        )


class TestPresenceCombine:
    FOUR = {"local": {"a", "b", "c"}, "seen": {"a"}, "waiting": {"c"}}

    def test_with_no_ipv6_half_the_pass_is_the_ipv4_one(self, presence):
        judged, seen = presence.combine_passes(self.FOUR, None)
        assert sorted(judged) == ["a", "b"] and seen == {"a": "ipv4"}, "a seen, b missed, c waits: as 1.3.1 judged it"
        assert presence.combine_passes(None, None) == ([], {})

    def test_a_device_present_by_ipv6_alone_is_present(self, presence):
        six = {"local": {"b", "d"}, "seen": {"b", "d"}, "waiting": set()}
        judged, seen = presence.combine_passes(self.FOUR, six)
        assert seen == {"a": "ipv4", "b": "ipv6", "d": "ipv6"}
        assert sorted(judged) == ["a", "b", "d"]
        # the control: the IPv4 half alone counts a miss for b and has never heard of d
        judged4, seen4 = presence.combine_passes(self.FOUR, None)
        assert "b" in judged4 and "b" not in seen4 and "d" not in judged4

    def test_seen_by_both_is_said(self, presence):
        six = {"local": {"a"}, "seen": {"a"}, "waiting": set()}
        assert presence.combine_passes(self.FOUR, six)[1] == {"a": "ipv4+ipv6"}

    def test_one_family_not_asked_is_not_a_miss(self, presence):
        six = {"local": {"b"}, "seen": set(), "waiting": {"b"}}
        judged, seen = presence.combine_passes(self.FOUR, six)
        assert "b" not in judged, "IPv4 asked and heard nothing, IPv6 could not ask: no miss is counted on this pass"
        six = {"local": {"b"}, "seen": set(), "waiting": set()}
        assert "b" in presence.combine_passes(self.FOUR, six)[0], "both asked, neither heard: a miss"

    def test_a_device_only_ipv6_can_judge_is_missed_when_ipv6_hears_nothing(self, presence):
        six = {"local": {"z"}, "seen": set(), "waiting": set()}
        judged, seen = presence.combine_passes(None, six)
        assert judged == ["z"] and seen == {}


class _Run:
    """STAND-IN for `subprocess.run`: the canned answers of `ip`, by its arguments, and a record of what was run."""

    def __init__(self, answers):
        self.answers = answers
        self.ran = []

    def __call__(self, argv, **_kw):
        self.ran.append(tuple(argv[1:]))
        answer = self.answers.get(tuple(argv[1:]))
        if isinstance(answer, list):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        if answer is None:
            return subprocess.CompletedProcess(argv, 1, "", "")
        return subprocess.CompletedProcess(argv, 0, answer, "")


class TestPresenceIpv6Pass:
    """STAND-INS: `subprocess.run` (`_Run`), the lease read (`_leases6_by_mac`), the stored state (`_seen_by_ipv6_before`), the send
    (`_send_probes6`) and the wait (`time.sleep`). The pass's own logic and its parsers are real."""

    def _wire(
        self,
        presence,
        monkeypatch,
        neigh,
        leases=None,
        before=(),
        sent=None,
        addr="2: eth0    inet6 2001:db8:285:a::2/64 scope global \n",
    ):
        run = _Run({("-6", "neigh", "show"): neigh, ("-6", "-o", "addr", "show"): addr})
        asked = []
        monkeypatch.setattr(presence, "_ipv6_on", lambda: True)
        monkeypatch.setattr(presence.subprocess, "run", run)
        if isinstance(leases, Exception):

            def raising(_macs):
                raise leases

            monkeypatch.setattr(presence, "_leases6_by_mac", raising)
        else:
            monkeypatch.setattr(
                presence, "_leases6_by_mac", lambda macs: {m: r for m, r in (leases or {}).items() if m in macs}
            )
        monkeypatch.setattr(presence, "_seen_by_ipv6_before", lambda tracked: set(before) & set(tracked))

        def send(addresses):
            asked.extend(addresses)
            return set(addresses) if sent is None else set(sent) & set(addresses)

        monkeypatch.setattr(presence, "_send_probes6", send)
        monkeypatch.setattr(presence.time, "sleep", lambda _s: None)
        presence._probe_rotation["pass"] = 0
        presence._probe_rotation["asked"] = {}
        return run, asked

    def test_a_device_on_privacy_addresses_is_seen_by_its_neighbor_entry_and_holds_no_lease(
        self, presence, monkeypatch
    ):
        neigh = "2001:db8:285:a:1c2d:3eff:fe4f:5a6b dev eth0 lladdr aa:bb:cc:85:00:02 REACHABLE\n"
        run, asked = self._wire(presence, monkeypatch, neigh, leases={})
        six = presence._ipv6_pass("ip", {"aa:bb:cc:85:00:02", MAC})
        assert six == {"local": {"aa:bb:cc:85:00:02"}, "seen": {"aa:bb:cc:85:00:02"}, "waiting": set()}
        assert asked == [], "nobody had to be asked"
        assert presence.combine_passes(None, six) == (["aa:bb:cc:85:00:02"], {"aa:bb:cc:85:00:02": "ipv6"})

    def test_a_leased_device_the_table_does_not_show_is_asked_at_its_lease_and_counts_when_it_answers(
        self, presence, monkeypatch
    ):
        after = "2001:db8:285:a::77 dev eth0 lladdr aa:bb:cc:85:00:01 REACHABLE\n"
        leases = {MAC: [_lease("2001:db8:285:a::77", 10, mac_hex=MAC_HEX)]}
        run, asked = self._wire(presence, monkeypatch, ["", after], leases=leases)
        six = presence._ipv6_pass("ip", {MAC})
        assert asked == ["2001:db8:285:a::77"], "one datagram, to the address kea-dhcp6 leased it"
        assert six == {"local": {MAC}, "seen": {MAC}, "waiting": set()}
        assert run.ran.count(("-6", "neigh", "show")) == 2

    def test_the_control_the_same_device_that_does_not_answer_is_a_miss(self, presence, monkeypatch):
        leases = {MAC: [_lease("2001:db8:285:a::77", 10, mac_hex=MAC_HEX)]}
        run, asked = self._wire(
            presence, monkeypatch, ["", "2001:db8:285:a::77 dev eth0 lladdr aa:bb:cc:85:00:01 STALE\n"], leases=leases
        )
        six = presence._ipv6_pass("ip", {MAC})
        assert asked == ["2001:db8:285:a::77"] and six == {"local": {MAC}, "seen": set(), "waiting": set()}

    def test_a_lease_in_a_prefix_the_host_is_not_on_places_nobody(self, presence, monkeypatch):
        leases = {MAC: [_lease("2001:db8:999::77", 10, mac_hex=MAC_HEX)]}
        run, asked = self._wire(presence, monkeypatch, "", leases=leases)
        assert presence._ipv6_pass("ip", {MAC}) == {"local": set(), "seen": set(), "waiting": set()}
        assert asked == []

    def test_a_stale_entry_is_asked_and_a_device_whose_datagram_was_not_sent_waits(self, presence, monkeypatch):
        neigh = "2001:db8:285:a::5 dev eth0 lladdr aa:bb:cc:85:00:01 STALE\n2001:db8:285:a::6 dev eth0 lladdr aa:bb:cc:85:00:02 STALE\n"
        run, asked = self._wire(presence, monkeypatch, [neigh, neigh], leases={}, sent={"2001:db8:285:a::5"})
        six = presence._ipv6_pass("ip", {MAC, "aa:bb:cc:85:00:02"})
        assert sorted(asked) == ["2001:db8:285:a::5", "2001:db8:285:a::6"]
        assert six["seen"] == set() and six["waiting"] == {"aa:bb:cc:85:00:02"}, (
            "asked and silent is a miss; not asked waits"
        )

    def test_a_device_last_seen_by_ipv6_that_left_the_table_is_missed_not_forgotten(self, presence, monkeypatch):
        run, asked = self._wire(presence, monkeypatch, "", leases={}, before={MAC})
        six = presence._ipv6_pass("ip", {MAC})
        assert six == {"local": {MAC}, "seen": set(), "waiting": set()}, "no address to ask: a miss, as by IPv4"
        # the control: a device never seen by IPv6 and absent from the table is not this half's to judge
        run, asked = self._wire(presence, monkeypatch, "", leases={}, before=set())
        assert presence._ipv6_pass("ip", {MAC})["local"] == set()

    def test_unreadable_leases_count_no_miss_for_a_device_with_nothing_else_to_ask(self, presence, monkeypatch):
        run, asked = self._wire(presence, monkeypatch, "", leases=RuntimeError("store away"), before={MAC})
        six = presence._ipv6_pass("ip", {MAC})
        assert six["waiting"] == {MAC} and six["seen"] == set()

    def test_an_unreadable_table_says_nothing_about_anybody(self, presence, monkeypatch):
        self._wire(presence, monkeypatch, None, leases={}, before={MAC})
        assert presence._ipv6_pass("ip", {MAC}) is None

    def test_with_ipv6_off_no_ipv6_command_is_run_and_nothing_is_read(self, presence, monkeypatch):
        run, asked = self._wire(presence, monkeypatch, NEIGH6, leases={})
        read = []
        monkeypatch.setattr(presence, "_ipv6_on", lambda: False)
        monkeypatch.setattr(presence, "_leases6_by_mac", lambda macs: read.append(macs) or {})
        assert presence._ipv6_pass("ip", {MAC}) is None
        assert run.ran == [] and read == [] and asked == []
        assert presence._has_active_lease.__doc__ and presence._paired_subnet_for_mac6(MAC) is None and read == []

    def test_a_lease_kea_dhcp6_knows_only_by_duid_matches_no_tracked_device(self, presence, monkeypatch):
        rows = [_lease("2001:db8:285:a::77", 10, mac_hex=""), _lease("2001:db8:285:a::78", 10, mac_hex=MAC_HEX)]
        monkeypatch.setattr(presence, "_leases6", lambda: rows)
        # a tracked MAC that happens to be the tail of the DUID (a DUID-LL holds a link-layer address): still no match
        tail = "00:00:00:00:02:aa"
        assert DUID_HEX.endswith(tail.replace(":", "").upper())
        found = presence._leases6_by_mac([MAC, tail])
        assert list(found) == [MAC] and found[MAC][0]["address"] == "2001:db8:285:a::78"

    def test_an_ipv6_lease_keeps_a_device_from_being_published_offline(self, presence, monkeypatch):
        monkeypatch.setattr(presence, "_leases4_of_mac", lambda mac: [])
        monkeypatch.setattr(presence, "_leases6", lambda: [_lease("2001:db8:285:a::78", 10, mac_hex=MAC_HEX)])
        monkeypatch.setattr(presence, "_ipv6_on", lambda: True)
        assert presence._has_active_lease(MAC) is True
        assert presence._has_active_lease("aa:bb:cc:85:00:02") is False
        assert presence._current_ip_hostname(MAC)[0] == "2001:db8:285:a::78"
        # the control: with IPv6 off the IPv6 lease is not asked for and the answer is the one of 1.3.1
        monkeypatch.setattr(presence, "_ipv6_on", lambda: False)
        monkeypatch.setattr(
            presence, "_leases6", lambda: (_ for _ in ()).throw(AssertionError("IPv6 leases were read"))
        )
        assert presence._has_active_lease(MAC) is False
        assert presence._current_ip_hostname(MAC) == (None, None)

    def test_unreadable_ipv6_leases_count_as_a_lease(self, presence, monkeypatch):
        monkeypatch.setattr(presence, "_leases4_of_mac", lambda mac: [])
        monkeypatch.setattr(presence, "_ipv6_on", lambda: True)
        monkeypatch.setattr(presence, "_leases6", lambda: (_ for _ in ()).throw(RuntimeError("away")))
        assert presence._has_active_lease(MAC) is True, "could not ask is never 'holds none'"


class TestPresenceProbeOrder:
    def test_ipv4_addresses_are_ordered_as_they_were(self, presence):
        assert presence.probe_batch(["10.0.0.11", "10.0.0.9", "10.0.0.9"], {}, 5) == ["10.0.0.9", "10.0.0.11"]
        assert presence.probe_batch(["10.0.0.1", "10.0.0.2"], {"10.0.0.1": 3}, 1) == ["10.0.0.2"]

    def test_an_ipv6_address_is_ordered_by_its_number_after_ipv4(self, presence):
        mixed = ["2001:db8::10", "fe80::1%eth0", "10.0.0.9", "2001:db8::9"]
        assert presence.probe_batch(mixed, {}, 9) == ["10.0.0.9", "2001:db8::9", "2001:db8::10", "fe80::1%eth0"]

    def test_the_control_the_order_of_1_3_1_raised_on_an_ipv6_address(self):
        def order_1_3_1(ip, last_asked):
            return last_asked.get(ip, -1), tuple(int(part) for part in ip.split("."))

        assert order_1_3_1("10.0.0.9", {}) == (-1, (10, 0, 0, 9))
        with pytest.raises(ValueError):
            order_1_3_1("2001:db8::9", {})


# ── Network Discovery ────────────────────────────────────────────────────────


def _subnet6_of(address):
    addr = ipaddress.IPv6Address(address)
    for sid, info in MAP6.items():
        if int(addr) >> 64 == int(ipaddress.IPv6Address(info["cidr"].split("/")[0])) >> 64:
            return sid
    return None


def _by_who(rows):
    return {r["who"]: r for r in rows}


class TestDiscoveryNeighbors:
    def test_the_table_is_parsed_and_dead_or_nameless_entries_are_left_out(self, discovery):
        text = (
            NEIGH6
            + "ff02::1 dev eth0 lladdr 33:33:00:00:00:01 NOARP\n2001:db8:285:a::8 dev eth0 lladdr aa:bb:cc:85:00:08 FAILED\n"
        )
        entries = discovery.parse_neighbors6(text)
        assert [(e["address"], e["mac"], e["state"], e["router"], e["link_local"]) for e in entries] == [
            ("fe80::1", "00:11:22:33:44:55", "REACHABLE", True, True),
            ("2001:db8:285:a::5", MAC, "STALE", False, False),
            ("fe80::a8bb:ccff:fe85:1", MAC, "REACHABLE", False, True),
            ("2001:db8:285:a:1c2d:3eff:fe4f:5a6b", "aa:bb:cc:85:00:02", "DELAY", False, False),
        ]

    def test_the_read_is_one_list_args_command_and_a_failure_is_none(self, discovery, monkeypatch):
        """STAND-IN: `subprocess.run`."""
        run = _Run({("-6", "neigh", "show"): NEIGH6})
        monkeypatch.setattr(discovery, "_ip_binary", lambda: "/sbin/ip")
        monkeypatch.setattr(discovery.subprocess, "run", run)
        assert len(discovery._neighbor_table6()) == 4
        assert run.ran == [("-6", "neigh", "show")]
        monkeypatch.setattr(discovery.subprocess, "run", _Run({}))
        assert discovery._neighbor_table6() is None, "a failed read is 'could not read', never an empty table"
        monkeypatch.setattr(discovery, "_ip_binary", lambda: None)
        assert discovery._neighbor_table6() is None


class TestDiscoveryPassiveRows:
    def _rows(self, discovery, leases=(), reservations=(), neigh="", v4=None, can6=everything, **kw):
        return discovery.passive_rows(
            list(leases),
            list(reservations),
            discovery.parse_neighbors6(neigh),
            v4 or {},
            _subnet6_of,
            can6,
            MAP6,
            **kw,
        )

    def test_a_device_in_the_neighbor_table_that_kea_dhcp6_does_not_know_is_the_finding(self, discovery):
        neigh = "2001:db8:285:a:1c2d:3eff:fe4f:5a6b dev eth0 lladdr aa:bb:cc:85:00:02 REACHABLE\n"
        rows = self._rows(
            discovery, leases=[_lease("2001:db8:285:a::77", 10, mac_hex=MAC_HEX, hostname="nas")], neigh=neigh
        )
        found = _by_who(rows)
        assert found["aa:bb:cc:85:00:02"]["status"] == "unknown"
        assert discovery.PASSIVE_STATUS_LABELS["unknown"] == "On the network, not from DHCP"
        assert found["aa:bb:cc:85:00:02"]["macs"] == ["aa:bb:cc:85:00:02"] and found["aa:bb:cc:85:00:02"][
            "subnets"
        ] == ["six-a"]
        assert found[MAC]["status"] == "lease" and found[MAC]["on_link"] is False and found[MAC]["hostname"] == "nas"
        assert rows[0]["status"] == "unknown", "the finding is listed first"

    def test_it_is_linked_to_the_ipv4_client_of_the_same_hardware_address_and_is_not_unknown(self, discovery):
        neigh = "2001:db8:285:a:1c2d:3eff:fe4f:5a6b dev eth0 lladdr aa:bb:cc:85:00:02 REACHABLE\n"
        v4 = {"aa:bb:cc:85:00:02": [{"ip": "192.168.1.20", "subnet": "LAN-A"}]}
        row = self._rows(discovery, neigh=neigh, v4=v4)[0]
        assert row["status"] == "ipv4" and row["ipv4"] == [{"ip": "192.168.1.20", "subnet": "LAN-A"}]
        # the control: with no IPv4 client of that hardware address it is the finding
        assert self._rows(discovery, neigh=neigh)[0]["status"] == "unknown"

    def test_a_link_local_address_is_shown_as_such_beside_the_known_address_and_is_not_a_device_of_its_own(
        self, discovery
    ):
        neigh = "fe80::a8bb:ccff:fe85:1 dev eth0 lladdr aa:bb:cc:85:00:01 REACHABLE\n"
        rows = self._rows(discovery, leases=[_lease("2001:db8:285:a::77", 10, mac_hex=MAC_HEX)], neigh=neigh)
        assert len(rows) == 1 and rows[0]["status"] == "lease" and rows[0]["link_local_only"] is False
        assert [(a["text"], a["link_local"]) for a in rows[0]["addresses"]] == [
            ("2001:db8:285:a::77", False),
            ("fe80::a8bb:ccff:fe85:1", True),
        ]
        assert sum(1 for r in rows if r["status"] == "unknown") == 0
        # the control: the same entry of a hardware address nothing else knows IS a device on the network, marked link-local only
        alone = self._rows(discovery, neigh=neigh)
        assert len(alone) == 1 and alone[0]["status"] == "unknown" and alone[0]["link_local_only"] is True

    def test_a_reservation_by_hardware_address_makes_its_neighbor_entries_known(self, discovery):
        neigh = "2001:db8:285:a:aaaa:bbbb:cccc:dddd dev eth0 lladdr aa:bb:cc:85:00:01 STALE\n"
        rows = self._rows(
            discovery, reservations=[_res(MAC_HEX, 0, 10, ["2001:db8:285:a::5"], hostname="res")], neigh=neigh
        )
        assert len(rows) == 1 and rows[0]["status"] == "reservation" and rows[0]["on_link"] is True
        assert [a["text"] for a in rows[0]["addresses"]] == ["2001:db8:285:a::5", "2001:db8:285:a:aaaa:bbbb:cccc:dddd"]

    def test_a_lease_known_only_by_duid_is_joined_by_its_address(self, discovery):
        neigh = "2001:db8:285:a::77 dev eth0 lladdr aa:bb:cc:85:00:02 REACHABLE\n"
        rows = self._rows(
            discovery, leases=[_lease("2001:0db8:0285:000a::0077", 10, hostname="duid-only")], neigh=neigh
        )
        assert len(rows) == 1 and rows[0]["status"] == "lease"
        assert rows[0]["macs"] == ["aa:bb:cc:85:00:02"] and rows[0]["duids"] == ["00:03:00:01:00:00:00:00:02:aa"]
        assert rows[0]["addresses"] == [
            {"text": "2001:db8:285:a::77", "link_local": False, "sources": ["lease", "neighbor"]}
        ]
        # the control: a neighbor at a different address is a second device, and kea-dhcp6 does not know it
        far = "2001:db8:285:a::78 dev eth0 lladdr aa:bb:cc:85:00:02 REACHABLE\n"
        rows = self._rows(discovery, leases=[_lease("2001:db8:285:a::77", 10)], neigh=far)
        assert sorted(r["status"] for r in rows) == ["lease", "unknown"]

    def test_a_delegated_prefix_is_shown_with_its_length(self, discovery):
        rows = self._rows(discovery, leases=[_lease("2001:db8:285:f000::", 10, lease_type="IA_PD", prefix_len=56)])
        assert rows[0]["addresses"][0]["text"] == "2001:db8:285:f000::/56"

    def test_scope_is_judged_before_anything_is_matched(self, discovery):
        """A restricted caller (IPv6 subnet 10 only): the lease, the reservation and the neighbor of subnet 20 do not exist."""
        leases = [_lease("2001:db8:285:b::77", 20, mac_hex=MAC_HEX, hostname="hidden-lease")]
        reservations = [_res("AABBCC850003", 0, 20, ["2001:db8:285:b::5"], hostname="hidden-res")]
        neigh = (
            "2001:db8:285:a:1::1 dev eth0 lladdr aa:bb:cc:85:00:01 REACHABLE\n"
            "2001:db8:285:b:1::2 dev eth0 lladdr aa:bb:cc:85:00:04 REACHABLE\n"
            "fe80::4 dev eth0 lladdr aa:bb:cc:85:00:04 REACHABLE\n"
            "fe80::1 dev eth0 lladdr aa:bb:cc:85:00:01 REACHABLE\n"
            "2001:db8:999::9 dev eth0 lladdr aa:bb:cc:85:00:05 REACHABLE\n"
        )
        rows = self._rows(discovery, leases=leases, reservations=reservations, neigh=neigh, can6=only(10))
        text = json.dumps(rows)
        assert len(rows) == 1 and rows[0]["macs"] == [MAC]
        assert rows[0]["status"] == "unknown", (
            "the lease of this hardware address in the hidden subnet is not known to this caller"
        )
        assert [a["text"] for a in rows[0]["addresses"]] == ["2001:db8:285:a:1::1", "fe80::1"], (
            "its own link-local address is shown beside the address the caller may see"
        )
        for hidden in (
            "hidden",
            "285:b:",
            "six-b",
            "aa:bb:cc:85:00:03",
            "aa:bb:cc:85:00:04",
            "fe80::4",
            "2001:db8:999",
            "85:00:05",
        ):
            assert hidden not in text, hidden
        # the control: the caller who may see everything gets all of it, and the lease makes the device known
        rows = self._rows(discovery, leases=leases, reservations=reservations, neigh=neigh)
        found = _by_who(rows)
        assert found[MAC]["status"] == "lease" and len(rows) == 4
        assert found["aa:bb:cc:85:00:05"]["subnets"] == [], (
            "an address in no IPv6 subnet Jen knows is for accounts that see everything"
        )

    def test_what_could_not_be_read_is_not_judged(self, discovery):
        neigh = "2001:db8:285:a:1::1 dev eth0 lladdr aa:bb:cc:85:00:01 REACHABLE\n"
        assert self._rows(discovery, neigh=neigh, kea_read=False)[0]["status"] == "unjudged"
        assert self._rows(discovery, neigh=neigh, ipv4_read=False)[0]["status"] == "unjudged"
        assert discovery.PASSIVE_STATUS_LABELS["unjudged"] == "On the network"
        # the control: with both read the same device is the finding
        assert self._rows(discovery, neigh=neigh)[0]["status"] == "unknown"

    def test_the_router_is_marked(self, discovery):
        rows = self._rows(discovery, neigh="fe80::1 dev eth0 lladdr 00:11:22:33:44:55 router REACHABLE\n")
        assert rows[0]["router"] is True and rows[0]["link_local_only"] is True


def sweeps(source):
    """What in a plugin's source would be a scan of IPv6 space. Returns the findings, [] for none.

    - any use of a NETWORK object of IPv6 or of either family (`IPv6Network`, `IPv6Interface`, `ip_network`, `ip_interface`): with none
      of them there is nothing to walk, so there is no `IPv6Network(...).hosts()` and no loop over a prefix; containment is asked of Jen
      (`plugin_api.subnet6_for_ip`);
    - `.hosts()` on anything but a name bound to an `IPv4Network`;
    - `-6` handed to any command but `ip -6 neigh show`;
    - a multicast group, an ICMPv6 or IPv6 socket, a ping."""
    found = []
    tree = ast.parse(source)
    docstrings = _docstrings(tree)
    for node in ast.walk(tree):
        name = node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""
        if name in ("IPv6Network", "IPv6Interface", "ip_network", "ip_interface"):
            found.append(f"line {node.lineno}: {name}")
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("hosts", "subnets")
        ):
            found.append(f"line {node.lineno}: .{node.func.attr}()")
        if (
            isinstance(node, ast.Name)
            and node.id in ("AF_INET6",)
            or isinstance(node, ast.Attribute)
            and node.attr in ("AF_INET6", "IPPROTO_ICMPV6")
        ):
            found.append(f"line {node.lineno}: an IPv6 socket")
        if isinstance(node, (ast.List, ast.Tuple)):
            words = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            if "-6" in words and words != ["-6", "neigh", "show"]:
                found.append(f"line {node.lineno}: -6 in a command that is not `ip -6 neigh show`: {words}")
            if (
                any(w in ("ping", "ping6", "nmap", "ndisc6", "rdisc6", "fping", "fping6") for w in words)
                and "-6" in words
            ):
                found.append(f"line {node.lineno}: an IPv6 probe command")
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in docstrings
            and (
                re.search(r"\bff0[0-9a-f]::", node.value, re.I) or node.value in ("ping6", "ndisc6", "rdisc6", "fping6")
            )
        ):
            found.append(f"line {node.lineno}: {node.value!r}")
    return found


def _docstrings(tree):
    """The ids of the string constants that are docstrings: prose, which may name what the code must not do."""
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                out.add(id(first.value))
    return out


class TestDiscoveryNeverSweeps:
    def test_the_plugin_never_walks_or_probes_ipv6_space(self):
        assert sweeps(_source("network-discovery")) == []

    def test_the_ipv6_neighbor_read_is_the_only_ipv6_command(self):
        commands = re.findall(r'\[ip_bin, "-6"[^\]]*\]', _source("network-discovery"))
        assert commands == ['[ip_bin, "-6", "neigh", "show"]']

    @pytest.mark.parametrize(
        "mutation",
        [
            "for host in ipaddress.IPv6Network(cidr).hosts():\n    probe(host)\n",
            "targets = [str(a) for a in ipaddress.ip_network(cidr)]\n",
            "for a in net.hosts():\n    pass\n",
            'subprocess.run(["nmap", "-6", "-sn", cidr])\n',
            'subprocess.run(["ping", "-6", "-c", "1", "ff02::1%eth0"])\n',
            'sock.sendto(b"", ("ff02::1", 9))\n',
            "sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)\n",
            'subprocess.run([ip_bin, "-6", "neigh", "flush", "all"])\n',
            "blocks = list(ipaddress.IPv6Interface(text).network.subnets(new_prefix=120))\n",
        ],
    )
    def test_the_control_each_way_of_scanning_is_refused(self, mutation):
        assert sweeps(_source("network-discovery") + "\n" + mutation), mutation

    def test_the_ipv4_sweep_is_what_it_was(self, discovery):
        assert discovery.scan_scope_error("2001:db8:285:a::/64"), (
            "an IPv6 prefix handed to the IPv4 scan is refused, not scanned"
        )
        assert discovery.scan_scope_error("192.168.1.0/24") is None

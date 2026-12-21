# ruff: noqa: F811 - the fixtures `dns`, `v6`, `tables` and `adguard6` are imported from earlier tests and asked for by name
"""
tests/test_q281_plugins_dns_sync.py
───────────────────────────────────
Q281 (7.4.0-beta.3), Jen's side of DNS Sync 1.3.2: the BUNDLED copy, run against the real database driver, the real `jen.plugin_api` over Kea's
own tables (IPv4 and IPv6) and the real local HTTP server of `tests/test_q279_plugins_dns_sync.py`.

  TestOneNameIsOneClientInTheFinalNames  (DO) an AAAA named like a name the A half SUFFIXED for another client (`nasr-2`) is skipped unless it is
                                         that client's; two AAAA of one client under one name are one record (M70)
  TestTheDuidCarriesTheHardwareAddress   (DO P3) a lease with no captured hardware address has the one its DUID-LL or DUID-LLT carries; a DUID-EN
                                         gives none; a captured hardware address wins over the DUID's
  TestAnIpv4ReservationIdentifier        (M75) only a type 0 identifier is a hardware address: a client id that looks like one is not a MAC

STAND-INS: as `tests/test_q280_plugins_dns_sync.py`. The database, the driver, `jen.plugin_api` and the plugin's code are real.
"""

import pytest

import tests.test_q279_plugins_dns_sync as q279  # noqa: F401
from tests.test_q271 import NET_A, SUBNET_A, _host, _lease, tables  # noqa: F401
from tests.test_q279_plugins_dns_sync import (  # noqa: F401
    PREFIX_A,
    S6_A,
    _insert_lease6,
    adguard6,
    dns,
    dns_names,
    ds_tables,
    v6,
    world6,
)

REASON = "its name is shared by more than one client"
DUID_LL = "00030001"  # DUID-LL, link-layer type 1 (Ethernet)
DUID_LLT = "000100012f3c4d5e"  # DUID-LLT, link-layer type 1, a time
DUID_EN = "0002000009bfaabbccdd"  # DUID-EN: an enterprise number and an identifier, no hardware address
DUID_UUID = "00040102030405060708090a0b0c0d0e0f10"  # DUID-UUID


def _aaaa(adguard, prefix):
    return {(name, ip) for name, ip in dns_names(adguard) if name.startswith(prefix) and ":" in ip}


def _a(adguard, prefix):
    return {(name, ip) for name, ip in dns_names(adguard) if name.startswith(prefix) and ":" not in ip}


def _sync(dns, adguard):
    tid = dns.add(adguard.url, publish_ipv6=1)
    dns.sync(tid)
    return tid


class TestOneNameIsOneClientInTheFinalNames:
    X, Y, Q = "0200000281A1", "0200000281B2", "0200000281C3"

    def _two_clients_of_nasr(self, db):
        _lease(db, f"{NET_A}.21", self.X, SUBNET_A, "nasr")
        _lease(db, f"{NET_A}.22", self.Y, SUBNET_A, "nasr")

    def test_an_aaaa_named_like_the_suffixed_name_of_another_client_is_skipped(self, dns, v6, adguard6):
        self._two_clients_of_nasr(v6)
        _insert_lease6(v6, f"{PREFIX_A}::22", DUID_LL + self.Q.lower(), S6_A, "nasr-2", mac=self.Q)
        tid = _sync(dns, adguard6)
        assert _a(adguard6, "nasr") == {("nasr", f"{NET_A}.21"), ("nasr-2", f"{NET_A}.22")}
        assert _aaaa(adguard6, "nasr") == set(), "the AAAA of a third client sits on the name the A half gave client Y"
        assert [r for r in dns.rows(tid) if r[0].startswith("nasr") and r[1] == 6] == []

    def test_the_preview_says_why(self, dns, v6, adguard6):
        self._two_clients_of_nasr(v6)
        _insert_lease6(v6, f"{PREFIX_A}::22", DUID_LL + self.Q.lower(), S6_A, "nasr-2", mac=self.Q)
        tid = dns.add(adguard6.url, publish_ipv6=1)
        plan, *_rest = dns.mod._plan_for_target(dns.target(tid))
        skipped = [row for row in plan["v6"]["skipped"] if row[1] == "nasr-2"]
        assert len(skipped) == 1 and skipped[0][0] == f"{PREFIX_A}::22" and REASON in skipped[0][2], skipped

    def test_the_same_with_no_hardware_address_and_a_duid_that_carries_none_is_skipped(self, dns, v6, adguard6):
        self._two_clients_of_nasr(v6)
        _insert_lease6(v6, f"{PREFIX_A}::22", DUID_EN, S6_A, "nasr-2")
        _sync(dns, adguard6)
        assert _aaaa(adguard6, "nasr") == set()

    def test_the_client_that_owns_the_suffixed_name_keeps_its_aaaa(self, dns, v6, adguard6):
        """The control: client Y's own IPv6 lease is named `nasr` (its hardware address is Y's), and its AAAA is `nasr-2`, as its A is."""
        self._two_clients_of_nasr(v6)
        _insert_lease6(v6, f"{PREFIX_A}::22", DUID_LL + self.Y.lower(), S6_A, "nasr", mac=self.Y)
        _sync(dns, adguard6)
        assert _aaaa(adguard6, "nasr") == {("nasr-2", f"{PREFIX_A}::22")}

    def test_a_name_no_a_record_ends_with_is_untouched(self, dns, v6, adguard6):
        self._two_clients_of_nasr(v6)
        _insert_lease6(v6, f"{PREFIX_A}::23", DUID_LL + self.Q.lower(), S6_A, "nasr-9", mac=self.Q)
        _sync(dns, adguard6)
        assert _aaaa(adguard6, "nasr") == {("nasr-9", f"{PREFIX_A}::23")}

    def test_a_published_aaaa_that_is_skipped_now_is_removed_through_the_ledger(self, dns, v6, adguard6):
        self._two_clients_of_nasr(v6)
        _insert_lease6(v6, f"{PREFIX_A}::22", DUID_LL + self.Q.lower(), S6_A, "nasr-2", mac=self.Q)
        tid = dns.add(adguard6.url, publish_ipv6=1)
        dns.ledger(tid, "nasr-2", f"{PREFIX_A}::22", source="lease", family=6)
        adguard6.rewrites.add(("nasr-2.lan", f"{PREFIX_A}::22"))
        dns.sync(tid)
        assert ("nasr-2.lan", f"{PREFIX_A}::22") not in adguard6.rewrites
        assert [r for r in dns.rows(tid) if r[1] == 6 and r[0].startswith("nasr")] == []

    def test_two_aaaa_of_one_client_under_one_name_are_one_record_the_lowest(self, dns, v6, adguard6):
        """M70: two IPv6 leases of one client (two DUIDs, one captured hardware address) under the name of its A record."""
        _lease(v6, f"{NET_A}.31", self.X, SUBNET_A, "twoaaaa")
        _insert_lease6(v6, f"{PREFIX_A}::3b", DUID_LL + self.X.lower(), S6_A, "twoaaaa", mac=self.X)
        _insert_lease6(v6, f"{PREFIX_A}::3a", DUID_LLT + self.X.lower(), S6_A, "twoaaaa", mac=self.X)
        tid = _sync(dns, adguard6)
        assert _aaaa(adguard6, "twoaaaa") == {("twoaaaa", f"{PREFIX_A}::3a")}
        assert [r for r in dns.rows(tid) if r[0].startswith("twoaaaa") and r[1] == 6] == [
            ("twoaaaa", 6, f"{PREFIX_A}::3a", "lease")
        ]


class TestTheDuidCarriesTheHardwareAddress:
    MAC_B = "0200000281B1"  # the lower IPv4 address of the name: `dn`
    MAC_A = "0200000281A1"  # the higher: `dn-2`

    def _two_clients(self, db, name):
        _lease(db, f"{NET_A}.41", self.MAC_B, SUBNET_A, name)
        _lease(db, f"{NET_A}.42", self.MAC_A, SUBNET_A, name)

    @pytest.mark.parametrize("duid", [DUID_LL, DUID_LLT])
    def test_a_duid_ll_or_llt_with_no_captured_address_takes_the_name_of_its_client(self, dns, v6, adguard6, duid):
        self._two_clients(v6, "dnx")
        _insert_lease6(v6, f"{PREFIX_A}::42", duid + self.MAC_A.lower(), S6_A, "dnx")
        _sync(dns, adguard6)
        assert _a(adguard6, "dnx") == {("dnx", f"{NET_A}.41"), ("dnx-2", f"{NET_A}.42")}
        assert _aaaa(adguard6, "dnx") == {("dnx-2", f"{PREFIX_A}::42")}

    @pytest.mark.parametrize("duid", [DUID_EN, DUID_UUID])
    def test_a_duid_en_or_uuid_gives_no_hardware_address_and_the_aaaa_is_skipped(self, dns, v6, adguard6, duid):
        self._two_clients(v6, "dny")
        _insert_lease6(v6, f"{PREFIX_A}::42", duid, S6_A, "dny")
        _sync(dns, adguard6)
        assert _a(adguard6, "dny") == {("dny", f"{NET_A}.41"), ("dny-2", f"{NET_A}.42")}
        assert _aaaa(adguard6, "dny") == set()

    def test_the_captured_hardware_address_wins_over_the_one_in_the_duid(self, dns, v6, adguard6):
        self._two_clients(v6, "dnz")
        _insert_lease6(v6, f"{PREFIX_A}::42", DUID_LL + self.MAC_A.lower(), S6_A, "dnz", mac=self.MAC_B)
        _sync(dns, adguard6)
        assert _aaaa(adguard6, "dnz") == {("dnz", f"{PREFIX_A}::42")}, (
            "the hardware address says client B, whose name is `dnz`"
        )

    def test_a_duid_ll_of_another_link_layer_gives_none(self, dns, v6, adguard6):
        self._two_clients(v6, "dnw")
        _insert_lease6(v6, f"{PREFIX_A}::42", "00030006" + self.MAC_A.lower(), S6_A, "dnw")
        _sync(dns, adguard6)
        assert _aaaa(adguard6, "dnw") == set()


class TestAnIpv4ReservationIdentifier:
    def test_a_client_id_that_looks_like_a_mac_is_not_one(self, dns, v6, adguard6):
        """M75: client 1 holds `cid` by a client-id reservation (type 3) whose bytes are the IPv6 lease's hardware address; client 2 holds
        it by a lease. The AAAA belongs to neither as far as anyone can show, so it is skipped; read as a MAC it would match client 1."""
        aaaa_mac = "0200000281D4"
        _host(v6, aaaa_mac, 3, SUBNET_A, f"{NET_A}.50", "cid")
        _lease(v6, f"{NET_A}.51", "0200000281E5", SUBNET_A, "cid")
        _insert_lease6(v6, f"{PREFIX_A}::61", DUID_EN, S6_A, "cid", mac=aaaa_mac)
        _sync(dns, adguard6)
        assert _a(adguard6, "cid") == {("cid", f"{NET_A}.50"), ("cid-2", f"{NET_A}.51")}
        assert _aaaa(adguard6, "cid") == set()

    def test_a_hardware_address_reservation_is_one(self, dns, v6, adguard6):
        """The control: the same reservation by hardware address (type 0) is client 1's MAC, and its AAAA is `cid`."""
        aaaa_mac = "0200000281D4"
        _host(v6, aaaa_mac, 0, SUBNET_A, f"{NET_A}.50", "cid")
        _lease(v6, f"{NET_A}.51", "0200000281E5", SUBNET_A, "cid")
        _insert_lease6(v6, f"{PREFIX_A}::61", DUID_EN, S6_A, "cid", mac=aaaa_mac)
        _sync(dns, adguard6)
        assert _aaaa(adguard6, "cid") == {("cid", f"{PREFIX_A}::61")}


class TestAFinalNameIsOneAddress:
    """(1.3.2) The A half, IPv4 only and IPv6 off: `dedupe_names` gave `nas-2` to two addresses when one client had typed it."""

    def _world(self, db):
        _lease(db, f"{NET_A}.62", "0200000281F2", SUBNET_A, "dup")
        _lease(db, f"{NET_A}.63", "0200000281F3", SUBNET_A, "dup")
        _lease(db, f"{NET_A}.64", "0200000281F4", SUBNET_A, "dup-2")

    def test_the_client_that_typed_the_suffixed_name_keeps_it(self, dns, tables, adguard6):
        self._world(tables)
        tid = dns.add(adguard6.url)
        dns.sync(tid)
        assert _a(adguard6, "dup") == {("dup", f"{NET_A}.62"), ("dup-3", f"{NET_A}.63"), ("dup-2", f"{NET_A}.64")}
        assert sorted(r[0] for r in dns.rows(tid) if r[0].startswith("dup")) == ["dup", "dup-2", "dup-3"]

    def test_a_server_that_holds_the_old_duplicate_is_corrected_through_the_ledger(self, dns, tables, adguard6):
        """What 1.3.1 left: `dup-2` is the record of the client that did not type it. The next sync updates it to the one that did and adds `dup-3`."""
        self._world(tables)
        tid = dns.add(adguard6.url)
        dns.ledger(tid, "dup", f"{NET_A}.62")
        dns.ledger(tid, "dup-2", f"{NET_A}.63")
        adguard6.rewrites.add(("dup.lan", f"{NET_A}.62"))
        adguard6.rewrites.add(("dup-2.lan", f"{NET_A}.63"))
        dns.sync(tid)
        assert _a(adguard6, "dup") == {("dup", f"{NET_A}.62"), ("dup-3", f"{NET_A}.63"), ("dup-2", f"{NET_A}.64")}
        assert ("dup-2.lan", f"{NET_A}.63") not in adguard6.rewrites

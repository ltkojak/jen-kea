# ruff: noqa: F811 - the fixtures `dns`, `v6`, `tables`, `adguard6` and `pihole` are imported from earlier tests and asked for by name
"""
tests/test_q280_plugins_dns_sync.py
───────────────────────────────────
Q280 (7.4.0-beta.3), Jen's side of DNS Sync 1.3.1: the BUNDLED copy, run against the real database driver, the real `jen.plugin_api` over Kea's
own tables (IPv4 and IPv6) and real local HTTP servers, the stand-ins of `tests/test_q279_plugins_dns_sync.py`.

  TestOneNameIsOneClient          (R4) a name two clients send is decided once for both families: the AAAA of a client that cannot be matched to either
                                  A is skipped with the reason and never suffixed on its own; one whose captured MAC is a client's A takes that A's name;
                                  a published AAAA that is skipped now is removed through the ledger
  TestAListThatIsNotRewrites      (CY) an AdGuard Home entry with no `domain` or no `answer`, or one that is no text, and a Pi-hole host that is no text,
                                  are a failed read: nothing is written, the ledger is untouched; a line of text that is no record is still a foreign record
  TestTheSwitchOffWithIpv6OnInJen (DH 14dA) the switch off sends the 1.2.1 requests of `tests/vectors/q279_dns_sync_1_2_1_requests.json` while IPv6 is ON
                                  in Jen and the world holds IPv6 leases and reservations

STAND-INS: the DNS servers are the real local HTTP servers of `tests/test_q279_plugins_dns_sync.py` (`AdGuard6`; `PiHole` is BUILT FROM DOCUMENTATION);
Kea is its own tables in the test database read through the door's SQL engine. The database, the driver, `jen.plugin_api` and the plugin's code are real.
The page tests (R8, DD, DH 14dF) are in `tests/test_q280_plugins_dns_sync_pages.py`.
"""

import json
import os

import pytest

import tests.test_q279_plugins_dns_sync as q279
from tests.test_q271 import NET_A, SUBNET_A, _lease, tables  # noqa: F401
from tests.test_q279_plugins_dns_sync import (  # noqa: F401
    JSON_TYPE,
    NOT_THE_LIST,
    PREFIX_A,
    S6_A,
    _insert_lease6,
    adguard6,
    delete_bodies,
    dns,
    dns_names,
    ds_tables,
    pihole,
    v6,
    world6,
)

MAC_B = "0200000280B1"  # the client with the lower IPv4 address of the name `nas`
MAC_A = "0200000280A1"  # the client with the higher IPv4 address, and the only IPv6 lease
DUID_NAS = "000300010200000280a1"
REASON = "its name is shared by more than one client"


def _two_clients_of_one_name(db, mac6=None):
    """Two IPv4 leases named `nas` (B holds the lower address) and one IPv6 lease named `nas`, the client A's, with kea-dhcp6's captured hardware address or none."""
    _lease(db, f"{NET_A}.5", MAC_B, SUBNET_A, "nas")
    _lease(db, f"{NET_A}.9", MAC_A, SUBNET_A, "nas")
    _insert_lease6(db, f"{PREFIX_A}::9", DUID_NAS, S6_A, "nas", mac=mac6)


def _nas(adguard):
    return {(name, ip) for name, ip in dns_names(adguard) if name.startswith("nas")}


class TestOneNameIsOneClient:
    def test_an_aaaa_that_cannot_be_matched_to_either_client_of_a_shared_name_is_skipped(self, dns, v6, adguard6):
        _two_clients_of_one_name(v6)  # the IPv6 lease carries no hardware address
        tid = dns.add(adguard6.url, publish_ipv6=1)
        dns.sync(tid)
        assert _nas(adguard6) == {("nas", f"{NET_A}.5"), ("nas-2", f"{NET_A}.9")}, (
            "the server holds an AAAA record for a name whose A records are two clients'"
        )
        assert [r for r in dns.rows(tid) if r[0].startswith("nas") and r[1] == 6] == []
        assert dns.last_error(tid) in (None, "")

    def test_the_preview_lists_the_skipped_address_with_the_reason(self, dns, v6, adguard6):
        _two_clients_of_one_name(v6)
        tid = dns.add(adguard6.url, publish_ipv6=1)
        plan, *_rest = dns.mod._plan_for_target(dns.target(tid))
        skipped = [row for row in plan["v6"]["skipped"] if row[1] == "nas"]
        assert len(skipped) == 1 and skipped[0][0] == f"{PREFIX_A}::9" and REASON in skipped[0][2], skipped

    def test_an_aaaa_whose_captured_mac_is_one_clients_takes_that_clients_name(self, dns, v6, adguard6):
        _two_clients_of_one_name(v6, mac6=MAC_A)
        tid = dns.add(adguard6.url, publish_ipv6=1)
        dns.sync(tid)
        assert _nas(adguard6) == {("nas", f"{NET_A}.5"), ("nas-2", f"{NET_A}.9"), ("nas-2", f"{PREFIX_A}::9")}
        assert [r for r in dns.rows(tid) if r[0].startswith("nas")] == [
            ("nas", 4, f"{NET_A}.5", "lease"),
            ("nas-2", 4, f"{NET_A}.9", "lease"),
            ("nas-2", 6, f"{PREFIX_A}::9", "lease"),
        ]

    def test_the_other_clients_mac_does_not_hide_the_name_from_its_owner(self, dns, v6, adguard6):
        _two_clients_of_one_name(v6, mac6=MAC_B)
        tid = dns.add(adguard6.url, publish_ipv6=1)
        dns.sync(tid)
        assert _nas(adguard6) == {("nas", f"{NET_A}.5"), ("nas-2", f"{NET_A}.9"), ("nas", f"{PREFIX_A}::9")}, (
            "client B's AAAA is `nas`, the name of B's A"
        )

    def test_an_aaaa_published_by_1_3_0_is_removed_once_it_is_skipped(self, dns, v6, adguard6):
        """What 1.3.0 wrote for a shared name (nas -> the AAAA of client A, beside nas -> the A of client B) goes at the next sync, through the ledger and nothing else."""
        _two_clients_of_one_name(v6)
        tid = dns.add(adguard6.url, publish_ipv6=1)
        dns.ledger(tid, "nas", f"{PREFIX_A}::9", source="lease", family=6)
        adguard6.rewrites.add(("nas.lan", f"{PREFIX_A}::9"))
        adguard6.rewrites.add(("nas.lan", "2001:db8:ffff::1"))  # a record that is not Jen's, on the same name
        dns.sync(tid)
        assert delete_bodies(adguard6) == [("nas.lan", f"{PREFIX_A}::9")]
        assert ("nas.lan", "2001:db8:ffff::1") in adguard6.rewrites
        assert [r for r in dns.rows(tid) if r[1] == 6 and r[0].startswith("nas")] == []

    def test_a_name_that_is_not_shared_is_untouched(self, dns, v6, adguard6):
        """The control: the 1.3.0 world publishes what it published, a second sync writes nothing."""
        tid = dns.add(adguard6.url, publish_ipv6=1)
        dns.sync(tid)
        assert dns_names(adguard6) == set(q279.V4_WORLD.items()) | set(q279.V6_WORLD.items())
        before = len(adguard6.log)
        dns.sync(tid)
        assert [r["method"] for r in adguard6.log[before:]] == ["GET"]


# ── CY ────────────────────────────────────────────────────────────────────────


class TestAListThatIsNotRewrites:
    ADGUARD = {
        "an entry with no answer": (200, JSON_TYPE, b'[{"domain": "x.lan"}]'),
        "an entry with no domain": (200, JSON_TYPE, b'[{"answer": "10.0.0.5"}]'),
        "an answer that is no text": (200, JSON_TYPE, b'[{"domain": "x.lan", "answer": 5}]'),
        "a domain that is no text": (200, JSON_TYPE, b'[{"domain": null, "answer": "10.0.0.5"}]'),
        "one good entry and one with no answer": (
            200,
            JSON_TYPE,
            b'[{"domain": "nas.lan", "answer": "10.0.0.5"}, {"domain": "x.lan"}]',
        ),
    }
    PIHOLE = {
        "a host that is no text": (200, JSON_TYPE, b'{"config": {"dns": {"hosts": [5]}}}'),
        "a null among the hosts": (200, JSON_TYPE, b'{"config": {"dns": {"hosts": ["10.0.0.5 nas", null]}}}'),
    }

    @pytest.mark.parametrize("label", sorted(ADGUARD))
    def test_adguard_home(self, dns, tables, adguard6, label):
        adguard6.list_answer = self.ADGUARD[label]
        tid = dns.add(adguard6.url)
        dns.ledger(tid, "gone", f"{NET_A}.99")
        dns.sync(tid)
        assert NOT_THE_LIST in (dns.last_error(tid) or ""), dns.last_error(tid)
        assert adguard6.writes() == [], f"{label} was read as an empty server and the sync wrote to it"
        assert dns.rows(tid) == [("gone", 4, f"{NET_A}.99", "lease")]

    @pytest.mark.parametrize("label", sorted(PIHOLE))
    def test_pihole(self, dns, tables, pihole, label):
        pihole.hosts_answer = self.PIHOLE[label]
        tid = dns.add(pihole.url, kind="pihole")
        dns.ledger(tid, "gone", f"{NET_A}.99")
        dns.sync(tid)
        assert NOT_THE_LIST in (dns.last_error(tid) or ""), dns.last_error(tid)
        assert pihole.writes() == [], f"{label} was read as an empty server and the sync wrote to it"
        assert dns.rows(tid) == [("gone", 4, f"{NET_A}.99", "lease")]

    def test_a_line_of_text_that_is_no_record_is_still_a_foreign_record(self, dns, tables, pihole):
        """The control, and the reason a line Jen cannot parse is NOT a failed read on a Pi-hole: it is someone else's and is left alone."""
        pihole.hosts = ["# a comment", "10.0.0.77 a b"]
        tid = dns.add(pihole.url, kind="pihole")
        dns.sync(tid)
        assert dns.last_error(tid) in (None, "")
        assert "# a comment" in pihole.hosts and "10.0.0.77 a b" in pihole.hosts
        assert f"{NET_A}.10 one-a" in pihole.hosts

    def test_the_real_list_of_rewrites_is_still_read(self, dns, tables, adguard6):
        adguard6.rewrites.add(("foreign.lan", "10.0.0.88"))
        tid = dns.add(adguard6.url)
        dns.sync(tid)
        assert dns.last_error(tid) in (None, "")
        assert ("foreign.lan", "10.0.0.88") in adguard6.rewrites
        assert dns_names(adguard6) >= {("one-a", q279.V4_WORLD["one-a"])}


# ── DH 14dA ───────────────────────────────────────────────────────────────────


class TestTheSwitchOffWithIpv6OnInJen:
    """The golden file's world is IPv4 only. These two run it with IPv6 ON in Jen and the world's IPv6 leases and reservations present (`v6`), the
    switch off: the requests must still be the file's, which a switch read as on anywhere would change (AAAA records would be sent)."""

    def _golden(self, dns, server, kind):
        if os.environ.get("Q279_RECORD") == "1":
            pytest.skip("recording is the other file's business")
        run = q279.TestTheSwitchOffIsTheLastReleasesRequests()
        got = run._run(dns, server, kind)
        run._check(kind, got)
        assert not any(":" in row[2] for row in got["ledger"]), "an AAAA row in the ledger with the switch off"
        return got

    def test_adguard_home_with_ipv6_on(self, dns, v6, adguard6):
        got = self._golden(dns, adguard6, "adguard")
        assert not any(":" in answer for _name, answer in dns_names(adguard6))
        assert any(request["method"] == "POST" for request in adguard6.log)
        assert json.dumps(got["first"])  # the requests themselves were compared to the file by `_check`

    def test_pihole_with_ipv6_on(self, dns, v6, pihole):
        self._golden(dns, pihole, "pihole")
        assert not any(":" in line.split()[0] for line in pihole.hosts)

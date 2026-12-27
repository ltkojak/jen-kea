# ruff: noqa: F811 - the fixtures `plugin_app`, `pclient`, `tables` and `world6` are imported by name from earlier tests
"""
tests/test_q285_plugins_pages.py
────────────────────────────────
Q285 lane 12 (7.4.0-beta.4): IPv6 for Wake & Actions 1.4.0, Presence 1.4.0 and Network Discovery 1.5.0, the BUNDLED copies, through the
real app (every bundled plugin enabled, as `tests/test_authz_matrix_plugins.py` does), the real database, the real `jen.plugin_api` and
the door's SQL engine over Kea's own `lease6`, `hosts` and `ipv6_reservations` tables (the world of `tests/test_q279_plugins_dns_sync.py`).

  TestWolPage                    the hosts kea-dhcp6 knows as wake candidates, the not-wakeable ones with the reason, one candidate a hardware
                                 address, scoped by the IPv6 subnet; a viewer has the sentence and no list; kea-dhcp6 unread is a sentence
  TestWolWake                    a host only kea-dhcp6 knows is woken on the paired IPv4 subnet, by the packet and socket of 1.3.1; scoped
  TestWolIpv6OffIsTheOldPage     byte for byte the page of 1.3.1 (tests/fixtures/q285/wol_1_3_1_index.html), and kea-dhcp6 is not asked
  TestPresencePage               the sentence, the IPv6 addresses of a tracked device scoped by their own subnet, the picker, tracking
  TestPresencePass               the real `_neighbor_tick` against the real tables: present by IPv6 alone, the family stored and audited,
                                 gone after three passes; with IPv6 off nothing of it happens
  TestPresenceMigrationFour      the next migration through the real runner: twice, on a table that holds rows, and interrupted
  TestPresenceIpv6OffIsTheOldPage byte for byte the page of 1.3.1
  TestDiscoveryPassivePage       the IPv6 page: each status, link-local, the IPv4 link, Investigate, scoped by the IPv6 subnet
  TestDiscoveryIpv6Off           no IPv6 page, and the index is byte for byte the page of 1.4.0
  TestNothingFaked               the real `ip -6 neigh show` of this machine through each plugin's read, and a real datagram to ::1

STAND-INS, named where used: the neighbor table (a canned `ip -6 neigh show` answer put through each plugin's REAL parser), the wake's
socket send (recorded), and for Presence's pass the host's own prefixes and the wait. Kea's tables are real rows.
"""

import html
import json
import re
import shutil
import socket
import sys
from pathlib import Path

import pytest

from jen import extensions
from jen.services import kea_store
from jen.services.kea_store.model import StoreUnavailable
from jen.services.plugins import run_plugin_migrations
from tests.conftest import restricted_client
from tests.test_authz_matrix_plugins import pclient, plugin_app  # noqa: F401
from tests.test_q271 import MAC_ONE, NET_A, NET_B, SUBNET_A, SUBNET_B, tables  # noqa: F401
from tests.test_q272_plugins import _all, _connect, _exec, _one
from tests.test_q277_page import _set_ipv6
from tests.test_q279_plugins_dns_sync import (  # noqa: F401
    DUID_RES,
    PREFIX_A,
    PREFIX_B,
    PREFIX_U,
    S6_A,
    S6_B,
    S6_U,
    _insert_lease6,
    world6,
)

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = ROOT / "tests" / "fixtures" / "q285"
WOL, PRESENCE, DISCOVERY = "/management/wol/", "/management/presence/", "/network/discovery/"
V4 = {
    SUBNET_A: {"name": "q285-four-a", "cidr": f"{NET_A}.0/24"},
    SUBNET_B: {"name": "q285-four-b", "cidr": f"{NET_B}.0/24"},
}

# hardware addresses of this file
HW_A, HW_B, HW_U = (
    "AABBCC850001",
    "AABBCC850002",
    "AABBCC850003",
)  # reserved by hardware address in A, B and the unpaired subnet
BOTH = "AABBCC71000A"  # `tables` reserves it by IPv4 in A (res-a, .50); this file reserves it by IPv6 in A too
L_A, L_B = (
    "AABBCC850011",
    "AABBCC850012",
)  # hold an IPv6 lease kea-dhcp6 recorded the hardware address with, in A and in B
STRANGER_A, STRANGER_B = "aa:bb:cc:85:00:21", "aa:bb:cc:85:00:22"  # in the neighbor table only


def mac(hexed):
    return ":".join(hexed[i : i + 2] for i in range(0, 12, 2)).lower()


def _plain(page):
    """The page with its signed tokens (CSRF) and its session clock made alike: they carry the second they were made in."""
    page = re.sub(r"[\w-]{8,}\.[\w-]{4,}\.[\w-]{20,}", "TOKEN", page)
    page = re.sub(r"\b1[0-9]{9}\b", "EPOCH", page)
    return re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", "ISO", page)


def _host6_hw(db, mac_hex, subnet6_id, hostname, address):
    import ipaddress

    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id, hostname, dhcp6_client_classes) "
            "VALUES (UNHEX(%s), 0, %s, %s, '')",
            (mac_hex, subnet6_id, hostname),
        )
        cur.execute(
            "INSERT INTO ipv6_reservations (address, prefix_len, type, dhcp6_iaid, host_id) VALUES (%s, 128, 0, NULL, %s)",
            (ipaddress.IPv6Address(address).packed, cur.lastrowid),
        )
    db.commit()


_counter = [0]


def _login(pclient, db, role="admin", subnets=None):
    """Sign `pclient` in as a new account: `subnets` None is every subnet, else the IPv4 subnet ids it may see."""
    _counter[0] += 1
    name = f"q285p{_counter[0]}"
    with db.cursor() as cur:
        cur.execute("DELETE FROM users WHERE username=%s", (name,))
    db.commit()
    restricted_client(pclient, db, allowed_subnets=subnets, role=role, username=name)
    return name


def _wipe_own(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM wol_hosts WHERE mac LIKE 'aa:bb:cc:85:%%' OR label LIKE 'q285-%%'")
        cur.execute("DELETE FROM pr_state WHERE mac LIKE 'aa:bb:cc:85:%%'")
        cur.execute("DELETE FROM pr_tracked WHERE mac LIKE 'aa:bb:cc:85:%%'")
        cur.execute("DELETE FROM audit_log WHERE entity LIKE 'aa:bb:cc:85:%%'")
        cur.execute("DELETE FROM users WHERE username LIKE 'q285p%%'")
    db.commit()


@pytest.fixture
def net(plugin_app, db, monkeypatch, tables, world6):
    """Kea's IPv4 tables (`tables`) and its IPv6 ones (`world6`: IPv6 subnets A and B paired with the IPv4 subnets A and B, U with no
    pair), with this file's rows, and IPv6 ON in Jen. A test that wants it off calls `_set_ipv6(False)`."""
    monkeypatch.setattr(extensions, "SUBNET_MAP", {k: dict(v) for k, v in V4.items()})
    _wipe_own(db)
    _host6_hw(db, HW_A, S6_A, "q285-hw-a", f"{PREFIX_A}:0000:0000:0000:0085")
    _host6_hw(db, HW_B, S6_B, "q285-hw-b", f"{PREFIX_B}::85")
    _host6_hw(db, HW_U, S6_U, "q285-hw-u", f"{PREFIX_U}::85")
    _host6_hw(db, BOTH, S6_A, "q285-both", f"{PREFIX_A}::7a")
    _insert_lease6(db, f"{PREFIX_A}::1:11", "00020001285000000011", S6_A, "q285-lease-a", mac=L_A)
    _insert_lease6(db, f"{PREFIX_B}::1:12", "00020001285000000012", S6_B, "q285-lease-b", mac=L_B)
    kea_store.host6.drop6()
    for name in ("jen_plugin_wol", "jen_plugin_presence"):
        if hasattr(sys.modules[name], "_last_sent"):
            sys.modules[name]._last_sent.clear()
    _set_ipv6(True)
    yield db
    _set_ipv6(False)
    _wipe_own(db)


HIDDEN_FROM_A = (
    "q285-hw-b",
    "q285-hw-u",
    "q285-lease-b",
    "q279d-b",
    "q279d-u",
    mac(HW_B),
    mac(HW_U),
    mac(L_B),
    "279:b::",
    "279:c::",
)


def _page(pclient, path, **kw):
    response = pclient.get(path, **kw)
    assert response.status_code == 200, (path, response.status_code)
    return html.unescape(response.data.decode("utf-8", "replace"))


def _golden(pclient, db, monkeypatch, module_name, golden, path, role, drop):
    """(the page now, the page the older template draws from the same arguments, the arguments)."""
    from flask import render_template_string

    module = sys.modules[module_name]
    seen = []
    real = module.render_template

    def twice(name, **kw):
        new = real(name, **kw)
        old_kw = {k: v for k, v in kw.items() if k not in drop}
        seen.append(
            (_plain(new), _plain(render_template_string((GOLDEN / golden).read_text(encoding="utf-8"), **old_kw)), kw)
        )
        return new

    monkeypatch.setattr(module, "render_template", twice)
    _login(pclient, db, role)
    for _attempt in range(3):  # a clock the page carries can tick between the two renders; a real difference stays
        seen.clear()
        assert pclient.get(path).status_code == 200 and len(seen) == 1
        if seen[0][0] == seen[0][1]:
            break
    return seen[0]


def _refuse_ipv6_reads(monkeypatch):
    """Every IPv6 read of the door raises: a page drawn with IPv6 off must not have asked."""

    def asked(*_a, **_kw):
        raise AssertionError("kea-dhcp6 was asked with IPv6 off")

    monkeypatch.setattr(kea_store, "lease6_page", asked)
    monkeypatch.setattr(kea_store, "reservations6", asked)


# ── Wake & Actions ───────────────────────────────────────────────────────────


def _rows6(page, kind):
    return re.findall(rf'<tr data-wol-row6="{kind}">(.*?)</tr>', page, re.S)


def _candidates(page):
    return json.loads(re.search(r"var WOL_CANDIDATES = (\[.*?\]);\n", page, re.S).group(1))


class TestWolPage:
    def test_the_page_says_what_a_wake_is_and_lists_what_kea_dhcp6_knows(self, net, pclient, db):
        _login(pclient, db)
        page = _page(pclient, WOL)
        assert (
            "Wake-on-LAN is a layer 2 broadcast." in page
            and "is the same packet whatever addresses the device has" in page
        )
        assert "no IPv6 packet is sent" in page and "IPv4 addresses only" not in page
        wakeable = "\n".join(_rows6(page, "wakeable"))
        for name, hexed in (("q285-hw-a", HW_A), ("q285-hw-b", HW_B), ("q285-hw-u", HW_U), ("q285-both", BOTH)):
            assert name in wakeable and mac(hexed) in wakeable
        assert f"{PREFIX_A}::85" in wakeable and "0000:0085" not in wakeable, "the address is shown compressed"
        assert f'href="/client?q={mac(HW_A).replace(":", "%3A")}"' in wakeable, "the row carries the Investigate link"
        not_wakeable = _rows6(page, "not-wakeable")
        assert len(not_wakeable) == 1 and "res-a" in not_wakeable[0]
        assert (
            "Not wakeable. Reserved by DUID. A magic packet needs the hardware address, and a DUID is not one."
            in not_wakeable[0]
        )
        assert "wake_from_row" not in not_wakeable[0] and "<form" not in not_wakeable[0], (
            "nothing to press on a host that cannot be woken"
        )

    def test_a_host_known_from_both_families_is_one_candidate(self, net, pclient, db):
        _login(pclient, db)
        candidates = _candidates(_page(pclient, WOL))
        both = [c for c in candidates if c["mac"] == mac(BOTH)]
        assert len(both) == 1, candidates
        assert both[0]["ip"] == f"{NET_A}.50" and both[0]["ip6"] == [f"{PREFIX_A}::7a"]
        six_only = next(c for c in candidates if c["mac"] == mac(HW_A))
        assert six_only["ip"] == "" and six_only["ip6"] == [f"{PREFIX_A}::85"]
        assert len({c["mac"] for c in candidates}) == len(candidates)

    def test_a_scoped_admin_is_shown_only_the_ipv6_subnets_the_pair_makes_theirs(self, net, pclient, db):
        _login(pclient, db, subnets=[SUBNET_A])
        page = _page(pclient, WOL)
        assert "q285-hw-a" in page and "q285-both" in page and "res-a" in page
        for hidden in HIDDEN_FROM_A:
            assert hidden not in page, hidden
        # the control: the admin of every subnet is shown them
        _login(pclient, db)
        page = _page(pclient, WOL)
        assert "q285-hw-b" in page and "q285-hw-u" in page

    def test_a_viewer_has_the_sentence_and_no_list_and_kea_dhcp6_is_not_asked(self, net, pclient, db, monkeypatch):
        _refuse_ipv6_reads(monkeypatch)
        _login(pclient, db, "viewer")
        page = _page(pclient, WOL)
        assert "Wake-on-LAN is a layer 2 broadcast." in page
        assert 'data-wol-card="kea-dhcp6"' not in page and "q285-hw-a" not in page

    def test_a_kea_dhcp6_that_could_not_be_read_is_a_sentence_of_its_own(self, net, pclient, db, monkeypatch):
        def away(*_a, **_kw):
            raise StoreUnavailable("kea-dhcp6 did not answer marker-q285-store")

        monkeypatch.setattr(kea_store, "reservations6", away)
        _login(pclient, db)
        page = _page(pclient, WOL)
        notes = re.findall(r'data-wol-note="candidates6-unread">(.*?)</div>', page, re.S)
        assert len(notes) == 1 and notes[0].endswith(
            "The hosts kea-dhcp6 knows are not listed. A hardware address can still be typed."
        )
        assert _rows6(page, "wakeable") == [] and "candidates6-none" not in page, "unread is never 'has none'"

    def test_an_ipv6_address_typed_for_a_saved_host_is_said_not_dropped_in_silence(self, net, pclient, db):
        _login(pclient, db)
        data = {"mac": mac(L_A), "label": "q285-saved", "ip": f"{PREFIX_A}::1:11", "secureon": ""}
        page = html.unescape(pclient.post(WOL + "favorites/add", data=data, follow_redirects=True).data.decode())
        assert (
            "The IPv6 address was not kept with the saved host" in page and "q285-saved added to saved hosts." in page
        )
        assert _one(db, "SELECT ip, subnet_id FROM wol_hosts WHERE mac=%s", (mac(L_A),))["ip"] is None
        # the control: with IPv6 off the route is the route of 1.3.1 and says nothing of it
        _exec(db, "DELETE FROM wol_hosts WHERE mac=%s", (mac(L_A),))
        _set_ipv6(False)
        page = html.unescape(pclient.post(WOL + "favorites/add", data=data, follow_redirects=True).data.decode())
        assert "The IPv6 address was not kept" not in page and "q285-saved added to saved hosts." in page


@pytest.fixture
def sends(plugin_app):
    """STAND-IN for the socket send: every wake `_send_wake` was asked for, as (mac, the subnet's CIDR). The packet builder is real."""
    module = sys.modules["jen_plugin_wol"]
    sent = []
    real = module._send_wake

    def record(mac_, cidr, secureon):
        assert module.build_magic_packet(mac_, secureon) is not None
        sent.append((mac_, cidr))

    module._send_wake = record
    module._last_sent.clear()
    yield sent
    module._send_wake = real
    module._last_sent.clear()


def _wake(pclient, hexed):
    return html.unescape(pclient.post(f"{WOL}wake?mac={mac(hexed)}", follow_redirects=True).data.decode())


class TestWolWake:
    def test_a_host_only_kea_dhcp6_knows_is_woken_on_the_paired_ipv4_subnet(self, net, pclient, db, sends):
        _login(pclient, db, subnets=[SUBNET_A])
        page = _wake(pclient, HW_A)
        assert sends == [(mac(HW_A), f"{NET_A}.0/24")], "the IPv4 broadcast of the pair, as for any host of that subnet"
        assert "Wake packet sent" in page
        module = sys.modules["jen_plugin_wol"]
        assert module.wake_targets(f"{NET_A}.0/24") == {"255.255.255.255", f"{NET_A}.255"}
        row = _one(
            db, "SELECT details FROM audit_log WHERE action='WOL_SENT' AND entity=%s ORDER BY id DESC", (mac(HW_A),)
        )
        assert f"subnet_id={SUBNET_A}" in row["details"]

    def test_the_control_with_ipv6_off_the_same_wake_has_no_subnet_and_is_refused(self, net, pclient, db, sends):
        _set_ipv6(False)
        _login(pclient, db, subnets=[SUBNET_A])
        page = _wake(pclient, HW_A)
        assert sends == [] and "That MAC is not on a subnet you can access." in page

    def test_a_scoped_admin_cannot_wake_through_an_ipv6_subnet_that_is_not_theirs(self, net, pclient, db, sends):
        _login(pclient, db, subnets=[SUBNET_A])
        for hexed in (HW_B, HW_U):
            assert "That MAC is not on a subnet you can access." in _wake(pclient, hexed)
        assert sends == []

    def test_an_unpaired_ipv6_subnet_gives_no_subnet_and_only_jens_own_network(self, net, pclient, db, sends):
        _login(pclient, db)
        page = _wake(pclient, HW_U)
        assert sends == [(mac(HW_U), None)]
        assert "Wake packet sent on Jen's own network only" in page

    def test_the_ipv4_subnet_wins_where_jen_knows_the_host_by_ipv4(self, net, pclient, db, sends):
        _login(pclient, db)
        _wake(pclient, BOTH)
        assert sends == [(mac(BOTH), f"{NET_A}.0/24")]


class TestWolIpv6OffIsTheOldPage:
    DROP = ("v6", "wake_needs_pair")

    @pytest.mark.parametrize("role", ["admin", "viewer"])
    def test_with_ipv6_off_the_page_is_byte_for_byte_the_page_of_1_3_1(self, net, pclient, db, monkeypatch, role):
        _set_ipv6(False)
        _refuse_ipv6_reads(monkeypatch)
        _exec(
            db, "INSERT INTO wol_hosts (mac, ip, subnet_id, label) VALUES ('aa:bb:cc:85:00:31', NULL, NULL, 'q285-fav')"
        )
        new, old, kw = _golden(pclient, db, monkeypatch, "jen_plugin_wol", "wol_1_3_1_index.html", WOL, role, self.DROP)
        assert new == old and kw["v6"] is None and "q285-fav" in new
        assert all("ip6" not in c for c in kw["candidates"])

    def test_the_control_with_ipv6_on_the_page_is_not_the_old_one(self, net, pclient, db, monkeypatch):
        new, old, kw = _golden(
            pclient, db, monkeypatch, "jen_plugin_wol", "wol_1_3_1_index.html", WOL, "admin", self.DROP
        )
        assert new != old and kw["v6"]["wakeable"]


# ── Presence ─────────────────────────────────────────────────────────────────


def _track(db, hexed, subnet_id, label, online=None, family=None):
    _exec(
        db,
        "INSERT INTO pr_tracked (mac, label, subnet_id, added_by) VALUES (%s, %s, %s, 'q285')",
        (mac(hexed), label, subnet_id),
    )
    if online is not None:
        _exec(
            db,
            "INSERT INTO pr_state (mac, online, since, last_seen, misses, seen_family) VALUES (%s, %s, UTC_TIMESTAMP(), UTC_TIMESTAMP(), 0, %s)",
            (mac(hexed), 1 if online else 0, family),
        )


class TestPresencePage:
    def test_the_page_says_how_a_device_is_seen_by_ipv6(self, net, pclient, db):
        _login(pclient, db)
        page = _page(pclient, PRESENCE)
        assert "a device present by IPv6 alone is online" in page
        assert (
            "A device that uses privacy addresses holds no lease for them, so it is seen by its neighbor entry and not by a lease."
            in page
        )
        assert (
            "A DUID is not a MAC: a client kea-dhcp6 knows only by DUID cannot be matched to a tracked device." in page
        )
        assert "IPv4-identified devices only" not in page

    def test_a_tracked_device_shows_its_ipv6_lease_and_what_it_was_seen_by(self, net, pclient, db):
        _track(db, L_A, SUBNET_A, "q285-phone", online=True, family="ipv6")
        _login(pclient, db)
        page = _page(pclient, PRESENCE)
        assert re.findall(r"<span[^>]*data-pr-ip6>(.*?)</span>", page) == [f"{PREFIX_A}::1:11"]
        assert re.findall(r"<span[^>]*data-pr-seen>(.*?)</span>", page) == ["seen by IPv6"]
        assert ">lease-based<" not in page, "a device seen by IPv6 is not one whose state follows lease events only"

    def test_an_ipv6_address_in_a_subnet_the_caller_may_not_see_is_not_shown(self, net, pclient, db):
        """The tracked row belongs to IPv4 subnet A; the device's IPv6 lease is in the IPv6 subnet paired with B."""
        _track(db, L_B, SUBNET_A, "q285-roamer", online=True, family="ipv4")
        _login(pclient, db, subnets=[SUBNET_A])
        page = _page(pclient, PRESENCE)
        assert "q285-roamer" in page and "data-pr-ip6" not in page
        for hidden in ("279:b::", "q279d-b"):
            assert hidden not in page, hidden
        # the control: the admin of every subnet is shown the address
        _login(pclient, db)
        assert f"{PREFIX_B}::1:12" in _page(pclient, PRESENCE)

    def test_unreadable_ipv6_leases_are_a_sentence(self, net, pclient, db, monkeypatch):
        _track(db, L_A, SUBNET_A, "q285-phone", online=True, family="ipv4")

        def away(*_a, **_kw):
            raise StoreUnavailable("kea-dhcp6 did not answer")

        monkeypatch.setattr(kea_store, "lease6_page", away)
        _login(pclient, db)
        page = _page(pclient, PRESENCE)
        assert "kea-dhcp6's leases could not be read, so no IPv6 address is shown" in page and "data-pr-ip6" not in page

    def test_the_picker_offers_the_hardware_addresses_of_ipv6_leases_scoped(self, net, pclient, db):
        _login(pclient, db, subnets=[SUBNET_A])
        page = _page(pclient, PRESENCE)
        assert mac(L_A) in page and mac(L_B) not in page
        _login(pclient, db)
        assert mac(L_B) in _page(pclient, PRESENCE)

    def test_a_device_only_kea_dhcp6_knows_is_tracked_under_the_paired_ipv4_subnet(self, net, pclient, db):
        _login(pclient, db, subnets=[SUBNET_A])
        pclient.post(PRESENCE + "track", data={"mac": mac(L_A), "label": "q285-new"}, follow_redirects=True)
        assert _one(db, "SELECT subnet_id FROM pr_tracked WHERE mac=%s", (mac(L_A),)) == {"subnet_id": SUBNET_A}
        page = html.unescape(
            pclient.post(
                PRESENCE + "track", data={"mac": mac(L_B), "label": "q285-not-mine"}, follow_redirects=True
            ).data.decode()
        )
        assert "That tracked entry is not yours to change." in page
        assert _one(db, "SELECT subnet_id FROM pr_tracked WHERE mac=%s", (mac(L_B),)) is None

    def test_the_control_with_ipv6_off_the_same_device_has_no_subnet_and_is_refused(self, net, pclient, db):
        _set_ipv6(False)
        _login(pclient, db, subnets=[SUBNET_A])
        pclient.post(PRESENCE + "track", data={"mac": mac(L_A), "label": "q285-new"}, follow_redirects=True)
        assert _one(db, "SELECT subnet_id FROM pr_tracked WHERE mac=%s", (mac(L_A),)) is None


NEIGH_HOME = f"{PREFIX_A}:1c2d:3eff:fe4f:5a6b dev eth0 lladdr aa:bb:cc:85:00:41 REACHABLE\n"
PRIVACY = "AABBCC850041"  # tracked; holds no lease anywhere; seen only by its neighbor entry


@pytest.fixture
def host(plugin_app, monkeypatch):
    """STAND-INS for what Presence reads of the Jen HOST, put through its real parsers: `ip -6 neigh show` (`.neigh`, a text), the
    host's interface subnets (none by IPv4, so the IPv4 half says nothing; the IPv6 prefix of subnet A), the send and the wait."""
    module = sys.modules["jen_plugin_presence"]

    class Host:
        neigh = NEIGH_HOME
        asked = []

    monkeypatch.setattr(module, "_ip_binary", lambda: "/sbin/ip")
    monkeypatch.setattr(module, "_local_networks", lambda ip_bin: None)
    monkeypatch.setattr(module, "_read_neighbors6", lambda ip_bin: module.parse_neighbor_entries6(Host.neigh))
    monkeypatch.setattr(
        module,
        "_local_networks6",
        lambda ip_bin: module.parse_interface_networks6(f"2: eth0    inet6 {PREFIX_A}::2/64 scope global \n"),
    )
    monkeypatch.setattr(module, "_send_probes6", lambda addresses: Host.asked.extend(addresses) or set(addresses))
    monkeypatch.setattr(module.time, "sleep", lambda _s: None)
    Host.asked = []
    return Host


class TestPresencePass:
    def _state(self, db):
        return _one(db, "SELECT online, misses, seen_family FROM pr_state WHERE mac=%s", (mac(PRIVACY),))

    def test_a_device_present_by_ipv6_alone_is_online_and_the_family_is_stored_and_audited(self, net, db, host):
        module = sys.modules["jen_plugin_presence"]
        _track(db, PRIVACY, SUBNET_A, "q285-privacy")
        module._neighbor_tick()
        assert self._state(db) == {"online": 1, "misses": 0, "seen_family": "ipv6"}
        audit = _one(
            db,
            "SELECT details FROM audit_log WHERE action='PRESENCE_TRANSITION' AND entity=%s ORDER BY id DESC",
            (mac(PRIVACY),),
        )
        assert audit["details"] == "online (seen by IPv6)"
        assert host.asked == [], "its neighbor entry was enough: nothing was sent"

    def test_the_control_with_ipv6_off_the_same_pass_records_nothing(self, net, db, host):
        module = sys.modules["jen_plugin_presence"]
        _set_ipv6(False)
        _track(db, PRIVACY, SUBNET_A, "q285-privacy")
        module._neighbor_tick()
        assert self._state(db) is None

    def test_it_goes_offline_after_three_passes_that_do_not_see_it_and_keeps_what_it_was_seen_by(self, net, db, host):
        module = sys.modules["jen_plugin_presence"]
        _track(db, PRIVACY, SUBNET_A, "q285-privacy")
        module._neighbor_tick()
        host.neigh = ""  # it left, and the kernel dropped its entry
        module._neighbor_tick()
        assert self._state(db) == {"online": 1, "misses": 1, "seen_family": "ipv6"}, "one missed pass flips nothing"
        module._neighbor_tick()
        module._neighbor_tick()
        assert self._state(db)["online"] == 0 and self._state(db)["seen_family"] == "ipv6"
        audit = _one(
            db,
            "SELECT details FROM audit_log WHERE action='PRESENCE_TRANSITION' AND entity=%s ORDER BY id DESC",
            (mac(PRIVACY),),
        )
        assert audit["details"] == "offline"

    def test_a_leased_device_is_asked_at_its_lease_and_an_expiring_ipv4_lease_does_not_publish_it_offline(
        self, net, db, host
    ):
        module = sys.modules["jen_plugin_presence"]
        _track(db, L_A, SUBNET_A, "q285-leased", online=True, family="ipv6")
        host.neigh = ""
        module._neighbor_tick()
        assert host.asked == [f"{PREFIX_A}::1:11"], (
            "one datagram to the address kea-dhcp6 leased it, found by its hardware address"
        )
        module._on_lease_event({"kind": "lease.expired", "mac": mac(L_A)})
        assert _one(db, "SELECT online FROM pr_state WHERE mac=%s", (mac(L_A),)) == {"online": 1}, (
            "it still holds an IPv6 lease: one IPv4 lease ending is not the device leaving"
        )
        # the control: with IPv6 off the IPv6 lease is not looked at, and the same event publishes it offline as 1.3.1 did
        _set_ipv6(False)
        module._on_lease_event({"kind": "lease.expired", "mac": mac(L_A)})
        assert _one(db, "SELECT online FROM pr_state WHERE mac=%s", (mac(L_A),)) == {"online": 0}


class TestQ286KeTheExpiryThatWasHeldBack:
    """KE: an IPv4 lease that ends while an IPv6 lease runs is not published offline (1.4.0), and nothing looked again -
    there is no `lease.expired` for kea-dhcp6, so a device this host cannot see stayed online. 1.4.1 stores the hold and
    looks again on every pass. The IPv4 half of the host says nothing here (`host`): the device is on another VLAN."""

    def _online(self, db):
        return _one(db, "SELECT online FROM pr_state WHERE mac=%s", (mac(L_A),))["online"]

    def _held(self, db):
        return _one(db, "SELECT held_at FROM pr_held WHERE mac=%s", (mac(L_A),))

    def _expire(self, db, host):
        module = sys.modules["jen_plugin_presence"]
        _exec(db, "DELETE FROM pr_held WHERE mac=%s", (mac(L_A),))
        _track(db, L_A, SUBNET_A, "q286-ke", online=True, family="ipv4")
        host.neigh = ""
        module._on_lease_event({"kind": "lease.expired", "mac": mac(L_A)})
        return module

    def test_ke_the_hold_is_stored_and_the_device_goes_offline_when_the_ipv6_lease_is_gone(self, net, db, host):
        """KE."""
        module = self._expire(db, host)
        assert self._online(db) == 1 and self._held(db) is not None, "held, and stored: a restart keeps it"
        module._neighbor_tick()
        assert self._online(db) == 1 and self._held(db) is not None, "the IPv6 lease still runs"
        _exec(db, "DELETE FROM lease6 WHERE hostname='q285-lease-a'")
        module._neighbor_tick()
        assert self._online(db) == 0 and self._held(db) is None
        audit = _one(
            db,
            "SELECT details FROM audit_log WHERE action='PRESENCE_TRANSITION' AND entity=%s ORDER BY id DESC",
            (mac(L_A),),
        )
        assert audit["details"] == "offline"

    def test_ke_unreadable_ipv6_leases_keep_the_hold(self, net, db, host, monkeypatch):
        """KE."""
        module = self._expire(db, host)

        def away(*_a, **_kw):
            raise StoreUnavailable("kea-dhcp6 did not answer")

        monkeypatch.setattr(kea_store, "lease6_page", away)
        module._neighbor_tick()
        assert self._online(db) == 1 and self._held(db) is not None

    def test_ke_an_ipv4_lease_that_is_back_ends_the_hold(self, net, db, host):
        """KE."""
        module = self._expire(db, host)
        module._on_lease_event({"kind": "lease.new", "mac": mac(L_A)})
        assert self._held(db) is None and self._online(db) == 1
        _exec(db, "DELETE FROM lease6 WHERE hostname='q285-lease-a'")
        module._neighbor_tick()
        assert self._online(db) == 1

    def test_ke_the_control_with_ipv6_off_is_1_3_1(self, net, db, host):
        """KE control: the same event with IPv6 off publishes offline at once and writes nothing about a hold."""
        _set_ipv6(False)
        self._expire(db, host)
        assert self._online(db) == 0 and self._held(db) is None

    def test_ke_migration_5_survives_being_interrupted_before_it_is_recorded(self, plugin_app, db):
        """KE: the one statement is guarded by IF NOT EXISTS - a run that made the table and died before recording it
        is run again."""
        manifest = json.loads((ROOT / "plugins" / "presence" / "manifest.json").read_text(encoding="utf-8"))
        five = manifest["db_migrations"][4]
        assert five["sql"].startswith("CREATE TABLE IF NOT EXISTS pr_held ")
        fake = dict(manifest, id="q286-presence-five", db_migrations=[five])
        conn = _connect()
        try:
            _exec(conn, five["sql"])
            ok, message, applied = run_plugin_migrations(fake)
            assert ok and applied == 1, message
        finally:
            _exec(conn, "DELETE FROM plugin_schema_migrations WHERE plugin_id='q286-presence-five'")
            _exec(conn, "DELETE FROM plugin_tables WHERE plugin_id='q286-presence-five'")
            conn.close()


class TestPresenceMigrationFour:
    """The REAL runner (`jen.services.plugins.run_plugin_migrations`) on a `pr_state` made the way 1.3.1 made it, holding rows."""

    def _manifest(self):
        return json.loads((ROOT / "plugins" / "presence" / "manifest.json").read_text(encoding="utf-8"))

    def test_the_manifest_adds_one_plain_alter_as_migration_4(self):
        manifest = self._manifest()
        assert [m["version"] for m in manifest["db_migrations"]] == [1, 2, 3, 4, 5]
        assert manifest["db_migrations"][3]["sql"] == "ALTER TABLE pr_state ADD COLUMN seen_family VARCHAR(12) NULL"
        assert manifest["requires_jen"] == "7.4.0" and manifest["version"] == "1.4.1"

    def _aside(self, conn):
        for table in ("pr_tracked", "pr_state", "pr_sinks"):
            _exec(conn, f"DROP TABLE IF EXISTS q285_aside_{table}")
            _exec(conn, f"RENAME TABLE {table} TO q285_aside_{table}")

    def _back(self, conn, fake_id):
        for table in ("pr_tracked", "pr_state", "pr_sinks"):
            _exec(conn, f"DROP TABLE IF EXISTS {table}")
            _exec(conn, f"RENAME TABLE q285_aside_{table} TO {table}")
        _exec(conn, "DELETE FROM plugin_schema_migrations WHERE plugin_id=%s", (fake_id,))
        conn.close()

    def _columns(self, conn):
        return [
            r["COLUMN_NAME"]
            for r in _all(
                conn,
                "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='pr_state' "
                "ORDER BY ORDINAL_POSITION",
            )
        ]

    def test_it_adds_the_column_keeps_the_rows_and_runs_twice(self, plugin_app, db):
        manifest = self._manifest()
        conn = _connect()
        fake_id = "q285-presence-migration"
        self._aside(conn)
        try:
            ok, message, applied = run_plugin_migrations(
                dict(manifest, id=fake_id, db_migrations=manifest["db_migrations"][:3])
            )
            assert ok and applied == 3, message
            assert "seen_family" not in self._columns(conn), "the table as 1.3.1 made it"
            _exec(
                conn,
                "INSERT INTO pr_state (mac, online, misses) VALUES ('aa:bb:cc:85:00:51', 1, 0), ('aa:bb:cc:85:00:52', 0, 2)",
            )

            after = dict(manifest, id=fake_id, db_migrations=manifest["db_migrations"][:4])
            ok, message, applied = run_plugin_migrations(after)
            assert ok and applied == 1, (message, applied)
            assert self._columns(conn)[-1] == "seen_family"
            rows = _all(conn, "SELECT mac, online, misses, seen_family FROM pr_state ORDER BY mac")
            assert rows == [
                {"mac": "aa:bb:cc:85:00:51", "online": 1, "misses": 0, "seen_family": None},
                {"mac": "aa:bb:cc:85:00:52", "online": 0, "misses": 2, "seen_family": None},
            ], "a row written before 1.4.0 says nothing of the family, and is not made to"

            ok, message, applied = run_plugin_migrations(after)
            assert ok and applied == 0, "the runner does not apply it twice"
            _exec(conn, "DELETE FROM plugin_schema_migrations WHERE plugin_id=%s AND version=4", (fake_id,))
            ok, message, applied = run_plugin_migrations(after)
            assert ok, (
                "the statement run again on a table that has the column is recorded as already in effect: "
                + str(message)
            )
            assert self._columns(conn).count("seen_family") == 1
            assert _one(conn, "SELECT COUNT(*) AS n FROM pr_state")["n"] == 2
            _exec(conn, "UPDATE pr_state SET seen_family='ipv4+ipv6' WHERE mac='aa:bb:cc:85:00:51'")
            assert (
                _one(conn, "SELECT seen_family FROM pr_state WHERE mac='aa:bb:cc:85:00:51'")["seen_family"]
                == "ipv4+ipv6"
            )
        finally:
            self._back(conn, fake_id)

    def test_an_interrupted_run_is_finished_by_the_next(self, plugin_app, db):
        """The runner stops at the first failing migration: the first three applied, the fourth did not; the next run applies only it."""
        manifest = self._manifest()
        conn = _connect()
        fake_id = "q285-presence-interrupted"
        self._aside(conn)
        try:
            broken = json.loads(json.dumps(manifest))
            broken["id"] = fake_id
            del broken["db_migrations"][4:]
            broken["db_migrations"][-1]["sql"] = (
                "ALTER TABLE pr_state_that_is_not_there ADD COLUMN seen_family VARCHAR(12) NULL"
            )
            ok, message, applied = run_plugin_migrations(broken)
            assert not ok and applied == 3, (ok, message, applied)
            assert "seen_family" not in self._columns(conn)
            _exec(conn, "INSERT INTO pr_state (mac, online, misses) VALUES ('aa:bb:cc:85:00:53', 1, 0)")
            ok, message, applied = run_plugin_migrations(
                dict(manifest, id=fake_id, db_migrations=manifest["db_migrations"][:4])
            )
            assert ok and applied == 1, (message, applied)
            assert "seen_family" in self._columns(conn)
            assert _one(conn, "SELECT COUNT(*) AS n FROM pr_state")["n"] == 1
        finally:
            self._back(conn, fake_id)


class TestPresenceIpv6OffIsTheOldPage:
    DROP = ("v6",)

    @pytest.mark.parametrize("role", ["admin", "viewer"])
    def test_with_ipv6_off_the_page_is_byte_for_byte_the_page_of_1_3_1(self, net, pclient, db, monkeypatch, role):
        _set_ipv6(False)
        _refuse_ipv6_reads(monkeypatch)
        new, old, kw = _golden(
            pclient, db, monkeypatch, "jen_plugin_presence", "presence_1_3_1_index.html", PRESENCE, role, self.DROP
        )
        assert new == old and kw["v6"] is None
        _track(db, L_A, SUBNET_A, "q285-phone", online=True, family="ipv6")
        new, old, kw = _golden(
            pclient, db, monkeypatch, "jen_plugin_presence", "presence_1_3_1_index.html", PRESENCE, role, self.DROP
        )
        assert "q285-phone" in new and new == old, "a family stored while IPv6 was on is not shown with it off"
        assert all("ip6" not in r for r in kw["rows"])

    def test_the_control_with_ipv6_on_the_page_is_not_the_old_one(self, net, pclient, db, monkeypatch):
        _track(db, L_A, SUBNET_A, "q285-phone", online=True, family="ipv6")
        new, old, kw = _golden(
            pclient, db, monkeypatch, "jen_plugin_presence", "presence_1_3_1_index.html", PRESENCE, "admin", self.DROP
        )
        assert new != old and kw["v6"] == {"unread": ""}


# ── Network Discovery ────────────────────────────────────────────────────────

PASSIVE = DISCOVERY + "ipv6"
NEIGH_NET = (
    f"fe80::1 dev eth0 lladdr 00:11:22:85:00:fe router REACHABLE\n"
    f"{PREFIX_A}::1:11 dev eth0 lladdr {mac(L_A)} REACHABLE\n"
    f"fe80::a8bb:ccff:fe85:11 dev eth0 lladdr {mac(L_A)} STALE\n"
    f"{PREFIX_A}:1c2d:3eff:fe4f:5a6b dev eth0 lladdr {STRANGER_A} REACHABLE\n"
    f"{PREFIX_B}:1c2d:3eff:fe4f:5a6c dev eth1 lladdr {STRANGER_B} STALE\n"
    f"{PREFIX_A}:aaaa:bbbb:cccc:dddd dev eth0 lladdr {mac(MAC_ONE)} STALE\n"
    f"{PREFIX_A}::dead dev eth0 FAILED\n"
)


@pytest.fixture
def neighbors(plugin_app, monkeypatch):
    """STAND-IN for `ip -6 neigh show` on the Jen host: `NEIGH_NET`, put through the plugin's real parser."""
    module = sys.modules["jen_plugin_network-discovery"]
    monkeypatch.setattr(module, "_neighbor_table6", lambda: module.parse_neighbors6(NEIGH_NET))
    return module


def _nd_rows(page):
    """{the row's first line of text: (status, the row's html)}."""
    out = {}
    for status, body in re.findall(r'<tr data-status="(\w+)">(.*?)</tr>', page, re.S):
        macs = re.findall(r"nd6-addr\">((?:[0-9a-f]{2}:){5}[0-9a-f]{2})<", body)
        out[macs[0] if macs else re.sub(r"<[^>]+>", " ", body).split()[0]] = (status, body)
    return out


class TestDiscoveryPassivePage:
    def test_each_device_is_what_it_is(self, net, pclient, db, neighbors):
        _login(pclient, db, "viewer")
        page = _page(pclient, PASSIVE)
        rows = _nd_rows(page)
        assert rows[STRANGER_A][0] == "unknown" and "On the network, not from DHCP" in rows[STRANGER_A][1]
        assert rows[STRANGER_B][0] == "unknown"
        assert rows[mac(L_A)][0] == "lease" and "kea-dhcp6 lease" in rows[mac(L_A)][1]
        assert rows[mac(HW_A)][0] == "reservation" and "not in the neighbor table" in rows[mac(HW_A)][1]
        known4 = rows[mac(MAC_ONE)]
        assert known4[0] == "ipv4" and "an IPv4 client Jen knows" in known4[1]
        assert f"{NET_A}.10" in known4[1] and f"{NET_B}.10" in known4[1] and "q285-four-a" in known4[1], (
            "linked to its IPv4 leases"
        )
        assert 'data-nd6-unknown="3"' in page, (
            "the two strangers and the router nothing knows; never the IPv4 client or the leased one"
        )
        assert "A passive view. Nothing is scanned and nothing is sent" in page

    def test_a_link_local_address_is_shown_as_such_with_its_device(self, net, pclient, db, neighbors):
        _login(pclient, db)
        rows = _nd_rows(_page(pclient, PASSIVE))
        leased = rows[mac(L_A)][1]
        assert re.search(r"fe80::a8bb:ccff:fe85:11<span class=\"nd6-tag\">link-local</span>", leased)
        assert f"{PREFIX_A}::1:11" in leased and "also in the neighbor table" in leased
        assert "link-local address only" not in leased and rows[mac(L_A)][0] == "lease"
        router = rows["00:11:22:85:00:fe"]
        assert "link-local address only" in router[1] and ">router<" in router[1]

    def test_every_row_carries_the_investigate_link(self, net, pclient, db, neighbors):
        _login(pclient, db)
        rows = _nd_rows(_page(pclient, PASSIVE))
        for who in (STRANGER_A, mac(L_A), mac(HW_A)):
            assert f'href="/client?q={who.replace(":", "%3A")}"' in rows[who][1], who
        duid_row = next(body for _status, body in rows.values() if "res-a" in body)
        assert 'href="/client?q=00%3A02%3A00%3A01' in duid_row, (
            "a client kea-dhcp6 knows by DUID is investigated by its DUID"
        )

    def test_a_scoped_account_sees_only_the_ipv6_subnets_it_may_see(self, net, pclient, db, neighbors):
        _login(pclient, db, "viewer", subnets=[SUBNET_A])
        page = _page(pclient, PASSIVE)
        rows = _nd_rows(page)
        assert STRANGER_A in rows and mac(L_A) in rows and mac(HW_A) in rows
        for hidden in (*HIDDEN_FROM_A, STRANGER_B, "00:11:22:85:00:fe", f"{NET_B}.10", "q285-four-b"):
            assert hidden not in page, hidden
        assert 'data-nd6-unknown="1"' in page
        assert f"{NET_A}.10" in rows[mac(MAC_ONE)][1], "the IPv4 lease in the subnet they may see is still the link"
        # the control: the account that sees every subnet is shown the rest
        _login(pclient, db, "viewer")
        page = _page(pclient, PASSIVE)
        assert STRANGER_B in page and "q285-hw-b" in page and "q285-hw-u" in page and "00:11:22:85:00:fe" in page

    def test_when_kea_dhcp6_could_not_be_read_nothing_is_called_not_from_dhcp(
        self, net, pclient, db, neighbors, monkeypatch
    ):
        def away(*_a, **_kw):
            raise StoreUnavailable("kea-dhcp6 did not answer marker-q285-nd")

        monkeypatch.setattr(kea_store, "lease6_page", away)
        _login(pclient, db)
        page = _page(pclient, PASSIVE)
        assert "Jen could not read what kea-dhcp6 holds, so a device seen on the network is not judged" in page
        assert "marker-q285-nd" not in page and 'data-nd6-unknown="0"' in page
        assert {status for status, _body in _nd_rows(page).values()} == {"unjudged"}

    def test_an_unreadable_neighbor_table_is_said_and_the_list_is_what_kea_dhcp6_knows(
        self, net, pclient, db, monkeypatch
    ):
        module = sys.modules["jen_plugin_network-discovery"]
        monkeypatch.setattr(module, "_neighbor_table6", lambda: None)
        _login(pclient, db)
        page = _page(pclient, PASSIVE)
        assert "The IPv6 neighbor table of the Jen host could not be read" in page
        assert {status for status, _body in _nd_rows(page).values()} == {"lease", "reservation"}

    def test_the_index_points_at_it_and_still_says_what_is_swept(self, net, pclient, db):
        _login(pclient, db)
        page = _page(pclient, DISCOVERY)
        assert "sweeps IPv4 subnets only" in page and f'href="{PASSIVE}"' in page
        assert "/devices?view=v6" not in page


class TestDiscoveryIpv6Off:
    def test_there_is_no_ipv6_page_and_kea_dhcp6_is_not_asked(self, net, pclient, db, neighbors, monkeypatch):
        _set_ipv6(False)
        _refuse_ipv6_reads(monkeypatch)
        monkeypatch.setattr(
            neighbors, "_neighbor_table6", lambda: (_ for _ in ()).throw(AssertionError("the table was read"))
        )
        _login(pclient, db)
        assert pclient.get(PASSIVE).status_code == 404

    @pytest.mark.parametrize("role", ["admin", "viewer"])
    def test_the_index_is_byte_for_byte_the_page_of_1_4_0(self, net, pclient, db, monkeypatch, role):
        _set_ipv6(False)
        _refuse_ipv6_reads(monkeypatch)
        new, old, kw = _golden(
            pclient,
            db,
            monkeypatch,
            "jen_plugin_network-discovery",
            "network_discovery_1_4_0_index.html",
            DISCOVERY,
            role,
            (),
        )
        assert new == old and "q285-four-a" in new

    def test_the_control_with_ipv6_on_the_index_is_not_the_old_one(self, net, pclient, db, monkeypatch):
        new, old, kw = _golden(
            pclient,
            db,
            monkeypatch,
            "jen_plugin_network-discovery",
            "network_discovery_1_4_0_index.html",
            DISCOVERY,
            "admin",
            (),
        )
        assert new != old


# ── with nothing faked ───────────────────────────────────────────────────────

on_linux_with_ip = pytest.mark.skipif(
    not (sys.platform.startswith("linux") and (shutil.which("ip") or Path("/usr/sbin/ip").exists())),
    reason="needs Linux and the `ip` command",
)


def _has_ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            probe.bind(("::1", 0))
        return True
    except OSError:
        return False


@on_linux_with_ip
class TestNothingFaked:
    """The real `ip` of this machine, the real kernel table, a real socket. What the table holds is this machine's own business: the
    tests assert the shape of the answer, never its content."""

    def test_network_discovery_reads_this_machines_ipv6_neighbor_table(self, plugin_app):
        module = sys.modules["jen_plugin_network-discovery"]
        entries = module._neighbor_table6()
        assert isinstance(entries, list)
        for entry in entries:
            assert set(entry) == {"address", "dev", "mac", "state", "router", "link_local"} and ":" in entry["address"]

    def test_the_passive_page_is_drawn_from_it(self, net, pclient, db):
        _login(pclient, db)
        page = _page(pclient, PASSIVE)
        assert "IPv6 on the network" in page and "q285-lease-a" in page

    def test_presence_reads_the_table_and_the_hosts_prefixes(self, plugin_app):
        module = sys.modules["jen_plugin_presence"]
        ip_bin = module._ip_binary()
        assert isinstance(module._read_neighbors6(ip_bin), list)
        assert isinstance(module._local_networks6(ip_bin), list)

    @pytest.mark.skipif(not _has_ipv6_loopback(), reason="this host has no IPv6 loopback")
    def test_presence_sends_one_datagram_to_an_ipv6_address_and_never_to_a_multicast_one(self, plugin_app):
        module = sys.modules["jen_plugin_presence"]
        assert module._send_probes6(["::1", "ff02::1%lo", "not-an-address"]) == {"::1"}

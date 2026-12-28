"""Q286 lane B: the plugin rows that need no database (KM in DNS Sync and Switch Port Locator, LA in Wake & Actions,
and the corrected "in either order" sentences of JX).

Run here with: py -m pytest --noconftest tests/test_q286_plugins_text.py
"""

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load(plugin_id):
    name = "q286_" + plugin_id.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, ROOT / "plugins" / plugin_id / "plugin.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# Both spellings Python gives one mapped address, by patch level (rule R7).
MAPPED = ("::ffff:10.0.0.1", "::ffff:a00:1", "::FFFF:A00:1")
MAP6 = {1: {"cidr": "::ffff:0:0/96", "paired_subnet4_id": 1}, 2: {"cidr": "fd00:1::/64", "paired_subnet4_id": 1}}


def _lease(address, host):
    return {
        "address": address,
        "duid_hex": "AA01",
        "mac_hex": "",
        "hostname": host,
        "lease_type": "IA_NA",
        "prefix_len": 128,
        "subnet_id": 1 if "ffff" in address.lower() else 2,
    }


def _reservation(address, host):
    return {
        "addresses": (address,),
        "prefixes": (),
        "hostname": host,
        "ident_hex": "BB01",
        "ident_type": 1,
        "subnet_id": 1 if "ffff" in address.lower() else 2,
    }


class TestKmAMappedAddressIsNotStored:
    @pytest.mark.parametrize("text", MAPPED)
    def test_km_dns_sync_leaves_a_mapped_lease_and_reservation_out_of_its_ledger(self, text):
        """KM. Control: 1.3.3 returned an entry for each, which the sync stores in ds_records and publishes."""
        dns = _load("dns-sync")
        leases, reservations = dns.pick_candidates6([_lease(text, "m")], [_reservation(text, "r")], {1}, MAP6)
        assert leases == [] and reservations == []

    def test_km_dns_sync_still_takes_an_ordinary_address(self):
        """KM control: the same rows with a unicast address are candidates."""
        dns = _load("dns-sync")
        leases, reservations = dns.pick_candidates6(
            [_lease("fd00:1::5", "m")], [_reservation("fd00:1::6", "r")], {1}, MAP6
        )
        assert [e["ip"] for e in leases + reservations] == ["fd00:1::5", "fd00:1::6"]

    @pytest.mark.parametrize("text", MAPPED)
    def test_km_switch_port_locator_refuses_a_mapped_management_address(self, text):
        """KM. Control: 1.2.0 stored the compressed text of it, in a spelling that depends on the Python release."""
        switchport = _load("switchport")
        assert switchport.normalize_switch_host(text, True) is None
        assert switchport.normalize_switch_host("FD00:10::2", True) == "fd00:10::2"
        assert switchport.normalize_switch_host("10.0.0.1", True) == "10.0.0.1"


class _Socket:
    def __init__(self, refuse):
        self.refuse, self.sent = refuse, []

    def setsockopt(self, *_a):
        pass

    def sendto(self, _packet, addr):
        if addr[0] in self.refuse:
            raise OSError(101, "Network is unreachable")
        self.sent.append(addr[0])

    def close(self):
        pass


class TestLaAWakeThatWasSentIsSent:
    """LA. The same three cases were run with a real socket in a private network namespace with no default route."""

    def _send(self, monkeypatch, refuse, cidr):
        wol = _load("wol")
        sock = _Socket(refuse)
        monkeypatch.setattr(wol.socket, "socket", lambda *_a: sock)
        return wol._send_wake("aa:bb:cc:dd:ee:ff", cidr, None), sock.sent

    def test_la_no_default_route_the_directed_broadcast_is_the_wake(self, monkeypatch):
        """LA. Control: 1.4.0 raised for the limited broadcast, after the directed one had left."""
        left, sent = self._send(monkeypatch, {"255.255.255.255"}, "10.99.0.0/24")
        assert left == {"10.99.0.255"} and sent == ["10.99.0.255"]

    def test_la_with_a_route_both_are_sent(self, monkeypatch):
        """LA control."""
        left, sent = self._send(monkeypatch, set(), "10.99.0.0/24")
        assert left == {"10.99.0.255", "255.255.255.255"} and sent == ["10.99.0.255", "255.255.255.255"]

    @pytest.mark.parametrize(
        "refuse, cidr",
        [
            ({"255.255.255.255"}, None),
            ({"10.99.0.255", "255.255.255.255"}, "10.99.0.0/24"),
            ({"10.99.0.255"}, "10.99.0.0/24"),
        ],
    )
    def test_la_a_wake_that_did_not_leave_is_still_not_sent(self, monkeypatch, refuse, cidr):
        """LA: no subnet and no route, neither address, or the directed broadcast that reaches the target refused."""
        with pytest.raises(OSError):
            self._send(monkeypatch, refuse, cidr)


class TestJxTheOrderSentence:
    @pytest.mark.parametrize(
        "plugin_id, version, corrected",
        [("dns-sync", "1.3.4", "1.3.4"), ("watchdog", "1.3.3", "1.3.3"), ("network-discovery", "1.5.2", "1.5.1")],
    )
    def test_jx_the_patch_release_corrects_the_sentence(self, plugin_id, version, corrected):
        """JX. Control: the three CHANGELOGs said the two plugins can be updated in either order, with no correction."""
        folder = ROOT / "plugins" / plugin_id
        assert json.loads((folder / "manifest.json").read_text(encoding="utf-8"))["version"] == version
        text = (folder / "CHANGELOG.md").read_text(encoding="utf-8")
        assert f"## [{version}]" in text
        for paragraph in text.split("\n"):
            if "can be updated in either order." in paragraph:
                assert f"(Corrected in {corrected}: that does not let the two be updated in either order." in paragraph
        # MM (Q288): the sentence that was still said just before its own correction is gone
        assert "the two plugins can be updated in either order" not in text
        entry = text.split(f"## [{corrected}]")[1].split("## [")[0]
        assert "before IPAM Lite 1.10.0, or at the same time" in " ".join(entry.split())

    @pytest.mark.parametrize("plugin_id", ["dns-sync", "watchdog", "network-discovery"])
    def test_jx_the_ipam_read_names_the_family(self, plugin_id):
        """JX (second clause of the brief): each read of ipam_static_entries asks for family 4, with the old read only
        for a table that has no such column."""
        source = (ROOT / "plugins" / plugin_id / "plugin.py").read_text(encoding="utf-8")
        statements = re.findall(r"FROM ipam_static_entries \"[^)]*?WHERE subnet_kind='kea'[^\n]*", source)
        assert len(statements) == 2 and sum("family=4" in s for s in statements) == 1, statements

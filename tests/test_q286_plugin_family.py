# ruff: noqa: F811 - the fixture `plugin_app` is imported by name
"""
tests/test_q286_plugin_family.py
────────────────────────────────
Q286, row KH (PLUGIN6-001): `AND family=4` could be removed from Network Discovery's read of IPAM Lite's entries and the whole-tree sweep and every
test still passed (the sweep's reviewed 1054 fallback starts like the statement without it, and the plugin's own harness is not in this tree's run).
An IPv6 subnet id is a numbering of its own, so an IPv6 entry of subnet 77 must never be read by the scan of IPv4 subnet 77.

The BUNDLED plugin's real `_load_ipam` against the real table (the plugin's own migrations) - nothing faked.
"""

import sys

from tests.test_authz_matrix_plugins import plugin_app  # noqa: F401

SUBNET = 77
V4_IP, V4_MAC = "10.77.0.10", "aa:bb:cc:86:00:01"
V6_IP, V6_MAC = "2001:db8:286:77::10", "aa:bb:cc:86:00:02"


def _discovery_module():
    found = [
        m
        for name, m in sys.modules.items()
        if name.startswith("jen_plugin") and hasattr(m, "_load_ipam") and "discovery" in name
    ]
    assert len(found) == 1, sorted(n for n in sys.modules if n.startswith("jen_plugin"))
    return found[0]


def test_kh_plugin6_001_the_scan_of_ipv4_subnet_77_does_not_read_the_ipv6_entry_of_ipv6_subnet_77(plugin_app, db):
    """KH (PLUGIN6-001): one IPv4 entry and one IPv6 entry share the subnet id 77; the IPv4 read gives the IPv4 one alone."""
    with db.cursor() as cur:
        cur.execute("DELETE FROM ipam_static_entries WHERE subnet_id=%s", (SUBNET,))
        for ip, mac, family in ((V4_IP, V4_MAC, 4), (V6_IP, V6_MAC, 6)):
            cur.execute(
                "INSERT INTO ipam_static_entries (ip, subnet_kind, subnet_id, family, label, mac, entry_status) "
                "VALUES (%s, 'kea', %s, %s, %s, %s, 'static')",
                (ip, SUBNET, family, f"q286-family-{family}", mac),
            )
    db.commit()
    try:
        ips, macs = _discovery_module()._load_ipam(SUBNET, strict=True)
        assert ips == {V4_IP: "q286-family-4"}
        assert macs == {V4_MAC: "q286-family-4"}
    finally:
        with db.cursor() as cur:
            cur.execute("DELETE FROM ipam_static_entries WHERE subnet_id=%s", (SUBNET,))
        db.commit()

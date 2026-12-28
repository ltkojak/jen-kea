# ruff: noqa: F811 - the fixtures of earlier test files are imported and asked for by name
"""
tests/test_q288_p_presence.py
─────────────────────────────
Q288 lane P, Presence 1.4.2 (row LQ of the pass on 7.4.0-beta.5): an IPv4 expiry held because kea-dhcp6 still held a lease was
looked at again only while IPv6 was on, so switching IPv6 off left the device "home" for good. The BUNDLED copy, through the real
`_neighbor_tick` against the real tables (the world of `tests/test_q285_plugins_pages.py`; its stand-ins for what the Jen host
says are named in the `host` fixture there). The pass's cells: `pass/q286pass/p/k/w10.py` and `r/test_r6.py`.
"""

import sys

from tests.test_authz_matrix_plugins import pclient, plugin_app  # noqa: F401
from tests.test_q271 import SUBNET_A, _lease, tables  # noqa: F401
from tests.test_q272_plugins import _exec, _one
from tests.test_q277_page import _set_ipv6
from tests.test_q285_plugins_pages import (  # noqa: F401
    L_A,
    _refuse_ipv6_reads,
    _track,
    host,
    mac,
    net,
    world6,
)


def _online(db):
    return _one(db, "SELECT online FROM pr_state WHERE mac=%s", (mac(L_A),))["online"]


def _held_rows(db):
    return _one(db, "SELECT COUNT(*) AS n FROM pr_held")["n"]


def _hold(db, host):
    """A tracked device that is online loses its IPv4 lease while kea-dhcp6 holds one for it, with IPv6 on: the hold."""
    module = sys.modules["jen_plugin_presence"]
    _exec(db, "DELETE FROM pr_held")
    _track(db, L_A, SUBNET_A, "q288-lq", online=True, family="ipv4")
    host.neigh = ""
    module._on_lease_event({"kind": "lease.expired", "mac": mac(L_A)})
    assert _online(db) == 1 and _held_rows(db) == 1
    return module


class TestSwitchedOffWhileHeld:
    """Q288 LQ."""

    def test_lq_the_held_device_goes_offline_on_ipv4_alone_and_the_table_is_empty(self, net, db, host, monkeypatch):
        """LQ. Control (the old code): online stays 1 and the row stays in `pr_held`. kea-dhcp6 still holds a lease for the
        device and is not asked."""
        module = _hold(db, host)
        _set_ipv6(False)
        _refuse_ipv6_reads(monkeypatch)
        module._neighbor_tick()
        assert _online(db) == 0 and _held_rows(db) == 0
        audit = _one(
            db,
            "SELECT details FROM audit_log WHERE action='PRESENCE_TRANSITION' AND entity=%s ORDER BY id DESC",
            (mac(L_A),),
        )
        assert audit["details"] == "offline"

    def test_lq_an_ipv4_lease_keeps_it_online_and_the_hold_ends(self, net, db, host, monkeypatch):
        module = _hold(db, host)
        _set_ipv6(False)
        _refuse_ipv6_reads(monkeypatch)
        _lease(db, "10.99.0.77", L_A, SUBNET_A, "q288-lq-back")
        module._neighbor_tick()
        assert _online(db) == 1 and _held_rows(db) == 0

    def test_lq_ipv4_leases_that_cannot_be_read_keep_the_hold(self, net, db, host, monkeypatch):
        """ "could not ask" is never "holds none", with IPv6 off as with it on."""
        module = _hold(db, host)
        _set_ipv6(False)

        def away(_macs):
            raise RuntimeError("the lease store did not answer")

        monkeypatch.setattr(module, "_leases4_of_macs", away)
        module._neighbor_tick()
        assert _online(db) == 1 and _held_rows(db) == 1

    def test_lq_control_with_ipv6_left_on_the_hold_stays_while_the_ipv6_lease_runs(self, net, db, host):
        """LQ control: the KE fix holds."""
        module = _hold(db, host)
        module._neighbor_tick()
        assert _online(db) == 1 and _held_rows(db) == 1

    def test_lq_with_ipv6_off_from_the_start_nothing_is_held_or_asked(self, net, db, host, monkeypatch):
        """LQ, the IPv4-only install: the event publishes at once, the pass writes nothing about a hold."""
        module = sys.modules["jen_plugin_presence"]
        _exec(db, "DELETE FROM pr_held")
        _set_ipv6(False)
        _refuse_ipv6_reads(monkeypatch)
        _track(db, L_A, SUBNET_A, "q288-lq-four", online=True, family="ipv4")
        host.neigh = ""
        module._on_lease_event({"kind": "lease.expired", "mac": mac(L_A)})
        module._neighbor_tick()
        assert _online(db) == 0 and _held_rows(db) == 0

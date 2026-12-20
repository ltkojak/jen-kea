# ruff: noqa: F811 - the fixture `plugin_app` is imported by name and used as an argument
"""
tests/test_q280_plugins_watchdog.py
───────────────────────────────────
Q280 (7.4.0-beta.3), Jen's side of Host Watchdog 1.3.1, the BUNDLED copy, through the real app and the real database.

  TestARoutersNetworkUnreachable   R3: a TCP connect to an IPv6 target that ends in ENETUNREACH is the network's answer (a down host)
                                   when this host has a route to the address, and "could not probe" only when it has none; through a
                                   real `_tick` on the real tables the first goes down after its threshold and the second stores no check

STAND-INS, named where used: a connect that fails with an errno is `socket.create_connection` made to raise for the target's address only
(every other host, the database's among them, is connected as before); where "this host has a route" must be answered both ways the
lookup is stood in AT ITS FUNCTION (`_this_host_has_a_route6`). The real kernel proof (two network namespaces) is
`pass/q279pass/box/o279_r3.sh`, run by hand, not by CI.
"""

import errno
import socket
import sys

import pytest

from tests.test_authz_matrix_plugins import plugin_app  # noqa: F401
from tests.test_q272_plugins import _all, _load, _one

LABEL = "q280w-"
TARGET6 = "2001:db8:1::5"

linux_only = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="the probes use the sockets of a Linux host"
)


def _has_ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::1", 0))
        return True
    except OSError:
        return False


needs_v6 = pytest.mark.skipif(
    not (_has_ipv6_loopback() and sys.platform.startswith("linux")), reason="this host has no IPv6 loopback"
)


def _connect_fails(monkeypatch, address, code):
    """`socket.create_connection` fails with `code` for `address` (the way a connect ends when a router sent a type 1 code 0
    destination-unreachable); every other address is connected as before."""
    real = socket.create_connection

    def connect(target, *args, **kwargs):
        if target[0] == address:
            raise OSError(code, "Network is unreachable" if code == errno.ENETUNREACH else "stand-in error")
        return real(target, *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", connect)


@pytest.fixture
def clean(plugin_app, db):
    """No target of this module's left behind, before and after."""

    def _wipe():
        with db.cursor() as cur:
            cur.execute("SELECT id FROM wd_targets WHERE label LIKE %s", (LABEL + "%",))
            ids = [r["id"] for r in cur.fetchall()]
            for table, column in (("wd_checks", "target_id"), ("wd_state", "target_id"), ("wd_targets", "id")):
                for target_id in ids:
                    cur.execute(f"DELETE FROM {table} WHERE {column}=%s", (target_id,))  # nosec B608 - fixed names of this test
        db.commit()

    _wipe()
    yield
    _wipe()


def _seed(db, ip, label, fails_to_down, consecutive_fails):
    """An `up` target whose last failures are already counted, due now (it has never been checked)."""
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO wd_targets (ip, label, probe, interval_min, fails_to_down, source) VALUES (%s, %s, 'tcp:22', 5, %s, 'manual')",
            (ip, LABEL + label, fails_to_down),
        )
        target_id = cur.lastrowid
        cur.execute(
            "INSERT INTO wd_state (target_id, state, consecutive_fails, since) VALUES (%s, 'up', %s, UTC_TIMESTAMP())",
            (target_id, consecutive_fails),
        )
    db.commit()
    return target_id


def _tick_once(module, monkeypatch):
    sent = []
    monkeypatch.setattr(module, "_alert_transition", lambda target, state: sent.append((target["id"], state)))
    module._tick()
    return sent


class TestARoutersNetworkUnreachable:
    def test_a_host_without_ipv6_has_no_route(self, monkeypatch):
        module = _load("watchdog")

        def no_ipv6(*args, **kwargs):
            raise OSError(errno.EAFNOSUPPORT, "Address family not supported by protocol")

        monkeypatch.setattr(module.socket, "socket", no_ipv6)
        assert module._this_host_has_a_route6(TARGET6) is False

    @needs_v6
    def test_the_loopback_address_has_a_route(self):
        module = _load("watchdog")
        assert module._this_host_has_a_route6("::1") is True

    @needs_v6
    def test_enetunreach_from_a_target_this_host_has_a_route_to_is_a_down_host(self, monkeypatch):
        """The real lookup (no stand-in): `::1` has a route, so the error is the network's answer. On 1.3.0 it was `None`."""
        module = _load("watchdog")
        _connect_fails(monkeypatch, "::1", errno.ENETUNREACH)
        ok, rtt, error = module._probe_target({"ip": "::1", "probe": "tcp:22,80"})
        assert ok is False and rtt is None and error.startswith("no response on port(s) 22,80"), (ok, error)

    def test_enetunreach_with_no_route_here_is_could_not_probe(self, monkeypatch):
        module = _load("watchdog")
        _connect_fails(monkeypatch, TARGET6, errno.ENETUNREACH)
        monkeypatch.setattr(module, "_this_host_has_a_route6", lambda address: False)
        ok, rtt, error = module._probe_target({"ip": TARGET6, "probe": "tcp:22"})
        assert ok is None and rtt is None and error.startswith("could not probe: "), (ok, error)

    def test_enetunreach_with_a_route_here_is_a_down_host(self, monkeypatch):
        module = _load("watchdog")
        _connect_fails(monkeypatch, TARGET6, errno.ENETUNREACH)
        monkeypatch.setattr(module, "_this_host_has_a_route6", lambda address: True)
        ok, rtt, error = module._probe_target({"ip": TARGET6, "probe": "tcp:22"})
        assert ok is False and rtt is None and "unreachable" in error.lower(), (ok, error)

    @pytest.mark.parametrize("code", [errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL])
    def test_the_other_errors_of_this_host_stay_could_not_probe_whatever_the_route(self, monkeypatch, code):
        module = _load("watchdog")
        _connect_fails(monkeypatch, TARGET6, code)
        monkeypatch.setattr(module, "_this_host_has_a_route6", lambda address: True)
        assert module._probe_target({"ip": TARGET6, "probe": "tcp:22"})[0] is None

    def test_the_control_an_ipv4_target_is_a_down_host_and_asks_for_no_route(self, monkeypatch):
        module = _load("watchdog")
        _connect_fails(monkeypatch, "10.1.0.5", errno.ENETUNREACH)
        asked = []
        monkeypatch.setattr(module, "_this_host_has_a_route6", lambda address: asked.append(address) or False)
        assert module._probe_target({"ip": "10.1.0.5", "probe": "tcp:22"})[0] is False
        assert asked == []

    @linux_only
    def test_a_tick_takes_a_target_with_a_route_down_after_its_threshold(self, plugin_app, db, clean, monkeypatch):
        """The real `_tick` on the real tables: one failure counted already, the threshold is 2, so this tick takes the target down."""
        module = sys.modules["jen_plugin_watchdog"]
        target_id = _seed(db, TARGET6, "route", fails_to_down=2, consecutive_fails=1)
        _connect_fails(monkeypatch, TARGET6, errno.ENETUNREACH)
        monkeypatch.setattr(module, "_this_host_has_a_route6", lambda address: True)
        sent = _tick_once(module, monkeypatch)
        state = _one(db, "SELECT state, consecutive_fails FROM wd_state WHERE target_id=%s", (target_id,))
        assert state["state"] == "down" and state["consecutive_fails"] == 2, state
        assert len(_all(db, "SELECT id FROM wd_checks WHERE target_id=%s AND ok=0", (target_id,))) == 1
        assert sent == [(target_id, "down")]

    @linux_only
    def test_a_tick_stores_no_check_for_a_target_this_host_has_no_route_to(self, plugin_app, db, clean, monkeypatch):
        module = sys.modules["jen_plugin_watchdog"]
        target_id = _seed(db, TARGET6, "noroute", fails_to_down=2, consecutive_fails=1)
        _connect_fails(monkeypatch, TARGET6, errno.ENETUNREACH)
        monkeypatch.setattr(module, "_this_host_has_a_route6", lambda address: False)
        sent = _tick_once(module, monkeypatch)
        state = _one(db, "SELECT state, consecutive_fails, last_error FROM wd_state WHERE target_id=%s", (target_id,))
        assert state["state"] == "up" and state["consecutive_fails"] == 1, (
            "a probe this host could not make is not a failure"
        )
        assert state["last_error"].startswith("could not probe")
        assert not _all(db, "SELECT id FROM wd_checks WHERE target_id=%s", (target_id,))
        assert sent == []

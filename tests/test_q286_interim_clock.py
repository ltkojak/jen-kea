"""
tests/test_q286_interim_clock.py
────────────────────────────────
Q286, row KH (the pass on Q284, D13): nothing failed when the fifteen seconds of the HA interim were counted on the WALL clock instead of the
monotonic one (`kea_ha._now` returning `time.time()`: 211 tests of five files passed either way). The other tests of the interim move `_now`
itself, so they never read which clock it is. This one moves the two real clocks apart and leaves `_now` alone.

Pure: runs under `--noconftest`.
"""

import time

import pytest

from jen.services import kea_ha

SERVER = {"id": 286, "name": "kea-286"}
ALONE = {
    "local": {"role": "standby", "scopes": [], "state": "hot-standby"},
    "remote": {"role": "primary", "state": "unavailable", "scopes": [], "in_touch": False},
}


@pytest.fixture
def clocks(monkeypatch):
    """`time.monotonic` and `time.time` as two dials; `ha_status` answers "the partner is unavailable"."""
    dial = {"mono": 1000.0, "wall": 1_800_000_000.0}
    monkeypatch.setattr(time, "monotonic", lambda: dial["mono"])
    monkeypatch.setattr(time, "time", lambda: dial["wall"])
    monkeypatch.setattr(kea_ha, "ha_status", lambda server, service="dhcp4": ALONE)
    kea_ha._LAST_LOOK.clear()
    yield dial
    kea_ha._LAST_LOOK.clear()


def _look():
    return kea_ha.look(SERVER, "hot-standby")


def test_kh_the_interim_is_counted_on_the_monotonic_clock_not_the_wall_clock(clocks):
    """KH (D13): the wall clock jumps an hour ahead one second after the partner was first read unavailable: nothing is told yet."""
    assert _look() is None
    clocks["mono"] += 1
    clocks["wall"] += 3600  # NTP, or an operator setting the clock
    assert _look() is None, "the interim was told after one second because the wall clock jumped"
    clocks["mono"] += kea_ha.INTERIM_SECONDS
    assert _look() == "hot-standby" + kea_ha.PARTNER_UNAVAILABLE_SUFFIX


def test_kh_a_wall_clock_set_back_does_not_hold_the_interim_back(clocks):
    """KH (D13), the other direction: the wall clock set back an hour, the monotonic one past the fifteen seconds: told."""
    assert _look() is None
    clocks["wall"] -= 3600
    clocks["mono"] += kea_ha.INTERIM_SECONDS + 1
    assert _look() == "hot-standby" + kea_ha.PARTNER_UNAVAILABLE_SUFFIX

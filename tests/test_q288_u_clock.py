"""Q288, lane U: whether a lease is current is judged on one clock.

A lease's `expires` is a naive datetime in UTC (every session of Jen's is UTC, and the Kea-read path makes the same). The REST API compared it with
`datetime.now()`, the box's LOCAL time: on a box west of UTC an expired lease was `active` / `online` for as many hours as the box is behind, and on a
box east of UTC a current lease stopped being so that many hours early. The whole suite on a box in another zone showed it
(`tests/test_q259.py`, "api v1 lease by mac, past its expiry") once the tests' own sessions were UTC too.
"""

import ast
import datetime
import os
import pathlib
import time

import pytest

from jen.services import client_subject, kea_store

ROOT = pathlib.Path(__file__).resolve().parent.parent

#: a box 12 hours behind UTC and one 14 hours ahead of it (POSIX names: the sign is inverted)
ZONES = ["Etc/GMT+12", "Etc/GMT-14", "UTC"]


@pytest.fixture
def zone(request):
    if not hasattr(time, "tzset"):
        pytest.skip("the process's time zone cannot be changed on this system")
    before = os.environ.get("TZ")
    os.environ["TZ"] = request.param
    time.tzset()
    yield request.param
    if before is None:
        del os.environ["TZ"]
    else:
        os.environ["TZ"] = before
    time.tzset()


def _utc_in(**delta):
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(**delta)).replace(tzinfo=None)


def _lease(expires):
    return {
        "subnet_id": 1,
        "state": 0,
        "expires": expires,
        "obtained": expires - datetime.timedelta(hours=1),
        "ip": "10.0.0.5",
        "hostname": "h",
        "mac_hex": "AABBCCDDEEFF",
        "valid_lifetime": 3600,
    }


@pytest.fixture
def api(client, monkeypatch):
    monkeypatch.setattr("jen.routes.api._api_auth", lambda: {"id": 1})
    monkeypatch.setattr("jen.routes.api._api_key_subnet_ids", lambda key: None)
    seen = {"first_seen": None, "last_seen": None, "mac": "aa:bb:cc:dd:ee:ff", "device_name": "d", "owner": ""}
    monkeypatch.setattr(
        client_subject, "load_device", lambda mac: {**seen, "last_ip": "", "last_hostname": "", "last_subnet_id": 1}
    )

    def ask(expires):
        monkeypatch.setattr(kea_store, "newest_lease_of_mac", lambda mac, *, scope: _lease(expires))
        monkeypatch.setattr(kea_store, "newest_lease_of_device", lambda mac, *, scope: _lease(expires))
        lease = client.get("/api/v1/leases/aabbccddeeff")
        device = client.get("/api/v1/devices/aa:bb:cc:dd:ee:ff")
        assert lease.status_code == 200 and device.status_code == 200, (lease.data, device.data)
        return lease.get_json()["active"], device.get_json()["online"]

    return ask


@pytest.mark.parametrize("zone", ZONES, indirect=True)
class TestTheApiJudgesALeaseInUtc:
    def test_a_lease_ten_minutes_past_its_expiry_is_not_current(self, zone, api):
        assert api(_utc_in(minutes=-10)) == (False, False)

    def test_a_lease_with_ten_minutes_left_is_current(self, zone, api):
        assert api(_utc_in(minutes=10)) == (True, True)


class TestNoLocalClockInTheProgram:
    """The whole tree: `datetime.now()`, `datetime.today()` and `date.today()` with no zone are the box's local time, and nothing Jen stores or reads is."""

    def test_no_call_reads_the_local_clock(self):
        bad = []
        files = [p for sub in ("jen", "plugins") for p in sorted((ROOT / sub).rglob("*.py"))]
        for path in files:
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if _reads_the_local_clock(node):
                    bad.append(f"{path.relative_to(ROOT).as_posix()}:{node.lineno}: {ast.unparse(node)}")
        assert bad == []

    def test_the_sweep_sees_one(self):
        """The control."""
        tree = ast.parse("a = datetime.now()\nb = datetime.date.today()\nc = datetime.now(timezone.utc)")
        assert sum(_reads_the_local_clock(node) for node in ast.walk(tree)) == 2


def _reads_the_local_clock(node) -> bool:
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) or node.args or node.keywords:
        return False
    owner = node.func.value
    name = owner.id if isinstance(owner, ast.Name) else getattr(owner, "attr", "")
    return name in ("datetime", "date") and node.func.attr in ("now", "today")

"""
tests/test_q286_survivors.py
─────────────────────────────
(Q286, row KH of the pass on Q285) The mutation survivors no lane took: a place the last review could break without any test noticing, with
the product right in each. Each test names its mutant of `pass/q285pass/a/mut/muts.py` and fails on it.

Pure (`py -m pytest --noconftest tests/test_q286_survivors.py`).
"""

import importlib.util
import sys
from pathlib import Path

import pytest

from jen.services import kea_log_trace as trace
from tests import test_q285_explain6 as measured

ROOT = Path(__file__).resolve().parent.parent


def _load(plugin_id):
    name = "q286s_" + plugin_id.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, ROOT / "plugins" / plugin_id / "plugin.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class _Cursor:
    def __init__(self, fail):
        self.fail, self.statements = fail, []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, statement, args=None):
        self.statements.append(statement)
        if len(self.statements) == 1:
            raise self.fail

    def fetchall(self):
        return [{"ip": "10.0.0.9", "mac": "", "label": "any family", "subnet_id": 1}]


class _Database:
    def __init__(self, cursor):
        self._cursor = cursor

    def cursor(self):
        return self._cursor

    def close(self):
        pass


class TestG5WatchdogFallsBackForAMissingColumnOnly:
    """G5 (`e.args[0] == 1054` -> `True`): the second read, without `family = 4`, is for an IPAM Lite with no such column and nothing else."""

    @pytest.mark.parametrize("code, statements, rows", [(1054, 2, 1), (2013, 1, 0)])
    def test_only_1054_reads_again_without_the_family(self, monkeypatch, code, statements, rows):
        watchdog = _load("watchdog")
        cursor = _Cursor(Exception(code, "boom"))
        monkeypatch.setattr(watchdog, "_reservations4", list)
        monkeypatch.setattr(watchdog, "_ipv6_on", lambda: False)
        monkeypatch.setattr(watchdog, "_get_db", lambda: _Database(cursor))
        monkeypatch.setattr(watchdog, "_can", lambda sid: True)
        hosts, _unread = watchdog._candidates()
        assert len(cursor.statements) == statements, cursor.statements
        assert len(hosts) == rows


class TestG13PresenceAsksWhoMaySeeAnIPv6Lease:
    """G13 (`or not _can6(...)` dropped): a lease of a hidden IPv6 subnet is not offered as a device to watch."""

    def test_only_a_lease_of_a_visible_ipv6_subnet_is_a_candidate(self, monkeypatch):
        import jen.plugin_api as plugin_api

        presence = _load("presence")

        def none():
            raise RuntimeError("no database")

        monkeypatch.setattr(presence, "_get_db", none)
        monkeypatch.setattr(presence, "_leases4", list)
        monkeypatch.setattr(presence, "_ipv6_on", lambda: True)
        monkeypatch.setattr(presence, "_can", lambda sid: True)
        monkeypatch.setattr(plugin_api, "can_access_subnet6", lambda sid: sid == 1)
        monkeypatch.setattr(
            presence,
            "_leases6",
            lambda: [
                {"mac_hex": "020000000001", "subnet_id": 1, "hostname": "seen"},
                {"mac_hex": "020000000002", "subnet_id": 2, "hostname": "hidden"},
            ],
        )
        assert [c["label"] for c in presence._candidate_hosts()] == ["seen"]


class TestG17IpamAsksJensSwitch:
    """G17 (`_ipv6_on` returns True): IPAM's IPv6 half is Jen's `ipv6_enabled` and nothing else."""

    @pytest.mark.parametrize("on", [True, False])
    def test_the_answer_is_jens(self, monkeypatch, on):
        import jen.plugin_api as plugin_api

        ipam = _load("ipam")
        monkeypatch.setattr(plugin_api, "ipv6_enabled", lambda: on)
        assert ipam._ipv6_on() is on


class TestX17AnAdditionalClassBesideAKeptLeaseIsHedged:
    """X17 (the hedge `if False and ...`): for a client that keeps its lease under an additional class with options, Explain says it did not
    check which of them Kea sends. Measured cell f08 of `tests/vectors/q285_explain6.json`."""

    @pytest.mark.parametrize("ver", measured.VERSIONS)
    def test_the_sentence_is_said(self, ver):
        result = measured.run(ver, measured.case_of(ver, "f08_kept_pool_additional"))
        said = " ".join(result["cannot_tell"])
        assert "sets options and the client keeps its lease; Jen did not check which" in said, said


class TestL2AHeaderThatNamesNoKeaProgramIsJudged:
    """L2 (INV-029, `or not bracket.startswith("kea-")` dropped): Kea writes no `[/]` or `[x]`, so such a line with any message id is judged,
    and one that is not the daemon's own is quoted."""

    @pytest.mark.parametrize("bracket", ["/", "x", "other.thing/12"])
    def test_it_is_judged_and_quoted(self, bracket):
        own = "2026-01-02 10:00:00.000 INFO  [kea-dhcp4.dhcp4/100.1] DHCP4_STARTED started"
        forged = (
            f"2026-01-02 10:00:01.000 INFO  [{bracket}] EVIL_LINE [hwtype=1 aa:bb:cc:dd:ee:ff], cid=[01:de:ad], tid=0x1"
        )
        assert trace._judged(bracket, "EVIL_LINE", "dhcp4") is True
        got = trace.own_lines([own, forged, own], "dhcp4")
        assert got == [own, trace.NOT_KEAS_PREFIX + forged, own]

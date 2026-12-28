"""
tests/test_q286_problems.py
────────────────────────────
Q286 (lane C): the Problems sweep on a Kea host whose clock is ahead (rows JL, JM and KR of the pass on Q285), the lookup worker that cannot start (KR),
a header that names another Kea program (KI) and the one spelling of an IPv4-mapped address (KM).

The clock table (R2) is the point: every cell counts each refusal once and alerts once, which is what v7.3.2 does where v7.3.2 was exact. Nothing primes a
watermark (R5): a server's first read is part of each cell, as it is on a new install.

The classes named Pure run with `py -m pytest --noconftest tests/test_q286_problems.py -k Pure`; the rest need the database.
"""

import gzip
import ipaddress
import pathlib
import threading
from datetime import datetime, timedelta

import pytest

import tests.test_client_problems_db as v4t
from jen import config as jen_config
from jen.routes import problems
from jen.services import client_problems as cp
from jen.services import kea_log_inputs as kli
from jen.services import kea_log_trace as klt
from jen.services import kea_log_trace6 as klt6
from tests.test_q283_problems6 import (
    D1,
    D3,
    LOG6,
    SERVER_A,
    _lease6,
    refused,
    stack,  # noqa: F401 - the IPv6 fixture
)
from tests.test_q283_problems6 import NOW as NOW6

stack4 = v4t.stack
ROOT = pathlib.Path(__file__).resolve().parent.parent
NOW4 = v4t.NOW


@pytest.fixture
def clean(db):
    def go():
        with db.cursor() as cur:
            cur.execute("DELETE FROM settings WHERE setting_key LIKE 'client\\_problems\\_%'")
            cur.execute("DELETE FROM client_problems")
            cur.execute("DELETE FROM lease6")
        db.commit()

    go()
    yield
    go()


def _nak(ts, n, mac=v4t.MAC):
    return (
        f"{ts:%Y-%m-%d %H:%M:%S}.100 INFO  [kea-dhcp4.packets/41.1] DHCP4_PACKET_SEND [hwtype=1 {mac}], cid=[01:{mac}], tid=0x{n:x}: "
        "trying to send packet DHCPNAK (type 6) from a:67 to b:67"
    )


def _noise(ts, i):
    return (
        f"{ts:%Y-%m-%d %H:%M:%S}.{i % 1000:03d} INFO  [kea-dhcp4.packets/41.1] DHCP4_PACKET_RECEIVED [hwtype=1 aa:bb:cc:00:00:01], cid=[no info], "
        f"tid=0x{i:x}: DHCPDISCOVER (type 1) received from 0.0.0.0 to 255.255.255.255 on interface eth0"
    )


def _refused(ts, n):
    return refused(0, D1, tid=f"0x{n:x}").replace("2026-12-22 11:00:00.100", f"{ts:%Y-%m-%d %H:%M:%S}.100")


def _stored(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT SUM(`count`) AS n FROM client_problems WHERE kind IN ('nak', 'refused')")
        total = cur.fetchone()["n"]
    db.commit()
    return int(total or 0)


def _drive(db, logs, calls, ahead, *, v6=False, per_min=0, every=1, minutes=120, offset=0.0):
    """One refusal each `every` minutes from ten minutes before the first sweep, a sweep each five; `ahead(minute)` is how far the Kea host's clock reads
    ahead of UTC. Nothing is primed. Returns (written, events upserted, stored count, alerts)."""
    key, make = (LOG6, _refused) if v6 else (1, _nak)
    start = NOW6 if v6 else NOW4
    server = SERVER_A if v6 else v4t.SERVER_A
    if offset is not None:
        cp._clock_set(1, offset, "client_problems_clock6:1" if v6 else None)
    log, events, i, written = [], 0, 0, 0
    for m in range(-10, minutes + 1):
        t = start + timedelta(minutes=m)
        host = t + ahead(m)
        for k in range(per_min):
            i += 1
            log.append(_noise(host + timedelta(seconds=k * (60 // per_min)), i))
        if m % every == 0:
            written += 1
            log.append(make(host + timedelta(seconds=30), 1000 + written))
        if m >= 0 and m % 5 == 0:
            logs[key] = log[-1000:]
            events += cp.sweep(t + timedelta(seconds=59), servers=[server])["events"]
    return written, events, _stored(db), len(calls["alerts"])


def _autumn_measured_at_45(m):
    if m == 45:
        cp._clock_set(1, -18000.0)
    return timedelta(hours=-4 if m < 30 else -5)


def _steady(minutes):
    return lambda m: timedelta(minutes=minutes)


@pytest.mark.usefixtures("clean")
class TestAHostAheadCountsEachRefusalOnce:
    """JL (counted twice) and JM (never alerted): v7.3.2 counts all of them once and alerts once in each of these cells."""

    @pytest.mark.parametrize("per_min", [0, 60])
    @pytest.mark.parametrize("minutes", [0, 4, 6, 10, 30, 60, 240, 840, 900])
    def test_JL_JM_a_host_steadily_ahead(self, db, stack4, minutes, per_min):
        logs, calls = stack4
        written, events, stored, alerts = _drive(db, logs, calls, _steady(minutes), per_min=per_min)
        assert (events, stored, alerts) == (written, written, 1)
        assert cp.future_notes() == []

    @pytest.mark.parametrize("minutes", [6, 60])
    def test_JL_JM_kea_dhcp6_the_same(self, db, stack, minutes):  # noqa: F811
        logs, calls = stack
        _lease6(db, "2001:db8:a10::1", D3, 10, expire="2037-01-01 00:00:00")
        written, events, stored, alerts = _drive(db, logs, calls, _steady(minutes), v6=True)
        assert (events, stored, alerts) == (written, written, 1)

    @pytest.mark.parametrize(
        "name,ahead,offset",
        [
            ("jump", lambda m: timedelta(minutes=0 if m < 30 else 60), 0.0),
            ("corrected", lambda m: timedelta(minutes=60 if m < 30 else 0), 0.0),
            ("drift", lambda m: timedelta(seconds=300 + m), 0.0),
            ("spring", lambda m: timedelta(hours=-5 if m < 30 else -4), -18000.0),
            # (Q288, LY) the step back: the offset is measured again at +45, as the sweep would from a lease; until then nothing was counted
            ("autumn", _autumn_measured_at_45, -14400.0),
        ],
    )
    def test_JL_a_clock_that_changes(self, db, stack4, name, ahead, offset):
        logs, calls = stack4
        written, events, stored, alerts = _drive(db, logs, calls, ahead, minutes=180, offset=offset)
        assert (events, stored, alerts) == (written, written, 1), name

    def test_JL_a_line_that_was_ahead_never_carries_the_mark_over_honest_ones(self, db, stack4):
        """A clock put right while lines it wrote ahead are still in the tail (the R2 table's "corrected" cell: 147 of 191 when an aged line moved it)."""
        logs, _ = stack4
        cp._clock_set(1, 0.0)
        logs[1] = [_nak(NOW4 + timedelta(minutes=30), 1)]
        cp.sweep(NOW4, servers=[v4t.SERVER_A])
        logs[1] += [_nak(NOW4 + timedelta(minutes=29), 2)]
        assert cp.sweep(NOW4 + timedelta(minutes=28), servers=[v4t.SERVER_A])["events"] == 1
        logs[1] += [_nak(NOW4 + timedelta(minutes=29, seconds=30), 3)]
        assert cp.sweep(NOW4 + timedelta(minutes=33), servers=[v4t.SERVER_A])["events"] == 1
        assert _stored(db) == 3

    @pytest.mark.parametrize("ahead", [0, 60])
    def test_JL_fewer_than_the_threshold_are_counted_once(self, db, stack4, ahead):
        logs, calls = stack4
        written, events, stored, alerts = _drive(db, logs, calls, _steady(ahead), every=12, minutes=180)
        assert (events, stored) == (written, written)

    def test_JM_the_first_read_of_an_ahead_host_writes_a_mark_and_the_next_read_alerts(self, db, stack4):
        logs, calls = stack4
        cp._clock_set(1, 0.0)
        logs[1] = [_nak(NOW4 + timedelta(minutes=50, seconds=s), s) for s in range(1, 4)]
        cp.sweep(NOW4, servers=[v4t.SERVER_A])
        assert calls["alerts"] == [], "a backlog is not news"
        assert cp._wm_get(1) == cp.NOTHING_BEFORE, "nothing is dated before the limit, and the read is still remembered"
        logs[1] += [_nak(NOW4 + timedelta(minutes=55, seconds=s), 10 + s) for s in range(1, 4)]
        out = cp.sweep(NOW4 + timedelta(minutes=5), servers=[v4t.SERVER_A])
        assert out["events"] == 3 and len(calls["alerts"]) == 1

    def test_JL_an_identical_line_written_twice_is_two_events(self, db, stack4):
        logs, _ = stack4
        cp._clock_set(1, 0.0)
        line = v4t.decline(
            7, hour=13
        )  # an hour ahead; two DHCPDECLINE lines are two events (two NAK lines of one packet are one)
        logs[1] = [line]
        assert cp.sweep(NOW4, servers=[v4t.SERVER_A])["events"] == 1
        logs[1] = [line, line]
        assert cp.sweep(NOW4 + timedelta(minutes=5), servers=[v4t.SERVER_A])["events"] == 1
        assert cp.sweep(NOW4 + timedelta(minutes=10), servers=[v4t.SERVER_A])["events"] == 0

    def test_KR_one_line_forged_far_ahead_hides_nothing_on_a_host_ahead(self, db, stack4):
        logs, calls = stack4
        cp._clock_set(1, 0.0)
        log = [_nak(NOW4 + timedelta(minutes=50), 1), _nak(NOW4 + timedelta(hours=15), 2, "de:ad:be:ef:00:01")]
        logs[1] = log
        total = cp.sweep(NOW4, servers=[v4t.SERVER_A])["events"]
        for m in range(1, 61):
            log.append(_nak(NOW4 + timedelta(minutes=60 + m), 10 + m))
            if m % 5 == 0:
                logs[1] = list(log)
                total += cp.sweep(NOW4 + timedelta(minutes=m, seconds=59), servers=[v4t.SERVER_A])["events"]
        assert total == 62, "the 60 refusals, the one before them and the forged one (6 of 60 before)"

    def test_JL_the_remembered_lines_leave_with_the_tail_and_with_the_mark(self, db, stack4):
        logs, _ = stack4
        cp._clock_set(1, 0.0)
        logs[1] = [_nak(NOW4 + timedelta(hours=1, seconds=s), s) for s in range(1, 6)]
        cp.sweep(NOW4, servers=[v4t.SERVER_A])
        assert sum(cp._ahead_get(1).values()) == 5
        logs[1] = logs[1][3:]
        cp.sweep(NOW4 + timedelta(minutes=5), servers=[v4t.SERVER_A])
        assert sum(cp._ahead_get(1).values()) == 2, "lines that left the tail are forgotten"
        cp._clock_set(1, 3600.0)
        assert cp.sweep(NOW4 + timedelta(minutes=10), servers=[v4t.SERVER_A])["events"] == 0
        assert sum(cp._ahead_get(1).values()) == 2, "they were ahead, so they never move the mark themselves"
        logs[1] += [_nak(NOW4 + timedelta(hours=1, minutes=10), 99)]
        assert cp.sweep(NOW4 + timedelta(minutes=15), servers=[v4t.SERVER_A])["events"] == 1
        assert cp._ahead_get(1) == {}, "a later line's mark covers them"

    def test_JL_an_upgrade_from_beta4_counts_nothing_twice(self, db, stack4):
        """beta.4 kept `client_problems_wma:<id>`; its lines were counted."""
        logs, _ = stack4
        cp._clock_set(1, 0.0)
        old = [_nak(NOW4 + timedelta(hours=1, seconds=s), s) for s in range(1, 6)]
        with db.cursor() as cur:
            for key, value in (
                ("client_problems_wm:1", (NOW4 - timedelta(minutes=20)).isoformat()),
                ("client_problems_wma:1", (NOW4 + timedelta(hours=1, seconds=5, milliseconds=100)).isoformat()),
            ):
                cur.execute("REPLACE INTO settings (setting_key, setting_value) VALUES (%s, %s)", (key, value))
        db.commit()
        logs[1] = old + [_nak(NOW4 + timedelta(hours=1, seconds=30), 30)]
        assert cp.sweep(NOW4, servers=[v4t.SERVER_A])["events"] == 1
        db.commit()
        with db.cursor() as cur:
            cur.execute("SELECT setting_key FROM settings WHERE setting_key='client_problems_wma:1'")
            assert not cur.fetchall()
        db.commit()


@pytest.mark.parametrize("fails", [True, False])
class TestPureAWorkerThatCannotStartReleasesItsSlot:
    """KR: `Thread.start` raising answered 500 once and left the one slot taken until Jen restarted."""

    def test_KR(self, monkeypatch, fails):
        from types import SimpleNamespace

        from flask import Flask

        monkeypatch.setattr("jen.routes.problems.current_user", SimpleNamespace(all_subnets=True))
        monkeypatch.setattr(problems, "_investigate_worker", threading.BoundedSemaphore(1))
        if fails:

            def boom(self):
                raise RuntimeError("can't start new thread")

            monkeypatch.setattr(threading.Thread, "start", boom)
            with Flask(__name__).test_request_context("/problems"):
                assert problems._investigate_answers(["aa:bb:cc:dd:ee:01"], None) == {}
            assert problems._investigate_worker.acquire(blocking=False), "the slot is free again"
        else:
            monkeypatch.setattr(
                "jen.routes.problems.__subject.resolve",
                lambda who, **kw: SimpleNamespace(found=False, leases6_not_read=False),
            )
            with Flask(__name__).test_request_context("/problems"):
                assert problems._investigate_answers(["a"], None) == {"a": False}


V = "aa:bb:cc:dd:ee:01"
DUID = "00:01:00:01:2c:11:22:33:02:00:00:00:00:01"


def _h4(second, level, bracket, rest):
    return f"2026-12-26 10:00:0{second}.000 {level:5} [{bracket}] {rest}"


class TestPureAnotherProgramsHeaderIsNotThisDaemons:
    """KI (A's cells forged4.py and forged6.py): `[kea-ctrl-agent/1.1] EVIL ...` gave Explain another client id, and in DHCPv6 another hardware address."""

    REAL4 = _h4(
        1,
        "INFO",
        "kea-dhcp4.leases/140250.140",
        f"DHCP4_LEASE_ALLOC [hwtype=1 {V}], cid=[01:{V}], tid=0x1: lease 10.0.0.5 has been allocated for 3600 seconds",
    )
    TAIL4 = _h4(
        9,
        "INFO",
        "kea-dhcp4.leases/140250.140",
        "DHCP4_LEASE_ALLOC [hwtype=1 02:00:00:00:00:09], cid=[no info], tid=0x9: lease 10.0.0.9 has been allocated for 3600 seconds",
    )

    @pytest.mark.parametrize(
        "bracket,msg_id",
        [
            ("kea-ctrl-agent.x/1.1", "LEASE_CMDS_ADD4"),
            ("kea-ctrl-agent/1.1", "EVIL"),
            ("kea-dhcp6.alloc-engine/1.1", "ALLOC_ENGINE_V4_ALLOC_ERROR"),
            ("kea-/", "EVIL_LINE"),
        ],
    )
    def test_KI_kea_dhcp4(self, bracket, msg_id):
        forged = _h4(5, "ERROR", bracket, f"{msg_id} [hwtype=1 {V}], cid=[01:de:ad:be:ef:00:00], tid=0x1: banned")
        lines = [self.REAL4, forged, self.TAIL4]
        assert kli.client_id_from_log(lines, V)["client_id"] == f"01:{V}"
        assert kli.latest_transaction(lines, V)["cid"]["client_id"] == f"01:{V}"

    def test_KI_kea_dhcp6(self):
        def line(second, bracket, msg_id, text, hw="no hwaddr info", duid=DUID, tid="0x1"):
            return f"2026-12-26 10:00:0{second}.000 INFO  [{bracket}] {msg_id} duid=[{duid}], [{hw}], tid={tid}: {text}"

        real = line(1, "kea-dhcp6.packets/812.140", "DHCP6_SUBNET_SELECTED", "the subnet with ID 1 was selected")
        forged = line(2, "kea-ctrl-agent/1.1", "EVIL", "hello", hw="hwtype=1 de:ad:be:ef:00:01")
        tail = line(3, "kea-dhcp6.packets/812.140", "DHCP6_X", "tail", duid="00:03:00:01:02:00:00:00:00:77", tid="0x9")
        got = kli.latest_transaction6([real, forged, tail], DUID)
        assert got["hwaddr"] == "" and got["subnet"]["subnet_id"] == 1

    @pytest.mark.parametrize("version", ["3.0.5", "3.2.1", "3.3.4"])
    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    @pytest.mark.parametrize("kind", ["restart", "rotated"])
    def test_KI_every_header_of_a_real_log_is_still_read(self, version, service, kind):
        path = ROOT / "tests" / "vectors" / "q284_pid" / f"{kind}-{version}-{service}.log.gz"
        with gzip.open(path, "rt", encoding="utf-8") as f:
            lines = f.read().split("\n")
        headers = [line for line in lines if kli._HEADER_RE.match(line.strip())]
        assert headers and [line for line in headers if kli._header(line, service) is None] == []

    def test_KI_the_trace_readers_never_took_it(self):
        forged = _h4(5, "ERROR", "kea-ctrl-agent/1.1", f"EVIL [hwtype=1 {V}], cid=[01:de:ad:be:ef:00:00], tid=0x1: x")
        assert klt.parse_lines([forged], V) == []


class TestPureOneSpellingOfAMappedAddress:
    """KM: CPython spells `::ffff:a00:1` before 3.10.22 / 3.12.13 / 3.13 and dotted after; the text Jen keeps must not depend on it."""

    def test_KM_the_mapped_form_is_written_by_hand(self):
        assert klt6.canon6(ipaddress.IPv6Address("::ffff:10.0.0.1")) == "::ffff:10.0.0.1"
        assert klt6.canon6(ipaddress.IPv6Address("::ffff:a00:1")) == "::ffff:10.0.0.1"
        assert klt6.norm_addr("::FFFF:A00:1") == "::ffff:10.0.0.1"
        assert klt6.norm_addr("::ffff:a00:0/120") == "::ffff:10.0.0.0/120"
        assert klt6.norm_addr("2001:DB8::1") == "2001:db8::1"

    def test_KM_what_a_problem_row_keeps(self):
        now = datetime(2026, 12, 22, 12, 0, 0)
        rows = [{"state": 1, "address": "::ffff:a00:1", "expire": now + timedelta(hours=1), "subnet_id": 3}]
        assert cp.from_declined6(rows, now)[0]["ip"] == "::ffff:10.0.0.1"
        held = cp.from_held6(
            [
                {
                    "identifier_hex": "00010001aa",
                    "id_name": "duid",
                    "reservations": [{"type": 0, "address": "::ffff:a00:2"}],
                    "subnet_id": 3,
                }
            ],
            [{"lease_type": 0, "address": "::ffff:a00:2", "duid_hex": "00010001bb", "expired": False, "subnet_id": 3}],
        )
        assert held[0]["ip"] == "::ffff:10.0.0.2" and "::ffff:10.0.0.2" in held[0]["detail"]

    @pytest.mark.parametrize("cidr", ["::ffff:0:0/96", "::ffff:10.0.0.0/120", "::ffff:a00:0/104"])
    def test_KM_a_subnet_inside_the_mapped_range_is_refused(self, cidr):
        import configparser

        parser = configparser.ConfigParser()
        with pytest.raises(ValueError, match="IPv4-mapped"):
            jen_config.subnets6_into(parser, {9: {"name": "m", "cidr": cidr, "paired_subnet4_id": None}})
        assert not parser.has_section("subnets6")

    def test_KM_an_ordinary_subnet_and_one_already_stored_are_written(self):
        import configparser

        parser = configparser.ConfigParser()
        parser.read_string("[subnets6]\n9 = old, ::ffff:a00:0/104\n")
        jen_config.subnets6_into(
            parser,
            {
                9: {"name": "old", "cidr": "::ffff:a00:0/104", "paired_subnet4_id": None},
                10: {"name": "new", "cidr": "2001:db8:a10::/64", "paired_subnet4_id": None},
            },
        )
        assert set(parser.options("subnets6")) == {"9", "10"}
        assert jen_config.invalid_subnet6_cidr_reason("::/0") is None

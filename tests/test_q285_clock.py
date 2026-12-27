"""Q285, row HG of the pass on Q284: a Kea host whose clock is ahead, or whose zone stepped before the offset was measured again, loses no problem.

Q284's `future_limit` left out every line later than Jen's clock plus the REMEMBERED offset plus five minutes: with a host one hour ahead and a busy
log, 0 of 131 refusals were counted and no alert was sent. Now a line up to AHEAD_BAND_S beyond the limit is a real event (its time clamped to now),
and only a line beyond that is left out. The ordinary watermark still never passes `future_limit` (row FF of Q283); the lines of the band are remembered
by identity (Q286, JL) where beta.4 kept a second watermark for them, which counted them twice.

The first class is pure (`py -m pytest --noconftest tests/test_q285_clock.py -k Pure`); the rest need the database.
"""

from datetime import datetime, timedelta

import tests.test_client_problems_db as v4t
from jen.services import client_problems as cp

stack4 = v4t.stack
NOW = v4t.NOW  # 2026-10-04 12:00:00; the helpers' lines are dated 11:mm:ss unless an hour is given


class TestPureTheBandAndTheBound:
    def test_the_band_ends_fifteen_hours_past_the_measured_limit(self):
        now = datetime(2026, 10, 4, 12, 0, 0)
        assert (
            cp.ahead_limit(now, 0) - cp.future_limit(now, 0)
            == timedelta(seconds=cp.AHEAD_BAND_S)
            == timedelta(hours=15)
        )
        assert cp.ahead_limit(now, 0) > cp.future_limit(now, 0, assumed=True), (
            "an assumed offset's limit is inside the band"
        )
        assert cp.ahead_limit(now, -18000) == now - timedelta(hours=5) + timedelta(seconds=300 + cp.AHEAD_BAND_S)

    def test_an_offset_no_time_zone_has_is_not_a_measurement(self):
        """HH: two forged allocation lines once set the remembered offset to minus 61 days, after which sixteen real refusals gave no event."""
        t = datetime(2026, 10, 4, 12, 0, 0)

        def measured(hours):
            allocs = [{"ts": t + timedelta(hours=hours), "ip": ip, "seconds": 3600} for ip in ("10.0.0.1", "10.0.0.2")]
            return cp.clock_offset(allocs, dict.fromkeys(("10.0.0.1", "10.0.0.2"), t + timedelta(hours=1)))

        assert measured(-5) == -18000.0 and measured(14) == 50400.0 and measured(-12) == -43200.0
        assert measured(-61 * 24) is None and measured(15) is None and measured(-13) is None


def _ahead(lines, hours=1):
    """The same lines as a host whose clock is `hours` ahead writes them."""
    return [line.replace("2026-10-04 11:", f"2026-10-04 {12 + hours:02d}:") for line in lines]


class TestAHostWhoseClockIsAhead:
    def test_its_refusals_are_counted_once_and_alerted(self, db, stack4):
        logs, calls = stack4
        v4t.prime(logs)
        cp._clock_set(1, 0.0)  # a measured offset: the host WAS on UTC when it was last measured
        logs[1] = _ahead([v4t.nak(s) for s in range(10, 30)])
        out = cp.sweep(NOW, servers=[v4t.SERVER_A])
        assert out["events"] == 20 and out["errors"] == [], "eb44f91d: 0 events, the lines were 'from the future'"
        assert len(calls["alerts"]) == 1
        assert cp.future_notes() == [], "nothing was left out, so the page says nothing was"
        row = v4t.rows(db)[0]
        assert row["count"] == 20 and row["last_seen"] <= NOW, (
            "the time is clamped to now: when is not known, that it happened is"
        )
        assert cp._wm_get(1) <= cp.future_limit(NOW, 0.0), "the ordinary watermark still never passes the limit"
        assert sum(cp._ahead_get(1).values()) == 20
        again = cp.sweep(NOW + timedelta(minutes=5), servers=[v4t.SERVER_A])
        assert again["events"] == 0 and v4t.rows(db)[0]["count"] == 20, (
            "the same lines, read again, are the same events"
        )
        assert len(calls["alerts"]) == 1

    def test_when_the_offset_is_measured_again_nothing_is_counted_twice(self, db, stack4):
        logs, _ = stack4
        v4t.prime(logs)
        cp._clock_set(1, 0.0)
        logs[1] = _ahead([v4t.nak(s) for s in range(10, 15)])
        assert cp.sweep(NOW, servers=[v4t.SERVER_A])["events"] == 5
        cp._clock_set(1, 3600.0)  # the lease records now say UTC+1: the same lines are ordinary ones
        assert cp.sweep(NOW + timedelta(minutes=5), servers=[v4t.SERVER_A])["events"] == 0
        assert v4t.rows(db)[0]["count"] == 5
        logs[1] += _ahead([v4t.nak(s, minute=3) for s in range(10, 13)])
        assert cp.sweep(NOW + timedelta(minutes=10), servers=[v4t.SERVER_A])["events"] == 3

    def test_a_line_no_clock_explains_is_still_left_out_and_said(self, db, stack4):
        logs, _ = stack4
        v4t.prime(logs)
        cp._clock_set(1, 0.0)
        logs[1] = [
            v4t.nak(1),
            v4t.nak(2).replace("2026-10-04", "2999-01-01"),
            v4t.nak(3).replace("2026-10-04 11:", "2026-10-05 05:"),
        ]
        out = cp.sweep(NOW, servers=[v4t.SERVER_A])
        assert out["events"] == 1, (
            "one ordinary refusal; a line of 2999 and one seventeen hours ahead (05:00 the next day) are no clock"
        )
        assert cp.future_notes() == [{"name": "kea-a", "daemon": "kea-dhcp4", "count": 2}]
        assert cp._ahead_get(1) == {}

    def test_the_note_is_not_shown_for_a_log_the_sweep_no_longer_reads(self, db, stack4, monkeypatch):
        """(Q285, HB, IA) Only the sweep writes the mark. With IPv6 switched off kea-dhcp6's stayed on the Problems page for good, and so did
        either daemon's on a server whose SSH was taken away."""
        from jen import extensions
        from jen.models import db as jdb

        logs, _ = stack4
        v4t.prime(logs)
        logs[1] = [v4t.nak(1), v4t.nak(2).replace("2026-10-04", "2999-01-01")]
        cp.sweep(NOW, servers=[v4t.SERVER_A])
        with jdb.jen_db() as conn, conn.cursor() as cur:
            cp._mark_set_on(cur, "client_problems_future6:1", "7")
        four = {"name": "kea-a", "daemon": "kea-dhcp4", "count": 1}
        monkeypatch.setattr(cp, "_ipv6_on", lambda: True)
        assert cp.future_notes() == [four, {"name": "kea-a", "daemon": "kea-dhcp6", "count": 7}], (
            "the control: IPv6 on, both"
        )
        monkeypatch.setattr(cp, "_ipv6_on", lambda: False)
        assert cp.future_notes() == [four], "kea-dhcp6's log is not read with IPv6 off, so its mark is not shown"
        monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(s, ssh_host="") for s in extensions.KEA_SERVERS])
        assert cp.future_notes() == [], "a server with no SSH has no log Jen reads"

    def test_a_line_in_the_band_never_hides_an_ordinary_one(self, db, stack4):
        """The defect Q284 closed stays closed: one line dated ahead moves no mark."""
        logs, _ = stack4
        v4t.prime(logs)
        cp._clock_set(1, 0.0)
        logs[1] = _ahead([v4t.nak(1)], hours=10)
        assert cp.sweep(NOW, servers=[v4t.SERVER_A])["events"] == 1
        logs[1] += [v4t.nak(s, minute=59) for s in range(10, 30)]
        assert cp.sweep(NOW + timedelta(minutes=5), servers=[v4t.SERVER_A])["events"] == 20

    def test_the_mark_is_a_servers_own_and_goes_with_it(self):
        keys = {"client_problems_ahead:", "client_problems_ahead6:", "client_problems_wma:", "client_problems_wma6:"}
        assert keys <= set(cp._SERVER_KEY_PREFIXES)
        assert cp._ahead_key(3) == "client_problems_ahead:3" and cp._ahead_key(3, True) == "client_problems_ahead6:3"
        assert cp._wm_key(3) == "client_problems_wm:3" and cp._wm_key(3, True) == "client_problems_wm6:3"

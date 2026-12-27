"""
tests/test_q284_trace_problems.py
──────────────────────────────────
Q284 (lane T) - the rows of the pass on Q283 (commit 9909a599, never tagged) about Trace and Problems, on the pages and in the sweep (the parsing is pure and is in
tests/test_q284_log_lines.py):

  T1  a line whose timestamp is no date used to answer 500 on Trace
  T2  a line dated 2999 used to become the watermark and end the Problems inbox for that log; both families
  T4  kea-dhcp6's times are converted with an offset measured from kea-dhcp6's own log and leases, else kea-dhcp4's, else zero - which Health then says
  T5  a Problems row links Trace and Explain by the DUID or the MAC, and Investigate only when /client has something to show
  T6  two addresses of one client are each line once on Trace; the detector is `client_subject.detect_kind`
  T7  the investigation duration buttons on Trace keep the DUID through the redirect, on and off
  T8  what the page and the two documents say kea-dhcp6 writes

The log is a stand-in for `kea_host.tail_log` (the helper's tail needs a Kea host) and the alert sender records, as in tests/test_q283_problems6.py and
tests/test_client_problems_db.py, whose fixtures these are; the tables, the settings, the SQL and the door's IPv6 readers are real.
"""

# ruff: noqa: F811 - a fixture imported from the file that owns it is named again as a test's argument

import pathlib
import re
from datetime import datetime, timedelta

import pytest

import tests.test_client_problems_db as v4t
from jen.services import client_problems as cp
from jen.services import kea_log_trace6 as klt6
from tests.test_q283_problems6 import (
    D1,
    D3,
    D_TEN,
    D_TWO,
    LOG6,
    MAC_B,
    NOW,
    SERVER_A,
    _lease6,
    _page,
    _sign_in,
    allocated,
    inbox,  # noqa: F401 - a fixture
    refused,
    rows,
    stack,  # noqa: F401 - a fixture
)
from tests.test_q283_trace6_route import _ok, _servers, _tails, v6_on  # noqa: F401 - v6_on is a fixture

ROOT = pathlib.Path(__file__).resolve().parent.parent
stack4 = v4t.stack  # kea-dhcp4's sweep fixture, under a name of its own beside kea-dhcp6's `stack`

DUID = "00:03:00:01:aa:bb:cc:dd:ee:01"
LABEL6 = f"duid=[{DUID}], [no hwaddr info], tid=0x1"


def l6(stamp, address="2001:db8:a::10", iaid=1, label=LABEL6):
    return (
        f"{stamp} INFO  [kea-dhcp6.leases/316.1] DHCP6_LEASE_ALLOC {label}: lease for address {address} and iaid={iaid} "
        "has been allocated for 4000 seconds"
    )


def _text(body):
    return " ".join(re.sub(r"<[^>]+>", " ", body).split())


# ── T1 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTraceOnALineWhoseTimestampIsNoDate:
    def test_the_page_answers_and_shows_the_lines_that_are_dated(self, logged_in_client, v6_on, monkeypatch):
        _servers(monkeypatch)
        lines = [
            l6("2026-12-22 10:00:01.100"),
            l6("2026-13-45 23:59:59.000", address="2001:db8:a::66"),
            l6("2026-12-22 10:00:03.100", iaid=2),
        ]
        _tails(monkeypatch, {LOG6: _ok(lines)})
        r = logged_in_client.get("/tools/trace", query_string={"duid": DUID})
        body = r.data.decode()
        assert r.status_code == 200
        assert body.count("allocated 2001:db8:a::10 for") == 2 and "2001:db8:a::66" not in body


# ── T2 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestALineFromTheFutureIsNeverTheWatermark:
    def test_kea_dhcp6_twenty_refusals_after_a_line_of_2999_are_counted(self, db, stack):
        logs, calls = stack
        logs[LOG6] = [refused(1)]
        cp.sweep(NOW, servers=[SERVER_A])
        logs[LOG6].append(refused(2).replace("2026-12-22", "2999-01-01"))
        cp.sweep(NOW + timedelta(minutes=5), servers=[SERVER_A])
        assert cp._wm_get(1, True) == datetime(2026, 12, 22, 11, 0, 1, 100000), (
            "the watermark stays at the newest line that is not from the future"
        )
        assert cp.future_notes() == [{"name": "kea-a", "daemon": "kea-dhcp6", "count": 1}]
        logs[LOG6] += [refused(10 + i, minute=59) for i in range(20)]
        out = cp.sweep(NOW + timedelta(minutes=10), servers=[SERVER_A])
        assert out["events"] == 20 and out["errors"] == []
        assert len(calls["alerts"]) == 1, "twenty refusals of one client in ten minutes are over the threshold"
        assert all(r["last_seen"].year == 2026 for r in rows(db)), "no row is dated 2999"

    def test_kea_dhcp4_the_same(self, db, stack4):
        logs, calls = stack4
        v4t.prime(logs)
        logs[1] = [v4t.nak(1), v4t.nak(2).replace("2026-10-04", "2999-01-01")]
        cp.sweep(v4t.NOW, servers=[v4t.SERVER_A])
        assert cp._wm_get(1).year == 2026
        logs[1] += [v4t.nak(s, minute=5) for s in range(10, 30)]
        out = cp.sweep(v4t.NOW + timedelta(minutes=10), servers=[v4t.SERVER_A])
        assert out["events"] == 20 and out["errors"] == []
        assert [n for n in cp.future_notes() if n["daemon"] == "kea-dhcp4"] == [
            {"name": "kea-a", "daemon": "kea-dhcp4", "count": 1}
        ]

    def test_a_watermark_already_stored_in_the_future_is_read_as_none(self, db, stack):
        """An install that met the line before this fix has 2999 in its settings table. The next sweep reads the log afresh (as a first read: recorded,
        no alert) and the one after it is an ordinary sweep."""
        from jen.models import db as jdb

        logs, calls = stack
        with jdb.jen_db() as conn, conn.cursor() as cur:
            cp._wm_set_on(cur, 1, datetime(2999, 1, 1), True)
        logs[LOG6] = [refused(1)]
        cp.sweep(NOW, servers=[SERVER_A])
        assert cp._wm_get(1, True) == datetime(2026, 12, 22, 11, 0, 1, 100000)
        logs[LOG6] += [refused(10 + i, minute=59) for i in range(5)]
        assert cp.sweep(NOW + timedelta(minutes=5), servers=[SERVER_A])["events"] == 5

    def test_the_mark_goes_when_a_read_leaves_nothing_out(self, db, stack):
        logs, _ = stack
        logs[LOG6] = [refused(1), refused(2).replace("2026-12-22", "2999-01-01")]
        cp.sweep(NOW, servers=[SERVER_A])
        assert cp.future_notes()
        logs[LOG6] = [refused(1), refused(3)]
        cp.sweep(NOW + timedelta(minutes=1), servers=[SERVER_A])
        assert cp.future_notes() == []

    def test_the_problems_page_says_it_once(self, logged_in_client, db, stack):
        logs, _ = stack
        logs[LOG6] = [refused(1), refused(2).replace("2026-12-22", "2999-01-01")]
        cp.sweep(NOW, servers=[SERVER_A])
        text = _text(logged_in_client.get("/problems").data.decode())
        assert text.count("Lines dated in the future were left out") == 1
        assert "kea-a (kea-dhcp6) 1 line" in text

    def test_with_nothing_left_out_the_page_says_nothing_of_it(self, logged_in_client, db, stack):
        logs, _ = stack
        logs[LOG6] = [refused(1)]
        cp.sweep(NOW, servers=[SERVER_A])
        assert "from the future" not in logged_in_client.get("/problems").data.decode()

    def test_the_marks_are_a_servers_own_and_go_with_it(self):
        for prefix in (
            "client_problems_future:",
            "client_problems_future6:",
            "client_problems_clock6:",
            "client_problems_clock6_assumed:",
        ):
            assert prefix in cp._SERVER_KEY_PREFIXES, prefix


# ── T4 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _local(line, hours_behind):
    """`line` (a kea-dhcp6 line of the helpers, dated in UTC) as a host `hours_behind` UTC wrote it."""
    when = datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S") - timedelta(hours=hours_behind)
    return when.strftime("%Y-%m-%d %H:%M:%S") + line[19:]


class TestKeaDhcp6sTimesAreConvertedWithItsOwnMeasuredOffset:
    """FY. A host five hours behind UTC that runs only kea-dhcp6 (or whose kea-dhcp4 logs to stdout) had no offset at all: its problems were dated five
    hours old, outside the alert window, and no alert was ever sent."""

    def _world(self, db, logs, hours_behind):
        # kea-dhcp6 gave D3 a lease for 3600 s at 11:50 UTC; the lease row says so in UTC, the log says it in the host's clock
        _lease6(db, "2001:db8:a10::1", D3, 10, expire="2026-12-22 12:50:01")
        gave = _local(allocated(1, "2001:db8:a10::1", duid=D3, minute=50), hours_behind)
        logs[LOG6] = [gave]
        cp.sweep(NOW - timedelta(minutes=9), servers=[SERVER_A])
        logs[LOG6] += [_local(refused(s, minute=57), hours_behind) for s in range(10, 18)]
        return cp.sweep(NOW, servers=[SERVER_A])

    @pytest.mark.parametrize("hours_behind", (0, 5))
    def test_the_refusals_of_three_minutes_ago_alert_whatever_the_hosts_zone(self, db, stack, hours_behind):
        logs, calls = stack
        out = self._world(db, logs, hours_behind)
        assert out["events"] == 8 and len(calls["alerts"]) == 1, (out, calls["alerts"])
        seen = [r["last_seen"] for r in rows(db, "kind='refused'")]
        assert seen == [datetime(2026, 12, 22, 11, 57, 17)], "the row is dated in UTC"
        assert cp.server_clock6(1, logs[LOG6]) == (-hours_behind * 3600.0, "measured")
        assert cp.read_status([SERVER_A])["servers"][0]["clock6_assumed"] is False

    def test_the_measurement_is_remembered_under_a_key_of_kea_dhcp6s_own(self, db, stack):
        logs, _ = stack
        self._world(db, logs, 5)
        assert cp._clock_get(1, "client_problems_clock6:1") == -18000.0
        assert cp._clock_get(1) is None, "kea-dhcp4's offset is kea-dhcp4's: nothing was measured for it"
        assert cp.server_clock6(1, []) == (-18000.0, "measured"), (
            "a later tail with no lease line uses what was measured"
        )
        notes = {n["name"]: n["text"] for n in cp.clock_notes()}
        assert notes["kea-a (kea-dhcp6)"].startswith("UTC-5")

    def test_with_no_evidence_of_its_own_it_is_kea_dhcp4s_offset_of_the_same_server(self, db, stack):
        cp._clock_set(1, -18000.0)
        assert cp.server_clock6(1, [refused(1)]) == (-18000.0, "dhcp4")

    def test_with_neither_it_is_zero_and_said(self, db, stack):
        assert cp.server_clock6(1, [refused(1)]) == (0.0, "assumed")

    def test_health_says_so_once_a_problem_was_dated_that_way(self, db, stack, monkeypatch):
        from jen.services import health

        logs, _ = stack
        monkeypatch.setattr(cp, "_now", lambda: NOW)  # the sweep below ran at NOW: it is not a stale one
        logs[LOG6] = [refused(1)]
        cp.sweep(NOW, servers=[SERVER_A])
        assert cp.read_status([SERVER_A])["servers"][0]["clock6_assumed"] is True
        row = health._problems_sweep({})
        assert (
            row.status == "warn"
            and "kea-a" in row.detail
            and "read as UTC" in row.detail
            and row.fix_url == "/problems"
        )
        notes = {n["name"]: n["text"] for n in cp.clock_notes()}
        assert notes["kea-a (kea-dhcp6)"].startswith("assumed UTC")

    def test_health_says_nothing_of_it_while_no_dhcp6_problem_was_dated(self, db, stack, monkeypatch):
        from jen.services import health

        logs, _ = stack
        monkeypatch.setattr(cp, "_now", lambda: NOW)
        logs[LOG6] = [allocated(1, "2001:db8:a10::7", duid=D1)]
        cp.sweep(NOW, servers=[SERVER_A])
        assert cp.read_status([SERVER_A])["servers"][0]["clock6_assumed"] is False
        row = health._problems_sweep({})
        assert row.status == "ok" and "read as UTC" not in (row.detail or "")

    def test_the_leases_kea_dhcp6s_log_shows_being_given(self):
        lines = [
            allocated(1, "2001:db8:a10::1", duid=D3),
            refused(2),
            f"2026-12-22 11:00:03.100 INFO  [kea-dhcp6.leases/316.1] DHCP6_PD_LEASE_ALLOC duid=[{DUID}], [no hwaddr info], tid=0x3: "
            "lease for prefix 2001:db8:8000::/56 and iaid=2 has been allocated for 7200 seconds",
        ]
        got = klt6.allocations6(lines)
        assert got[0] == {"ts": datetime(2026, 12, 22, 11, 0, 1, 100000), "ip": "2001:db8:a10::1", "seconds": 3600}
        assert [(a["ip"], a["seconds"]) for a in got[1:]] == [("2001:db8:8000::", 7200)], (
            "a prefix by its address; a refusal is no lease"
        )


# ── T5 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestARowsOwnButtons:
    """FM. Every row carried Investigate, and for a client that was only ever refused (no lease, no reservation, no device record) that page says
    "No client matched that identifier"."""

    def test_a_dhcp6_row_links_trace_and_explain_by_its_duid(self, logged_in_client, inbox):
        body = _page(logged_in_client)
        for duid in (D_TEN, D_TWO):
            assert (
                f'href="/tools/trace?duid={duid}&amp;server=1"' in body and f'href="/tools/explain?duid={duid}' in body
            ), duid

    def test_investigate_is_offered_only_for_a_client_that_has_a_lease(self, logged_in_client, db, inbox):
        assert "/client?q=" not in _page(logged_in_client), "nobody of this inbox has a lease or a reservation"
        _lease6(db, "2001:db8:a10::99", D_TEN, 10)
        try:
            body = _page(logged_in_client)
            assert f'href="/client?q=duid%3A{D_TEN}"' in body, (
                "the macro's link, the DUID spelled as /client takes any DUID"
            )
            assert f"/client?q=duid%3A{D_TWO}" not in body
            page = logged_in_client.get(f"/client?q=duid%3A{D_TEN}").data.decode()
            assert "No client matched" not in page, "and the page it leads to has the client"
        finally:
            with db.cursor() as cur:
                cur.execute("DELETE FROM lease6 WHERE subnet_id=10")
            db.commit()

    def test_the_page_a_row_without_the_button_would_have_led_to_has_no_client(self, logged_in_client, inbox):
        """The control: what the button led to before."""
        assert "No client matched" in logged_in_client.get(f"/client?q=duid%3A{D_TWO}").data.decode()

    def test_a_dhcp4_row_with_no_lease_the_same(self, logged_in_client, inbox):
        body = _page(logged_in_client)
        mac = MAC_B.replace(":", "%3A")
        assert f'href="/tools/trace?mac={mac}&amp;server=1"' in body and f'href="/tools/explain?mac={mac}' in body
        assert f"/client?q={mac}" not in body

    def test_trace_is_offered_to_who_may_open_it(self, client, db, inbox):
        """Trace is an admin's with every subnet (the log names every client); a restricted viewer's row has Explain and no dead Trace link."""
        _sign_in(client, db, inbox, "t", [1, 2])
        body = _page(client)
        assert D_TEN in body and "/tools/trace?" not in body
        assert f'href="/tools/explain?duid={D_TEN}' in body

    def test_an_admin_with_some_subnets_is_offered_no_trace_either(self, client, db, inbox):
        """FY (Q285, IW; mutation R5). The test above signs in a VIEWER, whom the role alone keeps out: `may_trace` without its `all_subnets` passed it. An admin restricted to the same
        subnets sees the same row with Explain and no Trace link, and the page the link would have led to refuses that account."""
        _sign_in(client, db, inbox, "ta", [1, 2], role="admin")
        body = _page(client)
        assert D_TEN in body and "/tools/trace?" not in body
        assert f'href="/tools/explain?duid={D_TEN}"' in body
        assert client.get(f"/tools/trace?duid={D_TEN}&server=1").status_code == 403, (
            "the control: Trace itself refuses this account (the first test of this class is the account that is offered it)"
        )


# ── T6 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheDhcp6FieldOfTrace:
    LINES = [l6("2026-12-22 10:00:01.100"), l6("2026-12-22 10:00:01.100", address="2001:db8:a::11", iaid=2)]

    def _body(self, client, monkeypatch, q, lines=None):
        from jen.services import log_tail

        log_tail.clear()
        _servers(monkeypatch)
        _tails(monkeypatch, {LOG6: _ok(lines or self.LINES)})
        r = client.get("/tools/trace", query_string={"duid": q})
        assert r.status_code == 200
        return r.data.decode()

    def test_two_addresses_of_one_client_show_each_line_once(self, logged_in_client, v6_on, monkeypatch):
        one = self._body(logged_in_client, monkeypatch, "2001:db8:a::10")
        both = self._body(logged_in_client, monkeypatch, "2001:db8:a::10, 2001:db8:a::11")
        for body in (one, both):
            assert body.count("allocated 2001:db8:a::10 for") == 1 and body.count("allocated 2001:db8:a::11 for") == 1

    def test_the_duid_prefix_names_a_duid_that_reads_as_an_address(self, logged_in_client, v6_on, monkeypatch):
        """`00:02:00:00:00:09:aa:bb` is eight groups of hex: an IPv6 address to every detector. `duid:` before it says which it is."""
        short = "00:02:00:00:00:09:aa:bb"
        lines = [l6("2026-12-22 10:00:01.100", label=f"duid=[{short}], [no hwaddr info], tid=0x1")]
        body = self._body(logged_in_client, monkeypatch, f"duid:{short}", lines)
        assert body.count("allocated 2001:db8:a::10 for") == 1

    def test_eight_hex_pairs_without_the_prefix_are_refused_with_both_spellings(
        self, logged_in_client, v6_on, monkeypatch
    ):
        """Explain's DHCPv6 field gives the same answer (lane E of this Q): neither reading is guessed."""
        text = _text(self._body(logged_in_client, monkeypatch, "00:02:00:00:00:09:aa:bb"))
        assert "can be read as a DUID of 8 bytes and as an IPv6 address" in text
        assert "duid:00:02:00:00:00:09:aa:bb for the DUID, or 0:2::9:aa:bb for the address" in text
        assert "What Kea logged (DHCPv6" not in text

    def test_a_hostname_of_hex_letters_is_not_a_duid(self, logged_in_client, v6_on, monkeypatch):
        body = self._body(logged_in_client, monkeypatch, "decade-face")
        assert "What Kea logged (DHCPv6" not in body and "is neither a DUID" in _text(body)

    @pytest.mark.parametrize(
        "spelling", ("00030001aabbccddee01", "00-03-00-01-AA-BB-CC-DD-EE-01", "duid:00:03:00:01:aa:bb:cc:dd:ee:01")
    )
    def test_a_duid_as_it_is_written_is_the_client(self, logged_in_client, v6_on, monkeypatch, spelling):
        assert self._body(logged_in_client, monkeypatch, spelling).count("allocated 2001:db8:a::10 for") == 1

    def test_the_route_asks_the_one_detector(self):
        src = (ROOT / "jen" / "routes" / "trace.py").read_text(encoding="utf-8")
        assert "detect_kind(" in src and "for extra in addrs" not in src and "{id(e)" not in src


# ── T7 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheDurationButtonsKeepTheDhcp6Client:
    """FW 1. The forms on Trace posted the MAC alone, so pressing "5 minutes" for kea-dhcp6 came back to a Trace page with no client on it."""

    Q = "00030001deadbeef0099"

    @pytest.fixture
    def logging_on_offer(self, monkeypatch):
        import jen.services.investigation_logging as inv

        monkeypatch.setattr(inv, "enabled", lambda: True)
        monkeypatch.setattr(inv, "turn_on", lambda *a, **k: {"ok": True, "mode": "reload", "lines": [], "until": "x"})
        monkeypatch.setattr(inv, "turn_off", lambda *a, **k: {"ok": True, "mode": "reload", "lines": []})

    def test_every_form_of_the_page_carries_the_duid(self, logged_in_client, db, v6_on, logging_on_offer, monkeypatch):
        _servers(monkeypatch)
        _tails(monkeypatch, {LOG6: _ok([])})
        page = logged_in_client.get("/tools/trace", query_string={"duid": self.Q}).data.decode()
        forms = re.findall(
            r'(?s)<form method="POST" action="/servers/\d+/investigation-logging/(?:on|off)".*?</form>', page
        )
        assert forms, "the page offers the buttons"
        for form in forms:
            assert f'name="duid" value="{self.Q}"' in form, form[:300]

    @pytest.mark.parametrize("action", ("on", "off"))
    def test_the_redirect_goes_back_to_the_client(
        self, logged_in_client, db, v6_on, logging_on_offer, monkeypatch, action
    ):
        _servers(monkeypatch)
        r = logged_in_client.post(
            f"/servers/1/investigation-logging/{action}",
            data={"service": "dhcp6", "minutes": "5", "back": "trace", "mac": "", "duid": self.Q},
        )
        assert r.status_code == 302
        where = r.headers["Location"]
        with logged_in_client.session_transaction() as sess:
            said = sess.get("_flashes")  # what the route told the operator, so a red run says why it went where it went
        assert where.startswith("/tools/trace?") and f"duid={self.Q}" in where and "server=1" in where, (where, said)

    def test_a_form_with_no_duid_goes_where_it_went(self, logged_in_client, db, v6_on, logging_on_offer, monkeypatch):
        _servers(monkeypatch)
        r = logged_in_client.post(
            "/servers/1/investigation-logging/on", data={"minutes": "5", "back": "trace", "mac": "aa:bb:cc:dd:ee:01"}
        )
        with logged_in_client.session_transaction() as sess:
            said = sess.get("_flashes")
        assert r.headers["Location"] == "/tools/trace?mac=aa:bb:cc:dd:ee:01&server=1", said

    def test_with_ipv6_off_the_forms_carry_no_duid_field(self, logged_in_client, db, logging_on_offer, monkeypatch):
        from tests.test_trace_route import _stub_tail

        _servers(monkeypatch)
        _stub_tail(monkeypatch, _ok([]))
        page = logged_in_client.get(
            "/tools/trace", query_string={"mac": "aa:bb:cc:dd:ee:01", "duid": self.Q}
        ).data.decode()
        assert 'name="duid"' not in page


# ── T8 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestWhatThePageAndTheDocumentsSayKeaDhcp6Writes:
    def test_the_page_says_what_kea_dhcp6_names_a_client_for_at_info(self, logged_in_client, inbox):
        text = _text(_page(logged_in_client))
        assert "at INFO the log names a client on an allocation that failed" in text
        assert "on a request kea-dhcp6 gave no lease for" not in text, (
            "a request no subnet matched leaves nothing at INFO"
        )

    def test_a_kea_dhcp6_log_that_is_not_there_is_named_in_no_line_of_the_sweep(self, db, stack):
        """What the two documents said the sweep's line names. It names a log that was asked for and could not be read; `missing` it leaves out."""
        logs, _ = stack
        logs[LOG6] = {"ok": False, "code": "missing", "detail": "log file not found"}
        assert cp.sweep(NOW, servers=[SERVER_A])["errors"] == []
        logs[LOG6] = {"ok": False, "code": "ssh-failed", "detail": "x"}
        assert cp.sweep(NOW, servers=[SERVER_A])["errors"] == ["kea-a (kea-dhcp6): ssh-failed"]

    def test_the_guide_says_where_kea_dhcp6s_clock_comes_from(self):
        guide = (ROOT / "docs" / "admin-guide.md").read_text(encoding="utf-8")
        # the two sentences about a kea-dhcp6 log that is not there are lane X's of this Q (docs/troubleshooting.md, docs/admin-guide.md); what the
        # sweep does is the test above. Here: the guide says where kea-dhcp6's clock comes from and what happens to a line from the future
        # (Q285, HG) such a line never becomes the ORDINARY watermark; within fifteen hours of the limit it is an event, remembered by identity (Q286, JL)
        assert "client_problems_future6:<server id>" in guide and "never becomes the ordinary watermark" in guide
        assert "client_problems_ahead:<server id>" in guide and "client_problems_ahead6:<server id>" in guide
        assert "client_problems_clock6:<server id>" in guide

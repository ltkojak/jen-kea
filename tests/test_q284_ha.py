"""
tests/test_q284_ha.py
─────────────────────
Q284, lane H - what Jen says about an HA pair, after the pass on Q283 (rows GC, FI, FZ and the P3s beside them: A2, A3, A5, D15, D16).

GC  "partner unavailable: this server answers alone" was printed for a standby that answers NOBODY. The server's own `status-get` `scopes` says who is
    answered (`kea_ha.answering`); the replies here are the ones real hot-standby and load-balancing pairs of kea-dhcp4 and kea-dhcp6 3.0.5 gave
    (`tests/vectors/q284_ha_scopes.json`, measured inside `systemd-nspawn --private-network`).
FI  One `status-get` nobody answered sent a false recovery alert and then the interim alert again. "Kea did not say" keeps what was last learned.
FZ  A partner that restarts slowly made the healthy server send two alerts. The interim state is told from the `kea_ha.INTERIM_LOOKS`-th consecutive look.
D15 During the interim the "no working backup" banner was not drawn, and the REST list and the dashboard said plain `hot-standby`, the widget "healthy".
D16 A healthy passive-backup pair was a permanent warning.

Every Kea answer comes over HTTP from real local servers (`tests/test_q282_ha6_pure.py::FakeKea`). The two alerts of a failover are KEPT (the maintainer,
2026-12-23): `<state> (partner unavailable)`, then `partner-down`.
"""

import ast
import json
import pathlib
from unittest import mock

import pytest

from jen.services import alerts, health, kea, kea6, kea_ha
from jen.services import dashboard_catalog as dc
from tests.system import s43_alerts
from tests.test_q282_ha6 import (  # noqa: F401  (the Q282 world of two servers, and its API key)
    _on_and_probed,
    _pair,
    fake,
    key,
)
from tests.test_q282_ha6_pure import heartbeat, status_get
from tests.test_q283_pair_in_touch import told  # noqa: F401  (what `send_alert` was handed)

ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _five_seconds_a_look(monkeypatch):
    """(Q285, IJ) The interim is counted in time (`kea_ha.INTERIM_SECONDS`): each look of this file that reads a partner unavailable is five seconds after
    the last, as the loop's looks are when every server answers, so `kea_ha.INTERIM_LOOKS` of them tell it. The time itself: `tests/test_q285_ha.py`."""
    clock = {"t": 0.0}

    def tick():
        clock["t"] += 5.0
        return clock["t"]

    monkeypatch.setattr(kea_ha, "_now", tick)


VECTORS = json.loads((ROOT / "tests" / "vectors" / "q284_ha_scopes.json").read_text(encoding="utf-8"))
REFUSED = {"result": 1, "text": "unable to process"}
INTERIM = "hot-standby (partner unavailable)"
NOBODY = "partner unavailable: this server is NOT answering clients yet; Kea takes over by its own failure detection"
BANNER4 = "This HA pair currently has no working backup"
BANNER6 = "This kea-dhcp6 HA pair currently has no working backup"


def gone(state="hot-standby", scopes=None, last_scopes=None):
    """The recorded `status-get` with the partner `unavailable`; `scopes` and `last_scopes` put in when given (a standby without its primary: `[]`)."""
    reply = status_get(state, "unavailable")
    servers = reply["arguments"]["high-availability"][0]["ha-servers"]
    if scopes is not None:
        servers["local"]["scopes"] = scopes
    if last_scopes is not None:
        servers["remote"]["last-scopes"] = last_scopes
    return reply


def _look6(fake, times=1):  # noqa: F811
    srv = fake.servers[0]
    return [alerts.check_ha6_in_the_loop(srv, kea6.probe_kea6_health(srv)) for _ in range(times)]


def _run_the_loop(turns):
    """`check_alerts` itself for `turns` of its five-second turns (the sleeps are stood in): the real heartbeat, `status-get` and HA check over HTTP."""

    class Stop(BaseException):
        pass

    naps = []

    def nap(seconds):
        naps.append(seconds)
        if len(naps) >= turns:
            raise Stop

    with mock.patch("time.sleep", nap), pytest.raises(Stop):
        alerts.check_alerts()


def _failovers(told):  # noqa: F811
    return [t[1:] for t in told if t[0] == "ha_failover"]


def _both_told_hot_standby(fake):  # noqa: F811
    for srv in fake.servers:
        alerts.check_ha_state_alert(srv, "hot-standby")  # the state both servers were last told to be in


def _rows():
    return {c.id: c for c in health.run_checks({"subnet_filter": lambda _s: True})}


def _standby_without_its_primary(fake):  # noqa: F811
    """kea-b, the standby, is alone for both daemons and still `hot-standby` with no scope; kea-a answers nothing at all. The alert loop has looked once."""
    _pair(fake)
    for service in ("dhcp4", "dhcp6"):
        fake.script[("kea-b", service, "status-get")] = gone(scopes=[], last_scopes=["server1"])
    fake._httpd[0].shutdown()
    fake._httpd[0].server_close()
    fake._httpd.pop(0)
    fake.servers[0]["api_url"] = fake.servers[0]["api6_url"] = "http://127.0.0.1:9"  # nothing listens: refused at once
    _on_and_probed(fake)
    alerts.check_ha4_in_the_loop(fake.servers[1], True)


# ── GC: who is answered ────────────────────────────────────────────────────────────────────


class TestWhoIsAnswered:
    @pytest.mark.parametrize("case", VECTORS["cases"], ids=[c["name"] for c in VECTORS["cases"]])
    def test_the_real_pairs_own_status_get_says_it(self, fake, case):  # noqa: F811
        """Each reply is what a real daemon answered in that situation, with what its packet counters did beside it: `scopes` empty is the server that
        received clients and sent nothing."""
        service = case["service"]
        fake.script[("kea-a", service, "status-get")] = {"result": 0, "arguments": case["status_get"]}
        ha = kea_ha.ha_status(fake.servers[0], service)
        assert kea_ha.partner_unreachable(ha) is case["partner_unreachable"]
        assert kea_ha.answering(ha) == case["answering"]
        if case["answering"] == kea_ha.NOBODY and "received" in case:
            assert case["received"] > 0 and case["sent"] == 0, (
                "the measurement beside the reply: clients heard, none answered"
            )

    def test_the_vectors_hold_the_measurement_for_both_daemons(self):
        """A standby without its primary, of kea-dhcp4 and of kea-dhcp6, with what its own packet counters did while new clients asked; and the primary
        survivor, which keeps its scope."""
        cases = VECTORS["cases"]
        measured = {
            c["service"]
            for c in cases
            if c["answering"] == kea_ha.NOBODY and c.get("received", 0) > 0 and c.get("sent") == 0
        }
        assert measured == {"dhcp4", "dhcp6"}
        assert {c["service"] for c in cases if c["answering"] == kea_ha.ALONE} == {"dhcp4", "dhcp6"}

    def test_the_three_sentences(self):
        assert kea_ha.partner_sentence(kea_ha.NOBODY) == NOBODY
        assert kea_ha.partner_sentence(kea_ha.SHARE) == "partner unavailable: this server answers its own share only"
        assert kea_ha.partner_sentence(kea_ha.ALONE) == "partner unavailable: this server answers alone"
        assert kea_ha.partner_sentence("") == "partner unavailable", (
            "scopes that are not known make no sentence about clients"
        )

    def test_scopes_of_another_shape_are_not_known(self):
        ha = {"local": {"state": "hot-standby", "scopes": "a4"}, "remote": {"state": "unavailable"}}
        assert kea_ha.partner_unreachable(ha) is True and kea_ha.answering(ha) == ""
        assert (
            kea_ha.answering({"local": {"state": "hot-standby", "scopes": []}, "remote": {"state": "hot-standby"}})
            == ""
        )

    def test_the_servers_page_says_a_standby_without_its_primary_answers_nobody(self, logged_in_client, fake):  # noqa: F811
        _standby_without_its_primary(fake)
        page = logged_in_client.get("/servers").data.decode()
        assert page.count(NOBODY) == 2, "kea-dhcp4's row and kea-dhcp6's"
        assert "answers alone" not in page

    def test_health_says_it_in_all_three_rows(self, fake):  # noqa: F811
        _standby_without_its_primary(fake)
        rows = _rows()
        said = "is NOT answering clients yet; Kea takes over by its own failure detection"
        assert rows["kea_ha_state"].status == "warn"
        assert f"kea-b: {INTERIM}: kea-b {said}" in rows["kea_ha_state"].detail
        assert rows["kea6_ha_state"].status == "warn"
        assert f"kea-dhcp6 on kea-b: {INTERIM}: kea-dhcp6 on kea-b {said}" in rows["kea6_ha_state"].detail
        assert (
            rows["kea_pair"].status == "warn"
            and f"kea-b's partner is unavailable: kea-b {said}" in rows["kea_pair"].detail
        )
        assert not any("serving alone" in rows[r].detail for r in ("kea_ha_state", "kea6_ha_state", "kea_pair"))

    def test_a_load_balancing_survivor_answers_its_own_share(self, logged_in_client, fake):  # noqa: F811
        _pair(fake, ("load-balancing", "load-balancing"), ("load-balancing", "load-balancing"))
        for service in ("dhcp4", "dhcp6"):
            fake.script[("kea-a", service, "status-get")] = gone("load-balancing", ["server1"], ["server2"])
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data.decode()
        assert page.count("partner unavailable: this server answers its own share only") == 2
        assert "kea-a answers its own share only" in _rows()["kea_pair"].detail


# ── FI: one `status-get` nobody answered ───────────────────────────────────────────────────


class TestOneMissedStatusGetSaysNothing:
    @pytest.mark.parametrize("miss", [REFUSED, {"result": 0, "arguments": []}], ids=["refused", "another-shape"])
    def test_kea_dhcp6(self, db, fake, told, miss):  # noqa: F811
        """Reader A's cell: a survivor in the interim, six looks, the fourth `status-get` not answered. One alert is right; `9909a599` sent three."""
        _pair(fake)
        _on_and_probed(fake)
        _look6(fake)
        told.clear()
        fake.script[("kea-a", "dhcp6", "status-get")] = gone()
        _look6(fake, kea_ha.INTERIM_LOOKS)
        assert _failovers(told) == [("kea-a (kea-dhcp6)", "hot-standby", INTERIM)]
        fake.script[("kea-a", "dhcp6", "status-get")] = miss
        assert _look6(fake) == ["waited"]
        assert kea._LAST_HA6[fake.servers[0]["id"]]["partner_unreachable"] is True, (
            "what was remembered stays: no green"
        )
        assert _rows()["kea6_ha_state"].status == "warn"
        fake.script[("kea-a", "dhcp6", "status-get")] = gone()
        _look6(fake, 2)
        assert _failovers(told) == [("kea-a (kea-dhcp6)", "hot-standby", INTERIM)], (
            "no recovery that did not happen, no repeat"
        )

    def test_kea_dhcp4_in_the_loop_itself(self, db, fake, told):  # noqa: F811
        _pair(fake)
        _both_told_hot_standby(fake)
        told.clear()
        looks = kea_ha.INTERIM_LOOKS
        fake.script[("kea-a", "dhcp4", "status-get")] = [gone()] * looks + [REFUSED, gone()]
        _run_the_loop(looks + 2)
        assert _failovers(told) == [("kea-a", "hot-standby", INTERIM)]
        assert len(fake.sent(service="dhcp4", command="status-get")) >= looks + 2, "the look that was missed was sent"

    def test_health_and_the_servers_page_stay_red_when_their_own_status_get_is_missed(self, logged_in_client, fake):  # noqa: F811
        _pair(fake)
        fake.script[("kea-a", "dhcp4", "status-get")] = gone()
        fake.script[("kea-a", "dhcp6", "status-get")] = gone()
        _on_and_probed(fake)
        alerts.check_ha4_in_the_loop(fake.servers[0], True)
        fake.script[("kea-a", "dhcp4", "status-get")] = REFUSED
        fake.script[("kea-a", "dhcp6", "status-get")] = REFUSED
        row = _rows()["kea_ha_state"]
        assert row.status == "warn" and f"kea-a: {INTERIM}" in row.detail
        page = logged_in_client.get("/servers").data.decode()
        assert page.count("partner unavailable: this server answers alone") == 2

    def test_a_miss_neither_counts_nor_breaks_the_count(self, db, fake, told):  # noqa: F811
        _pair(fake)
        _on_and_probed(fake)
        _look6(fake)
        told.clear()
        looks = kea_ha.INTERIM_LOOKS
        fake.script[("kea-a", "dhcp6", "status-get")] = [gone()] * (looks - 1) + [REFUSED, gone()]
        assert _look6(fake, looks) == ["waited"] * looks and _failovers(told) == []
        assert _look6(fake) == ["sent"]
        assert _failovers(told) == [("kea-a (kea-dhcp6)", "hot-standby", INTERIM)]

    def test_three_looks_in_a_row_with_no_answer_never_tell_a_recovery(self, db, fake, told):  # noqa: F811
        """(Q285, HV) Q284 told `hot-standby (partner unavailable) -> hot-standby` here, with the primary dead: silence is not a recovery."""
        _pair(fake)
        _on_and_probed(fake)
        fake.script[("kea-a", "dhcp6", "status-get")] = gone()
        _look6(fake, kea_ha.INTERIM_LOOKS + 1)
        told.clear()
        fake.script[("kea-a", "dhcp6", "status-get")] = REFUSED
        looks = kea_ha.MISSED_LOOKS + 2
        assert _look6(fake, looks) == ["waited"] * looks and _failovers(told) == []
        assert kea._LAST_HA6[fake.servers[0]["id"]]["partner_unreachable"] is True
        assert _rows()["kea6_ha_state"].status == "warn"

    def test_a_first_look_nobody_answered_records_nothing_and_says_nothing(self, db, fake, told):  # noqa: F811
        """Jen starts during the interim it had told, and its first `status-get` is missed: `9909a599` told a recovery."""
        _pair(fake)
        _on_and_probed(fake)
        alerts.check_ha_state_alert(fake.servers[0], "hot-standby", service="dhcp6")
        alerts.check_ha_state_alert(fake.servers[0], INTERIM, service="dhcp6")
        told.clear()
        kea_ha._LAST_LOOK.clear()
        fake.script[("kea-a", "dhcp6", "status-get")] = [REFUSED, gone()]
        _look6(fake, kea_ha.INTERIM_LOOKS + 2)
        assert _failovers(told) == []


# ── FZ: the interim is told when it lasts ──────────────────────────────────────────────────


class TestTheInterimIsToldOnlyWhenItLasts:
    def test_four_looks_and_the_number_is_said_in_one_place(self):
        assert kea_ha.INTERIM_LOOKS == 4, (
            "measured on a real pair: with two, a partner down for 8 s still made the healthy server tell it and tell it back (the looks at +4.8 s and +9.9 s "
            "both fall inside one heartbeat-delay of 10 s); pass/q284/h/MEASURED.md"
        )

    def test_a_partner_back_before_the_last_look_is_never_told_kea_dhcp6(self, db, fake, told):  # noqa: F811
        """A slow restart of the partner: `9909a599` sent two alerts from the server that never stopped."""
        _pair(fake)
        _on_and_probed(fake)
        _look6(fake)
        told.clear()
        fake.script[("kea-a", "dhcp6", "status-get")] = [gone()] * (kea_ha.INTERIM_LOOKS - 1) + [status_get()]
        _look6(fake, kea_ha.INTERIM_LOOKS + 2)
        assert _failovers(told) == []

    def test_a_partner_back_before_the_last_look_is_never_told_kea_dhcp4(self, db, fake, told):  # noqa: F811
        _pair(fake)
        _both_told_hot_standby(fake)
        told.clear()
        fake.script[("kea-a", "dhcp4", "status-get")] = [gone()] * (kea_ha.INTERIM_LOOKS - 1) + [status_get()]
        _run_the_loop(kea_ha.INTERIM_LOOKS + 2)
        assert _failovers(told) == []

    def test_what_a_page_shows_is_true_from_the_first_look(self, db, fake, told):  # noqa: F811
        _pair(fake)
        _on_and_probed(fake)
        fake.script[("kea-a", "dhcp6", "status-get")] = gone()
        assert _look6(fake) == ["waited"]
        assert kea_ha.reading(fake.servers[0], "dhcp6") == {"unreachable": True, "answering": kea_ha.ALONE}
        assert _rows()["kea6_ha_state"].status == "warn"

    def test_partner_down_is_told_at_once(self, db, fake, told):  # noqa: F811
        """One look read the state between, the next reads `partner-down`: ONE alert, and it does not wait."""
        _pair(fake)
        _on_and_probed(fake)
        _look6(fake)
        told.clear()
        fake.script[("kea-a", "dhcp6", "status-get")] = gone()
        _look6(fake)
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("partner-down", "partner-down")
        assert _look6(fake) == ["sent"]
        assert _failovers(told) == [("kea-a (kea-dhcp6)", "hot-standby", "partner-down")]

    def test_a_failover_that_lasts_is_the_two_alerts_that_were_kept(self, db, fake, told):  # noqa: F811
        _pair(fake)
        _on_and_probed(fake)
        _look6(fake)
        told.clear()
        fake.script[("kea-a", "dhcp6", "status-get")] = gone()
        _look6(fake, kea_ha.INTERIM_LOOKS + 3)
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("partner-down", "partner-down")
        _look6(fake, 3)
        assert _failovers(told) == [
            ("kea-a (kea-dhcp6)", "hot-standby", INTERIM),
            ("kea-a (kea-dhcp6)", INTERIM, "partner-down"),
        ]

    def test_jen_restarted_during_the_interim_tells_nothing(self, db, fake, told):  # noqa: F811
        _pair(fake)
        _on_and_probed(fake)
        _look6(fake)
        fake.script[("kea-a", "dhcp6", "status-get")] = gone()
        _look6(fake, kea_ha.INTERIM_LOOKS)
        assert _failovers(told) == [("kea-a (kea-dhcp6)", "hot-standby", INTERIM)]
        told.clear()
        kea_ha._LAST_LOOK.clear()  # a new process: the looks are counted again, and the stored record still says what was told
        kea._LAST_HA6.clear()
        _look6(fake, kea_ha.INTERIM_LOOKS + 2)
        assert _failovers(told) == []

    def test_a_daemon_that_stops_answering_is_forgotten(self, fake):  # noqa: F811
        _pair(fake)
        _on_and_probed(fake)
        fake.script[("kea-a", "dhcp6", "status-get")] = gone()
        _look6(fake)
        srv = fake.servers[0]
        assert kea_ha.reading(srv, "dhcp6")["unreachable"] is True
        assert alerts.check_ha6_in_the_loop(srv, {"configured": True, "up": False}) == "asked-not"
        assert kea_ha.reading(srv, "dhcp6") == {"unreachable": False, "answering": ""}
        fake.script[("kea-a", "dhcp4", "status-get")] = gone()
        alerts.check_ha4_in_the_loop(srv, True)
        assert kea_ha.reading(srv)["unreachable"] is True
        assert alerts.check_ha4_in_the_loop(srv, False) == "asked-not"
        assert kea_ha.reading(srv) == {"unreachable": False, "answering": ""}

    def test_a_reading_older_than_ninety_seconds_is_nothing_known(self, fake, monkeypatch):  # noqa: F811
        _pair(fake)
        fake.script[("kea-a", "dhcp4", "status-get")] = gone()
        alerts.check_ha4_in_the_loop(fake.servers[0], True)
        assert kea_ha.reading(fake.servers[0])["unreachable"] is True
        import time

        real = time.monotonic()
        monkeypatch.setattr(time, "monotonic", lambda: real + kea_ha._LOOK_MAX_AGE_S + 1)
        assert kea_ha.reading(fake.servers[0]) == {"unreachable": False, "answering": ""}


# ── D15: every reader says the partner is gone ─────────────────────────────────────────────


class TestEveryReaderSaysThePartnerIsGone:
    def test_both_banners_are_drawn_during_the_interim(self, logged_in_client, fake):  # noqa: F811
        """Reader A's cell and reader D's D15: one server dead, the survivor still `hot-standby`. `9909a599` drew neither banner until `partner-down`."""
        _standby_without_its_primary(fake)
        page = logged_in_client.get("/servers").data.decode()
        assert BANNER4 in page and BANNER6 in page

    def test_the_kea_dhcp6_banner_names_the_state_as_the_alert_does(self, logged_in_client, fake):  # noqa: F811
        _pair(fake)
        fake.script[("kea-a", "dhcp6", "status-get")] = gone()
        fake.script[("kea-b", "dhcp6", "ha-heartbeat")] = heartbeat("waiting", "waiting")
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data.decode()
        assert BANNER6 in page and f"Reported state: {INTERIM}, waiting." in page
        assert BANNER4 not in page, "kea-dhcp4's pair is in touch"

    def test_a_pair_in_touch_draws_neither(self, logged_in_client, fake):  # noqa: F811
        _pair(fake)
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data.decode()
        assert BANNER4 not in page and BANNER6 not in page

    def test_the_rest_list_keeps_keas_word_and_adds_the_flag_for_both_daemons(self, client, key, fake):  # noqa: F811
        _standby_without_its_primary(fake)
        servers = {s["name"]: s for s in client.get("/api/v1/servers", headers=key).get_json()["servers"]}
        b = servers["kea-b"]
        assert (b["ha_state"], b["ha_partner_unreachable"]) == ("hot-standby", True), (
            "the state is Kea's own word: no consumer breaks"
        )
        assert (b["kea6"]["ha_state"], b["kea6"]["ha_partner_unreachable"]) == ("hot-standby", True)
        assert servers["kea-a"]["ha_partner_unreachable"] is False and servers["kea-a"]["ha_state"] is None

    def test_the_rest_flag_is_false_for_a_pair_in_touch_and_for_a_state_that_is_not_steady(self, client, key, fake):  # noqa: F811
        _pair(fake, ("hot-standby", "partner-down"))
        _on_and_probed(fake)
        for srv in fake.servers:
            alerts.check_ha4_in_the_loop(srv, True)
        servers = client.get("/api/v1/servers", headers=key).get_json()["servers"]
        assert [s["ha_partner_unreachable"] for s in servers] == [False, False]
        assert [s["kea6"]["ha_partner_unreachable"] for s in servers] == [False, False]

    def test_the_rest_list_sends_no_status_get(self, client, key, fake):  # noqa: F811
        _standby_without_its_primary(fake)
        fake.calls.clear()
        client.get("/api/v1/servers", headers=key)
        assert fake.sent(command="status-get") == [], "the flag is what the alert loop last learned"

    def test_the_spec_names_the_flag_for_both(self, client, key):  # noqa: F811
        text = client.get("/api/v1/openapi.json", headers=key).get_data(as_text=True)
        assert text.count("ha_partner_unreachable") >= 3 and "answers no client until Kea makes it" in text

    def test_the_widget_does_not_say_healthy(self, fake):  # noqa: F811
        _standby_without_its_primary(fake)
        rows = {r["name"]: r for r in dc.ha_state_widget(kea.get_all_server_status())}
        b = rows["kea-b"]
        assert (b["state"], b["healthy"], b["partner_unreachable"], b["is_active"]) == (
            "hot-standby",
            False,
            True,
            False,
        )

    def test_the_widget_says_healthy_for_a_pair_in_touch(self, fake):  # noqa: F811
        _pair(fake)
        for srv in fake.servers:
            alerts.check_ha4_in_the_loop(srv, True)
        assert [r["healthy"] for r in dc.ha_state_widget(kea.get_all_server_status())] == [True, True]


# ── D16: a passive-backup pair at rest ─────────────────────────────────────────────────────


class TestAPassiveBackupPairAtRestIsNotAWarning:
    def _resting(self, fake):  # noqa: F811
        _pair(fake, ("passive-backup", "backup"), ("passive-backup", "backup"))
        for service in ("dhcp4", "dhcp6"):
            fake.script[("kea-a", service, "status-get")] = status_get("passive-backup", "backup")
            fake.script[("kea-b", service, "status-get")] = status_get("backup", "passive-backup")
        _on_and_probed(fake)

    def test_health_is_ok_in_all_three_rows(self, fake):  # noqa: F811
        self._resting(fake)
        rows = _rows()
        assert [rows[r].status for r in ("kea_ha_state", "kea6_ha_state", "kea_pair")] == ["ok", "ok", "ok"], [
            rows[r].detail for r in ("kea_ha_state", "kea6_ha_state", "kea_pair")
        ]

    def test_the_servers_page_draws_no_banner_and_the_widget_says_healthy(self, logged_in_client, fake):  # noqa: F811
        self._resting(fake)
        page = logged_in_client.get("/servers").data.decode()
        assert BANNER4 not in page and BANNER6 not in page
        assert [r["healthy"] for r in dc.ha_state_widget(kea.get_all_server_status())] == [True, True]

    def test_the_states_that_are_not_healthy_still_are_not(self):
        for state in (
            "partner-down",
            "waiting",
            "syncing",
            "ready",
            "terminated",
            "in-maintenance",
            "partner-in-maintenance",
            None,
            "",
        ):
            assert kea_ha.healthy(state) is False, state
        assert kea_ha.healthy("hot-standby") and kea_ha.healthy("load-balancing")
        assert not kea_ha.healthy("hot-standby", True) and not kea_ha.healthy("load-balancing", True)
        assert kea_ha.healthy("passive-backup", True), (
            "a passive-backup server sends no heartbeat: only a steady state has a partner to miss"
        )
        from jen.services import kea_changeset

        assert set(kea_changeset.HA_RESTING_STATES) == set(kea_ha.HEALTHY_STATES) | {"partner-down"}


# ── one definition, over the whole tree ────────────────────────────────────────────────────


def _python_files():
    return sorted(p for top in ("jen", "plugins") for p in (ROOT / top).rglob("*.py"))


class TestOneDefinitionOverTheWholeTree:
    """`kea_ha` is the one place that says what a steady state is, whether the partner answers and who is answered. The count of each use is in the
    lane's report; a new reader that asks Kea's reply itself, or spells the sentence itself, fails here."""

    #: a tuple of exactly the two steady states outside `kea_ha.py`, with why it is not a second definition of "healthy"
    REVIEWED = {
        "jen/services/ha_maintenance.py": "NORMAL_STATES: the states a maintenance of the partner may START from and returns to, read from both partners' own status",
    }

    def test_no_reader_asks_the_reply_itself(self):
        found = []
        for path in _python_files():
            rel = path.relative_to(ROOT).as_posix()
            if rel == "jen/services/kea_ha.py":
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("partner_unreachable", "answering", "effective_state")
                ):
                    found.append(f"{rel}:{node.lineno} {node.func.attr}")
        assert found == [], (
            "a reader asks `kea_ha.reading` (or the loop, `kea_ha.look`), which does not turn green on a status-get nobody answered"
        )

    def test_the_two_steady_states_are_listed_once(self):
        want, found = {"hot-standby", "load-balancing"}, []
        for path in _python_files():
            rel = path.relative_to(ROOT).as_posix()
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(node, (ast.Tuple, ast.Set, ast.List)) or not node.elts:
                    continue
                if all(isinstance(e, ast.Constant) for e in node.elts) and {e.value for e in node.elts} == want:
                    found.append(rel)
        assert sorted(found) == sorted(["jen/services/kea_ha.py", *self.REVIEWED]), found

    def test_the_sentences_are_written_in_one_place(self):
        phrases = ("answers alone", "is serving alone: its partner", "NOT answering clients", "own share only")
        found = []
        for path in [
            *_python_files(),
            *sorted((ROOT / "templates").rglob("*.html")),
            *sorted((ROOT / "static").rglob("*.js")),
        ]:
            rel = path.relative_to(ROOT).as_posix()
            if rel in ("jen/services/kea_ha.py", "jen/routes/api_spec.py"):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            found += [f"{rel}: {p}" for p in phrases if p in text]
        assert found == []

    def test_only_the_alert_loop_looks(self):
        """`kea_ha.look` and `forget_look` write what `reading` answers from: a page or a poll that called them would count its own views as looks."""
        callers = set()
        for path in _python_files():
            rel = path.relative_to(ROOT).as_posix()
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("look", "forget_look")
                    and getattr(node.func.value, "id", "") != "creds"  # `kea_credentials.look`, another module's
                ):
                    callers.add(rel)
        assert callers == {"jen/services/alerts.py"}


# ── H5: scenario 43's reading of the alerts, against the product's own texts ───────────────


def _message(who, old, new):
    return alerts.DEFAULT_TEMPLATES["ha_failover"].format(server_name=who, old_state=old, new_state=new)


class TestScenario43ReadsTheAlertsAsTheProductWritesThem:
    B, A = "kea-b (kea-dhcp6)", "kea-a (kea-dhcp6)"

    def _told_by_the_product(self, fake, told, looks_between):  # noqa: F811
        """The texts the product itself writes for a failover of kea-a's kea-dhcp6 pair member: `looks_between` looks in the state between, then `partner-down`."""
        _pair(fake)
        _on_and_probed(fake)
        _look6(fake)
        told.clear()
        fake.script[("kea-a", "dhcp6", "status-get")] = gone()
        _look6(fake, looks_between)
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("partner-down", "partner-down")
        _look6(fake, 2)
        return [_message(who.replace("kea-a", "kea-b"), old, new) for who, old, new in _failovers(told)]

    def test_the_one_alert_and_the_two_are_both_read(self, db, fake, told):  # noqa: F811
        one = self._told_by_the_product(fake, told, 1)
        assert s43_alerts.failover(one, self.B, self.A) == (
            True,
            "one alert: hot-standby to partner-down, the state between never told",
        )

    def test_the_two_alerts_are_read(self, db, fake, told):  # noqa: F811
        two = self._told_by_the_product(fake, told, kea_ha.INTERIM_LOOKS + 1)
        assert s43_alerts.about(two, self.B) == s43_alerts.TWO
        assert s43_alerts.failover(two, self.B, self.A) == (True, "two alerts: the state between, then partner-down")

    def test_a_repeat_or_a_false_recovery_after_partner_down_is_refused(self):
        """What reader A's A3 showed the old list check passing: FI's two extra alerts, arriving after the first `partner-down`."""
        two = [_message(self.B, *m) for m in s43_alerts.TWO]
        for extra in (
            [("partner-down", "hot-standby"), ("hot-standby", "partner-down")],
            [("partner-down", s43_alerts.INTERIM)],
            [(s43_alerts.INTERIM, "partner-down")],
        ):
            later = two + [_message(self.B, *m) for m in extra]
            assert s43_alerts.failover(later, self.B, self.A)[0] is False, extra

    def test_fi_as_9909a599_told_it_is_refused(self):
        told_then = [
            ("hot-standby", s43_alerts.INTERIM),
            (s43_alerts.INTERIM, "hot-standby"),
            ("hot-standby", s43_alerts.INTERIM),
        ]
        assert s43_alerts.failover([_message(self.B, *m) for m in told_then], self.B, self.A)[0] is False

    def test_any_alert_about_the_stopped_server_is_refused(self):
        one = [_message(self.B, *s43_alerts.ONE[0]), _message(self.A, "hot-standby", s43_alerts.INTERIM)]
        ok, saw = s43_alerts.failover(one, self.B, self.A)
        assert ok is False and "which is stopped" in saw

    def test_the_way_back_is_one_walk_for_each_server(self):
        down = [_message(self.B, *s43_alerts.ONE[0])]
        back = [
            _message(self.A, "hot-standby", "waiting"),
            _message(self.A, "waiting", "ready"),
            _message(self.B, "partner-down", "hot-standby"),
            _message(self.A, "ready", "hot-standby"),
        ]
        assert s43_alerts.returned(down + back, self.B, self.A)[0] is True
        assert s43_alerts.returned(down + back[2:3], self.B, self.A)[0] is True, (
            "how many the stopped server sends is not asserted"
        )
        for wrong in (
            back[:2]
            + [
                _message(self.B, "partner-down", s43_alerts.INTERIM),
                _message(self.B, s43_alerts.INTERIM, "hot-standby"),
            ],
            back + [_message(self.B, "hot-standby", s43_alerts.INTERIM)],
            back[:1] + [_message(self.A, "ready", "hot-standby"), back[2]],
            back[:2],
        ):
            assert s43_alerts.returned(down + wrong, self.B, self.A)[0] is False, wrong

    def test_a_message_of_another_shape_is_not_a_move(self):
        assert s43_alerts.move("kea-b is DOWN!") is None
        assert s43_alerts.about(["<b>HA</b>\nkea-b state changed: <b>a</b> → <b>b</b>"], "kea-b") == [("a", "b")]
        assert s43_alerts.about(["kea-b (kea-dhcp6) state changed: a → b"], "kea-b") == [], (
            "kea-dhcp4's name is not kea-dhcp6's"
        )


def _stop(fake, index):  # noqa: F811
    """The server at `index` answers nothing at all from here on (refused at once: nothing listens)."""
    fake._httpd[index].shutdown()
    fake._httpd[index].server_close()
    fake.servers[index]["api_url"] = fake.servers[index]["api6_url"] = "http://127.0.0.1:9"


class TestQ285APairWithNoWorkingBackupSaysSo:
    """Q285 (the pass on Q284, HM, IN, HN), over the Q282 world's real local servers: the Servers page's two banners and Health's two HA rows ask
    `kea_ha.pair_works`. The rule itself and its control are `tests/test_q285_ha.py::TestBackupIsNobodysWorkingBackup`."""

    def _passive_backup(self, fake, dead):  # noqa: F811
        _pair(fake, ("passive-backup", "backup"), ("passive-backup", "backup"))
        for service in ("dhcp4", "dhcp6"):
            fake.script[("kea-a", service, "status-get")] = status_get("passive-backup", "backup")
            fake.script[("kea-b", service, "status-get")] = status_get("backup", "passive-backup")
        _stop(fake, dead)
        _on_and_probed(fake)

    @pytest.mark.parametrize(
        "dead, left", [(0, "backup"), (1, "passive-backup")], ids=["the-one-that-answers", "the-backup"]
    )
    def test_a_passive_backup_pair_with_a_member_dead_draws_both_banners(self, logged_in_client, fake, dead, left):  # noqa: F811
        """HM, real kea-dhcp4 and kea-dhcp6 3.2.1: the primary stopped, the backup heard 6 of 6 new clients and answered none; no banner, both rows ok."""
        self._passive_backup(fake, dead)
        page = logged_in_client.get("/servers").data.decode()
        assert BANNER4 in page and BANNER6 in page
        rows = _rows()
        gone_name = fake.servers[dead]["name"]
        assert rows["kea_ha_state"].status == "warn" and rows["kea6_ha_state"].status == "warn", (
            rows["kea_ha_state"].detail,
            rows["kea6_ha_state"].detail,
        )
        assert (
            rows["kea_ha_state"].detail == f"{gone_name} named no HA state beside {left}: no server is a working backup"
        )
        assert rows["kea6_ha_state"].detail == (
            f"kea-dhcp6 on {gone_name} named no HA state beside {left}: no server is a working backup"
        )

    def test_the_banner_over_a_standby_that_answers_nobody_says_what_is(self, logged_in_client, fake):  # noqa: F811
        """IN: "If the active server fails right now, there is nothing to fail over to" over a standby whose card says it answers nobody."""
        _standby_without_its_primary(fake)
        page = logged_in_client.get("/servers").data.decode()
        assert "The active server is not answering, and no server answers clients until Kea takes over." in page
        assert "If the active server fails right now" not in page

    def test_control__a_primary_alone_keeps_the_sentence_about_what_may_come(self, logged_in_client, fake):  # noqa: F811
        _pair(fake)
        fake.script[("kea-a", "dhcp4", "status-get")] = gone(scopes=["server1"], last_scopes=[])
        fake.script[("kea-b", "dhcp4", "ha-heartbeat")] = heartbeat("waiting", "waiting")
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data.decode()
        assert BANNER4 in page and "If the active server fails right now, there is nothing to fail over to." in page

    def test_a_load_balancing_server_in_communication_recovery_says_whom_it_answers(self, logged_in_client, fake):  # noqa: F811
        """HN, real 3.3.4 with Kea's default `delayed-updates-limit`: the server answered its own share (7 of 12) and no page said so."""
        _pair(fake, ("load-balancing", "load-balancing"), ("communication-recovery", "load-balancing"))
        recovering = status_get("communication-recovery", "unavailable")
        recovering["arguments"]["high-availability"][0]["ha-servers"]["local"]["scopes"] = ["server1"]
        fake.script[("kea-a", "dhcp4", "status-get")] = recovering
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data.decode()
        assert "partner unavailable: this server answers its own share only" in page
        row = _rows()["kea_ha_state"]
        assert row.status == "warn" and "kea-a answers its own share only" in row.detail, row.detail

"""
tests/test_q283_pair_in_touch.py
────────────────────────────────
Q283 (F2) - a surviving HA standby whose partner is gone does not read healthy, for kea-dhcp4 and for kea-dhcp6.

`status-get` says it: the partner's `last-state` is `unavailable` and `in-touch` is false, while the server's OWN state still reads `hot-standby`. ONE definition
(`kea_ha.partner_unreachable`, with `kea_ha.effective_state`) is asked by the Servers page, by Health (`kea_ha_state`, `kea6_ha_state`, `kea_pair`) and by the
`ha_failover` alert (`alerts.check_ha4_in_the_loop`, `alerts.check_ha6_in_the_loop`), which keeps its delivery contract: the state it tells is `<state> (partner unavailable)`.

(Q284) The alert tells it from the `kea_ha.INTERIM_LOOKS`-th consecutive look that reads it (FZ), and Health's pair row says who is answered (GC):
`tests/test_q284_ha.py` holds those rules; the tests here run as many looks as the rule asks.

Every Kea answer comes over HTTP from real local servers (`tests/test_q282_ha6_pure.py::FakeKea`), the replies are the recorded ones of a real daemon.
"""

from unittest import mock

import pytest

from jen.services import alerts, health, kea6, kea_ha
from tests.test_q282_ha6 import _learn, _on_and_probed, _pair, fake  # noqa: F401  (the Q282 world of two servers)
from tests.test_q282_ha6_pure import status_get

WORDS = "partner unavailable: this server answers alone"


def _alone(fake):  # noqa: F811
    """kea-a answers `hot-standby` and says its partner is `unavailable`; kea-b is in no state to say anything (its steady answer is the same, as a copy of the dead one)."""
    _pair(fake)
    for service in ("dhcp4", "dhcp6"):
        fake.script[("kea-a", service, "status-get")] = status_get("hot-standby", "unavailable")
    _on_and_probed(fake)


def _rows():
    return {c.id: c for c in health.run_checks({"subnet_filter": lambda _s: True})}


class TestTheDefinition:
    def test_a_steady_state_beside_an_unavailable_or_silent_partner_is_alone(self):
        base = {"local": {"state": "hot-standby"}, "remote": {"state": "hot-standby", "in_touch": True}}
        assert kea_ha.partner_unreachable(base) is False
        assert kea_ha.partner_unreachable({**base, "remote": {"state": "unavailable", "in_touch": True}}) is True
        assert kea_ha.partner_unreachable({**base, "remote": {"state": "hot-standby", "in_touch": False}}) is True
        assert kea_ha.partner_unreachable({"local": {"state": "waiting"}, "remote": {"state": "unavailable"}}) is False
        assert kea_ha.partner_unreachable(None) is False

    def test_the_effective_state_names_it_for_a_steady_state_only(self):
        gone = {"local": {"state": "load-balancing"}, "remote": {"state": "unavailable"}}
        assert kea_ha.effective_state("load-balancing", gone) == "load-balancing (partner unavailable)"
        assert kea_ha.effective_state("partner-down", gone) == "partner-down"
        assert kea_ha.effective_state("hot-standby", None) == "hot-standby"


class TestHealthSaysThePartnerIsNotAnswering:
    def test_kea_dhcp6_warns(self, fake):  # noqa: F811
        _alone(fake)
        row = _rows()["kea6_ha_state"]
        assert row.status == "warn" and "kea-dhcp6 on kea-a: hot-standby (partner unavailable)" in row.detail

    def test_kea_dhcp4_warns_in_both_of_its_rows(self, fake):  # noqa: F811
        _alone(fake)
        rows = _rows()
        assert rows["kea_ha_state"].status == "warn" and "partner unavailable" in rows["kea_ha_state"].detail
        assert rows["kea_pair"].status == "warn"
        assert "kea-a's partner is unavailable: kea-a answers alone" in rows["kea_pair"].detail

    def test_a_pair_in_touch_is_as_healthy_as_it_was(self, fake):  # noqa: F811
        _pair(fake)
        _on_and_probed(fake)
        rows = _rows()
        assert rows["kea6_ha_state"].status == "ok" and rows["kea_ha_state"].status == "ok"


class TestTheServersPageIsNotGreenBesideAPartnerThatDoesNotAnswer:
    def test_both_families_say_it_and_draw_no_check_mark(self, logged_in_client, fake):  # noqa: F811
        _alone(fake)
        page = logged_in_client.get("/servers").data
        assert page.count(WORDS.encode()) == 2
        assert "in touch: ✓".encode() not in page

    def test_a_pair_in_touch_has_neither_sentence(self, logged_in_client, fake):  # noqa: F811
        _pair(fake)
        _on_and_probed(fake)
        assert WORDS.encode() not in logged_in_client.get("/servers").data


@pytest.fixture(autouse=True)
def _five_seconds_a_look(monkeypatch):
    """(Q285, IJ) The interim is counted in time: each look that reads a partner unavailable is five seconds after the last (`tests/test_q284_ha.py`)."""
    clock = {"t": 0.0}

    def tick():
        clock["t"] += 5.0
        return clock["t"]

    monkeypatch.setattr(kea_ha, "_now", tick)


@pytest.fixture
def told(monkeypatch):
    sent = []
    monkeypatch.setattr("jen.services.alerts.__emit_event", lambda *a, **kw: None)
    monkeypatch.setattr(
        alerts,
        "send_alert",
        lambda t, *a, **kw: (
            sent.append((t, kw.get("server_name"), kw.get("old_state"), kw.get("new_state"))) or [("t", True, "")]
        ),
    )
    alerts._unsaved_states.clear()
    yield sent
    alerts._unsaved_states.clear()


class TestTheFailoverAlertTellsThatThePartnerIsNotAnswering:
    def test_kea_dhcp6(self, db, fake, told):  # noqa: F811
        _pair(fake)
        _on_and_probed(fake)
        srv = fake.servers[0]
        alerts.check_ha6_in_the_loop(srv, kea6.probe_kea6_health(srv))
        told.clear()
        fake.script[("kea-a", "dhcp6", "status-get")] = status_get("hot-standby", "unavailable")
        for _ in range(kea_ha.INTERIM_LOOKS + 2):
            alerts.check_ha6_in_the_loop(srv, kea6.probe_kea6_health(srv))
        assert [t for t in told if t[0] == "ha_failover"] == [
            ("ha_failover", "kea-a (kea-dhcp6)", "hot-standby", "hot-standby (partner unavailable)")
        ]

    def _run_the_loop(self, naps_wanted=3):
        """`check_alerts` itself, run for `naps_wanted` of its five-second turns (the sleeps are stood in): the real heartbeat, `status-get` and HA check over the fake's HTTP."""

        class Stop(BaseException):
            pass

        naps = []

        def nap(seconds):
            naps.append(seconds)
            if len(naps) >= naps_wanted:
                raise Stop

        with mock.patch("time.sleep", nap), pytest.raises(Stop):
            alerts.check_alerts()

    def test_kea_dhcp4(self, db, fake, told):  # noqa: F811
        _pair(fake)
        for srv in fake.servers:
            alerts.check_ha_state_alert(srv, "hot-standby")  # the state both servers were last told to be in
        told.clear()
        fake.script[("kea-a", "dhcp4", "status-get")] = status_get("hot-standby", "unavailable")
        self._run_the_loop(naps_wanted=kea_ha.INTERIM_LOOKS + 2)
        assert [t for t in told if t[0] == "ha_failover"] == [
            ("ha_failover", "kea-a", "hot-standby", "hot-standby (partner unavailable)")
        ]

    def test_kea_dhcp4_with_the_partner_in_touch_says_nothing(self, db, fake, told):  # noqa: F811
        _pair(fake)
        for srv in fake.servers:
            alerts.check_ha_state_alert(srv, "hot-standby")
        told.clear()
        self._run_the_loop()
        assert [t for t in told if t[0] == "ha_failover"] == []

    def test_a_pair_in_touch_announces_nothing_and_a_state_that_is_not_steady_asks_no_status_get(self, db, fake, told):  # noqa: F811
        _pair(fake, ("partner-down", "partner-down"), ("partner-down", "partner-down"))
        _on_and_probed(fake)
        srv = fake.servers[0]
        fake.calls.clear()
        self._run_the_loop(naps_wanted=1)
        alerts.check_ha6_in_the_loop(srv, kea6.probe_kea6_health(srv))
        assert fake.sent(command="status-get") == []
        assert [t for t in told if t[0] == "ha_failover"] == []

"""Q285, lane 7: the HA rows of the pass on Q284, as far as they are one function's own (no database, no Kea: `kea_ha.ha_status` and the clock are stood in).

IJ  The interim was counted in LOOKS ("four, about five seconds apart"), and a look is as long as its slowest answer: with the failed server's host off the
    alert came 128 s and 138 s late on real pairs, and beside a daemon that missed every second heartbeat it never came. It is counted in time.
HV  Three `status-get`s nobody answered told `hot-standby (partner unavailable) -> hot-standby` with the primary dead. Silence never tells a recovery.
HN  A load-balancing server with Kea's own defaults goes to `communication-recovery` when its partner stops answering: four alerts for a partner away 8 s.
HM  `backup` counted as healthy by name: a passive-backup pair whose only answering server was dead drew no banner.
HW  The dashboard's widget asked `is_active` before anything else: a survivor without its partner was green.

The banners, Health's rows and the alert loop over real local servers are `tests/test_q284_ha.py::TestQ285...`.
"""

import pathlib

import pytest

from jen.services import kea_ha

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRV = {"id": 7, "name": "kea-a"}
INTERIM = "hot-standby (partner unavailable)"


def _ha(state="hot-standby", remote="hot-standby", scopes=("server1",), last_scopes=("server2",), in_touch=True):
    return {
        "local": {"role": "primary", "scopes": list(scopes), "state": state},
        "remote": {"role": "standby", "state": remote, "scopes": list(last_scopes), "in_touch": in_touch},
    }


GONE = _ha(remote="unavailable", in_touch=False)
THERE = _ha()


class World:
    """A daemon whose `status-get` answers what `answers` holds next (the last one for ever; None is "nobody answered"), and a clock the test moves."""

    def __init__(self, monkeypatch):
        self.answers = [THERE]
        self.t = 100.0
        self.asked = 0
        monkeypatch.setattr(kea_ha, "ha_status", self._ha_status)
        monkeypatch.setattr(kea_ha, "_now", lambda: self.t)
        kea_ha._LAST_LOOK.clear()

    def _ha_status(self, server, service="dhcp4"):
        self.asked += 1
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]

    def look(self, after=5.0, state="hot-standby", service="dhcp4"):
        self.t += after
        return kea_ha.look(SRV, state, service)


@pytest.fixture
def w(monkeypatch):
    world = World(monkeypatch)
    yield world
    kea_ha._LAST_LOOK.clear()


class TestTheInterimIsCountedInTime:
    def test_fifteen_seconds_and_it_is_said_in_one_place(self):
        assert kea_ha.INTERIM_SECONDS == 15.0, (
            "past one heartbeat-delay of 10 s (a partner that restarts): the looks at +4.8 s and +9.9 s read it, the one at +15.0 s did not"
        )

    def test_looks_five_seconds_apart_tell_it_at_the_fourth_as_before(self, w):
        w.answers = [GONE]
        assert [w.look() for _ in range(4)] == [None, None, None, INTERIM]

    def test_a_host_that_is_off__every_look_half_a_minute__tells_it_at_the_second_look(self, w):
        """Measured on real pairs with the failed server's host off: a pass of the loop took about 30 s, and four of them 128 s. `kea_down` came at +13 s."""
        w.answers = [GONE]
        assert w.look(30) is None
        assert w.look(30) == INTERIM

    def test_control__counted_in_looks_the_same_host_waits_for_four(self, w):
        w.answers = [GONE]
        told = [w.look(30) for _ in range(4)]
        by_looks = [None, None, None, INTERIM]
        assert told != by_looks and told.index(INTERIM) == 1

    def test_a_partner_back_inside_the_time_is_never_told(self, w):
        w.answers = [GONE, GONE, THERE]
        assert [w.look() for _ in range(3)] == [None, None, "hot-standby"]
        w.answers = [GONE]
        assert [w.look() for _ in range(3)] == [None, None, None], "and the time starts again at the next first look"

    def test_what_a_page_shows_is_true_from_the_first_look(self, w):
        w.answers = [GONE]
        w.look()
        assert kea_ha.reading(SRV) == {"unreachable": True, "answering": kea_ha.SHARE}

    def test_partner_down_waits_for_nothing_and_asks_nothing(self, w):
        assert w.look(state="partner-down") == "partner-down" and w.asked == 0


class TestALookThatLearnedNothingKeepsTheCount:
    def test_a_heartbeat_missed_every_second_look_still_tells_it(self, w):
        """The survivor's every second `ha-heartbeat` unanswered: Q284 forgot what it had read at each, and told nothing in 72 s on a real pair."""
        w.answers = [GONE]
        told = []
        for n in range(8):
            if n % 2:
                w.t += 5.0
                kea_ha.miss_look(SRV)
                told.append("missed")
            else:
                told.append(w.look())
        assert told == [None, "missed", None, "missed", INTERIM, "missed", INTERIM, "missed"]

    def test_control__forgotten_at_each_miss_it_is_never_told(self, w):
        w.answers = [GONE]
        told = []
        for n in range(8):
            if n % 2:
                w.t += 5.0
                kea_ha.forget_look(SRV)
            else:
                told.append(w.look())
        assert told == [None, None, None, None]

    def test_a_missed_look_with_nothing_remembered_remembers_nothing(self, w):
        kea_ha.miss_look(SRV)
        assert kea_ha._LAST_LOOK == {}

    def test_three_missed_heartbeats_beside_a_partner_that_answered_and_it_is_forgotten(self, w):
        w.look()
        for _ in range(kea_ha.MISSED_LOOKS):
            kea_ha.miss_look(SRV)
        assert kea_ha._LAST_LOOK == {}

    def test_missed_heartbeats_never_forget_a_partner_that_was_read_unavailable(self, w):
        w.answers = [GONE]
        w.look()
        for _ in range(kea_ha.MISSED_LOOKS + 2):
            kea_ha.miss_look(SRV)
        assert kea_ha.reading(SRV)["unreachable"] is True


class TestSilenceNeverTellsARecovery:
    def test_three_status_gets_nobody_answered_after_the_interim_was_told(self, w):
        """HV, on a real 3.2.1 pair with the primary dead: `hot-standby (partner unavailable) -> hot-standby` at +13.5 s, the interim again at +34 s."""
        w.answers = [GONE]
        assert [w.look() for _ in range(4)][-1] == INTERIM
        w.answers = [None]
        assert [w.look() for _ in range(kea_ha.MISSED_LOOKS + 3)] == [None] * (kea_ha.MISSED_LOOKS + 3)
        assert kea_ha.reading(SRV)["unreachable"] is True, "and no page turns green on it"
        w.answers = [GONE]
        assert w.look() == INTERIM, "the same state as was told: the alert check sends nothing for it"

    def test_a_partner_that_answered_is_told_as_the_heartbeat_names_it_after_three(self, w):
        """What `MISSED_LOOKS` was for: a daemon whose `status-get` never answers is told by its heartbeat's state, as before a look could be missed."""
        w.look()
        w.answers = [None]
        assert [w.look() for _ in range(kea_ha.MISSED_LOOKS)] == [None, None, "hot-standby"]

    def test_a_first_look_nobody_answered_says_nothing(self, w):
        w.answers = [None, GONE]
        assert w.look() is None and kea_ha.reading(SRV) == {"unreachable": False, "answering": ""}


class TestCommunicationRecoveryIsLoadBalancingsInterim:
    RECOVERING = _ha(state="communication-recovery", remote="unavailable", in_touch=False)

    def test_it_is_the_partner_not_in_touch_and_this_server_answers_its_own_share(self):
        assert kea_ha.partner_unreachable(self.RECOVERING) is True
        assert kea_ha.partner_unreachable(_ha(state="communication-recovery")) is True, (
            "Kea's own word for it, whatever `in-touch` still says"
        )
        assert kea_ha.answering(self.RECOVERING) == kea_ha.SHARE
        assert kea_ha.healthy("communication-recovery") is False

    def test_a_partner_away_for_eight_seconds_tells_nothing(self, w):
        """Measured on real kea-dhcp4 and kea-dhcp6 3.3.4 with `delayed-updates-limit` 100, Kea's default: FOUR alerts from the server that stayed up."""
        w.look(state="load-balancing")
        w.answers = [self.RECOVERING]
        told = [w.look(4, "communication-recovery"), w.look(4, "communication-recovery")]
        w.answers = [_ha(state="load-balancing")]
        told.append(w.look(4, "load-balancing"))
        assert told == [None, None, "load-balancing"]

    def test_one_that_lasts_is_told_as_itself(self, w):
        w.answers = [self.RECOVERING]
        told = [w.look(state="communication-recovery") for _ in range(4)]
        assert told == [None, None, None, "communication-recovery"]
        assert kea_ha.reading(SRV) == {"unreachable": True, "answering": kea_ha.SHARE}

    def test_control__a_state_that_is_not_asked_is_told_at_once(self, w):
        assert w.look(state="waiting") == "waiting" and w.asked == 0

    def test_a_status_get_nobody_answered_in_it_is_still_the_partner_gone(self, w):
        w.answers = [None]
        assert w.look(state="communication-recovery") is None
        assert kea_ha.reading(SRV)["unreachable"] is True


class TestBackupIsNobodysWorkingBackup:
    @pytest.mark.parametrize(
        "members, works",
        [
            ([("hot-standby", False), ("hot-standby", False)], True),
            ([("hot-standby", True), (None, False)], False),
            ([("load-balancing", False), ("load-balancing", True)], True),
            ([("passive-backup", False), ("backup", False)], True),
            # HM: the server that answers clients is dead, and `backup` answers nobody (6 of 6 new clients unanswered on real 3.2.1 daemons)
            ([(None, False), ("backup", False)], False),
            ([("", False), ("backup", False)], False),
            # the backup is dead: the primary answers, and no server holds a copy of its leases
            ([("passive-backup", False), (None, False)], False),
            # HM, real 3.0.5: a hot-standby pair with a third server in the role `backup`, one of the pair dead
            ([("hot-standby", True), (None, False), ("backup", False)], False),
            ([("partner-down", False), (None, False), ("backup", False)], False),
            ([("hot-standby", False), ("hot-standby", False), ("backup", False)], True),
            ([("partner-down", False), (None, False)], False),
            ([("communication-recovery", True), ("load-balancing", True)], False),
            ([], False),
        ],
    )
    def test_the_pairs_question(self, members, works):
        assert kea_ha.pair_works(members) is works

    def test_control__counted_by_name_the_dead_pairs_were_green(self):
        """The question as Q284 asked it: is ANY server in a state of `HEALTHY_STATES`."""
        for members in ([(None, False), ("backup", False)], [("hot-standby", True), (None, False), ("backup", False)]):
            assert any(kea_ha.healthy(state, alone) for state, alone in members) is True
            assert kea_ha.pair_works(members) is False

    def test_every_banner_and_health_row_asks_the_pairs_question(self):
        servers = (ROOT / "jen" / "routes" / "servers.py").read_text(encoding="utf-8")
        health = (ROOT / "jen" / "services" / "health.py").read_text(encoding="utf-8")
        assert servers.count("__ha.pair_works(") == 2 and "any(__ha.healthy(" not in servers
        assert health.count("_no_working_backup(") == 3, "its definition, kea-dhcp4's row and kea-dhcp6's"


class TestTheWidgetAsksThePartnerFirst:
    def test_a_survivor_without_its_partner_is_not_green(self):
        """HW: `var cls = r.is_active ? 'ok' : ...` drew the primary of a pair whose standby is gone green, and `partner_unreachable` was read by nothing."""
        src = (ROOT / "templates" / "dashboard.html").read_text(encoding="utf-8")
        start = src.index("function loadHaState()")
        body = src[start : src.index("function ", start + 10)]
        assert "var cls = r.partner_unreachable ? 'bad' :" in body
        assert "r.partner_unreachable ? ' · partner unavailable'" in body
        assert "var cls = r.is_active ? 'ok'" not in body


class TestTheSentenceForAStandbyThatAnswersNobody:
    def test_it_does_not_say_how_kea_decides(self):
        """IQ: "when it sees clients going unanswered" is wrong with `max-unacked-clients` 0, where Kea takes over by `max-response-delay` alone."""
        said = kea_ha.answering_sentence(kea_ha.NOBODY)
        assert said == "this server is NOT answering clients yet; Kea takes over by its own failure detection"
        for path in ("docs/admin-guide.md", "docs/troubleshooting.md"):
            assert "going unanswered" not in (ROOT / path).read_text(encoding="utf-8"), path

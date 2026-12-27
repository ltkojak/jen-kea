"""
tests/test_q286_ha.py
─────────────────────
Q286, lane D: the HA rows of the pass on 7.4.0-beta.4 as far as they are functions of their own (no database; `kea_is_up`, `kea_command`, `ha_status` and
the clocks are stood in). The Servers page, Health and the alert loop over real local servers are `tests/test_q286_ha_routes.py`.

JW  A failed primary that comes back answers `ha-heartbeat` in `waiting` with the leases of before the outage; Jen read it at once, while the standby served.
JJ  `member_answers`: what the banner's second sentence now asks of EVERY member.
JK  `unsupported_grouping`: more than one HA relationship, or a pair beside a server with other subnets (multi-pair is not built; it is said).
KK  A passive-backup pair with one of two backups dead; a negative age (Jen's clock set back); a pass of the loop longer than 90 s; kea-dhcp4 with its
    hook gone.
KH  The alert loop's use of `miss_look` (mutation survivors H11, H12, H13) and two `backup` servers alone.
"""

import time

import pytest

from jen import extensions
from jen.services import alerts, kea, kea_ha

A = {"id": 1, "name": "kea-a", "role": "primary"}
B = {"id": 2, "name": "kea-b", "role": "standby"}
C = {"id": 3, "name": "kea-c", "role": "standby"}


@pytest.fixture(autouse=True)
def _nothing_remembered():
    kea_ha._LAST_LOOK.clear()
    yield
    kea_ha._LAST_LOOK.clear()


class Wire:
    """`kea_is_up` and `kea_command` stood in: `states` is `{name: state | None (down) | "no-ha" | "silent"}`; `asked` is every heartbeat sent."""

    def __init__(self, monkeypatch, servers, **states):
        self.states = states
        self.asked = []
        monkeypatch.setattr(extensions, "KEA_SERVERS", list(servers), raising=False)
        monkeypatch.setattr(extensions, "_active_server_cache", {"server": None, "ts": 0, "first_runs_ha": None})
        monkeypatch.setattr(kea, "kea_is_up", lambda server=None, **kw: self.states[server["name"]] is not None)
        monkeypatch.setattr(kea, "kea_command", self._command)

    def _command(self, command, server=None, **kw):
        assert command == "ha-heartbeat"
        self.asked.append(server["name"])
        state = self.states[server["name"]]
        if state == "no-ha":
            return {"result": 2, "text": "'ha-heartbeat' command not supported."}
        if state == "silent":
            return {"result": 1, "text": "timed out", "transport": True}
        return {"result": 0, "arguments": {"state": state}}

    def pick(self, fresh=True, **states):
        self.states.update(states)
        if fresh:
            extensions._active_server_cache.update(server=None, ts=0)
        return kea.get_active_kea_server()["name"]


def _wire(monkeypatch, a, b):
    return Wire(monkeypatch, [A, B], **{"kea-a": a, "kea-b": b})


class TestJWAServingServerIsChosenBeforeOneThatIsNot:
    @pytest.mark.parametrize("returning", ["waiting", "syncing", "ready", "a-state-kea-may-add", "in-maintenance", ""])
    def test_jw_a_returned_primary_does_not_stand_before_the_standby_that_serves(self, monkeypatch, returning):
        """JW, reader D on real kea-dhcp4 and kea-dhcp6 3.0.5: for the 9 s the returned primary said `waiting` the standby held 48 leases and Jen read 8."""
        assert _wire(monkeypatch, returning, "partner-down").pick() == "kea-b"

    @pytest.mark.parametrize(
        "a, b, chosen",
        [
            (None, "partner-down", "kea-b"),
            ("hot-standby", "hot-standby", "kea-a"),
            ("load-balancing", "load-balancing", "kea-a"),
            ("partner-down", "waiting", "kea-a"),
            ("passive-backup", "backup", "kea-a"),
            ("communication-recovery", "waiting", "kea-a"),
            ("partner-in-maintenance", "in-maintenance", "kea-a"),
            ("in-maintenance", "partner-in-maintenance", "kea-b"),
            ("terminated", "waiting", "kea-a"),
            ("ready", "hot-standby", "kea-b"),
            (None, None, "kea-a"),
        ],
    )
    def test_jw_the_table(self, monkeypatch, a, b, chosen):
        assert _wire(monkeypatch, a, b).pick() == chosen

    def test_jw_the_primary_that_serves_still_comes_first_wherever_it_is_listed(self, monkeypatch):
        wire = Wire(monkeypatch, [B, A], **{"kea-b": "hot-standby", "kea-a": "hot-standby"})
        assert wire.pick() == "kea-a"

    def test_jw_a_standalone_first_server_is_never_stood_in_for(self, monkeypatch):
        """BW6 is not undone: a first server that said it runs no HA is the answer, whatever another server says of itself."""
        wire = _wire(monkeypatch, "no-ha", "partner-down")
        assert wire.pick() == "kea-a" and wire.asked == ["kea-a"]

    def test_jw_a_first_server_that_said_no_ha_keeps_its_place_while_only_silent(self, monkeypatch):
        wire = _wire(monkeypatch, "no-ha", "partner-down")
        wire.pick()
        assert wire.pick(**{"kea-a": "silent"}) == "kea-a"

    def test_jw_a_choice_made_while_the_chosen_one_was_not_serving_is_not_kept(self, monkeypatch):
        """Both up, neither serving: the next call asks again, so a server that starts serving is read at once, not ten seconds later."""
        wire = _wire(monkeypatch, "waiting", "syncing")
        assert wire.pick() == "kea-a"
        assert wire.pick(fresh=False, **{"kea-b": "partner-down"}) == "kea-b"

    def test_jw_control__a_serving_choice_is_kept_for_the_ten_seconds(self, monkeypatch):
        wire = _wire(monkeypatch, "hot-standby", "hot-standby")
        assert wire.pick() == "kea-a"
        asked = len(wire.asked)
        assert (
            wire.pick(fresh=False, **{"kea-a": "waiting", "kea-b": "partner-down"}) == "kea-a"
            and len(wire.asked) == asked
        )

    def test_jw_and_with_a_server_that_does_not_answer_the_choice_is_kept__asking_again_costs_a_timeout(
        self, monkeypatch
    ):
        wire = _wire(monkeypatch, None, "waiting")
        assert wire.pick() == "kea-b"
        asked = len(wire.asked)
        assert wire.pick(fresh=False) == "kea-b" and len(wire.asked) == asked


class TestKKTheClockSetBack:
    def test_kk_a_negative_age_is_not_fresh(self, monkeypatch):
        """KK (D6), real 3.2.1: Jen's clock set back one hour and the primary killed; 67 s later, the standby `partner-down`, Jen still read the dead one."""
        wire = _wire(monkeypatch, "hot-standby", "hot-standby")
        real = time.time
        assert wire.pick() == "kea-a"
        monkeypatch.setattr(kea.time, "time", lambda: real() - 3600)
        assert wire.pick(fresh=False, **{"kea-a": None, "kea-b": "partner-down"}) == "kea-b"

    def test_kk_a_health_entry_from_the_future_is_not_known(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [A], raising=False)
        monkeypatch.setitem(
            kea._HEALTH_CACHE, kea._health_key(A), {"up": True, "version": "3.0.5", "at": time.time() + 3600}
        )
        assert kea.cached_kea_health(A)["up"] is None


class TestKKAPassiveBackupPairWithTwoBackups:
    @pytest.mark.parametrize(
        "members, works",
        [
            # KK (D7), real 3.0.5: the primary answering 6 of 6, one of two backups stopped: said to have "no working backup"
            ([("passive-backup", False), ("backup", False), (None, False)], True),
            ([("passive-backup", False), (None, False), (None, False)], False),
            ([(None, False), ("backup", False), ("backup", False)], False),
            ([("passive-backup", False), ("backup", False), ("waiting", False)], False),
            ([("passive-backup", False), ("backup", False), ("backup", False)], True),
        ],
    )
    def test_kk_at_least_one_backup_alive(self, members, works):
        assert kea_ha.pair_works(members) is works

    def test_kh_two_backup_servers_alone_are_not_a_working_pair(self):
        """KH (mutation survivor): `"passive-backup" in states` could be dropped and nothing failed."""
        assert kea_ha.pair_works([("backup", False), ("backup", False)]) is False


class TestJJWhoMayBeAnswering:
    @pytest.mark.parametrize(
        "up, state, unreachable, kind, answers",
        [
            (False, "hot-standby", False, "", False),
            (True, None, False, "", True),
            (True, "hot-standby", False, "", True),
            (True, "hot-standby", True, kea_ha.NOBODY, False),
            (True, "hot-standby", True, kea_ha.ALONE, True),
            (True, "load-balancing", True, kea_ha.SHARE, True),
            (True, "communication-recovery", True, kea_ha.SHARE, True),
            (True, "hot-standby", True, "", True),
            (True, "partner-down", False, "", True),
            (True, "passive-backup", False, "", True),
            (True, "partner-in-maintenance", False, "", True),
            (True, "terminated", False, "", True),
            (True, "backup", False, "", False),
            (True, "waiting", False, "", False),
            (True, "syncing", False, "", False),
            (True, "ready", False, "", False),
            (True, "in-maintenance", False, "", False),
            (True, "a-state-kea-may-add", False, "", True),
        ],
    )
    def test_jj_the_members_answer(self, up, state, unreachable, kind, answers):
        assert kea_ha.member_answers(up, state, unreachable, kind) is answers


def _cfg(peers=None, me="server1", subnets=("10.0.0.0/24",), more=None, shared=()):
    cfg = {"subnet4": [{"subnet": s} for s in subnets]}
    if shared:
        cfg["shared-networks"] = [{"name": "n", "subnet4": [{"subnet": s} for s in shared]}]
    if peers:
        relationships = [
            {"this-server-name": me, "peers": [{"name": n, "url": u} for n, u in p]} for p in [peers, *(more or [])]
        ]
        cfg["hooks-libraries"] = [{"library": "/x/libdhcp_ha.so", "parameters": {"high-availability": relationships}}]
    return cfg


PAIR1 = [("server1", "http://10.0.0.1:8000/"), ("server2", "http://10.0.0.2:8000/")]
PAIR2 = [("server1", "http://10.0.1.1:8000/"), ("server2", "http://10.0.1.2:8000/")]
NAMED = [("kea-c", "http://10.0.1.1:8000/"), ("kea-d", "http://10.0.1.2:8000/")]
#: each side lists its partner through another address (a relay, NAT): one pair all the same
SIDE_A = [("server1", "http://127.0.0.1:1/"), ("server2", "http://127.0.0.1:2/")]
SIDE_B = [("server1", "http://127.0.0.1:3/"), ("server2", "http://127.0.0.1:4/")]
OTHER = ("10.9.0.0/24",)


def _pair_of(peers, **kw):
    return [_cfg(peers, "server1", **kw), _cfg(peers, "server2", **kw)]


class TestJKMoreThanOneGroupIsSeen:
    @pytest.mark.parametrize(
        "configs, unsupported",
        [
            (_pair_of(PAIR1), False),
            (_pair_of(PAIR1) + _pair_of(PAIR2, subnets=OTHER), True),
            # two pairs that use Kea's own default peer names, both with the same subnets: two servers say they are `server1`
            (_pair_of(PAIR1) + _pair_of(PAIR2), True),
            ([*_pair_of(PAIR1), _cfg(NAMED, "kea-c"), _cfg(NAMED, "kea-d")], True),
            # a pair with its primary dead and the other pair up (reader D's case): two say `server2`
            ([_cfg(PAIR1, "server2"), *_pair_of(PAIR2, subnets=OTHER)], True),
            # ... and both pairs with a dead server: the URLs and the subnets tell them apart
            ([_cfg(PAIR1, "server2"), _cfg(PAIR2, "server1", subnets=OTHER)], True),
            # one pair whose sides list each other by different URLs
            ([_cfg(SIDE_A, "server1"), _cfg(SIDE_B, "server2")], False),
            # a pair beside a standalone server with other subnets
            ([*_pair_of(PAIR1), _cfg(subnets=OTHER)], True),
            # ... and with the same ones (a copy of the configuration): supported
            ([*_pair_of(PAIR1), _cfg()], False),
            ([_cfg(), _cfg(subnets=OTHER)], False),
            # a server with two relationships of its own (a hub)
            ([_cfg(PAIR1, more=[PAIR2])], True),
            ([_cfg(PAIR1, subnets=(), shared=("10.0.0.0/24",)), _cfg(subnets=(), shared=("10.0.0.0/24",))], False),
            # nothing was read
            ([None, {}, "text"], False),
            ([], False),
        ],
    )
    def test_jk_what_is_said_to_be_unsupported(self, configs, unsupported):
        assert kea_ha.unsupported_grouping(configs) is unsupported


GONE = {
    "local": {"role": "primary", "scopes": ["server1"], "state": "hot-standby"},
    "remote": {"role": "standby", "state": "unavailable", "scopes": [], "in_touch": False},
}


class TestKKAPassLongerThanNinetySeconds:
    """D11: five hosts that hang made a pass about 100 s, and in 300 s neither daemon was announced as `hot-standby (partner unavailable)`."""

    def _clock(self, monkeypatch):
        clock = [1000.0]
        monkeypatch.setattr(time, "monotonic", lambda: clock[0])
        monkeypatch.setattr(kea_ha, "ha_status", lambda server, service="dhcp4": GONE)
        return clock

    @pytest.mark.parametrize("step", [5, 89, 91, 120, 300])
    def test_kk_the_first_look_is_not_forgotten_by_a_long_pass(self, monkeypatch, step):
        clock = self._clock(monkeypatch)
        said = []
        for _ in range(4):
            said.append(kea_ha.look(B, "hot-standby"))
            clock[0] += step
        assert "hot-standby (partner unavailable)" in said[: 4 if step < 15 else 2], said

    def test_kk_a_reader_allows_two_measured_passes(self, monkeypatch):
        clock = self._clock(monkeypatch)
        kea_ha.look(B, "hot-standby")
        clock[0] += 120
        kea_ha.look(B, "hot-standby")
        clock[0] += 239
        assert kea_ha.reading(B)["unreachable"] is True
        clock[0] += 2
        assert kea_ha.reading(B) == {"unreachable": False, "answering": ""}

    def test_kk_control__one_look_alone_is_still_old_after_ninety_seconds(self, monkeypatch):
        clock = self._clock(monkeypatch)
        kea_ha.look(B, "hot-standby")
        clock[0] += 91
        assert kea_ha.reading(B) == {"unreachable": False, "answering": ""}

    def test_kk_the_kea_dhcp6_record_of_the_pages_too(self, monkeypatch):
        clock = self._clock(monkeypatch)
        monkeypatch.setattr(kea, "_LAST_HA6", {})
        for _ in range(2):
            kea.remember_ha6(B, state="hot-standby", partner="", member=True)
            clock[0] += 120
        assert kea.last_ha6(B) is not None
        clock[0] += 121
        assert kea.last_ha6(B) is None


class TestKKWhatEndsTheLoopsMemory:
    def test_kk_ipv6_off_and_a_removed_server(self):
        kea_ha._LAST_LOOK.update({(1, "dhcp4"): {}, (1, "dhcp6"): {}, (9, "dhcp4"): {}})
        kea_ha.forget_looks(service="dhcp6")
        assert set(kea_ha._LAST_LOOK) == {(1, "dhcp4"), (9, "dhcp4")}
        kea_ha.forget_looks(keep={1})
        assert set(kea_ha._LAST_LOOK) == {(1, "dhcp4")}

    def test_kk_the_loop_with_ipv6_off_forgets_kea_dhcp6(self, monkeypatch):
        monkeypatch.setattr(alerts, "_ipv6_on", lambda: False)
        kea_ha._LAST_LOOK[(1, "dhcp6")] = {}
        alerts.check_kea6_servers_in_the_loop()
        assert kea_ha._LAST_LOOK == {}


# ── KH: the alert loop's own use of `miss_look` (H11, H12, H13), and kea-dhcp4 without its hook (KK, D12) ──────────────

LOST = {"result": 1, "text": "timed out", "transport": True}
NO_HOOK = {"result": 2, "text": "'ha-heartbeat' command not supported."}


class Loop:
    """`check_ha4_in_the_loop` and `check_ha6_in_the_loop` with `__kea_command` answering `self.reply`, and the partner read unavailable once before."""

    def __init__(self, monkeypatch, service):
        self.service = service
        self.reply = LOST
        monkeypatch.setattr(extensions, "KEA_SERVERS", [A, B], raising=False)
        monkeypatch.setattr(alerts, "__kea_command", lambda command, server=None, **kw: self.reply)
        monkeypatch.setattr(kea, "_LAST_HA6", {})
        kea_ha._LAST_LOOK[(B["id"], service)] = {
            "unreachable": True,
            "answering": kea_ha.ALONE,
            "first": 5.0,
            "misses": 0,
            "at": time.monotonic(),
        }

    def turn(self, reply):
        self.reply = reply
        if self.service == "dhcp4":
            return alerts.check_ha4_in_the_loop(B, True)
        return alerts.check_ha6_in_the_loop(B, {"configured": True, "up": True})

    def record(self):
        return kea_ha._LAST_LOOK.get((B["id"], self.service))


@pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
class TestKHTheLoopsUseOfMissLook:
    def test_kh_a_heartbeat_nobody_answered_keeps_the_first_look(self, monkeypatch, service):
        """H11 (kea-dhcp4) and H12 (kea-dhcp6): `forget_look` put in `miss_look`'s place passed 473 tests."""
        loop = Loop(monkeypatch, service)
        for misses in (1, 2, 3, 4):
            loop.turn(LOST)
            assert loop.record()["first"] == 5.0 and loop.record()["misses"] == misses

    def test_kh_a_daemon_whose_ha_hook_is_gone_is_forgotten(self, monkeypatch, service):
        """H13: `miss_look` where the hook is gone. For kea-dhcp4 it was the product (D12): 103 s after the hook was taken out Jen still held "partner
        unavailable", `first` the old one, 20 misses; kea-dhcp6 beside it had forgotten."""
        loop = Loop(monkeypatch, service)
        loop.turn(NO_HOOK)
        assert loop.record() is None

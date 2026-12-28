# ruff: noqa: F811 - the fixture `world` is imported by name
"""
tests/test_q288_h_rows.py
─────────────────────────
Q288, lane H: the rows LF, LV, LW, ME and MF, each as its own sequence (row MH is `tests/test_q288_h_refund.py`).

The hosts and daemons are those of `tests/_investigation_world.py`. The same sequences are steps of the walk (`tests/test_investigation_model.py`: a second Jen, a put-back by
hand, a stop under Jen's restart; invariant I24).

Pure: runs under `--noconftest`.
"""

import copy
import os
from datetime import timedelta

import pytest
from jinja2 import Environment, StrictUndefined

from jen.services import investigation_logging as inv
from jen.services import kea_config_edit as ed
from jen.services import kea_host
from tests._investigation_world import NOW, world  # noqa: F401  (pytest fixture, used by name)

SERVICES = ["dhcp4", "dhcp6"]


def _on(world, service):
    world.store["ipv6_enabled"] = "true"
    out = inv.turn_on(world.servers[0], 15, actor="alice", service=service)
    assert out["ok"], out
    return (world.daemons6 if service == "dhcp6" else world.daemons)[1], out["until"]


def _key(service):
    return "1:dhcp6" if service == "dhcp6" else "1"


def _entries():
    return inv._record()["servers"]


def _marked(kea):
    return ed.investigation_marker(kea.file, service=kea.service) is not None


def _no_marker_copy(kea, original):
    kea.file = copy.deepcopy(original)
    if not kea.stopped:
        kea.loaded = copy.deepcopy(original)


def _second_jen_extends_and_turns_off(kea, until):
    """The other Jen's three calls on the shared host: the arm with a later deadline, the marker of it, the disarm."""
    later = (inv._edit._parse_until(until) + timedelta(minutes=30)).isoformat(timespec="seconds")
    assert kea.investigation_arm({"id": 9}, later, kea.helper_state["restore"], {"server_id": "9"})["ok"]
    cfg, code = ed.set_investigation_logging(kea.file, later, kea.service)
    assert code == "ok"
    kea.file = cfg
    assert kea.investigation_disarm({"id": 9})["ok"]
    assert not _marked(kea)


@pytest.mark.parametrize("service", SERVICES)
class TestLF_AFileWithNoMarkerEndsTheSession:
    """LF (reader H, h1, paths 1 to 3): Jen armed the Kea host again over a file that carried no marker, and the page said a session was on."""

    def _finished(self, world, kea, before, original):
        assert "host:arm" not in kea.calls[before:], kea.calls[before:]
        assert _entries() == {} and not _marked(kea) and kea.loaded == original
        assert any(
            row[0] == "INVESTIGATION_LOGGING_OFF" and "ended outside this Jen" in row[-1]
            for row in world.store.get("_audit", [])
        ), world.store.get("_audit")

    def test_lf__a_second_jen_extends_and_turns_it_off(self, world, service):
        world.store["ipv6_enabled"] = "true"
        original = copy.deepcopy((world.daemons6 if service == "dhcp6" else world.daemons)[1].file)
        kea, until = _on(world, service)
        _second_jen_extends_and_turns_off(kea, until)
        before = len(kea.calls)
        inv.sweep(now=NOW + timedelta(minutes=1))
        self._finished(world, kea, before, original)
        assert kea.helper_state["restored_at"], "the other Jen's restored record was not replaced by a new session"

    def test_lf__put_back_by_hand_and_the_hosts_record_removed(self, world, service):
        world.store["ipv6_enabled"] = "true"
        original = copy.deepcopy((world.daemons6 if service == "dhcp6" else world.daemons)[1].file)
        kea, _until = _on(world, service)
        _no_marker_copy(kea, original)
        kea.helper_state = None
        before = len(kea.calls)
        inv.sweep(now=NOW + timedelta(minutes=1))
        self._finished(world, kea, before, original)
        assert kea.helper_state is None, "no record was made on a host whose record a person removed"

    def test_lf__put_back_by_hand_and_the_record_left__the_full_scan_ends_it_and_disarms(self, world, service):
        world.store["ipv6_enabled"] = "true"
        original = copy.deepcopy((world.daemons6 if service == "dhcp6" else world.daemons)[1].file)
        kea, _until = _on(world, service)
        _no_marker_copy(kea, original)
        before = len(kea.calls)
        inv.sweep(now=NOW + timedelta(minutes=10), full=True)
        self._finished(world, kea, before, original)
        assert kea.helper_state["restored_at"], "the record the host still held is disarmed"

    def test_lf__a_damaged_marker_is_not_read_as_no_marker(self, world, service):
        kea, _until = _on(world, service)
        section = kea.file[kea.section]
        logger = next(x for x in section["loggers"] if x["name"] == f"kea-{service}")
        logger["user-context"] = {"jen-investigation": "written over by hand"}
        assert ed.investigation_marker(kea.file, service=service) is None
        assert inv._file_carries_marker(inv._for_daemon(world.servers[0], service)) is True

    def test_lf__a_file_that_cannot_be_read_still_has_its_host_armed(self, world, monkeypatch, service):
        """The safe direction: not knowing is not "over"."""
        kea, _until = _on(world, service)
        kea.helper_state = None

        def unreadable(server, svc):
            raise OSError("ssh")

        monkeypatch.setattr(inv._host, "read_config_versioned", unreadable)
        before = len(kea.calls)
        inv.sweep(now=NOW + timedelta(minutes=1))
        assert "host:arm" in kea.calls[before:] and _entries()[_key(service)]["file"] == "debug"


@pytest.mark.parametrize("service", SERVICES)
class TestLW1_StoppedAfterJensOwnRestart:
    """LW 1 (reader H, h3): the operator stops the daemon inside the seconds Jen watches its restart. Jen said the restart failed and kept the session."""

    def test_lw__the_session_ends_and_says_the_daemon_was_restarted_then_stopped(self, world, service):
        kea, _until = _on(world, service)
        kea.commands, kea.helper_state = ["version-get"], None  # no config-reload: Jen's restart restores it
        kea.stops_under_restart = True
        out = inv.turn_off(world.servers[0], actor="alice", service=service)
        assert out["ok"] and out["lines"][-1] == inv.STOPPED_AFTER_RESTART, out
        assert "nothing was restarted" not in " ".join(out["lines"])
        assert _entries() == {} and kea.stopped and kea.started == [] and not _marked(kea)

    def test_lw__a_unit_that_failed_after_the_restart_is_still_a_failed_restart(self, world, monkeypatch, service):
        kea, _until = _on(world, service)
        kea.commands, kea.helper_state = ["version-get"], None
        monkeypatch.setattr(
            inv._host,
            "service_action",
            lambda server, svc, action: (
                {"ok": True, "state": "active"}
                if action == "status"
                else {"ok": False, "detail": "did not stay running", "not_held": True, "state": "failed"}
            ),
        )
        out = inv.turn_off(world.servers[0], actor="alice", service=service)
        assert not out["ok"] and _entries(), out


@pytest.mark.parametrize("state", ["inactive", "failed", "activating"])
def test_lw__the_hold_check_says_what_systemd_said(monkeypatch, state):
    """LW 1: `_hold_the_restart`'s answer carries the unit's word and `outside_unit`, which is what Jen's restore reads."""
    monkeypatch.setattr(kea_host, "_sleep", lambda seconds: None)
    monkeypatch.setattr(
        kea_host, "_service_action", lambda server, svc, action: {"ok": True, "state": state, "outside_unit": True}
    )
    got = kea_host._hold_the_restart({"id": 77, "name": "k"}, "dhcp4", {"ok": True, "via": "helper"})
    assert got["not_held"] and got["state"] == state and got["outside_unit"] is True
    kea_host._restart_times.pop((77, "dhcp4"), None)


class TestLW2_TheWayOutOfASessionNothingProves:
    """LW 2 (reader H, h4): the sentence said "leave it", and Turn off said it again for ever."""

    def test_lw__turn_off_and_health_say_when_forget_takes_it(self, world, monkeypatch):
        kea, _until = _on(world, "dhcp4")
        kea.commands, kea.helper_state = ["version-get"], None
        kea.status_unanswered = kea.api_silent = True
        out = inv.turn_off(world.servers[0], actor="alice")
        stored = _entries()["1"]
        when = inv._iso(inv._edit._parse_until(stored["until"]) + timedelta(hours=1))
        assert not out["ok"] and f"Forget on the Servers page lets this session go from {when}" in out["lines"][-1], out
        (row,) = inv.active()
        assert inv.hand_text(row) == stored["not_restarted"] == out["lines"][-1]
        # and Forget does take it then: the sweep has seen that the daemon cannot be seen
        later = inv._edit._parse_until(stored["until"]) + timedelta(hours=1, minutes=1)
        inv.sweep(now=later)
        assert _entries()["1"]["daemon"] == "unknown"
        monkeypatch.setattr(inv, "_now", lambda: later)
        assert inv.forget(1, actor="alice") is True and _entries() == {}

    def test_lw__an_entry_whose_file_still_carries_debug_is_not_offered_forget(self):
        assert inv._forget_hint({"file": "debug", "until": inv._iso(NOW)}) == ""


class TestLV_AProcessUnderAnotherUnit:
    """LV (reader H, h2): a second kea-dhcp4 under its own unit is reported as this server's daemon run outside its unit, and Jen said to stop it."""

    @pytest.mark.parametrize("service", SERVICES)
    def test_lv__the_sentence_is_true_of_a_second_daemon_and_never_asks_to_stop_it(self, world, service):
        kea, _until = _on(world, service)
        kea.commands, kea.helper_state = ["version-get"], None
        kea.stopped, kea.hand_run, kea.api_silent = True, True, True
        out = inv.turn_off(world.servers[0], actor="alice", service=service)
        said = out["lines"][-1]
        assert not out["ok"] and "runs on the Kea host all the same" in said, out
        assert f"ps -o pid,unit,args -C kea-{service}" in said and "leave it" in said
        for wrong in ("Stop that process", "outside its unit", "systemd did not start"):
            assert wrong not in said, said


def _fails_the_last_write(world):
    """The Jen database takes every write until the one that records the session as armed."""
    world.db["fails"] = lambda value: '"daemon": "unknown"' in value and '"armed": true' in value


@pytest.mark.parametrize("service", SERVICES)
def test_me__a_record_jen_could_not_write_after_the_arm_leaves_no_session_on_the_host(world, service):
    """ME (reader H, h6): the host stayed armed for the session Jen had just reverted, and refused every Turn on until the deadline."""
    kea = (world.daemons6 if service == "dhcp6" else world.daemons)[1]
    world.store["ipv6_enabled"] = "true"
    _fails_the_last_write(world)
    out = inv.turn_on(world.servers[0], 15, actor="alice", service=service)
    assert not out["ok"] and any("Jen could not record this" in line for line in out["lines"]), out
    assert kea.helper_state["restored_at"], "the host's session was abandoned"
    world.db["fails"] = None
    again = inv.turn_on(world.servers[0], 60, actor="alice", service=service)
    assert again["ok"], again


class TestMF1_TheBannerTellsWhatIsKnown:
    """MF 1 (reader H, h7): the banner said "Kea is writing a packet dump" for a file already restored and a daemon nobody can see."""

    @staticmethod
    def _row(**over):
        row = {
            "name": "kea-a",
            "file": "debug",
            "daemon": "debug",
            "marker_invalid": False,
            "removed": False,
            "not_loaded": False,
            "until": inv._iso(NOW),
            "not_restarted": "",
            "contradiction": "",
            "needs_hand": False,
            "deadline_malformed": False,
        }
        return {**row, **over}

    def test_mf__a_session_seen_at_debug_keeps_the_sentence_it_had(self):
        assert inv.banner_text(self._row()) == ""

    @pytest.mark.parametrize(
        "over, said",
        [
            ({"daemon": "unknown"}, "could not see that Kea is at DEBUG"),
            ({"daemon": "other"}, "could not see that Kea is at DEBUG"),
            ({"not_loaded": True, "daemon": "restored"}, "was last seen not running it"),
            ({"file": "restored", "daemon": "restored"}, "Jen is clearing its record"),
            ({"file": "restored", "daemon": "unknown", "not_restarted": "kea-a: nothing was restarted"}, "nothing was"),
        ],
    )
    def test_mf__every_other_state_says_its_own(self, over, said):
        assert said in inv.banner_text(self._row(**over))

    def test_mf__the_page_shows_the_sentence_and_not_the_packet_dump(self, world):
        kea, _until = _on(world, "dhcp4")
        kea.commands, kea.helper_state = ["version-get"], None
        kea.status_unanswered = kea.api_silent = True
        inv.turn_off(world.servers[0], actor="alice")
        (row,) = inv.active()
        root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates", "base.html")
        with open(root, encoding="utf-8") as handle:
            source = handle.read()
        start = source.index("{% if investigation_banner %}")
        block = source[start : source.index("{% endfor %}", start)] + "{% endfor %}{% endif %}"
        env = Environment(autoescape=True, undefined=StrictUndefined)
        env.globals.update(icon=lambda name: "", current_user=type("U", (), {"all_subnets": False})())
        page = env.from_string(block).render(investigation_banner=[row])
        assert "packet dump" not in page and "Investigation logging is on" not in page, page
        assert "nothing was restarted" in page and ".." not in page


@pytest.mark.parametrize(
    "action, wait", [("status", 60), ("restart", 75), ("try-restart", 75), ("enable", 75), ("disable", 75)]
)
def test_mf__jen_waits_longer_than_the_helper_does_for_a_restart(monkeypatch, action, wait):
    """MF 2 (reader H, h8): Jen's read ended at the helper's own 60 s, so the helper's sentence about a slow stop never arrived."""
    asked = []

    def answer(server, op, payload=None, timeout=60):
        asked.append(timeout)
        return {"ok": True, "state": "active", "unit": "isc-kea-dhcp4-server"}

    monkeypatch.setattr(kea_host, "helper_call", answer)
    monkeypatch.setattr(kea_host, "_record_from_resp", lambda *a, **k: None)
    kea_host._service_action({"id": 3}, "dhcp4", action)
    assert asked == [wait]

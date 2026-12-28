"""
tests/test_q288_d_ha.py
───────────────────────
Q288 (lane D), the HA rows of the pass on v7.4.0-beta.5, over real local Kea stand-ins (`tests/test_q282_ha6_pure.py::FakeKea`: one `http.server` a Kea).

LS  kea-dhcp6 of a pair was read from the server kea-dhcp4 chose: with only kea-dhcp6 of kea-a stopped and kea-b serving alone, every IPv6 read was
    "kea-dhcp6 (kea-a) did not answer". kea-dhcp6 now has a choice of its own (`kea.get_active_kea6_server`).
LT  "read as one group ... not supported" was said falsely of three shapes of one ordinary pair, only of kea-dhcp4, and not by Health.
LU  a takeover between `ha-heartbeat` and `status-get` told a false recovery.
MU  6 (the no-HA-mode sentence), 8 (both kea-dhcp6 down and the page said nothing), 9 (`max-unacked-clients` 0 read "partner-down imminent").
"""

import pathlib

import pytest

from jen import extensions
from jen.services import alerts, health, kea, kea6, kea_ha
from jen.services.kea_store import api_engine6, host6
from tests.test_q282_ha6 import (  # noqa: F401  (the Q282 world of two servers)
    _ipv6,
    _learn,
    _on_and_probed,
    _pair,
    fake,
)
from tests.test_q282_ha6_pure import NO_HA, FakeKea, heartbeat, status_get
from tests.test_q284_ha import _rows

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEAD = "http://127.0.0.1:9"  # nothing listens: refused at once
ONE_GROUP = "Jen reads these servers as one group"


def _world(fake, state6=("hot-standby", "hot-standby")):  # noqa: F811
    """A healthy pair of both daemons, IPv6 on, the alert loop has looked once."""
    _pair(fake, state6)
    _on_and_probed(fake)


def _stop6(fake, index):  # noqa: F811
    """Only kea-dhcp6 of one server answers nothing from here on."""
    fake.servers[index]["api6_url"] = DEAD


def _takeover(fake):  # noqa: F811
    """kea-a's kea-dhcp6 is gone and kea-b's is `partner-down`; kea-dhcp4 is untouched. The alert loop's next pass has run."""
    _stop6(fake, 0)
    fake.script[("kea-b", "dhcp6", "ha-heartbeat")] = heartbeat("partner-down")
    _learn(fake)
    extensions._active_server_cache.pop("v6", None)


# ── LS ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestLSKeaDhcp6IsChosenByItsOwnState:
    def test_LS_the_serving_kea_dhcp6_is_read_when_kea_dhcp4_chose_the_stopped_one(self, db, fake):  # noqa: F811
        """LS. Control: kea-dhcp4's choice is kea-a all along."""
        _world(fake)
        assert kea.get_active_kea6_server()["name"] == "kea-a"
        _takeover(fake)
        assert kea.get_active_kea_server()["name"] == "kea-a", "the control: what every IPv6 read took until now"
        assert kea.get_active_kea6_server()["name"] == "kea-b"
        assert api_engine6._server()["name"] == "kea-b" and host6._server()["name"] == "kea-b"

    def test_LS_a_primary_back_in_waiting_is_not_read_before_the_serving_partner(self, db, fake):  # noqa: F811
        _world(fake)
        _takeover(fake)
        fake.servers[0]["api6_url"] = fake.servers[0]["api_url"]
        fake.script[("kea-a", "dhcp6", "ha-heartbeat")] = heartbeat("waiting")
        _learn(fake)
        extensions._active_server_cache.pop("v6", None)
        assert kea.get_active_kea6_server()["name"] == "kea-b"

    def test_LS_with_nothing_learned_the_daemon_that_answers_is_read_and_no_heartbeat_is_sent(self, db, fake):  # noqa: F811
        """LS, and H11 kept: a Jen just started. Control: with both answering, the first is read."""
        _pair(fake)
        _ipv6(True)
        kea._LAST_HA6.clear()
        assert kea.get_active_kea6_server()["name"] == "kea-a", "the control"
        _stop6(fake, 0)
        extensions._active_server_cache.pop("v6", None)
        fake.calls.clear()
        assert kea.get_active_kea6_server()["name"] == "kea-b"
        assert fake.sent(command="ha-heartbeat") == []

    def test_LS_what_the_loop_learned_is_used_and_nothing_is_sent(self, db, fake):  # noqa: F811
        _world(fake)
        extensions._active_server_cache.pop("v6", None)
        fake.calls.clear()
        assert kea.get_active_kea6_server()["name"] == "kea-a"
        assert fake.sent(service="dhcp6", command="ha-heartbeat") == []
        assert fake.sent(service="dhcp4") == []

    def test_LS_a_first_kea_dhcp6_with_no_ha_is_not_stood_in_for(self, db, fake):  # noqa: F811
        """BW6's rule, for kea-dhcp6: with kea-dhcp4 in HA and two standalone kea-dhcp6, the first server's is read whatever kea-dhcp4 chose."""
        _pair(fake, (None, None))
        _on_and_probed(fake)
        fake.script[("kea-a", "dhcp4", "ha-heartbeat")] = {"result": 1, "text": "gone"}
        extensions._active_server_cache.pop("v6", None)
        kea._LAST_HA6.pop(2, None)  # nothing learned of kea-b: it would have to be asked, and BW6 says it is not
        fake.calls.clear()
        assert kea.get_active_kea6_server()["name"] == "kea-a"
        assert [c for c in fake.calls if c[0] == "kea-b"] == []

    def test_LS_one_server_is_itself_and_nothing_is_asked(self, db, fake):  # noqa: F811
        extensions.KEA_SERVERS = fake.servers[:1]
        fake.calls.clear()
        assert kea.get_active_kea6_server() is fake.servers[0]
        assert fake.calls == []

    def test_LS_health_reads_kea_dhcp6s_configuration_from_the_serving_one(self, db, fake):  # noqa: F811
        _world(fake)
        _takeover(fake)
        fake.calls.clear()
        _rows()
        assert ("kea-b", "dhcp6", "config-get") in fake.calls
        assert ("kea-a", "dhcp6", "config-get") not in fake.calls


# ── LT ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _cfg(me, peers, subnets, rels=None, key="subnet4", twice=False):
    entries = [
        {"this-server-name": me, "peers": [{"name": n, "url": u} for n, u in p]}
        for p in ([peers] if rels is None else rels)
    ]
    hook = {"library": "/x/libdhcp_ha.so", "parameters": {"high-availability": entries}}
    return {"hooks-libraries": [hook] * (2 if twice else 1), key: [{"subnet": s} for s in subnets]}


P1 = [("a", "http://10.0.0.1:8001/"), ("b", "http://10.0.0.2:8001/")]
P1H = [("a", "http://kea-a:8001/"), ("b", "http://kea-b:8001/")]
P2 = [("c", "http://10.0.1.1:8001/"), ("d", "http://10.0.1.2:8001/")]
PB = [*P1, ("c", "http://10.0.0.3:8001/")]
S, S2 = ("10.0.0.0/24", "10.0.1.0/24"), ("10.9.0.0/24",)


class TestLTOneRelationshipIsNotTwo:
    @pytest.mark.parametrize(
        "name, configs",
        [
            ("a backup only one side lists", [_cfg("a", PB, S), _cfg("b", P1, S), _cfg("c", PB, S)]),
            ("by address on one side, by name on the other, one behind", [_cfg("a", P1, S), _cfg("b", P1H, S[:1])]),
            ("the hook listed twice", [_cfg("a", P1, S, twice=True), _cfg("b", P1, S)]),
        ],
    )
    def test_LT_three_shapes_of_one_pair_say_nothing(self, name, configs):
        """LT (reader D, d2). Control: on v7.4.0 each of the three answered True."""
        assert kea_ha.unsupported_grouping(configs) is False, name

    @pytest.mark.parametrize("key", ["subnet4", "subnet6"])
    def test_LT_control__two_pairs_and_a_hub_are_still_said(self, key):
        two = [_cfg("a", P1, S, key=key), _cfg("b", P1, S, key=key), _cfg("c", P2, S2, key=key)]
        hub = [_cfg("a", P1, S, key=key), _cfg("b", None, (*S, *S2), rels=[P1, P2], key=key)]
        assert kea_ha.unsupported_grouping(two) is True and kea_ha.unsupported_grouping(hub) is True

    def test_LT_a_dhcp6_pair_beside_a_server_with_other_subnets6(self):
        alone = {"subnet6": [{"subnet": "2001:db8:9::/64"}]}
        pair = [_cfg(n, P1, ("2001:db8:1::/64",), key="subnet6") for n in ("a", "b")]
        assert kea_ha.unsupported_grouping([*pair, alone]) is True
        assert kea_ha.unsupported_grouping(pair) is False

    def test_LT_the_one_sentence_is_the_pages(self):
        page = (ROOT / "templates" / "servers.html").read_text(encoding="utf-8")
        assert kea_ha.UNGROUPED_SENTENCE in page


def _hub(fake, service):  # noqa: F811
    key, subnet = ("subnet6", "2001:db8:1::/64") if service == "dhcp6" else ("subnet4", "10.0.0.0/24")
    hub = _cfg("a", None, (subnet,), rels=[P1, P2], key=key)
    plain = _cfg("b", P1, (subnet,), key=key)
    name = "Dhcp6" if service == "dhcp6" else "Dhcp4"
    fake.script[("kea-a", service, "config-get")] = {"result": 0, "arguments": {name: hub}}
    fake.script[("kea-b", service, "config-get")] = {"result": 0, "arguments": {name: plain}}


class TestLTHealthAndTheServersPageAskBothDaemons:
    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_LT_health_has_a_row_and_the_page_says_it(self, logged_in_client, fake, service):  # noqa: F811
        """LT. With only kea-dhcp6 in two relationships there was no sentence anywhere, and Health said nothing in any case."""
        _hub(fake, service)
        _world(fake)
        row = _rows()["kea_grouping"]
        assert (row.status, row.detail) == ("warn", kea_ha.UNGROUPED_SENTENCE)
        assert ONE_GROUP in logged_in_client.get("/servers").data.decode()

    def test_LT_control__one_pair_is_ok_and_says_nothing(self, logged_in_client, fake):  # noqa: F811
        _world(fake)
        assert _rows()["kea_grouping"].status == "ok"
        assert ONE_GROUP not in logged_in_client.get("/servers").data.decode()

    def test_LT_one_server_is_skipped(self, db, fake):  # noqa: F811
        extensions.KEA_SERVERS = fake.servers[:1]
        assert _rows()["kea_grouping"].status == "skip"


# ── LU ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestLUATakeoverBetweenTheTwoQuestionsTellsNothing:
    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_LU_a_state_that_changed_in_between_is_not_told(self, fake, service):  # noqa: F811
        """LU (d4). Control: the same answer with the two states equal is told."""
        fake.script[("kea-a", service, "status-get")] = status_get("partner-down", "unavailable")
        kea_ha.forget_look(fake.servers[0], service)
        assert kea_ha.look(fake.servers[0], "hot-standby", service) is None
        fake.script[("kea-a", service, "status-get")] = status_get("hot-standby", "hot-standby")
        assert kea_ha.look(fake.servers[0], "hot-standby", service) == "hot-standby"

    def test_LU_what_was_remembered_stays(self, fake):  # noqa: F811
        fake.script[("kea-a", "dhcp4", "status-get")] = status_get("hot-standby", "unavailable")
        kea_ha.forget_look(fake.servers[0], "dhcp4")
        kea_ha.look(fake.servers[0], "hot-standby")
        before = kea_ha.reading(fake.servers[0], "dhcp4")
        fake.script[("kea-a", "dhcp4", "status-get")] = status_get("partner-down", "unavailable")
        assert kea_ha.look(fake.servers[0], "hot-standby") is None
        assert kea_ha.reading(fake.servers[0], "dhcp4") == before and before["unreachable"] is True


# ── MU ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────

GONE6 = "No kea-dhcp6 that Jen can reach is answering clients."


class TestMUWhatThePageSays:
    def test_MU8_with_both_kea_dhcp6_down_the_page_says_so(self, logged_in_client, fake, monkeypatch):  # noqa: F811
        """MU 8. Control: while both answer nothing is said, and a Jen that has probed nothing says nothing."""
        monkeypatch.setattr(alerts, "ha6_members_recorded", lambda: [1, 2])
        _world(fake)
        assert GONE6 not in logged_in_client.get("/servers").data.decode()
        for s in fake.servers:
            s["api6_url"] = DEAD
        for s in fake.servers:
            alerts.check_ha6_in_the_loop(s, kea6.probe_kea6_health(s))
        page = logged_in_client.get("/servers").data.decode()
        assert GONE6 in page and "kea-a, kea-b ran kea-dhcp6 HA when Jen last read it." in page
        kea._HEALTH_CACHE.clear()
        kea._LAST_HA6.clear()
        assert GONE6 not in logged_in_client.get("/servers").data.decode()

    def test_MU8_no_record_no_sentence(self, logged_in_client, fake, monkeypatch):  # noqa: F811
        monkeypatch.setattr(alerts, "ha6_members_recorded", list)
        _pair(fake)
        _ipv6(True)
        for s in fake.servers:
            s["api6_url"] = DEAD
            alerts.check_ha6_in_the_loop(s, kea6.probe_kea6_health(s))
        assert GONE6 not in logged_in_client.get("/servers").data.decode()

    @pytest.mark.parametrize("unacked, imminent", [(0, False), (10, True)])
    def test_MU9_max_unacked_clients_0_is_not_a_countdown(self, logged_in_client, fake, unacked, imminent):  # noqa: F811
        """MU 9. Kea reports `unacked-clients-left` 0 for good where `max-unacked-clients` is 0. Control: with 10 the 0 left is a real countdown."""
        ha = _cfg("a", P1, ("10.0.0.0/24",))
        ha["hooks-libraries"][0]["parameters"]["high-availability"][0]["max-unacked-clients"] = unacked
        _world(fake)
        fake.script[("kea-a", "dhcp4", "config-get")] = {"result": 0, "arguments": {"Dhcp4": ha}}
        reply = status_get("hot-standby", "hot-standby")
        remote = reply["arguments"]["high-availability"][0]["ha-servers"]["remote"]
        remote.update({"unacked-clients": 0, "unacked-clients-left": 0})
        fake.script[("kea-a", "dhcp4", "status-get")] = reply
        page = logged_in_client.get("/servers").data.decode()
        assert ("partner-down imminent" in page) is imminent
        assert ("not counted: max-unacked-clients is 0" in page) is not imminent

    def test_MU6_without_ha_mode_the_page_does_not_say_the_first_server_is_written(self, logged_in_client, monkeypatch):
        """MU 6: every configuration write reaches every server."""
        f = FakeKea(["kea-a", "kea-b"])
        monkeypatch.setattr(extensions, "KEA_SERVERS", f.servers, raising=False)
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        monkeypatch.setattr(extensions, "_active_server_cache", {"server": None, "ts": 0, "first_runs_ha": None})
        try:
            page = logged_in_client.get("/servers").data.decode()
        finally:
            f.stop()
        assert "HA mode not configured." in page
        assert "writes a change to every server it can write." in page and "always use the first" not in page

    def test_MU_control__no_ha_answer_is_the_recorded_one(self):
        assert NO_HA["result"] == 2 and health is not None


class TestMC4TheCardSaysALineBeyondTheBandIsLost:
    def test_MC4_the_sentence_is_in_the_card_and_the_guide(self):
        card = (ROOT / "templates" / "problems.html").read_text(encoding="utf-8")
        guide = (ROOT / "docs" / "admin-guide.md").read_text(encoding="utf-8")
        assert (
            "A line left out here is not recorded: on a busy log it has left the part Jen reads before its time comes, so it is lost."
            in card
        )
        assert "it has left the part of the log that is read before its time comes" in guide

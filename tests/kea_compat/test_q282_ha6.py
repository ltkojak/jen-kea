"""
tests/kea_compat/test_q282_ha6.py
──────────────────────────────────
(Q282, V4) Jen's HA readers for kea-dhcp6 against REAL kea-dhcp6 replies, with nothing faked between Jen's code and the daemon (the reply shapes are lane S2's part G: `pass/q282/s2/FACTS.md`,
`tests/vectors/q282_ha6_replies.json`).

* `TestAKeaDhcp6WithNoHaHook` runs in all three IPv6 runs of a leg (KEA_COMPAT_URL6 at the leg's database daemon, the lease-file daemon and the daemon with no hook library): none of them loads
  `libdhcp_ha.so`, so `kea_ha.ha_status(server, "dhcp6")` is None (`status-get` carries no `high-availability` key), the daemon answers `ha-heartbeat` with Kea's own "no such command" (result 2,
  no `transport` key: what the alert loop reads as "not a member", never a failure), `kea_ha.ha_config` of its configuration is None, and the alert loop's own check for it ends as `no-state` with
  `ha6_member` False.
* `TestARealKeaDhcp6HotStandbyPair` runs only in its own step (KEA_COMPAT_HA6_RUN=1, a pair of kea-dhcp6 daemons `kea6ha-a` and `kea6ha-b` on one address, hot-standby, the HA listeners :8501 and
  :8502, KEA_COMPAT_URL6HA_A and KEA_COMPAT_URL6HA_B): the readers see `hot-standby` on both servers with the roles and scopes of part G, `ha_config` of the configuration names the pair, and after the
  partner is shut down (Kea's own `shutdown` command) the survivor reads `partner-down` through `ha_status` and through `ha-heartbeat`. (Q284, GC) Who is answered is read from the same replies
  (`kea_ha.answering`): nobody is "without its partner" while the pair is steady; every answer the surviving PRIMARY gives between the shutdown and `partner-down` that says the partner is unavailable
  says it "answers alone" (its own scope is still its own); `partner-down` is a state of its own and is not the state between. The standby's half (scopes `[]`, nobody answered) is measured on pairs
  with clients in `tests/vectors/q284_ha_scopes.json`: this step has no client and its survivor is the primary.

A document and the reply of a daemon are never printed whole: a `config-get` reply can carry a password.
"""

import os
import time

import pytest

from jen import extensions
from jen.services import kea as kea_svc
from jen.services import kea_ha
from tests.kea_compat import own_daemons as own

URL6 = os.environ.get("KEA_COMPAT_URL6", "")
URL_A = os.environ.get("KEA_COMPAT_URL6HA_A", "")
URL_B = os.environ.get("KEA_COMPAT_URL6HA_B", "")
PAIR_RUN = os.environ.get("KEA_COMPAT_HA6_RUN", "") == "1"
USER = os.environ.get("KEA_COMPAT_USER", "")
PASS = os.environ.get("KEA_COMPAT_PASS", "")

pytestmark = pytest.mark.kea_compat


def server(url, sid=1, name="the compat kea-dhcp6"):
    """The server dict Jen's client takes, kea-dhcp6 at `url` (the kea-dhcp4 address is a closed port: nothing here asks it)."""
    return {
        "id": sid,
        "name": name,
        "api_url": "http://127.0.0.1:9/",
        "api6_url": url,
        "api6_user": USER,
        "api6_pass": PASS,
    }


def section6(srv):
    reply = kea_svc.kea_command("config-get", service="dhcp6", server=srv)
    assert reply.get("result") == 0, own.brief(reply)
    return reply["arguments"]["Dhcp6"]


def wait_for(read, done, seconds=90):
    """Poll `read()` every half second until `done(value)`; the last value either way."""
    deadline = time.monotonic() + seconds
    value = read()
    while not done(value) and time.monotonic() < deadline:
        time.sleep(0.5)
        value = read()
    return value


@pytest.mark.skipif(not URL6, reason="KEA_COMPAT_URL6 not set - the kea-dhcp6 half of the real-Kea suite")
class TestAKeaDhcp6WithNoHaHook:
    def test_status_get_carries_no_high_availability_and_ha_status_is_none(self):
        srv = server(URL6)
        reply = kea_svc.kea_command("status-get", service="dhcp6", server=srv)
        assert reply.get("result") == 0, own.brief(reply)
        assert "high-availability" not in reply["arguments"]
        assert kea_ha.ha_status(srv, "dhcp6") is None

    def test_ha_heartbeat_is_kea_own_no_such_command_and_reads_as_not_a_member(self):
        from jen.services import alerts

        srv = server(URL6)
        reply = kea_svc.kea_command("ha-heartbeat", service="dhcp6", server=srv)
        assert reply.get("result") == 2, own.brief(reply)
        assert (
            "transport" not in reply
        )  # Kea said it, Jen did not make it up: the alert loop's "no HA hook" rule reads this
        assert kea_svc.ha_arguments(reply) is None
        assert alerts.heartbeat_state(srv, reply, " (kea-dhcp6)") == ""

    def test_ha_config_of_its_configuration_is_none(self):
        assert kea_ha.ha_config(section6(server(URL6))) is None

    def test_the_alert_loops_own_check_ends_as_no_state_and_remembers_not_a_member(self, monkeypatch):
        from jen.services import alerts

        srv, partner = server(URL6, 1, "one"), server(URL6, 2, "two")
        monkeypatch.setattr(extensions, "KEA_SERVERS", [srv, partner])
        monkeypatch.setattr(kea_svc, "_LAST_HA6", {})
        done = alerts.check_ha6_in_the_loop(srv, {"configured": True, "up": True})
        assert done == "no-state"
        learned = kea_svc.last_ha6(srv)
        assert learned is not None and learned["asked"] is True
        assert learned["member"] is False and learned["state"] is None


@pytest.mark.skipif(
    not (PAIR_RUN and URL_A and URL_B), reason="KEA_COMPAT_HA6_RUN is not 1: the kea-dhcp6 HA pair has its own step"
)
class TestARealKeaDhcp6HotStandbyPair:
    """Ordered: the pair is read steady, then the partner is shut down. Each test reads what the one before left."""

    def test_01_both_servers_read_hot_standby_with_the_roles_and_scopes_of_part_g(self):
        a, b = server(URL_A, 1, "ha6a"), server(URL_B, 2, "ha6b")
        steady = wait_for(
            lambda: (kea_ha.ha_status(a, "dhcp6"), kea_ha.ha_status(b, "dhcp6")),
            # the partner's state is the last one its heartbeat reported: it trails the server's own by up to a heartbeat
            lambda s: all(
                x and x["local"]["state"] == "hot-standby" and x["remote"]["state"] == "hot-standby" for x in s
            ),
        )
        status_a, status_b = steady
        assert status_a and status_b, "a server of the pair did not answer an HA state"
        assert status_a["local"] == {"role": "primary", "scopes": ["ha6a"], "state": "hot-standby"}
        assert status_b["local"] == {"role": "standby", "scopes": [], "state": "hot-standby"}
        assert status_a["remote"]["role"] == "standby" and status_a["remote"]["state"] == "hot-standby"
        assert status_a["remote"]["in_touch"] is True
        assert status_b["remote"]["role"] == "primary" and status_b["remote"]["state"] == "hot-standby"
        assert not kea_ha.partner_unreachable(status_a) and not kea_ha.partner_unreachable(status_b)
        assert kea_ha.answering(status_a) == "" and kea_ha.answering(status_b) == ""

    def test_02_ha_config_of_the_configuration_names_the_pair(self):
        a = server(URL_A, 1, "ha6a")
        found = kea_ha.ha_config(section6(a))
        assert found is not None
        assert found["this_server_name"] == "ha6a" and found["mode"] == "hot-standby"
        assert [p["name"] for p in found["peers"]] == ["ha6a", "ha6b"]
        assert found["heartbeat_delay"] == own.TIMINGS["heartbeat-delay"]
        assert found["max_unacked_clients"] == 0
        assert kea_ha.partner_name(found) == "ha6b"

    def test_03_the_heartbeat_names_the_same_state(self):
        from jen.services import alerts

        a = server(URL_A, 1, "ha6a")
        reply = kea_svc.kea_command("ha-heartbeat", service="dhcp6", server=a)
        arguments = kea_svc.ha_arguments(reply)
        assert arguments is not None and arguments.get("state") == "hot-standby", own.brief(reply)
        assert arguments.get("scopes") == ["ha6a"]
        assert alerts.heartbeat_state(a, reply, " (kea-dhcp6)") == "hot-standby"

    def test_04_when_the_partner_is_shut_down_the_survivor_reads_partner_down(self):
        from jen.services import alerts

        a = server(URL_A, 1, "ha6a")
        shutdown = own.post(URL_B, "shutdown")
        assert shutdown.get("result") == 0, own.brief(shutdown)
        seen = []

        def read():
            seen.append(kea_ha.ha_status(a, "dhcp6"))
            return seen[-1]

        down = wait_for(read, lambda s: bool(s) and s["local"]["state"] == "partner-down")
        assert down and down["local"]["state"] == "partner-down", down
        # (Q284, GC) the state between, when a poll caught it: the primary keeps its own scope, so it answers alone; and partner-down is not that state
        between = [s for s in seen if kea_ha.partner_unreachable(s)]
        assert all(kea_ha.answering(s) == kea_ha.ALONE for s in between), [s["local"] for s in between]
        assert kea_ha.partner_unreachable(down) is False and kea_ha.answering(down) == ""
        assert down["local"]["scopes"] == ["ha6a"]
        assert down["remote"]["state"] == "unavailable", down["remote"]
        reply = kea_svc.kea_command("ha-heartbeat", service="dhcp6", server=a)
        assert alerts.heartbeat_state(a, reply, " (kea-dhcp6)") == "partner-down", own.brief(reply)

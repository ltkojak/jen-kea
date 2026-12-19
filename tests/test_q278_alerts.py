"""
tests/test_q278_alerts.py
─────────────────────────
Q278 (Parts 2, 3 and 4 for the alert loop, and the snapshot) - the alerts that exist for IPv4 exist for IPv6, with no new alert type:

  * kea-dhcp6 down and up, per server, through the state kea-dhcp4's has (key `<server id>:dhcp6`); a server with no kea-dhcp6 address is never down
  * the threshold and the exhaustion conditions of every FINITE pool of an IPv6 subnet, addresses and prefixes apart (keys `v6:<id>:na` / `:pd`)
  * a new IPv6 lease (a DUID not seen since Jen started), seeded silently
  * an IPv6 subnet's alert reaches a channel limited to some subnets only through the IPv4 subnet it is paired with
  * the snapshot stores the pool sizes and the use inside them, NULL where there is no finite pool or the read was refused
  * a read the store refused changes nothing, and nothing of this runs while IPv6 is off

Run on the Linux box (a database): `bash ~/q275_own_db.sh <tree> jen_test_<tree> tests/test_q278_alerts.py`.
"""

import logging
import time as _time

import pytest

from jen import extensions
from jen.models.db import jen_db
from jen.models.user import _invalidate_settings_cache, set_global_setting
from jen.services import alerts, kea6, kea_store
from jen.services.kea_store.model import LeasePage, StoreUnavailable

OK = [("test", True, "")]
DOWN = [("test", False, "refused")]

SUBNET_MAP = {1: {"name": "LAN", "cidr": "10.0.0.0/24"}, 2: {"name": "GUEST", "cidr": "10.0.2.0/24"}}
SUBNET6_MAP = {
    601: {"name": "LAN6", "cidr": "2001:db8:601::/64", "paired_subnet4_id": 1},
    602: {"name": "FREE6", "cidr": "2001:db8:602::/64", "paired_subnet4_id": None},
    603: {"name": "HUGE6", "cidr": "2001:db8:603::/64", "paired_subnet4_id": 1},
}
#: kea-dhcp6's pools as `kea_store.pool6_subnets` gives them: 601 has 20 addresses and 256 prefixes, 602 has 20 addresses, 603 has a /64 (not finite)
POOLS = {
    601: {
        "id": 601,
        "pools": ["2001:db8:601::10 - 2001:db8:601::23"],
        "pd-pools": [{"prefix": "2001:db8:6a::", "prefix-len": 48, "delegated-len": 56}],
    },
    602: {"id": 602, "pools": ["2001:db8:602::10 - 2001:db8:602::23"], "pd-pools": []},
    603: {"id": 603, "pools": ["2001:db8:603::/64"], "pd-pools": []},
}
SERVER = {"id": 1, "name": "kea-a"}


def _na(sid, n, duid=None, hostname=""):
    return {
        "subnet_id": sid,
        "lease_type": 0,
        "address": f"2001:db8:{sid}::{0x10 + n:x}",
        "prefix_len": 128,
        "duid_hex": duid if duid is not None else f"00010001AABB{sid:04X}{n:04X}",
        "hostname": hostname,
    }


def _pd(sid, n, duid=None):
    return {
        "subnet_id": sid,
        "lease_type": 2,
        "address": f"2001:db8:6a:{n * 256:x}::",
        "prefix_len": 56,
        "duid_hex": duid if duid is not None else f"00030001CCDD{sid:04X}{n:04X}",
        "hostname": "",
    }


def _types(sent):
    return [t for t, _kw in sent]


def _wipe_state():
    with jen_db() as jdb, jdb.cursor() as cur:
        cur.execute(
            "DELETE FROM settings WHERE setting_key LIKE 'alert_state:%:v6:%' OR setting_key LIKE 'alert_state:%:%:dhcp6'"
        )
        cur.execute("DELETE FROM settings WHERE setting_key LIKE 'alert_state:kea_down:%'")
        cur.execute("DELETE FROM settings WHERE setting_key LIKE 'alert_state:utilization_high:%'")
        cur.execute("DELETE FROM settings WHERE setting_key LIKE 'alert_state:pool_exhaustion:%'")
        jdb.commit()
    _invalidate_settings_cache()
    alerts._unsaved_states.clear()


@pytest.fixture
def world(db, monkeypatch):
    """IPv6 on, two IPv4 subnets and three IPv6 ones (601 paired to 1, 602 unpaired, 603 paired with a /64 pool), a recorded alert sender that delivers,
    threshold 80 %, exhaustion at 5 free, no alert state."""
    set_global_setting("ipv6_enabled", "true")
    set_global_setting("alert_threshold_pct", "80")
    set_global_setting("pool_exhaustion_free", "5")
    _invalidate_settings_cache()
    monkeypatch.setattr(extensions, "SUBNET_MAP", SUBNET_MAP)
    monkeypatch.setattr(extensions, "SUBNET6_MAP", SUBNET6_MAP)
    sent = []
    monkeypatch.setattr(alerts, "send_alert", lambda t, *a, **kw: sent.append((t, kw)) or OK)
    _wipe_state()
    yield sent
    _wipe_state()
    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()


# ── A1. kea-dhcp6 down and up ────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestKeaDhcp6DownAndUp:
    DOWN_PROBE = {"configured": True, "up": False, "version": None, "text": "no answer from 10.0.0.5", "at": 0}
    UP_PROBE = {"configured": True, "up": True, "version": "3.0.5", "text": "", "at": 0}

    def test_down_is_sent_once_and_up_after_it(self, world):
        assert alerts.check_kea6_status_alert(SERVER, self.DOWN_PROBE) == "sent"
        assert alerts.check_kea6_status_alert(SERVER, self.DOWN_PROBE) == "quiet", "still down: nothing again"
        assert alerts.check_kea6_status_alert(SERVER, self.DOWN_PROBE) == "quiet"
        assert _types(world) == ["kea_down"]
        assert alerts.check_kea6_status_alert(SERVER, self.UP_PROBE) == "recovered"
        assert alerts.check_kea6_status_alert(SERVER, self.UP_PROBE) == "quiet"
        assert _types(world) == ["kea_down", "kea_up"]

    def test_the_sentences_are_exactly_these(self, world):
        alerts.check_kea6_status_alert(SERVER, self.DOWN_PROBE)
        alerts.check_kea6_status_alert(SERVER, self.UP_PROBE)
        down, up = world[0][1], world[1][1]
        # (Q279, CN-R10) Kea's text is in the log, not in what a channel receives
        assert down["body"] == "kea-dhcp6 on kea-a is not answering."
        assert up["body"] == "kea-dhcp6 on kea-a is answering again."
        assert down["server_name"] == up["server_name"] == "kea-dhcp6 on kea-a"
        assert "subnet_id" not in down and "scoped" not in down, "about a server: it goes where kea-dhcp4's goes"

    def test_the_text_in_the_log_is_at_most_two_hundred_characters(self, world, caplog):
        # (Q279, CN-R10) the channel's text no longer carries Kea's words; the log line is where the 200-character limit shows now
        with caplog.at_level("WARNING"):
            alerts.check_kea6_status_alert(SERVER, {**self.DOWN_PROBE, "text": "x" * 300})
        assert world[0][1]["body"] == "kea-dhcp6 on kea-a is not answering."
        assert "x" * 200 in caplog.text and "x" * 201 not in caplog.text

    def test_its_state_is_its_own_and_kea_dhcp4s_is_untouched(self, world):
        alerts.check_kea6_status_alert(SERVER, self.DOWN_PROBE)
        assert alerts.alert_state("kea_down", "1:dhcp6") is True
        assert alerts.alert_state("kea_down", 1) is False, "the kea-dhcp4 state of the same server is another row"

    def test_the_name_is_escaped_for_the_html_channels_and_the_probes_text_is_not_sent(self, world):
        # (Q279, CN-R10) Kea's text left the body (it is in the log); what an HTML channel receives is the server's name, escaped
        alerts.check_kea6_status_alert({"id": 1, "name": "<b>&boom"}, {**self.DOWN_PROBE, "text": "<i>&kea"})
        assert world[0][1]["body"] == "kea-dhcp6 on &lt;b&gt;&amp;boom is not answering."

    def test_a_server_with_no_kea_dhcp6_address_is_never_down(self, world):
        not_configured = {"configured": False, "up": None, "version": None, "text": "no address", "at": 0}
        assert alerts.check_kea6_status_alert(SERVER, not_configured) == "not-configured"
        assert world == [] and alerts.alert_state("kea_down", "1:dhcp6") is False

    def test_a_down_state_of_a_server_whose_address_was_removed_is_cleared_and_says_nothing(self, world):
        alerts.check_kea6_status_alert(SERVER, self.DOWN_PROBE)
        assert alerts.alert_state("kea_down", "1:dhcp6") is True
        not_configured = {"configured": False, "up": None, "version": None, "text": "no address", "at": 0}
        assert alerts.check_kea6_status_alert(SERVER, not_configured) == "not-configured"
        assert alerts.alert_state("kea_down", "1:dhcp6") is False
        assert _types(world) == ["kea_down"], "no kea_up: the daemon was not found, it did not come back"

    def test_with_ipv6_off_nothing_is_probed_and_nothing_is_written(self, world, monkeypatch):
        set_global_setting("ipv6_enabled", "false")
        _invalidate_settings_cache()
        # the gate itself is stated too: a pooled connection that still holds an older snapshot of the settings table can answer the old value in a long run
        monkeypatch.setattr(kea6, "is_ipv6_enabled", lambda: False)
        asked = []
        monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
        monkeypatch.setattr(kea6, "probe_kea6_health", lambda srv=None: asked.append(srv) or self.DOWN_PROBE)
        alerts.check_kea6_servers_in_the_loop()
        assert asked == [] and world == []
        with jen_db() as jdb, jdb.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM settings WHERE setting_key LIKE '%:dhcp6'")
            assert cur.fetchone()["n"] == 0

    def test_with_ipv6_on_every_server_is_probed(self, world, monkeypatch):
        servers = [SERVER, {"id": 2, "name": "kea-b"}]
        monkeypatch.setattr(extensions, "KEA_SERVERS", servers)
        monkeypatch.setattr(
            kea6,
            "probe_kea6_health",
            lambda srv=None: self.DOWN_PROBE if srv["id"] == 2 else self.UP_PROBE,
        )
        alerts.check_kea6_servers_in_the_loop()
        assert [(t, kw["server_name"]) for t, kw in world] == [("kea_down", "kea-dhcp6 on kea-b")]

    def test_a_fault_in_one_probe_does_not_stop_the_next_server(self, world, monkeypatch, caplog):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER, {"id": 2, "name": "kea-b"}])

        def probe(srv=None):
            if srv["id"] == 1:
                raise RuntimeError("boom")
            return self.DOWN_PROBE

        monkeypatch.setattr(kea6, "probe_kea6_health", probe)
        with caplog.at_level(logging.ERROR):
            alerts.check_kea6_servers_in_the_loop()
        assert [kw["server_name"] for _t, kw in world] == ["kea-dhcp6 on kea-b"]
        assert "kea-dhcp6 check error" in caplog.text


# ── the family in the text: `body` ─────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheBodyStandsInForTheDefaultTemplateOnly:
    def _through_send_alert(self, monkeypatch, template, sent):
        monkeypatch.setattr(alerts, "get_alert_template", lambda alert_type: template)
        monkeypatch.setattr(alerts, "get_active_channels", lambda: [{"channel_type": "slack", "subnet_scope": None}])
        monkeypatch.setattr(alerts, "channel_handles_alert", lambda channel, alert_type: True)
        monkeypatch.setattr(alerts, "get_channel_config", lambda channel: {})
        monkeypatch.setattr(alerts, "_send_slack_channel", lambda message, config: sent.append(message) or True)
        monkeypatch.setattr(alerts, "__emit_event", lambda *a, **k: None)

    def test_the_default_template_gives_its_title_and_the_body(self, monkeypatch):
        sent = []
        self._through_send_alert(monkeypatch, alerts.DEFAULT_TEMPLATES["kea_down"], sent)
        alerts.send_alert("kea_down", log_result=False, server_name="kea-dhcp6 on kea-a", body="the body")
        assert sent == ["🚨 <b>Kea Alert</b>\nthe body"]

    def test_a_template_the_operator_wrote_is_still_the_one_rendered(self, monkeypatch):
        sent = []
        self._through_send_alert(monkeypatch, "DOWN: {server_name}", sent)
        alerts.send_alert("kea_down", log_result=False, server_name="kea-dhcp6 on kea-a", body="the body")
        assert sent == ["DOWN: kea-dhcp6 on kea-a"]

    def test_no_body_is_the_message_it_always_was(self, monkeypatch):
        sent = []
        self._through_send_alert(monkeypatch, alerts.DEFAULT_TEMPLATES["kea_down"], sent)
        alerts.send_alert("kea_down", log_result=False, server_name="kea-a")
        assert sent == ["🚨 <b>Kea Alert</b>\nkea-a is <b>DOWN</b>!"]


# ── A2. the use of an IPv6 pool ─────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestPoolUseOfAnIpv6Subnet:
    def test_addresses_over_the_threshold_alert_with_the_family_named(self, world):
        leases = [_na(601, n) for n in range(17)]  # 17 of 20: 85 %, 3 free
        alerts.check_pool_alerts6(leases, POOLS)
        assert sorted(_types(world)) == ["pool_exhaustion", "utilization_high"]
        high = next(kw for t, kw in world if t == "utilization_high")
        assert (
            high["body"]
            == "Subnet <b>LAN6</b> (2001:db8:601::/64)\nIPv6 address pool usage: <b>85%</b> (17/20 addresses)"
        )
        assert high["subnet"] == "LAN6 (IPv6 address pool)" and (high["pct"], high["used"], high["total"]) == (
            85,
            17,
            20,
        )
        gone = next(kw for t, kw in world if t == "pool_exhaustion")
        assert (
            gone["body"]
            == "Subnet <b>LAN6</b> (2001:db8:601::/64)\nIPv6 address pool: only <b>3</b> addresses remaining!"
        )
        assert alerts.alert_state("utilization_high", "v6:601:na") is True
        assert alerts.alert_state("utilization_high", "v6:601:pd") is False, "the prefixes are judged apart"

    def test_prefixes_over_the_threshold_alert_apart_from_the_addresses(self, world):
        leases = [_pd(601, n) for n in range(1, 211)]  # 210 of 256: 82 %, 46 free
        alerts.check_pool_alerts6(leases, POOLS)
        assert _types(world) == ["utilization_high"]
        assert world[0][1]["body"] == (
            "Subnet <b>LAN6</b> (2001:db8:601::/64)\nIPv6 prefix pool usage: <b>82%</b> (210/256 prefixes)"
        )
        assert alerts.alert_state("utilization_high", "v6:601:pd") is True
        assert alerts.alert_state("utilization_high", "v6:601:na") is False

    def test_a_repeated_pass_sends_nothing_more(self, world):
        leases = [_na(601, n) for n in range(17)]
        for _ in range(4):
            alerts.check_pool_alerts6(leases, POOLS)
        assert sorted(_types(world)) == ["pool_exhaustion", "utilization_high"]

    def test_it_recovers_with_the_ipv4_hysteresis_and_re_arms(self, world):
        alerts.check_pool_alerts6([_na(602, n) for n in range(17)], POOLS)  # 3 free <= 5
        assert _types(world).count("pool_exhaustion") == 1
        alerts.check_pool_alerts6(
            [_na(602, n) for n in range(14)], POOLS
        )  # 6 free: inside the margin, below 5 + max(2, 1) = 7
        assert "pool_exhaustion_ok" not in _types(world), "no flapping around the line"
        alerts.check_pool_alerts6([_na(602, n) for n in range(13)], POOLS)  # 7 free
        assert _types(world).count("pool_exhaustion_ok") == 1
        ok = next(kw for t, kw in world if t == "pool_exhaustion_ok")
        assert (
            ok["body"] == "Subnet <b>FREE6</b> (2001:db8:602::/64)\nIPv6 address pool: <b>7</b> addresses free again."
        )
        alerts.check_pool_alerts6([_na(602, n) for n in range(17)], POOLS)
        assert _types(world).count("pool_exhaustion") == 2, "armed again"

    def test_the_utilization_recovery_names_the_pool(self, world):
        alerts.check_pool_alerts6([_na(602, n) for n in range(17)], POOLS)
        alerts.check_pool_alerts6([], POOLS)
        ok = next(kw for t, kw in world if t == "utilization_ok")
        assert (
            ok["body"]
            == "Subnet <b>FREE6</b> (2001:db8:602::/64)\nIPv6 address pool usage back to <b>0%</b> (0/20 addresses)"
        )

    def test_the_ipv4_settings_are_the_ones_used(self, world):
        set_global_setting("alert_threshold_pct", "50")
        _invalidate_settings_cache()
        alerts.check_pool_alerts6([_na(602, n) for n in range(10)], POOLS)  # 50 %
        assert _types(world) == ["utilization_high"]

    def test_a_lease_outside_every_pool_consumes_nothing(self, world):
        outside = {**_na(601, 0), "address": "2001:db8:601::ffff"}
        alerts.check_pool_alerts6([outside] * 30, POOLS)
        assert world == []

    def test_a_subnet_with_a_pool_that_is_not_finite_has_no_condition(self, world):
        alerts.check_pool_alerts6([_na(603, n) for n in range(40)], POOLS)
        assert world == []
        assert alerts.alert_state("utilization_high", "v6:603:na") is False

    def test_a_subnet_that_is_not_in_jens_map_is_not_judged(self, world):
        subnets = {**POOLS, 999: {"id": 999, "pools": ["2001:db8:999::10 - 2001:db8:999::23"], "pd-pools": []}}
        alerts.check_pool_alerts6([_na(999, n) for n in range(19)], subnets)
        assert world == []

    def test_a_pool_that_is_no_longer_in_kea_dhcp6s_configuration_ends_its_condition(self, world):
        alerts.check_pool_alerts6([_na(602, n) for n in range(17)], POOLS)
        world.clear()
        without = {sid: pools for sid, pools in POOLS.items() if sid != 602}
        alerts.check_pool_alerts6([], without)
        assert sorted(_types(world)) == ["pool_exhaustion_ok", "utilization_ok"]
        assert "no longer measured" in world[0][1]["body"] and world[0][1]["subnet"].startswith("FREE6")
        assert alerts.alert_state("utilization_high", "v6:602:na") is False
        assert alerts.alert_state("pool_exhaustion", "v6:602:na") is False
        world.clear()
        alerts.check_pool_alerts6([], without)
        assert world == [], "said once"

    def test_a_subnet_that_left_jens_map_keeps_no_state_and_sends_nothing(self, world, monkeypatch):
        alerts.check_pool_alerts6([_na(602, n) for n in range(17)], POOLS)
        world.clear()
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: v for k, v in SUBNET6_MAP.items() if k != 602})
        alerts.check_pool_alerts6([], POOLS)
        assert world == []
        assert alerts.alert_state("utilization_high", "v6:602:na") is False

    def test_the_ipv4_pass_does_not_clear_an_ipv6_condition(self, db, world):
        """The IPv4 orphan cleanup judged every key against `SUBNET_MAP`; an IPv6 key is none of them and was deleted on the next IPv4 pass."""
        alerts.check_pool_alerts6([_na(602, n) for n in range(17)], POOLS)
        assert alerts.alert_state("utilization_high", "v6:602:na") is True
        with db.cursor() as cur:
            alerts.check_utilization_alerts(cur, {"subnet4": []})
        _invalidate_settings_cache()
        assert alerts.alert_state("utilization_high", "v6:602:na") is True
        assert alerts.alert_state("pool_exhaustion", "v6:602:na") is True

    def test_the_ipv6_pass_does_not_clear_an_ipv4_condition(self, world):
        alerts.notify_condition("utilization_high", 1, True, kwargs={"subnet": "LAN"}, ok_type="utilization_ok")
        alerts.check_pool_alerts6([], POOLS)
        assert alerts.alert_state("utilization_high", 1) is True


class TestARefusedReadChangesNothing:
    @pytest.fixture
    def refusing(self, monkeypatch):
        def install(*, leases=None, pools=None):
            def page(query, *, scope):
                if leases is not None:
                    raise StoreUnavailable(leases)
                return LeasePage([_na(601, n) for n in range(17)], 17, 0)

            def subnets(*, fresh=False):
                if pools is not None:
                    raise StoreUnavailable(pools)
                return POOLS

            monkeypatch.setattr(kea_store, "lease6_page", page)
            monkeypatch.setattr(kea_store, "pool6_subnets", subnets)

        return install

    def test_a_condition_that_holds_is_neither_raised_nor_cleared_by_an_unread_use(self, world, refusing, caplog):
        refusing()
        seen = alerts.new_lease6_state()
        alerts.check_ipv6_conditions(seen)
        assert alerts.alert_state("utilization_high", "v6:601:na") is True
        world.clear()
        refusing(leases="kea-dhcp6 did not answer.")
        with caplog.at_level(logging.WARNING):
            alerts.check_ipv6_conditions(seen)
        assert world == [] and alerts.alert_state("utilization_high", "v6:601:na") is True, (
            "an unread use clears nothing"
        )
        assert "kea-dhcp6 did not answer." in caplog.text

    def test_an_unread_use_raises_nothing(self, world, refusing):
        refusing(leases="kea-dhcp6 did not answer.")
        alerts.check_ipv6_conditions(alerts.new_lease6_state())
        assert world == [] and alerts.alert_state("utilization_high", "v6:601:na") is False

    def test_unreadable_pools_judge_nothing_and_say_so_once(self, world, refusing, caplog):
        refusing(pools="kea-dhcp6 did not show its configuration.")
        seen = alerts.new_lease6_state()
        with caplog.at_level(logging.WARNING):
            for _ in range(3):
                alerts.check_ipv6_conditions(seen)
        assert world == []
        assert caplog.text.count("kea-dhcp6 did not show its configuration.") == 1, (
            "a pass is half a minute: one line, not one per pass"
        )

    def test_the_line_is_written_again_when_the_sentence_changes(self, world, refusing, caplog):
        seen = alerts.new_lease6_state()
        with caplog.at_level(logging.WARNING):
            refusing(leases="first")
            alerts.check_ipv6_conditions(seen)
            refusing(leases="second")
            alerts.check_ipv6_conditions(seen)
        assert "first" in caplog.text and "second" in caplog.text


# ── A3. which channels ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestWhichChannelsHearAnIpv6Subnet:
    @pytest.fixture
    def channels(self, monkeypatch):
        """Three channels: telegram for IPv4 subnet 1 only, ntfy for IPv4 subnet 2 only, slack for every subnet. The senders record who was told."""
        told = []
        rows = [
            {"channel_type": "telegram", "subnet_scope": "[1]"},
            {"channel_type": "ntfy", "subnet_scope": "[2]"},
            {"channel_type": "slack", "subnet_scope": None},
        ]
        monkeypatch.setattr(alerts, "get_alert_template", lambda alert_type: alerts.DEFAULT_TEMPLATES[alert_type])
        monkeypatch.setattr(alerts, "get_active_channels", lambda: rows)
        monkeypatch.setattr(alerts, "channel_handles_alert", lambda channel, alert_type: True)
        monkeypatch.setattr(alerts, "get_channel_config", lambda channel: {})
        for kind in ("telegram", "ntfy", "slack"):
            monkeypatch.setattr(
                alerts, f"_send_{kind}_channel", lambda message, config, kind=kind, *a: told.append(kind) or True
            )
        monkeypatch.setattr(alerts, "__emit_event", lambda *a, **k: None)
        return told

    def _real_alerts(self, world, monkeypatch):
        """The tests above replace `send_alert`; these use the real one."""
        monkeypatch.setattr(alerts, "send_alert", _REAL_SEND_ALERT)

    def test_a_paired_subnets_pool_alert_reaches_the_channel_scoped_to_its_pair_and_the_unscoped_one(
        self, world, channels, monkeypatch
    ):
        self._real_alerts(world, monkeypatch)
        alerts.check_pool_alerts6([_na(601, n) for n in range(17)], POOLS)
        assert sorted(set(channels)) == ["slack", "telegram"], "the channel for IPv4 subnet 2 is not told"

    def test_an_unpaired_subnets_pool_alert_reaches_only_a_channel_with_no_scope(self, world, channels, monkeypatch):
        self._real_alerts(world, monkeypatch)
        alerts.check_pool_alerts6([_na(602, n) for n in range(17)], POOLS)
        assert set(channels) == {"slack"}, "never a scoped channel, and never as if the IPv6 id were an IPv4 one"

    def test_the_ipv6_subnets_own_id_is_never_taken_for_an_ipv4_one(self, world, channels, monkeypatch):
        """Subnet 602 and a channel scoped to IPv4 subnet 602 are not related. (It is the same id in two numbering spaces.)"""
        self._real_alerts(world, monkeypatch)
        monkeypatch.setattr(
            alerts, "get_active_channels", lambda: [{"channel_type": "telegram", "subnet_scope": "[602]"}]
        )
        alerts.check_pool_alerts6([_na(602, n) for n in range(17)], POOLS)
        assert channels == []

    def test_the_recovery_goes_where_the_warning_went(self, world, channels, monkeypatch):
        self._real_alerts(world, monkeypatch)
        alerts.check_pool_alerts6([_na(601, n) for n in range(17)], POOLS)
        channels.clear()
        alerts.check_pool_alerts6([], POOLS)
        assert sorted(set(channels)) == ["slack", "telegram"]

    def test_a_new_lease_follows_the_same_rule(self, world, channels, monkeypatch):
        self._real_alerts(world, monkeypatch)
        seen = alerts.new_lease6_state()
        alerts.check_new_lease6([], seen)
        alerts.check_new_lease6([_na(601, 1)], seen)
        assert sorted(set(channels)) == ["slack", "telegram"]
        channels.clear()
        alerts.check_new_lease6([_na(601, 1), _na(602, 2)], seen)
        assert set(channels) == {"slack"}

    def test_kea_dhcp6_down_goes_everywhere_kea_dhcp4_down_goes(self, world, channels, monkeypatch):
        self._real_alerts(world, monkeypatch)
        alerts.check_kea6_status_alert(SERVER, TestKeaDhcp6DownAndUp.DOWN_PROBE)
        assert sorted(set(channels)) == ["ntfy", "slack", "telegram"]


_REAL_SEND_ALERT = alerts.send_alert


# ── A4. a new IPv6 lease ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestANewIpv6Lease:
    def test_the_first_pass_learns_and_sends_nothing(self, world):
        seen = alerts.new_lease6_state()
        assert alerts.check_new_lease6([_na(601, 1), _na(601, 2)], seen) == []
        assert world == [] and len(seen["duids"]) == 2

    def test_a_duid_not_seen_before_is_announced_once(self, world):
        seen = alerts.new_lease6_state()
        alerts.check_new_lease6([_na(601, 1)], seen)
        lease = _na(601, 2, hostname="laptop")
        alerts.check_new_lease6([_na(601, 1), lease], seen)
        assert _types(world) == ["new_lease"]
        kw = world[0][1]
        assert (
            kw["body"] == f"IPv6 address: {lease['address']}\nDUID: {lease['duid_hex']}\nHostname: laptop\nSubnet: LAN6"
        )
        assert (kw["ip"], kw["mac"], kw["hostname"], kw["subnet"]) == (
            lease["address"],
            lease["duid_hex"],
            "laptop",
            "LAN6",
        )
        alerts.check_new_lease6([_na(601, 1), lease], seen)
        assert _types(world) == ["new_lease"], "its renewal is not new"

    def test_a_delegated_prefix_is_named_with_its_length(self, world):
        seen = alerts.new_lease6_state()
        alerts.check_new_lease6([], seen)
        alerts.check_new_lease6([_pd(601, 3)], seen)
        assert "IPv6 prefix: 2001:db8:6a:300::/56\nDUID: " in world[0][1]["body"]
        assert world[0][1]["hostname"] == "(none)"

    def test_one_client_with_an_address_and_a_prefix_is_one_alert(self, world):
        seen = alerts.new_lease6_state()
        alerts.check_new_lease6([], seen)
        both = [_na(601, 1, duid="00010001AAAAAAAA"), _pd(601, 1, duid="00010001AAAAAAAA")]
        assert alerts.check_new_lease6(both, seen) == ["00010001AAAAAAAA"]
        assert _types(world) == ["new_lease"]

    def test_a_lease_with_no_duid_is_not_announced(self, world):
        seen = alerts.new_lease6_state()
        alerts.check_new_lease6([], seen)
        alerts.check_new_lease6([_na(601, 1, duid="")], seen)
        assert world == []

    def test_a_hostname_is_escaped_for_the_html_channels(self, world):
        seen = alerts.new_lease6_state()
        alerts.check_new_lease6([], seen)
        alerts.check_new_lease6([_na(601, 1, hostname="AT&T <x>")], seen)
        assert "Hostname: AT&amp;T &lt;x&gt;" in world[0][1]["body"]

    def test_a_refused_read_learns_nothing_so_the_first_good_read_is_the_silent_one(self, world, monkeypatch):
        seen = alerts.new_lease6_state()
        monkeypatch.setattr(kea_store, "pool6_subnets", lambda *, fresh=False: POOLS)

        def refused(query, *, scope):
            raise StoreUnavailable("kea-dhcp6 did not answer.")

        monkeypatch.setattr(kea_store, "lease6_page", refused)
        alerts.check_ipv6_conditions(seen)
        assert seen["seeded"] is False and seen["duids"] == set() and world == []
        monkeypatch.setattr(kea_store, "lease6_page", lambda query, *, scope: LeasePage([_na(601, 1)], 1, 0))
        alerts.check_ipv6_conditions(seen)
        assert world == [] and seen["seeded"] is True, "the lease that came in during the outage is the seed"
        monkeypatch.setattr(
            kea_store, "lease6_page", lambda query, *, scope: LeasePage([_na(601, 1), _na(601, 2)], 2, 0)
        )
        alerts.check_ipv6_conditions(seen)
        assert _types(world) == ["new_lease"]

    def test_the_lease_read_is_shared_with_the_pool_use(self, world, monkeypatch):
        reads = []
        monkeypatch.setattr(kea_store, "pool6_subnets", lambda *, fresh=False: POOLS)
        monkeypatch.setattr(
            kea_store, "lease6_page", lambda query, *, scope: reads.append(scope) or LeasePage([_na(601, 1)], 1, 0)
        )
        alerts.check_ipv6_conditions(alerts.new_lease6_state())
        assert len(reads) == 1


# ── the loop ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class _Stop(BaseException):
    """Ends the alert loop from inside its own sleep (a BaseException passes the loop's `except Exception`)."""


@pytest.fixture
def loop(db, monkeypatch):
    """The REAL `alerts.check_alerts` loop for one full pass of its heavy block: the seventh sleep ends it (six belong to the first outer cycle). Only what is
    not under test is replaced: the Kea servers' IPv4 answers, the IPv4 device inventory, the snapshot pass, the summary and the slow conditions."""
    calls = {"snapshot": 0, "utilization": 0}
    monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
    monkeypatch.setitem(alerts.__dict__, "__kea_is_up", lambda **k: True)
    monkeypatch.setitem(alerts.__dict__, "__kea_command", lambda *a, **k: {"result": 0, "arguments": {"Dhcp4": {}}})
    monkeypatch.setitem(alerts.__dict__, "__get_active_kea_server", lambda: None)
    monkeypatch.setitem(alerts.__dict__, "__check_config_drift", list)
    monkeypatch.setattr(alerts, "update_device_inventory", lambda leases: {})
    monkeypatch.setattr(alerts, "run_snapshot_pass", lambda: calls.update(snapshot=calls["snapshot"] + 1))
    monkeypatch.setattr(alerts, "send_daily_summary", lambda: None)
    monkeypatch.setattr(alerts, "run_slow_conditions", lambda now=None: None)
    real_utilization = alerts.check_utilization_alerts
    monkeypatch.setattr(
        alerts,
        "check_utilization_alerts",
        lambda cur, cfg: calls.update(utilization=calls["utilization"] + 1) or real_utilization(cur, cfg),
    )
    slept = {"n": 0, "stop": 7}

    def fake_sleep(seconds):
        slept["n"] += 1
        if slept["n"] >= slept["stop"]:
            raise _Stop

    monkeypatch.setattr(_time, "sleep", fake_sleep)

    def run(cycles=1):
        slept["stop"] = 6 * cycles + 1
        with pytest.raises(_Stop):
            alerts.check_alerts()

    run.calls = calls
    return run


class TestInTheRealLoop:
    def test_kea_dhcp6_is_probed_beside_kea_dhcp4_and_its_state_survives_the_orphan_cleanup(
        self, world, loop, monkeypatch
    ):
        monkeypatch.setattr(
            kea6,
            "probe_kea6_health",
            lambda srv=None: {"configured": True, "up": False, "version": None, "text": "no answer", "at": 0},
        )
        monkeypatch.setattr(kea_store, "pool6_subnets", lambda *, fresh=False: {})
        monkeypatch.setattr(kea_store, "lease6_page", lambda query, *, scope: LeasePage([], 0, 0))
        alerts._save_state("kea_down", "99:dhcp6", {"a": True, "n": True, "t": None, "c": 0, "d": None, "r": False})
        loop()
        assert [t for t in _types(world) if t == "kea_down"] == ["kea_down"]
        assert alerts.alert_state("kea_down", "1:dhcp6") is True, "the key of a listed server is not an orphan"
        assert alerts.alert_state("kea_down", "99:dhcp6") is False, "the state of a server that was removed is"

    def test_a_down_state_survives_two_cycles_and_is_told_once(self, world, loop, monkeypatch):
        """Two whole cycles of the real loop (twelve probes, two orphan cleanups) with kea-dhcp6 down all the time: one `kea_down`, the state still there."""
        monkeypatch.setattr(
            kea6,
            "probe_kea6_health",
            lambda srv=None: {"configured": True, "up": False, "version": None, "text": "no answer", "at": 0},
        )
        monkeypatch.setattr(kea_store, "pool6_subnets", lambda *, fresh=False: {})
        monkeypatch.setattr(kea_store, "lease6_page", lambda query, *, scope: LeasePage([], 0, 0))
        loop(cycles=2)
        assert _types(world).count("kea_down") == 1
        assert alerts.alert_state("kea_down", "1:dhcp6") is True
        _invalidate_settings_cache()
        with jen_db() as jdb, jdb.cursor() as cur:
            cur.execute("SELECT setting_key FROM settings WHERE setting_key = 'alert_state:kea_down:1:dhcp6'")
            assert cur.fetchone() is not None, "the stored key is the IPv4 key with :dhcp6 appended"

    def test_the_ipv6_conditions_run_once_a_cycle_in_the_heavy_block(self, world, loop, monkeypatch):
        monkeypatch.setattr(
            kea6, "probe_kea6_health", lambda srv=None: {"configured": False, "up": None, "text": "", "at": 0}
        )
        ran = []
        monkeypatch.setattr(alerts, "check_ipv6_conditions", lambda seen: ran.append(seen))
        loop()
        assert len(ran) == 1 and set(ran[0]) == {"duids", "seeded", "warned"}

    def test_a_fault_in_the_ipv6_conditions_never_ends_the_ipv4_cycle(self, world, loop, monkeypatch, caplog):
        monkeypatch.setattr(
            kea6, "probe_kea6_health", lambda srv=None: {"configured": False, "up": None, "text": "", "at": 0}
        )

        def boom(seen):
            raise RuntimeError("boom")

        monkeypatch.setattr(alerts, "check_ipv6_conditions", boom)
        with caplog.at_level(logging.ERROR):
            loop()
        assert "IPv6 alert check error: boom" in caplog.text
        assert loop.calls["utilization"] == 1 and loop.calls["snapshot"] == 1, "the cycle went on to the snapshot"

    def test_with_ipv6_off_nothing_of_it_runs(self, world, loop, monkeypatch):
        set_global_setting("ipv6_enabled", "false")
        _invalidate_settings_cache()
        monkeypatch.setattr(kea6, "is_ipv6_enabled", lambda: False)  # as above
        monkeypatch.setattr(kea6, "probe_kea6_health", lambda srv=None: pytest.fail("kea-dhcp6 was probed"))
        monkeypatch.setattr(alerts, "check_ipv6_conditions", lambda seen: pytest.fail("the IPv6 conditions ran"))
        loop()
        assert loop.calls["utilization"] == 1
        assert world == []


# ── A5. the snapshot ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _history():
    with jen_db() as jdb, jdb.cursor() as cur:
        cur.execute(
            "SELECT subnet_id, active_na, active_pd, reserved_na, pool_na, pool_pd, used_na, used_pd FROM lease6_history ORDER BY subnet_id, id"
        )
        return cur.fetchall()


@pytest.fixture
def snapshot_world(db, monkeypatch):
    set_global_setting("ipv6_enabled", "true")
    _invalidate_settings_cache()
    monkeypatch.setattr(
        extensions, "SUBNET6_MAP", {601: SUBNET6_MAP[601], 602: SUBNET6_MAP[602], 603: SUBNET6_MAP[603]}
    )
    monkeypatch.setattr(
        kea6,
        "count_lease6_by_subnet",
        lambda subnet_ids=None: {s: {"IA_NA": 3, "IA_TA": 0, "IA_PD": 2} for s in (601, 602, 603)},
    )
    monkeypatch.setattr(
        kea6,
        "count_reservations6_by_subnet",
        lambda subnet_ids=None: {s: {"IA_NA": 1, "IA_PD": 0} for s in (601, 602, 603)},
    )
    with jen_db() as jdb, jdb.cursor() as cur:
        cur.execute("DELETE FROM lease6_history")
        jdb.commit()
    yield
    with jen_db() as jdb, jdb.cursor() as cur:
        cur.execute("DELETE FROM lease6_history")
        jdb.commit()
    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()


class TestTheSnapshotStoresThePools:
    def test_the_four_columns_are_the_finite_sizes_and_the_use_inside_them(self, snapshot_world, monkeypatch):
        use = {
            601: {"na": 20, "pd": 256, "na_used": 5, "pd_used": 7},
            602: {"na": 20, "pd": None, "na_used": 1, "pd_used": 0},
        }
        monkeypatch.setattr(kea_store, "pool6_use", lambda *, scope: use)
        alerts.take_lease6_snapshot()
        rows = {r["subnet_id"]: r for r in _history()}
        assert (rows[601]["pool_na"], rows[601]["pool_pd"], rows[601]["used_na"], rows[601]["used_pd"]) == (
            20,
            256,
            5,
            7,
        )
        assert (rows[602]["pool_na"], rows[602]["pool_pd"], rows[602]["used_na"], rows[602]["used_pd"]) == (
            20,
            None,
            1,
            None,
        ), "a kind with no finite pool is NULL in both columns, not a use of 0 over nothing"
        assert (rows[603]["pool_na"], rows[603]["pool_pd"], rows[603]["used_na"], rows[603]["used_pd"]) == (None,) * 4
        assert rows[603]["active_na"] == 3, "and its counts are still there"

    def test_a_refused_read_leaves_the_four_null_and_still_writes_the_row_with_the_counts(
        self, snapshot_world, monkeypatch, caplog
    ):
        def refused(*, scope):
            raise StoreUnavailable("kea-dhcp6 did not show its configuration.")

        monkeypatch.setattr(kea_store, "pool6_use", refused)
        with caplog.at_level(logging.WARNING):
            alerts.take_lease6_snapshot()
        rows = _history()
        assert len(rows) == 3
        assert all((r["pool_na"], r["pool_pd"], r["used_na"], r["used_pd"]) == (None,) * 4 for r in rows)
        assert all(r["active_na"] == 3 and r["reserved_na"] == 1 for r in rows)
        assert caplog.text.count("kea-dhcp6 did not show its configuration.") == 1

    def test_end_to_end_through_the_door_from_kea_dhcp6s_own_configuration(self, snapshot_world, monkeypatch):
        """Nothing of the snapshot's read is replaced but the lease page: the pools come from a stand-in kea-dhcp6's `config-get`, through the door."""
        from jen.services import kea
        from jen.services.kea_store import host6
        from tests._kea_hosts6_standin import Kea6WithHosts
        from tests.test_q277_engine import SERVER as DOOR_SERVER

        dhcp6 = {
            "subnet6": [
                {
                    "id": 601,
                    "subnet": "2001:db8:601::/64",
                    "pools": [{"pool": "2001:db8:601::10 - 2001:db8:601::23"}],
                    "pd-pools": [{"prefix": "2001:db8:6a::", "prefix-len": 48, "delegated-len": 56}],
                },
                {"id": 603, "subnet": "2001:db8:603::/64", "pools": [{"pool": "2001:db8:603::/64"}]},
            ]
        }
        monkeypatch.setattr(kea, "kea_command", Kea6WithHosts(dhcp6, None))
        monkeypatch.setattr(kea, "get_active_kea_server", lambda: DOOR_SERVER)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [DOOR_SERVER])
        monkeypatch.setattr(
            kea_store,
            "lease6_page",
            lambda query, *, scope: LeasePage([_na(601, 0), _na(601, 1), _pd(601, 1), _na(603, 0)], 4, 0),
        )
        host6.drop6()
        try:
            alerts.take_lease6_snapshot()
        finally:
            host6.drop6()
        rows = {r["subnet_id"]: r for r in _history()}
        assert (rows[601]["pool_na"], rows[601]["used_na"], rows[601]["pool_pd"], rows[601]["used_pd"]) == (
            20,
            2,
            256,
            1,
        )
        assert (rows[603]["pool_na"], rows[603]["used_na"]) == (None, None), "a /64 of addresses has no finite pool"
        assert (rows[602]["pool_na"], rows[602]["pool_pd"]) == (None, None), "a subnet kea-dhcp6 does not have"


class TestTheCommentAndTheTypes:
    def test_no_alert_type_was_added(self):
        # a plugin loaded by an earlier test of the run registers its own types; the count is of Jen's own
        assert len([t for t in alerts.ALERT_TYPE_LABELS if t not in alerts.PLUGIN_ALERT_TYPES]) == 23

    def test_the_old_sentence_about_ipv6_having_no_alerts_is_gone(self):
        import pathlib

        source = (pathlib.Path(alerts.__file__)).read_text(encoding="utf-8")
        assert "DELIBERATELY NOT" not in source and "There is deliberately no pool size column" not in source


class TestOneOutageIsOneRowPerChannelInTheAlertLog:
    """Through the real `send_alert` and the real `alert_log`: kea-dhcp6 down for many passes and then up is one `kea_down` and one `kea_up` row, and
    the words of each are the ones this Q decided."""

    def test_one_outage_is_one_down_row_and_one_up_row(self, db, monkeypatch):
        set_global_setting("ipv6_enabled", "true")
        _invalidate_settings_cache()
        _wipe_state()
        monkeypatch.setattr(
            alerts,
            "get_active_channels",
            lambda: [{"channel_type": "slack", "channel_name": "q278a", "subnet_scope": None}],
        )
        monkeypatch.setattr(alerts, "channel_handles_alert", lambda channel, alert_type: True)
        monkeypatch.setattr(alerts, "get_channel_config", lambda channel: {})
        monkeypatch.setattr(alerts, "get_alert_template", lambda alert_type: alerts.DEFAULT_TEMPLATES[alert_type])
        monkeypatch.setattr(alerts, "__emit_event", lambda *a, **k: None)
        told = []
        monkeypatch.setattr(alerts, "_send_slack_channel", lambda message, config: told.append(message) or True)
        with jen_db() as jdb, jdb.cursor() as cur:
            cur.execute("DELETE FROM alert_log WHERE alert_type IN ('kea_down', 'kea_up')")
            jdb.commit()
        try:
            for _ in range(8):
                alerts.check_kea6_status_alert(SERVER, TestKeaDhcp6DownAndUp.DOWN_PROBE)
            for _ in range(3):
                alerts.check_kea6_status_alert(SERVER, TestKeaDhcp6DownAndUp.UP_PROBE)
            with jen_db() as jdb, jdb.cursor() as cur:
                cur.execute(
                    "SELECT alert_type, message, status FROM alert_log WHERE alert_type IN ('kea_down', 'kea_up') ORDER BY id"
                )
                rows = cur.fetchall()
        finally:
            with jen_db() as jdb, jdb.cursor() as cur:
                cur.execute("DELETE FROM alert_log WHERE alert_type IN ('kea_down', 'kea_up')")
                jdb.commit()
            _wipe_state()
            set_global_setting("ipv6_enabled", "false")
            _invalidate_settings_cache()
        assert [(r["alert_type"], r["status"]) for r in rows] == [("kea_down", "ok"), ("kea_up", "ok")]
        assert "kea-dhcp6 on kea-a is not answering." in rows[0]["message"] and "10.0.0.5" not in rows[0]["message"]
        assert "kea-dhcp6 on kea-a is answering again." in rows[1]["message"]
        assert told == [rows[0]["message"], rows[1]["message"]]

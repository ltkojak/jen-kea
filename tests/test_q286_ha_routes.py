"""
tests/test_q286_ha_routes.py
────────────────────────────
Q286, lane D: the HA rows of the pass on 7.4.0-beta.4 on the Servers page and Health, over real local Kea stand-ins (`tests/test_q282_ha6_pure.py::FakeKea`)
and Jen's database. The rules themselves are `tests/test_q286_ha.py`.

JJ  With only the HA link cut the banner said "no server answers clients until Kea takes over" while the primary answered every client.
JK  Servers of more than one HA relationship, or a pair beside a server with other subnets: the page says they are read as one group and not supported.
KK  The banner over a pair whose only answering server is dead; a passive-backup pair with one of two backups dead; Health's kea-dhcp6 row with every
    kea-dhcp6 down; the dashboard's widget; the admin guide's sentence about the default timers.
"""

import pathlib

from jen.services import alerts, kea_ha
from jen.services import dashboard_catalog as dc
from tests.test_q282_ha6 import (  # noqa: F401  (the Q282 world of two servers)
    _on_and_probed,
    _pair,
    fake,
)
from tests.test_q282_ha6_pure import heartbeat, status_get
from tests.test_q284_ha import BANNER4, BANNER6, _rows, _standby_without_its_primary, _stop, gone

ROOT = pathlib.Path(__file__).resolve().parent.parent
IF_IT_FAILS = "If the active server fails right now, there is nothing to fail over to."
IF_IT_FAILS6 = "If the active kea-dhcp6 fails right now, there is nothing to fail over to."
HAS_FAILED = "no server answers clients until Kea takes over"
UNGROUPED = "Jen reads these servers as one group and writes every one of them"


def _cut_link(fake):  # noqa: F811
    """Reader D's `cutlink`: both servers up, neither hears the other. The primary answers alone; the standby, still `hot-standby`, answers nobody."""
    _pair(fake)
    for service in ("dhcp4", "dhcp6"):
        fake.script[("kea-a", service, "status-get")] = gone(scopes=["server1"], last_scopes=[])
        fake.script[("kea-b", service, "status-get")] = gone(scopes=[], last_scopes=[])
    _on_and_probed(fake)


class TestJJTheBannerAsksEveryMember:
    def test_jj_a_cut_ha_link_is_not_a_pair_that_answers_nobody(self, logged_in_client, fake):  # noqa: F811
        """JJ, real kea-dhcp4 and kea-dhcp6 3.0.5: the primary answered 3 of 3 new clients of both families under "no server answers clients"."""
        _cut_link(fake)
        page = logged_in_client.get("/servers").data.decode()
        assert BANNER4 in page and BANNER6 in page
        assert HAS_FAILED not in page
        assert IF_IT_FAILS in page and IF_IT_FAILS6 in page

    def test_jj_the_primary_already_partner_down(self, logged_in_client, fake):  # noqa: F811
        """+58 s: the primary has gone to `partner-down` and the standby still hears nothing."""
        _cut_link(fake)
        fake.script[("kea-a", "dhcp4", "ha-heartbeat")] = heartbeat("partner-down", "unavailable")
        page = logged_in_client.get("/servers").data.decode()
        assert HAS_FAILED not in page and IF_IT_FAILS in page

    def test_jj_control__the_old_question_said_it_has_failed(self):
        """The rule as beta 4 asked it: does ANY server answer nobody."""
        kinds = {kea_ha.ALONE, kea_ha.NOBODY}
        assert kea_ha.NOBODY in kinds and kea_ha.member_answers(True, "hot-standby", True, kea_ha.ALONE)

    def test_kk_a_standby_alone_still_says_it_has_failed(self, logged_in_client, fake):  # noqa: F811
        _standby_without_its_primary(fake)
        page = logged_in_client.get("/servers").data.decode()
        assert "The active server is not answering, and no server answers clients until Kea takes over." in page
        assert IF_IT_FAILS not in page

    def test_kk_a_passive_backup_pair_whose_primary_is_dead_says_nobody_answers(self, logged_in_client, fake):  # noqa: F811
        """KK (D8), real 3.0.5: 0 of 3 clients answered and both banners said "If the active server fails right now"."""
        _pair(fake, ("passive-backup", "backup"), ("passive-backup", "backup"))
        for service in ("dhcp4", "dhcp6"):
            fake.script[("kea-b", service, "status-get")] = status_get("backup", "passive-backup")
        _stop(fake, 0)
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data.decode()
        assert "No server that Jen can reach is answering clients." in page
        assert "No kea-dhcp6 that Jen can reach is answering clients." in page
        assert "If the active" not in page and HAS_FAILED not in page

    def test_kk_both_servers_dead(self, logged_in_client, fake):  # noqa: F811
        _pair(fake)
        _stop(fake, 0)
        _stop(fake, 1)
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data.decode()
        assert "No server that Jen can reach is answering clients." in page and IF_IT_FAILS not in page


def _with_backups(fake, down):  # noqa: F811
    """`kea-a` `passive-backup`, `kea-b` and `kea-c` `backup`; the server at `down` answers nothing."""
    fake._start(3, "kea-c")
    _pair(fake, ("passive-backup", "backup"), ("passive-backup", "backup"))
    fake.script[("kea-c", "dhcp4", "ha-heartbeat")] = heartbeat("backup", "passive-backup")
    fake.script[("kea-c", "dhcp6", "ha-heartbeat")] = heartbeat("backup", "passive-backup")
    for service in ("dhcp4", "dhcp6"):
        fake.script[("kea-a", service, "status-get")] = status_get("passive-backup", "backup")
        for name in ("kea-b", "kea-c"):
            fake.script[(name, service, "status-get")] = status_get("backup", "passive-backup")
    _stop(fake, down)
    _on_and_probed(fake)


class TestKKAPassiveBackupPairWithTwoBackups:
    def test_kk_one_backup_dead_draws_no_banner_and_no_health_warning(self, logged_in_client, fake):  # noqa: F811
        """KK (D7), real 3.0.5: both banners and both HA rows of Health said "no server is a working backup" with the second backup alive."""
        _with_backups(fake, 1)
        page = logged_in_client.get("/servers").data.decode()
        assert BANNER4 not in page and BANNER6 not in page
        rows = _rows()
        assert rows["kea_ha_state"].status == "ok" and rows["kea6_ha_state"].status == "ok", (
            rows["kea_ha_state"].detail,
            rows["kea6_ha_state"].detail,
        )
        assert rows["kea_pair"].status == "warn" and "kea-b does not answer" in rows["kea_pair"].detail


class TestKKHealthKeepsSayingKeaDhcp6WasAMember:
    def _was_a_member(self, fake):  # noqa: F811
        _pair(fake)
        _on_and_probed(fake)
        for s in fake.servers:
            alerts.check_ha_state_alert(s, "hot-standby", "dhcp6")

    def test_kk_with_every_kea_dhcp6_down_the_row_still_says_it_was_one(self, db, fake):  # noqa: F811
        """KK (D5): ten seconds after both were killed the row was skipped with "kea-dhcp6 is not an HA member"."""
        self._was_a_member(fake)
        for name in ("kea-a", "kea-b"):
            fake.script[(name, "dhcp6", "version-get")] = {"result": 1, "text": "dead", "transport": True}
        _on_and_probed(fake)
        row = _rows()["kea6_ha_state"]
        assert row.status == "warn"
        assert row.detail == (
            "no server names a kea-dhcp6 HA state now; kea-dhcp6 on kea-a, kea-dhcp6 on kea-b was an HA member"
        )

    def test_kk_control__a_server_that_never_was_is_still_skipped(self, db, fake):  # noqa: F811
        _pair(fake)
        for name in ("kea-a", "kea-b"):
            fake.script[(name, "dhcp6", "version-get")] = {"result": 1, "text": "dead", "transport": True}
        _on_and_probed(fake)
        row = _rows()["kea6_ha_state"]
        assert row.status == "skip" and row.detail == "kea-dhcp6 is not an HA member"

    def test_kk_keas_own_word_that_the_hook_is_gone_ends_it(self, db, fake):  # noqa: F811
        self._was_a_member(fake)
        for name in ("kea-a", "kea-b"):
            fake.script[(name, "dhcp6", "ha-heartbeat")] = {
                "result": 2,
                "text": "'ha-heartbeat' command not supported.",
            }
        _on_and_probed(fake)
        assert _rows()["kea6_ha_state"].status == "skip"


class TestKKTheWidgetIsNotGreenForALonePartnerDown:
    def test_kk_the_row_is_not_healthy_and_is_active(self, fake):  # noqa: F811
        """KK (D10): a server alone in `partner-down` was drawn green ("partner-down - active"), and both halves of a split pair."""
        rows = dc.ha_state_widget(
            [
                {"server": fake.servers[0], "up": True, "ha_state": "partner-down"},
                {"server": fake.servers[1], "up": True, "ha_state": "partner-down"},
            ]
        )
        assert [(r["is_active"], r["healthy"], r["partner_unreachable"]) for r in rows] == [(True, False, False)] * 2

    def test_kk_the_class_the_page_gives_it(self):
        src = (ROOT / "templates" / "dashboard.html").read_text(encoding="utf-8")
        body = src[src.index("function loadHaState()") : src.index("function loadDdnsErrors()")]
        assert "r.is_active ? (r.healthy ? 'ok' : 'warn') : (r.healthy ? 'muted' : 'bad')" in body


class TestJKServersOfMoreThanOneGroupAreNamed:
    def _config(self, fake, name, me, peers, subnet):  # noqa: F811
        fake.script[(name, "dhcp4", "config-get")] = {
            "result": 0,
            "arguments": {
                "Dhcp4": {
                    "subnet4": [{"id": 1, "subnet": subnet}],
                    "hooks-libraries": [
                        {
                            "library": "/x/libdhcp_ha.so",
                            "parameters": {
                                "high-availability": [
                                    {"this-server-name": me, "peers": [{"name": n, "url": u} for n, u in peers]}
                                ]
                            },
                        }
                    ],
                }
            },
        }

    def test_jk_two_pairs_are_said_to_be_read_as_one_group(self, logged_in_client, fake):  # noqa: F811
        _pair(fake)
        self._config(fake, "kea-a", "a", [("a", "http://1/"), ("b", "http://2/")], "10.0.0.0/24")
        self._config(fake, "kea-b", "c", [("c", "http://3/"), ("d", "http://4/")], "10.1.0.0/24")
        page = logged_in_client.get("/servers").data.decode()
        assert UNGROUPED in page

    def test_jk_control__one_pair_says_nothing(self, logged_in_client, fake):  # noqa: F811
        _pair(fake)
        for name, me in (("kea-a", "a"), ("kea-b", "b")):
            self._config(fake, name, me, [("a", "http://1/"), ("b", "http://2/")], "10.0.0.0/24")
        page = logged_in_client.get("/servers").data.decode()
        assert UNGROUPED not in page

    def test_jk_the_same_sentence_in_the_readme_and_the_admin_guide(self):
        guide = (ROOT / "docs" / "admin-guide.md").read_text(encoding="utf-8")
        assert UNGROUPED in guide
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        assert "is not supported" in readme and "Jen reads the servers it is given as one group" in readme


class TestKKTheDefaultTimersSentence:
    def test_kk_the_guide_says_what_was_measured(self):
        """D9: an 8 s restart of one server of a load-balancing pair sent the interim and its way back for both families at Kea's default timers."""
        guide = (ROOT / "docs" / "admin-guide.md").read_text(encoding="utf-8")
        assert "so in a hot-standby pair a partner that is only restarting sends nothing" in guide
        assert (
            "seconds, so a partner that is only restarting sends nothing from the server that stayed up." not in guide
        )

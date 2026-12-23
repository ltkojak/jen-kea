"""
tests/test_q283_servers_page_probe.py
─────────────────────────────────────
Q283 (R3) - the Servers page asks kea-dhcp6 for its HA status block only of a server that is up. A server whose kea-dhcp4 does not answer is not asked
anything on this view (a question to it waits ten seconds), kea-dhcp6 included.
"""

from jen.services import kea
from tests.test_q282_ha6 import _on_and_probed, _pair, fake  # noqa: F401  (the Q282 world of two servers)


class TestTheServersPageAsksNothingOfAServerThatIsDown:
    def test_kea_dhcp6_of_a_server_that_does_not_answer_is_not_asked_for_its_status(self, logged_in_client, fake):  # noqa: F811
        _pair(fake)
        _on_and_probed(fake)
        fake.script[("kea-b", "dhcp4", "version-get")] = {"result": 1, "text": "down"}
        fake.script[("kea-b", "dhcp6", "status-get")] = {"result": 0, "arguments": {}}
        kea._HEALTH_CACHE.clear()
        fake.calls.clear()
        logged_in_client.get("/servers")
        assert ("kea-b", "dhcp4", "version-get") in fake.calls, "the server was probed and read as down"
        assert [c for c in fake.calls if c[0] == "kea-b" and c[2] == "status-get"] == []
        assert ("kea-a", "dhcp6", "status-get") in fake.calls, "a server that is up is still asked"


class TestTheHaSentenceIsThePagesAndNotACards:
    SENTENCE = b"These actions are sent to kea-dhcp4. kea-dhcp6's HA state is shown here and is not operated from Jen."

    def test_a_pair_with_kea_dhcp6_ha_and_no_kea_dhcp4_ha_has_it_once(self, logged_in_client, fake):  # noqa: F811
        from tests.test_q282_ha6_pure import NO_HA

        _pair(fake)
        for name in ("kea-a", "kea-b"):
            fake.script[(name, "dhcp4", "ha-heartbeat")] = NO_HA
            fake.script[(name, "dhcp4", "status-get")] = NO_HA
        _on_and_probed(fake)
        page = logged_in_client.get("/servers").data
        assert b"kea-dhcp6 HA</td>" in page
        assert page.count(self.SENTENCE) == 1

    def test_the_maintenance_page_says_where_the_state_is_shown(self, logged_in_client, fake):  # noqa: F811
        import json

        from jen.models.db import jen_db
        from jen.models.user import _invalidate_settings_cache
        from tests.test_q282_ha6 import _ipv6

        _ipv6(True)
        with jen_db() as jdb, jdb.cursor() as cur:
            cur.execute("DELETE FROM settings WHERE setting_key='alert_state:event:ha_states'")
            cur.execute(
                "INSERT INTO settings (setting_key, setting_value) VALUES ('alert_state:event:ha_states', %s)",
                (json.dumps({"1:dhcp6": ["hot-standby", "hot-standby"]}),),
            )
            jdb.commit()
        _invalidate_settings_cache()
        page = logged_in_client.get("/servers/ha/maintenance").data
        assert b"kea-dhcp6's HA state is shown on the Servers page and is not operated from Jen." in page
        assert b"shown here" not in page
